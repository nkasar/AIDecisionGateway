using System.Text.Json;
using DecisionGateway.Abstractions;
using Npgsql;
using StackExchange.Redis;

namespace DecisionGateway.Infrastructure.KillSwitch;

/// <summary>One place that holds the engaged switches, by <see cref="KillSwitchKeys.Field(KillSwitchEntry)"/>.</summary>
internal interface IKillSwitchStore
{
    Task<IReadOnlyDictionary<string, KillSwitchEntry>> ReadAsync(CancellationToken ct);
    Task PutAsync(KillSwitchEntry entry, bool onlyIfMissing, CancellationToken ct);
    Task<bool> RemoveAsync(string field, CancellationToken ct);
}

/// <summary>The fast copy, which also tells the other replicas about a change.</summary>
internal interface IFastKillSwitchStore : IKillSwitchStore
{
    Task AnnounceAsync();
    /// <summary>Calls back when any replica announces a change. Fails if it can't listen now.</summary>
    Task ListenAsync(Action changed);
}

/// <summary>The copy that survives a crash.</summary>
internal interface IDurableKillSwitchStore : IKillSwitchStore
{
    /// <summary>
    /// Runs <paramref name="work"/> with its changes to this store in one transaction, one replica at a time; nothing is
    /// kept here if it throws.
    /// </summary>
    Task<T> ExclusiveAsync<T>(Func<IKillSwitchStore, Task<T>> work, CancellationToken ct);
}

internal static class KillSwitchJson
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);
    public static string Write(KillSwitchEntry e) => JsonSerializer.Serialize(e, Options);
    public static KillSwitchEntry Read(string json) => JsonSerializer.Deserialize<KillSwitchEntry>(json, Options)!;
}

/// <summary>One Redis hash, and a channel for changes (P3.7).</summary>
internal sealed class RedisKillSwitchStore(IConnectionMultiplexer redis) : IFastKillSwitchStore
{
    internal const string HashKey = "dg:killswitch";
    internal const string Channel = "dg:killswitch:changed";

    public async Task<IReadOnlyDictionary<string, KillSwitchEntry>> ReadAsync(CancellationToken ct) =>
        (await redis.GetDatabase().HashGetAllAsync(HashKey)).ToDictionary(h => h.Name.ToString(), h => KillSwitchJson.Read(h.Value.ToString()));

    public Task PutAsync(KillSwitchEntry entry, bool onlyIfMissing, CancellationToken ct) =>
        redis.GetDatabase().HashSetAsync(HashKey, KillSwitchKeys.Field(entry), KillSwitchJson.Write(entry), onlyIfMissing ? When.NotExists : When.Always);

    public Task<bool> RemoveAsync(string field, CancellationToken ct) => redis.GetDatabase().HashDeleteAsync(HashKey, field);

    public Task AnnounceAsync() => redis.GetSubscriber().PublishAsync(RedisChannel.Literal(Channel), "1");

    public Task ListenAsync(Action changed) => redis.GetSubscriber().SubscribeAsync(RedisChannel.Literal(Channel), (_, _) => changed());
}

/// <summary>A table next to the audit, so backups of the audit database hold the switches too.</summary>
internal sealed class PostgresKillSwitchStore(NpgsqlDataSource db) : IDurableKillSwitchStore
{
    private const long LockKey = 0x4447_4B49_4C4C_53; // "DGKILLS"
    private volatile bool _created;

    public async Task<IReadOnlyDictionary<string, KillSwitchEntry>> ReadAsync(CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        try { return await new InTransaction(conn, null).ReadAsync(ct); }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UndefinedTable)
        {
            _created = false;   // the database was replaced (a restore): create it on the next try
            throw;
        }
    }

    public async Task PutAsync(KillSwitchEntry entry, bool onlyIfMissing, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await new InTransaction(conn, null).PutAsync(entry, onlyIfMissing, ct);
    }

    public Task<bool> RemoveAsync(string field, CancellationToken ct) => ExclusiveAsync(s => s.RemoveAsync(field, ct), ct);

    public async Task<T> ExclusiveAsync<T>(Func<IKillSwitchStore, Task<T>> work, CancellationToken ct)
    {
        await using var conn = await OpenAsync(ct);
        await using var tx = await conn.BeginTransactionAsync(ct);
        await LockAsync(conn, tx, ct);
        var result = await work(new InTransaction(conn, tx));
        await tx.CommitAsync(CancellationToken.None);   // don't give up half way through a commit
        return result;
    }

    private async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
    {
        var conn = await db.OpenConnectionAsync(ct);
        if (_created) return conn;
        try
        {
            // One replica at a time: two that start together would collide on the new table.
            await using var tx = await conn.BeginTransactionAsync(ct);
            await LockAsync(conn, tx, ct);
            await using var cmd = new NpgsqlCommand(
                "CREATE TABLE IF NOT EXISTS kill_switch (field text PRIMARY KEY, entry text NOT NULL)", conn, tx);
            await cmd.ExecuteNonQueryAsync(ct);
            await tx.CommitAsync(ct);
            _created = true;
            return conn;
        }
        catch
        {
            await conn.DisposeAsync();
            throw;
        }
    }

    private static async Task LockAsync(NpgsqlConnection conn, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("SELECT pg_advisory_xact_lock(@k)", conn, tx);
        cmd.Parameters.AddWithValue("k", LockKey);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private sealed class InTransaction(NpgsqlConnection conn, NpgsqlTransaction? tx) : IKillSwitchStore
    {
        public async Task<IReadOnlyDictionary<string, KillSwitchEntry>> ReadAsync(CancellationToken ct)
        {
            await using var cmd = new NpgsqlCommand("SELECT field, entry FROM kill_switch", conn, tx);
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            var entries = new Dictionary<string, KillSwitchEntry>();
            while (await reader.ReadAsync(ct)) entries[reader.GetString(0)] = KillSwitchJson.Read(reader.GetString(1));
            return entries;
        }

        public async Task PutAsync(KillSwitchEntry entry, bool onlyIfMissing, CancellationToken ct)
        {
            await using var cmd = new NpgsqlCommand("INSERT INTO kill_switch (field, entry) VALUES (@f, @e) ON CONFLICT (field) DO "
                + (onlyIfMissing ? "NOTHING" : "UPDATE SET entry = excluded.entry"), conn, tx);
            cmd.Parameters.AddWithValue("f", KillSwitchKeys.Field(entry));
            cmd.Parameters.AddWithValue("e", KillSwitchJson.Write(entry));
            await cmd.ExecuteNonQueryAsync(ct);
        }

        public async Task<bool> RemoveAsync(string field, CancellationToken ct)
        {
            await using var cmd = new NpgsqlCommand("DELETE FROM kill_switch WHERE field = @f", conn, tx);
            cmd.Parameters.AddWithValue("f", field);
            return await cmd.ExecuteNonQueryAsync(ct) > 0;
        }
    }
}
