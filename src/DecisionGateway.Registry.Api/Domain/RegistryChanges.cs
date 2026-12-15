using Npgsql;

namespace DecisionGateway.Registry.Api.Domain;

/// <summary>
/// Wakes snapshot requests that are waiting for a change (P3.7, long polling). Every registry replica hears every
/// change: a trigger on the change log sends <c>NOTIFY registry_changed</c>, which <see cref="RegistryChangeListener"/>
/// turns into <see cref="Pulse"/>. Writes in this process pulse too, so a lost listener only delays other replicas.
/// </summary>
public sealed class RegistryChangeSignal
{
    private TaskCompletionSource _next = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Completes at the next change.</summary>
    public Task Next => Volatile.Read(ref _next).Task;

    public void Pulse() => Interlocked.Exchange(ref _next, new(TaskCreationOptions.RunContinuationsAsynchronously)).TrySetResult();
}

/// <summary>LISTENs for <c>registry_changed</c> and pulses the signal; installs the trigger that sends it.</summary>
public sealed class RegistryChangeListener(IConfiguration configuration, RegistryChangeSignal signal, ILogger<RegistryChangeListener> logger) : BackgroundService
{
    public const string Channel = "registry_changed";

    private const string Trigger = """
        CREATE OR REPLACE FUNCTION registry_notify_change() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN PERFORM pg_notify('registry_changed', NEW."Revision"::text); RETURN NEW; END $$;
        DROP TRIGGER IF EXISTS registry_events_notify ON events;
        CREATE TRIGGER registry_events_notify AFTER INSERT ON events FOR EACH ROW EXECUTE FUNCTION registry_notify_change();
        """;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var connection = configuration.GetConnectionString("registrydb")!;
        var installed = false;
        for (var failures = 0; !stoppingToken.IsCancellationRequested;)
        {
            try
            {
                await using var conn = new NpgsqlConnection(connection);
                await conn.OpenAsync(stoppingToken);
                if (!installed)
                {
                    await using (var cmd = new NpgsqlCommand(Trigger, conn)) await cmd.ExecuteNonQueryAsync(stoppingToken);
                    installed = true;
                }
                conn.Notification += (_, _) => signal.Pulse();
                await using (var listen = new NpgsqlCommand($"LISTEN {Channel}", conn)) await listen.ExecuteNonQueryAsync(stoppingToken);
                if (failures > 0) logger.LogInformation("Listening for registry changes again");
                failures = 0;
                signal.Pulse();   // anything missed while not listening
                while (!stoppingToken.IsCancellationRequested) await conn.WaitAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (Exception ex)
            {
                // The events table may not exist yet (first start, before migrations): retry. Waiters still time out.
                if (failures++ % 10 == 0) logger.LogWarning("Not listening for registry changes ({Error}); retrying", ex.Message);
                try { await Task.Delay(TimeSpan.FromSeconds(Math.Min(10, failures)), stoppingToken); } catch (OperationCanceledException) { return; }
            }
        }
    }
}
