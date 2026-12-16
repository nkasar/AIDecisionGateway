using System.Globalization;
using System.Text.Json;
using DecisionGateway.Abstractions;
using OpenFga.Sdk.Client;
using OpenFga.Sdk.Client.Model;
using OpenFga.Sdk.Model;

namespace DecisionGateway.Decision.Fga;

/// <summary>
/// Consents as OpenFGA tuples (P2.6): <c>user:alice delegator delegation:invoice-assistant/payments.pay</c> with the
/// <c>consent_valid</c> condition, whose context holds when the consent ends, the task it is bound to, and when and how
/// it was given. The tuples are the only copy, so what the Consent Center shows is exactly what the gateway enforces.
/// The history (who granted or revoked what, when) is in the decision audit chain.
/// </summary>
public sealed class FgaConsentStore(OpenFgaClient client, FgaState state, string tenant = Tenancy.Default) : IConsentStore
{
    /// <summary>Consents are kept in the user's tenant's store (P3.9).</summary>
    public IConsentStore ForTenant(string other) => other == tenant ? this : new FgaConsentStore(client, state, other);

    public const string Relation = "delegator", ObjectType = "delegation", Condition = "consent_valid";

    public async Task<IReadOnlyList<ConsentRecord>> ListAsync(string? user, string? agent, DateTimeOffset now, CancellationToken ct = default)
    {
        var (storeId, _) = Store();
        var found = new List<ConsentRecord>();
        string? token = null;
        do
        {
            // OpenFGA reads by user and object type, or everything; filter by agent here.
            var request = user is null ? null : new ClientReadRequest { User = user, Relation = Relation, Object = ObjectType + ":" };
            var page = await client.Read(request, new ClientReadOptions { StoreId = storeId, PageSize = 100, ContinuationToken = token }, ct);
            foreach (var t in page.Tuples)
            {
                if (Parse(t.Key, now) is { } c && (agent is null || c.Agent == agent)) found.Add(c);
            }
            token = string.IsNullOrEmpty(page.ContinuationToken) ? null : page.ContinuationToken;
        } while (token is not null);
        return found.OrderBy(c => c.User, StringComparer.Ordinal).ThenBy(c => c.Agent, StringComparer.Ordinal)
            .ThenBy(c => c.Tool, StringComparer.Ordinal).ToList();
    }

    public async Task GrantAsync(IReadOnlyList<ConsentRecord> consents, CancellationToken ct = default)
    {
        if (consents.Count == 0) return;
        var (storeId, modelId) = Store();
        // A tuple's condition can't be changed in place: delete any earlier consent for the same tools, then write.
        await WriteAsync(new ClientWriteRequest { Deletes = consents.Select(c => Key(c.User, c.Agent, c.Tool)).ToList() }, storeId, modelId, ct);
        await WriteAsync(new ClientWriteRequest
        {
            Writes = consents.Select(c => new ClientTupleKey
            {
                User = c.User,
                Relation = Relation,
                Object = Object(c.Agent, c.Tool),
                Condition = new RelationshipCondition { Name = Condition, Context = Context(c) }
            }).ToList()
        }, storeId, modelId, ct);
    }

    public async Task<IReadOnlyList<string>> RevokeAsync(string user, string agent, string? tool, CancellationToken ct = default)
    {
        var (storeId, modelId) = Store();
        var current = await ListAsync(user, agent, DateTimeOffset.UtcNow, ct);
        var tools = current.Where(c => tool is null || c.Tool == tool).Select(c => c.Tool).Distinct().ToList();
        if (tools.Count == 0) return [];
        await WriteAsync(new ClientWriteRequest { Deletes = tools.Select(t => Key(user, agent, t)).ToList() }, storeId, modelId, ct);
        return tools;
    }

    public static string Object(string agent, string tool) => $"{ObjectType}:{agent}/{tool}";

    public static Dictionary<string, object> Context(ConsentRecord c) => new()
    {
        ["consent_expires"] = Timestamp(c.ExpiresAt ?? ConsentRecord.StandingEnd),
        ["consent_task"] = c.Kind == ConsentKind.Task ? c.Task ?? "" : "",
        ["consent_granted"] = Timestamp(c.GrantedAt),
        ["consent_kind"] = c.Kind.ToString()
    };

    /// <summary>A consent tuple as a record; null for anything else. Tuples written before P2.6 lack the newer fields.</summary>
    public static ConsentRecord? Parse(TupleKey key, DateTimeOffset now)
    {
        if (key.Relation != Relation || !key.Object.StartsWith(ObjectType + ":", StringComparison.Ordinal)) return null;
        var id = key.Object[(ObjectType.Length + 1)..];
        var slash = id.IndexOf('/');
        if (slash <= 0 || slash == id.Length - 1) return null;
        var context = key.Condition?.Context is { } raw ? JsonSerializer.SerializeToElement(raw) : default;
        string? Read(string name) => context.ValueKind == JsonValueKind.Object && context.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        DateTimeOffset? Time(string name) => DateTimeOffset.TryParse(Read(name), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t) ? t : null;

        var expires = Time("consent_expires");
        var task = Read("consent_task") is { Length: > 0 } tk ? tk : null;
        var farFuture = new DateTimeOffset(2099, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var kind = Enum.TryParse<ConsentKind>(Read("consent_kind"), out var k) ? k
            : task is not null ? ConsentKind.Task
            : expires is null || expires >= farFuture ? ConsentKind.Standing : ConsentKind.TimeBound;
        if (kind == ConsentKind.Standing && (expires is null || expires >= farFuture)) expires = null;
        return new ConsentRecord(key.User, id[..slash], id[(slash + 1)..], kind, Time("consent_granted") ?? DateTimeOffset.UnixEpoch,
            expires, task, Active: expires is null || now < expires);
    }

    private static ClientTupleKeyWithoutCondition Key(string user, string agent, string tool) =>
        new() { User = user, Relation = Relation, Object = Object(agent, tool) };

    private static string Timestamp(DateTimeOffset t) => t.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

    private (string StoreId, string ModelId) Store() => state.For(tenant) is { } s
        ? (s.StoreId, s.ModelId)
        : throw new InvalidOperationException($"OpenFGA has no store for tenant {tenant} (yet).");

    private async Task WriteAsync(ClientWriteRequest request, string storeId, string modelId, CancellationToken ct)
    {
        var result = await client.Write(request, new ClientWriteOptions
        {
            StoreId = storeId,
            AuthorizationModelId = modelId,
            Conflict = new ConflictOptions { OnDuplicateWrites = OnDuplicateWrites.Ignore, OnMissingDeletes = OnMissingDeletes.Ignore }
        }, ct);
        var failed = result.Writes.Count(w => w.Status == ClientWriteStatus.FAILURE) + result.Deletes.Count(d => d.Status == ClientWriteStatus.FAILURE);
        if (failed > 0) throw new InvalidOperationException($"{failed} consent change(s) could not be written to OpenFGA.");
    }
}
