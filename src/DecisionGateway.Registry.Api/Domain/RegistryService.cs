using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure.Registry;
using DecisionGateway.Registry.Api.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Registry.Api.Domain;

/// <summary>Where one tenant's manifests are, for the seed (P3.9).</summary>
public sealed class TenantManifests
{
    public string AgentsPath { get; set; } = "";
    public string ToolsPath { get; set; } = "";
    public string? DomainsPath { get; set; }
}

public sealed class RegistryServiceOptions
{
    public const string Section = "Registry";

    /// <summary>The approver of a change (or grant request) must not be its author.</summary>
    public bool RequireFourEyes { get; set; } = true;

    public bool MigrateOnStartup { get; set; } = true;

    /// <summary>Import the git manifests when the database holds no agents and no tools.</summary>
    public bool SeedFromManifests { get; set; } = true;
    public string AgentsPath { get; set; } = "policies/manifests/agents.json";
    public string ToolsPath { get; set; } = "policies/manifests/tools.json";

    /// <summary>Shared domain lists (P3.2); optional.</summary>
    public string DomainsPath { get; set; } = "policies/manifests/domains.json";

    /// <summary>
    /// Other tenants' manifests (P3.9), each imported into that tenant's registry while it is empty. The paths above
    /// are the default tenant's.
    /// </summary>
    public Dictionary<string, TenantManifests> Tenants { get; set; } = new(StringComparer.Ordinal);

    /// <summary>FGA model every write is validated against (relations named by tool resource bindings).</summary>
    public string ModelPath { get; set; } = "policies/fga/model.json";
}

/// <summary>A refused registry operation, returned as RFC 9457 problem details.</summary>
public sealed class RegistryException(int status, string code, string message, IReadOnlyList<string>? errors = null) : Exception(message)
{
    public int Status { get; } = status;
    public string Code { get; } = code;
    public IReadOnlyList<string>? Errors { get; } = errors;

    public static RegistryException NotFound(string what) => new(404, "NOT_FOUND", $"{what} was not found.");
    public static RegistryException Conflict(string code, string message) => new(409, code, message);
}

public sealed record AgentView(
    string Id, string Description, string Owner, AgentAutonomy Autonomy, int RiskTier, LifecycleStatus Status,
    EnforcementMode Enforcement, DateOnly? ReviewBy, int Version, string LastChangedBy, DateTimeOffset UpdatedAt, string[] Tools,
    AgentLimits? Limits = null, DataClassification? MaxClassification = null, bool? RequireDpop = null,
    string[]? DelegatesTo = null, int? MaxDelegationDepth = null, A2aBinding? A2a = null);

public sealed record ToolView(
    string Id, string Description, string Owner, int RiskTier, SideEffect SideEffect, LifecycleStatus Status,
    EnforcementMode Enforcement, int Version, string LastChangedBy, DateTimeOffset UpdatedAt, ToolDescriptor Manifest, string[] Agents);

public sealed record VersionView(int Version, JsonElement Manifest, string ManifestHash, string CreatedBy, DateTimeOffset CreatedAt,
    string? ApprovedBy, DateTimeOffset? ApprovedAt);

public sealed record GrantRequest(string AgentId, string ToolId, string? Reason, DateTimeOffset? ExpiresAt);

public sealed record ManifestSet(List<AgentDescriptor>? Agents, List<ToolDescriptor>? Tools, List<DomainList>? DomainLists = null);

public sealed record ApplyResult(int Created, int Updated, int Unchanged, int GrantsAdded, int GrantsRevoked);

public sealed record ChainVerification(bool Valid, long Events, long? BrokenAt, string? Error);

/// <summary>
/// All registry reads and writes. Every write runs in one transaction that takes a global advisory lock
/// (registry writes are rare, and serialising them keeps the change log's hash chain linear), appends to the
/// change log, and validates the resulting registry as a whole before committing.
/// </summary>
public sealed partial class RegistryService(RegistryDbContext db, TimeProvider clock, IOptions<RegistryServiceOptions> options, PolicyModel model,
    RegistryChangeSignal? changes = null, TenantScope? scope = null)
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public const string AgentType = "agent", ToolType = "tool", GrantType = "grant", DomainListType = "domains";
    private const long WriteLockKey = 0x5245_4749_5354; // "REGIST"

    private string _lastHash = "";
    private readonly RegistryServiceOptions _o = options.Value;
    private readonly TenantScope _scope = scope ?? new TenantScope();

    // ------------------------------------------------------------------ reads

    public async Task<IReadOnlyList<AgentView>> ListAgentsAsync(CancellationToken ct)
    {
        var rows = await db.Agents.AsNoTracking().OrderBy(a => a.Id).ToListAsync(ct);
        var authors = await AuthorsAsync(AgentType, ct);
        var grants = await LiveToolsByAgentAsync(ct);
        return rows.Select(r => View(r, authors, grants)).ToList();
    }

    public async Task<AgentView> GetAgentAsync(string id, CancellationToken ct)
    {
        var row = await db.Agents.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id, ct) ?? throw RegistryException.NotFound($"Agent '{id}'");
        return View(row, await AuthorsAsync(AgentType, ct, id), await LiveToolsByAgentAsync(ct, id));
    }

    public async Task<IReadOnlyList<ToolView>> ListToolsAsync(CancellationToken ct)
    {
        var rows = await db.Tools.AsNoTracking().OrderBy(t => t.Id).ToListAsync(ct);
        var authors = await AuthorsAsync(ToolType, ct);
        var agentsByTool = (await LiveToolsByAgentAsync(ct)).SelectMany(kv => kv.Value.Select(t => (Tool: t, Agent: kv.Key)))
            .GroupBy(x => x.Tool).ToDictionary(g => g.Key, g => g.Select(x => x.Agent).Order().ToArray());
        return rows.Select(r => View(r, authors, agentsByTool)).ToList();
    }

    public async Task<ToolView> GetToolAsync(string id, CancellationToken ct)
    {
        var row = await db.Tools.AsNoTracking().FirstOrDefaultAsync(t => t.Id == id, ct) ?? throw RegistryException.NotFound($"Tool '{id}'");
        var agents = await db.Grants.AsNoTracking().Where(g => g.ToolId == id && g.Status == GrantStatus.Approved).Select(g => g.AgentId).OrderBy(a => a).ToArrayAsync(ct);
        return View(row, await AuthorsAsync(ToolType, ct, id), new Dictionary<string, string[]> { [id] = agents });
    }

    public async Task<IReadOnlyList<VersionView>> VersionsAsync(string entityType, string id, CancellationToken ct)
    {
        var rows = await db.Versions.AsNoTracking().Where(v => v.EntityType == entityType && v.EntityId == id)
            .OrderByDescending(v => v.Version).ToListAsync(ct);
        if (rows.Count == 0) throw RegistryException.NotFound($"{entityType} '{id}'");
        return rows.Select(v => new VersionView(v.Version, JsonDocument.Parse(v.Manifest).RootElement.Clone(), v.ManifestHash,
            v.CreatedBy, v.CreatedAt, v.ApprovedBy, v.ApprovedAt)).ToList();
    }

    public async Task<IReadOnlyList<GrantRow>> GrantsAsync(string? agentId, string? toolId, GrantStatus? status, CancellationToken ct)
    {
        var q = db.Grants.AsNoTracking();
        if (agentId is not null) q = q.Where(g => g.AgentId == agentId);
        if (toolId is not null) q = q.Where(g => g.ToolId == toolId);
        if (status is not null) q = q.Where(g => g.Status == status);
        return await q.OrderByDescending(g => g.RequestedAt).Take(500).ToListAsync(ct);
    }

    /// <summary>The change log, newest first; oldest first with <paramref name="ascending"/> (the SIEM export, P3.6).</summary>
    public async Task<IReadOnlyList<EventRow>> EventsAsync(long? after, string? entityType, string? entityId, int limit, CancellationToken ct, bool ascending = false)
    {
        var q = db.Events.AsNoTracking();
        if (after is not null) q = q.Where(e => e.Revision > after);
        if (entityType is not null) q = q.Where(e => e.EntityType == entityType);
        if (entityId is not null) q = q.Where(e => e.EntityId == entityId);
        q = ascending ? q.OrderBy(e => e.Revision) : q.OrderByDescending(e => e.Revision);
        return await q.Take(Math.Clamp(limit, 1, 1000)).ToListAsync(ct);
    }

    public async Task<ChainVerification> VerifyChainAsync(CancellationToken ct)
    {
        var prev = "";
        long count = 0;
        await foreach (var e in db.Events.IgnoreQueryFilters().AsNoTracking().OrderBy(e => e.Revision).AsAsyncEnumerable().WithCancellation(ct))
        {
            count++;
            if (e.PrevHash != prev) return new(false, count, e.Revision, "prev_hash does not match the previous entry");
            if (Hash(e) != e.Hash) return new(false, count, e.Revision, "entry was modified after it was written");
            prev = e.Hash;
        }
        return new(true, count, null, null);
    }

    /// <summary>
    /// Everything enforcement needs; <see cref="RegistrySnapshot.Revision"/> is a hash of the content. One tenant's
    /// registry, or with <paramref name="allTenants"/> every tenant's, each entry naming its tenant (P3.9).
    /// </summary>
    public async Task<(RegistrySnapshot Snapshot, DateTimeOffset? NextExpiry)> BuildSnapshotAsync(CancellationToken ct, bool allTenants = false)
    {
        var now = clock.GetUtcNow();
        var agentRows = allTenants ? db.Agents.IgnoreQueryFilters() : db.Agents;
        var toolRows = allTenants ? db.Tools.IgnoreQueryFilters() : db.Tools;
        var grantRows = allTenants ? db.Grants.IgnoreQueryFilters() : db.Grants;
        var listRows = allTenants ? db.DomainLists.IgnoreQueryFilters() : db.DomainLists;
        var agents = await agentRows.AsNoTracking().OrderBy(a => a.Tenant).ThenBy(a => a.Id).ToListAsync(ct);
        var tools = await toolRows.AsNoTracking().OrderBy(t => t.Tenant).ThenBy(t => t.Id).ToListAsync(ct);
        var approved = await grantRows.AsNoTracking().Where(g => g.Status == GrantStatus.Approved).ToListAsync(ct);
        var usable = tools.Where(t => t.Status != LifecycleStatus.Retired).Select(t => (t.Tenant, t.Id)).ToHashSet();
        var live = approved.Where(g => (g.ExpiresAt is null || g.ExpiresAt > now) && usable.Contains((g.Tenant, g.ToolId))).ToList();
        // Entries name their tenant only when the snapshot spans tenants (revisions of one tenant stay as they were).
        string? TenantOf(string t) => allTenants ? t : null;

        var agentDescriptors = agents.Select(a => new AgentDescriptor
        {
            Id = a.Id, Description = a.Description, Owner = a.Owner, Autonomy = a.Autonomy, RiskTier = a.RiskTier,
            Status = a.Status, Enforcement = a.Enforcement, Limits = LimitsOf(a), MaxClassification = a.MaxClassification, RequireDpop = a.RequireDpop,
            DelegatesTo = a.DelegatesTo, MaxDelegationDepth = a.MaxDelegationDepth, A2a = A2aOf(a),
            Tools = live.Where(g => g.Tenant == a.Tenant && g.AgentId == a.Id).Select(g => g.ToolId).Order(StringComparer.Ordinal).ToArray(),
            Tenant = TenantOf(a.Tenant)
        }).ToList();
        var toolDescriptors = tools.Select(t => ToDescriptor(t) with { Tenant = TenantOf(t.Tenant) }).ToList();
        var domainLists = (await listRows.AsNoTracking().OrderBy(l => l.Tenant).ThenBy(l => l.Id).ToListAsync(ct))
            .Select(l => ToDomainList(l) with { Tenant = TenantOf(l.Tenant) }).ToList();

        var body = JsonSerializer.SerializeToUtf8Bytes(domainLists.Count == 0
            ? new { agentDescriptors, toolDescriptors }                 // revisions from before P3.2 stay the same
            : (object)new { agentDescriptors, toolDescriptors, domainLists }, Json);
        var revision = Convert.ToHexStringLower(SHA256.HashData(body))[..20];
        var nextExpiry = approved.Where(g => g.ExpiresAt > now).Select(g => g.ExpiresAt).Min();
        return (new RegistrySnapshot(revision, agentDescriptors, toolDescriptors, domainLists), nextExpiry);
    }

    /// <summary>Latest change log revision (0 when empty): cheap check before rebuilding the snapshot.</summary>
    public async Task<long> MaxRevisionAsync(CancellationToken ct) => await db.Events.IgnoreQueryFilters().MaxAsync(e => (long?)e.Revision, ct) ?? 0;

    public async Task<bool> IsEmptyAsync(CancellationToken ct) => !await db.Agents.AnyAsync(ct) && !await db.Tools.AnyAsync(ct);

    public async Task<ManifestSet> ExportAsync(CancellationToken ct)
    {
        var (snapshot, _) = await BuildSnapshotAsync(ct);
        return new ManifestSet([.. snapshot.Agents], [.. snapshot.Tools], [.. snapshot.DomainLists ?? []]);
    }

    // ------------------------------------------------------------------ agents

    public Task<AgentView> CreateAgentAsync(string id, AgentSpec spec, string actor, CancellationToken ct) => WriteAsync(async () =>
    {
        CheckId(id);
        CheckSpec(spec);
        if (await db.Agents.AnyAsync(a => a.Id == id, ct)) throw RegistryException.Conflict("ALREADY_EXISTS", $"Agent '{id}' already exists.");
        var now = Now();
        var row = new AgentRow { Id = id, Status = LifecycleStatus.Draft, CreatedAt = now };
        Apply(row, spec);
        AddVersion(AgentType, id, row, Serialize(spec), actor, now);
        await AddEventAsync(actor, "agent.created", AgentType, id, 1, null, new { status = row.Status });
        db.Agents.Add(row);
        return id;
    }, GetAgentAsync, ct);

    public Task<AgentView> UpdateAgentAsync(string id, AgentSpec spec, int? ifMatch, string actor, string? reason, CancellationToken ct) => WriteAsync(async () =>
    {
        CheckSpec(spec);
        var row = await db.Agents.FirstOrDefaultAsync(a => a.Id == id, ct) ?? throw RegistryException.NotFound($"Agent '{id}'");
        CheckEditable(row, ifMatch);
        var before = SpecOf(row);
        if (before == spec) return id;
        var expansions = Rules.AgentExpansions(before, spec);
        var statusBefore = row.Status;
        Apply(row, spec);
        row.Status = Rules.AfterEdit(row.Status, expansions.Length > 0);
        var now = Now();
        AddVersion(AgentType, id, row, Serialize(spec), actor, now);
        await AddEventAsync(actor, "agent.updated", AgentType, id, row.CurrentVersion, reason,
            new { statusBefore, statusAfter = row.Status, expansions });
        return id;
    }, GetAgentAsync, ct);

    public Task<AgentView> TransitionAgentAsync(string id, string action, int? ifMatch, string actor, string? reason, CancellationToken ct) => WriteAsync(async () =>
    {
        var row = await db.Agents.FirstOrDefaultAsync(a => a.Id == id, ct) ?? throw RegistryException.NotFound($"Agent '{id}'");
        await TransitionAsync(row, AgentType, action, ifMatch, actor, reason, ct);
        return id;
    }, GetAgentAsync, ct);

    // ------------------------------------------------------------------ tools

    public Task<ToolView> CreateToolAsync(ToolDescriptor tool, string actor, CancellationToken ct) => WriteAsync(async () =>
    {
        CheckId(tool.Id);
        CheckTool(tool);
        await CheckGuardrailListsAsync(tool, ct);
        if (await db.Tools.AnyAsync(t => t.Id == tool.Id, ct)) throw RegistryException.Conflict("ALREADY_EXISTS", $"Tool '{tool.Id}' already exists.");
        var now = Now();
        var row = new ToolRow { Id = tool.Id, Status = LifecycleStatus.Draft, CreatedAt = now };
        Apply(row, tool);
        AddVersion(ToolType, tool.Id, row, row.Manifest, actor, now);
        await AddEventAsync(actor, "tool.created", ToolType, tool.Id, 1, null, new { status = row.Status });
        db.Tools.Add(row);
        return tool.Id;
    }, GetToolAsync, ct);

    public Task<ToolView> UpdateToolAsync(string id, ToolDescriptor tool, int? ifMatch, string actor, string? reason, CancellationToken ct) => WriteAsync(async () =>
    {
        if (tool.Id != id) throw new RegistryException(400, "ID_MISMATCH", $"Body id '{tool.Id}' does not match '{id}'.");
        CheckTool(tool);
        await CheckGuardrailListsAsync(tool, ct);
        var row = await db.Tools.FirstOrDefaultAsync(t => t.Id == id, ct) ?? throw RegistryException.NotFound($"Tool '{id}'");
        CheckEditable(row, ifMatch);
        var before = ToDescriptor(row);
        var normalized = Normalize(tool);
        if (Serialize(Normalize(before)) == Serialize(normalized)) return id;
        var expansions = Rules.ToolExpansions(before, tool);
        var statusBefore = row.Status;
        Apply(row, tool);
        row.Status = Rules.AfterEdit(row.Status, expansions.Length > 0);
        AddVersion(ToolType, id, row, row.Manifest, actor, Now());
        await AddEventAsync(actor, "tool.updated", ToolType, id, row.CurrentVersion, reason,
            new { statusBefore, statusAfter = row.Status, expansions });
        return id;
    }, GetToolAsync, ct);

    public Task<ToolView> TransitionToolAsync(string id, string action, int? ifMatch, string actor, string? reason, CancellationToken ct) => WriteAsync(async () =>
    {
        var row = await db.Tools.FirstOrDefaultAsync(t => t.Id == id, ct) ?? throw RegistryException.NotFound($"Tool '{id}'");
        await TransitionAsync(row, ToolType, action, ifMatch, actor, reason, ct);
        return id;
    }, GetToolAsync, ct);

    // ------------------------------------------------------------------ grants

    public Task<GrantRow> RequestGrantAsync(GrantRequest request, string actor, CancellationToken ct) => WriteAsync(async () =>
    {
        var agent = await db.Agents.FirstOrDefaultAsync(a => a.Id == request.AgentId, ct) ?? throw RegistryException.NotFound($"Agent '{request.AgentId}'");
        var tool = await db.Tools.FirstOrDefaultAsync(t => t.Id == request.ToolId, ct) ?? throw RegistryException.NotFound($"Tool '{request.ToolId}'");
        if (agent.Status == LifecycleStatus.Retired || tool.Status == LifecycleStatus.Retired)
            throw RegistryException.Conflict("RETIRED", "Access cannot be requested for a retired agent or tool.");
        if (request.ExpiresAt is { } exp && exp <= clock.GetUtcNow())
            throw new RegistryException(400, "INVALID_EXPIRY", "expiresAt must be in the future.");
        if (await db.Grants.AnyAsync(g => g.AgentId == agent.Id && g.ToolId == tool.Id && (g.Status == GrantStatus.Requested || g.Status == GrantStatus.Approved), ct))
            throw RegistryException.Conflict("GRANT_EXISTS", $"'{agent.Id}' already has a requested or approved grant for '{tool.Id}'.");
        var grant = new GrantRow
        {
            Id = Guid.CreateVersion7(), AgentId = agent.Id, ToolId = tool.Id, Status = GrantStatus.Requested,
            Reason = request.Reason, RequestedBy = actor, RequestedAt = Now(), ExpiresAt = request.ExpiresAt
        };
        db.Grants.Add(grant);
        await AddEventAsync(actor, "grant.requested", GrantType, GrantKey(grant), null, request.Reason, new { grant.Id, grant.ExpiresAt });
        return grant.Id;
    }, GetGrantAsync, ct);

    public Task<GrantRow> DecideGrantAsync(Guid id, bool approve, string actor, string? reason, CancellationToken ct) => WriteAsync(async () =>
    {
        var grant = await db.Grants.FirstOrDefaultAsync(g => g.Id == id, ct) ?? throw RegistryException.NotFound($"Grant '{id}'");
        if (grant.Status != GrantStatus.Requested)
            throw RegistryException.Conflict("INVALID_TRANSITION", $"Grant is {grant.Status}; only a Requested grant can be approved or rejected.");
        // Four eyes guard widening access only: the requester may reject (withdraw) their own request.
        if (approve)
        {
            CheckFourEyes(grant.RequestedBy, actor, "requested this access");
            var agent = await db.Agents.FirstAsync(a => a.Id == grant.AgentId, ct);
            var tool = await db.Tools.FirstAsync(t => t.Id == grant.ToolId, ct);
            if (agent.Status != LifecycleStatus.Approved) throw RegistryException.Conflict("AGENT_NOT_APPROVED", $"Agent '{agent.Id}' is {agent.Status}.");
            if (tool.Status != LifecycleStatus.Approved) throw RegistryException.Conflict("TOOL_NOT_APPROVED", $"Tool '{tool.Id}' is {tool.Status}.");
            if (agent.RiskTier < tool.RiskTier)
                throw RegistryException.Conflict("TIER_TOO_LOW", $"Agent '{agent.Id}' is tier {agent.RiskTier} but '{tool.Id}' needs tier {tool.RiskTier}.");
        }
        grant.Status = approve ? GrantStatus.Approved : GrantStatus.Rejected;
        grant.DecidedBy = actor;
        grant.DecidedAt = Now();
        grant.DecisionReason = reason;
        await AddEventAsync(actor, approve ? "grant.approved" : "grant.rejected", GrantType, GrantKey(grant), null, reason, new { grant.Id });
        return id;
    }, GetGrantAsync, ct);

    public Task<GrantRow> RevokeGrantAsync(Guid id, string actor, string? reason, CancellationToken ct) => WriteAsync(async () =>
    {
        var grant = await db.Grants.FirstOrDefaultAsync(g => g.Id == id, ct) ?? throw RegistryException.NotFound($"Grant '{id}'");
        if (grant.Status is not (GrantStatus.Requested or GrantStatus.Approved))
            throw RegistryException.Conflict("INVALID_TRANSITION", $"Grant is already {grant.Status}.");
        await RevokeAsync(grant, actor, reason);
        return id;
    }, GetGrantAsync, ct);

    private async Task<GrantRow> GetGrantAsync(Guid id, CancellationToken ct) =>
        await db.Grants.AsNoTracking().FirstOrDefaultAsync(g => g.Id == id, ct) ?? throw RegistryException.NotFound($"Grant '{id}'");

    // ------------------------------------------------------------------ GitOps

    /// <summary>
    /// Makes the registry match a set of manifests (the git files): creates and updates agents and tools, sets the
    /// manifest's lifecycle status, and makes each agent's approved grants exactly its <c>tools</c> list. The pull
    /// request that changed the files is the review, so the caller (an approver) is recorded as approving.
    /// </summary>
    public Task<ApplyResult> ApplyAsync(ManifestSet set, string actor, CancellationToken ct) => WriteAsync(async () =>
    {
        int created = 0, updated = 0, unchanged = 0, added = 0, revoked = 0;
        var now = Now();
        // Domain lists first: tools may name them.
        foreach (var list in set.DomainLists ?? [])
        {
            var domains = CheckDomainList(list);
            var row = await db.DomainLists.FirstOrDefaultAsync(l => l.Id == list.Name, ct);
            var isNew = row is null;
            if (row is null) db.DomainLists.Add(row = new DomainListRow { Id = list.Name });
            else if (row.Description == list.Description && ToDomainList(row).Domains.SequenceEqual(domains)) { unchanged++; continue; }
            row.Description = list.Description;
            row.Domains = JsonSerializer.Serialize(domains);
            AddVersion(DomainListType, list.Name, row, Serialize(ToDomainList(row)), actor, now, approved: true);
            await AddEventAsync(actor, isNew ? "domains.applied.created" : "domains.applied.updated", DomainListType, list.Name, row.CurrentVersion, "gitops apply", new { domains = list.Domains.Length });
            if (isNew) created++; else updated++;
        }
        await db.SaveChangesAsync(ct);

        foreach (var tool in set.Tools ?? [])
        {
            CheckId(tool.Id);
            CheckTool(tool);
            await CheckGuardrailListsAsync(tool, ct);
            var row = await db.Tools.FirstOrDefaultAsync(t => t.Id == tool.Id, ct);
            var isNew = row is null;
            if (row is null) db.Tools.Add(row = new ToolRow { Id = tool.Id, CreatedAt = now });
            else if (Serialize(Normalize(ToDescriptor(row))) == Serialize(Normalize(tool)) && row.Status == tool.Status) { unchanged++; continue; }
            Apply(row, tool);
            row.Status = tool.Status;
            AddVersion(ToolType, tool.Id, row, row.Manifest, actor, now, approved: tool.Status == LifecycleStatus.Approved);
            await AddEventAsync(actor, isNew ? "tool.applied.created" : "tool.applied.updated", ToolType, tool.Id, row.CurrentVersion, "gitops apply", new { status = row.Status });
            if (isNew) created++; else updated++;
        }
        await db.SaveChangesAsync(ct);

        foreach (var agent in set.Agents ?? [])
        {
            CheckId(agent.Id);
            var spec = SpecOf(agent);
            CheckSpec(spec);
            var row = await db.Agents.FirstOrDefaultAsync(a => a.Id == agent.Id, ct);
            var isNew = row is null;
            if (row is null) db.Agents.Add(row = new AgentRow { Id = agent.Id, CreatedAt = now });
            if (!isNew && SpecOf(row) == spec && row.Status == agent.Status) unchanged++;
            else
            {
                Apply(row, spec);
                row.Status = agent.Status;
                AddVersion(AgentType, agent.Id, row, Serialize(spec), actor, now, approved: agent.Status == LifecycleStatus.Approved);
                await AddEventAsync(actor, isNew ? "agent.applied.created" : "agent.applied.updated", AgentType, agent.Id, row.CurrentVersion, "gitops apply", new { status = row.Status });
                if (isNew) created++; else updated++;
            }

            var desired = agent.Tools.ToHashSet(StringComparer.Ordinal);
            var live = await db.Grants.Where(g => g.AgentId == agent.Id && (g.Status == GrantStatus.Requested || g.Status == GrantStatus.Approved)).ToListAsync(ct);
            foreach (var g in live.Where(g => g.Status == GrantStatus.Approved && !desired.Contains(g.ToolId)))
            {
                await RevokeAsync(g, actor, "not in the applied manifest");
                revoked++;
            }
            foreach (var toolId in desired.Where(t => !live.Any(g => g.ToolId == t && g.Status == GrantStatus.Approved)))
            {
                if (!await db.Tools.AnyAsync(t => t.Id == toolId, ct)) continue; // the validator reports it below
                var pending = live.FirstOrDefault(g => g.ToolId == toolId && g.Status == GrantStatus.Requested);
                var grant = pending ?? new GrantRow { Id = Guid.CreateVersion7(), AgentId = agent.Id, ToolId = toolId, RequestedBy = actor, RequestedAt = now, Reason = "gitops apply" };
                if (pending is null) db.Grants.Add(grant);
                grant.Status = GrantStatus.Approved;
                grant.DecidedBy = actor;
                grant.DecidedAt = now;
                grant.DecisionReason = "gitops apply";
                await AddEventAsync(actor, "grant.applied", GrantType, GrantKey(grant), null, "gitops apply", new { grant.Id });
                added++;
            }
        }
        return new ApplyResult(created, updated, unchanged, added, revoked);
    }, (r, _) => Task.FromResult(r), ct, validateMissingGrantTools: (set.Agents ?? []).SelectMany(a => a.Tools.Select(t => (a.Id, t))).ToList());

    /// <summary>Validates a manifest set as a whole (same checks as the policy CI), without writing anything.</summary>
    public IReadOnlyList<string> Validate(ManifestSet set) =>
        ManifestValidator.Validate(set.Agents ?? [], set.Tools ?? [], model.Json);

    // ------------------------------------------------------------------ internals

    private async Task<TResult> WriteAsync<TKey, TResult>(Func<Task<TKey>> write, Func<TKey, CancellationToken, Task<TResult>> read,
        CancellationToken ct, IReadOnlyList<(string Agent, string Tool)>? validateMissingGrantTools = null)
    {
        var strategy = db.Database.CreateExecutionStrategy();
        var key = await strategy.ExecuteAsync(async () =>
        {
            db.ChangeTracker.Clear();
            await using var tx = await db.Database.BeginTransactionAsync(ct);
            await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock({WriteLockKey})", ct);
            _lastHash = await db.Events.IgnoreQueryFilters().OrderByDescending(e => e.Revision).Select(e => e.Hash).FirstOrDefaultAsync(ct) ?? "";
            var k = await write();
            await db.SaveChangesAsync(ct);

            var (snapshot, _) = await BuildSnapshotAsync(ct);
            var errors = ManifestValidator.Validate(snapshot.Agents, snapshot.Tools, model.Json).ToList();
            var known = snapshot.Tools.Select(t => t.Id).ToHashSet(StringComparer.Ordinal);
            foreach (var (agent, tool) in validateMissingGrantTools ?? [])
                if (!known.Contains(tool)) errors.Add($"agent '{agent}': granted tool '{tool}' is not in the tool registry.");
            if (errors.Count > 0)
                throw new RegistryException(422, "INVALID_REGISTRY", "The change would leave the registry inconsistent; nothing was saved.", errors);

            await tx.CommitAsync(ct);
            return k;
        });
        changes?.Pulse();   // wake snapshot requests waiting here (other replicas hear the NOTIFY)
        db.ChangeTracker.Clear();
        return await read(key, ct);
    }

    private async Task TransitionAsync<T>(T row, string type, string action, int? ifMatch, string actor, string? reason, CancellationToken ct)
        where T : class, IRegistryItem
    {
        CheckVersion(row, ifMatch);
        var from = row.Status;
        var to = action switch
        {
            "submit" when Rules.CanSubmit(from) => LifecycleStatus.PendingReview,
            "approve" when Rules.CanApprove(from) => LifecycleStatus.Approved,
            "suspend" when Rules.CanSuspend(from) => LifecycleStatus.Suspended,
            "reactivate" when Rules.CanReactivate(from) => LifecycleStatus.Approved,
            "retire" when from != LifecycleStatus.Retired => LifecycleStatus.Retired,
            "submit" or "approve" or "suspend" or "reactivate" or "retire" =>
                throw RegistryException.Conflict("INVALID_TRANSITION", $"Cannot {action} a {type} that is {from}."),
            _ => throw new RegistryException(400, "UNKNOWN_ACTION", $"Unknown action '{action}'.")
        };

        var version = await db.Versions.FirstAsync(v => v.EntityType == type && v.EntityId == row.Id && v.Version == row.CurrentVersion, ct);
        if (action == "approve")
        {
            CheckFourEyes(version.CreatedBy, actor, $"authored version {version.Version}");
            version.ApprovedBy = actor;
            version.ApprovedAt = Now();
        }
        row.Status = to;
        row.UpdatedAt = Now();
        await AddEventAsync(actor, $"{type}.{action}", type, row.Id, row.CurrentVersion, reason, new { statusBefore = from, statusAfter = to });

        if (to == LifecycleStatus.Retired)
        {
            var id = row.Id;
            var q = db.Grants.Where(g => g.Status == GrantStatus.Requested || g.Status == GrantStatus.Approved);
            q = type == AgentType ? q.Where(g => g.AgentId == id) : q.Where(g => g.ToolId == id);
            var live = await q.ToListAsync(ct);
            foreach (var g in live) await RevokeAsync(g, actor, $"{type} retired");
        }
    }

    private async Task RevokeAsync(GrantRow grant, string actor, string? reason)
    {
        grant.Status = GrantStatus.Revoked;
        grant.DecidedBy = actor;
        grant.DecidedAt = Now();
        grant.DecisionReason = reason;
        await AddEventAsync(actor, "grant.revoked", GrantType, GrantKey(grant), null, reason, new { grant.Id });
    }

    private void CheckFourEyes(string author, string actor, string what)
    {
        if (_o.RequireFourEyes && string.Equals(author, actor, StringComparison.OrdinalIgnoreCase))
            throw new RegistryException(403, "FOUR_EYES", $"You {what}; someone else must approve it.");
    }

    private static void CheckEditable(IRegistryItem row, int? ifMatch)
    {
        CheckVersion(row, ifMatch);
        if (!Rules.CanEdit(row.Status)) throw RegistryException.Conflict("RETIRED", $"'{row.Id}' is retired and cannot change.");
    }

    private static void CheckVersion(IRegistryItem row, int? ifMatch)
    {
        if (ifMatch is { } v && v != row.CurrentVersion)
            throw new RegistryException(412, "VERSION_CONFLICT", $"'{row.Id}' is at version {row.CurrentVersion}, not {v}; reload and try again.");
    }

    private static void CheckId(string id)
    {
        if (!IdPattern().IsMatch(id)) throw new RegistryException(400, "INVALID_ID", "Ids are 2-63 characters: lower-case letters, digits, '.', '-' or '_'.");
    }

    private static void CheckSpec(AgentSpec spec)
    {
        if (spec.RiskTier is < 0 or > 3) throw new RegistryException(400, "INVALID_TIER", "riskTier must be 0 to 3.");
        if (string.IsNullOrWhiteSpace(spec.Owner)) throw new RegistryException(400, "OWNER_REQUIRED", "owner is required (e.g. group:finance-engineering).");
        if (spec.Limits is { } l && (l.RatePerMinute < 0 || l.CostPerDayUsd < 0 || l.CostPerRunUsd < 0 || l.MaxCallsPerRun < 0 || l.MaxRunMinutes < 0))
            throw new RegistryException(400, "INVALID_LIMITS", "limits can't be negative (0 means no limit).");
        if (spec.MaxDelegationDepth is < 0 or > GatewayPrincipal.MaxActors - 1)
            throw new RegistryException(400, "INVALID_DELEGATION_DEPTH", $"maxDelegationDepth must be 0 to {GatewayPrincipal.MaxActors - 1}.");
        foreach (var d in spec.DelegatesTo) CheckId(d);
        if (spec.A2a is { } a2a && (!A2aServerPattern().IsMatch(a2a.Server ?? "") || a2a.Pin is not null && !A2aPinPattern().IsMatch(a2a.Pin)))
            throw new RegistryException(400, "INVALID_A2A", "a2a.server must match ^[a-z][a-z0-9-]*$ and a2a.pin be sha256:<64 hex> or null.");
    }

    private static void CheckTool(ToolDescriptor tool)
    {
        if (tool.RiskTier is < 0 or > 3) throw new RegistryException(400, "INVALID_TIER", "riskTier must be 0 to 3.");
        if (string.IsNullOrWhiteSpace(tool.Owner)) throw new RegistryException(400, "OWNER_REQUIRED", "owner is required.");
        if (tool.Http is not null && tool.Mcp is not null) throw new RegistryException(400, "BINDING", "A tool has an http or an mcp binding, not both.");
        if (tool.Limits is { } l && (l.RatePerMinute < 0 || l.DailyQuota < 0 || l.MonthlyQuota < 0 || l.CostUsd < 0 || l.LoopMaxRepeats < 0 || l.LoopWindowSeconds < 0))
            throw new RegistryException(400, "INVALID_LIMITS", "limits can't be negative (0 means no limit).");
        if (tool.StepUp is { Required: true } s && (AuthStrength.Rank(s.Acr) == 0 || s.MaxAgeSeconds is < 30 or > 86400))
            throw new RegistryException(400, "INVALID_STEP_UP", "stepUp.acr must be pwd or mfa, and maxAgeSeconds 30 to 86400.");
        if (tool.Guardrails is { } g) CheckGuardrails(g);
    }

    /// <summary>A valid list name and domains; returns the domains normalised (lower-case ASCII) and sorted.</summary>
    private static string[] CheckDomainList(DomainList list)
    {
        if (!IdPattern().IsMatch(list.Name ?? "")) throw new RegistryException(400, "INVALID_ID", "Domain list names are 2-63 characters: lower-case letters, digits, '.', '-' or '_'.");
        var normalised = list.Domains.Select(d => (Raw: d, Host: DomainNames.Normalize(d))).ToList();
        foreach (var (raw, host) in normalised)
            if (host is null || !host.Contains('.') || raw.Contains('@') || raw.Contains("://"))
                throw new RegistryException(400, "INVALID_DOMAIN_LIST", $"Domain list '{list.Name}': '{raw}' is not a domain.");
        return [.. normalised.Select(d => d.Host!).Distinct().Order(StringComparer.Ordinal)];
    }

    private static DomainList ToDomainList(DomainListRow r) => new()
    {
        Name = r.Id, Description = r.Description, Domains = JsonSerializer.Deserialize<string[]>(r.Domains) ?? []
    };

    /// <summary>The domain lists a tool's egress and PII guardrails name must exist.</summary>
    private async Task CheckGuardrailListsAsync(ToolDescriptor tool, CancellationToken ct)
    {
        if (tool.Guardrails is not { } g) return;
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var use in g.Input.Concat(g.Output))
        {
            if (use.Settings is not { ValueKind: JsonValueKind.Object } s) continue;
            if (s.TryGetProperty("lists", out var lists) && lists.ValueKind == JsonValueKind.Array)
                foreach (var l in lists.EnumerateArray()) if (l.ValueKind == JsonValueKind.String) names.Add(l.GetString()!);
            if (s.TryGetProperty("internal", out var i) && i.ValueKind == JsonValueKind.String) names.Add(i.GetString()!);
        }
        foreach (var name in names)
            if (!await db.DomainLists.AnyAsync(l => l.Id == name, ct))
                throw new RegistryException(400, "INVALID_GUARDRAILS", $"Tool {tool.Id}: domain list '{name}' is not in the registry.");
    }

    /// <summary>Known providers in phases they support, sane timeouts, and for the schema guardrail a schema that compiles.</summary>
    private static void CheckGuardrails(ToolGuardrails g)
    {
        if (GuardrailProviders.Problems(g).FirstOrDefault() is { } problem)
            throw new RegistryException(400, "INVALID_GUARDRAILS", problem + ".");
        if (g.OutputMaxBytes is { } max && (max < 1024 || max > 16 * 1048576))
            throw new RegistryException(400, "INVALID_GUARDRAILS", "outputMaxBytes must be 1 KiB to 16 MiB.");
        foreach (var use in g.Input.Concat(g.Output).Where(u => u.Provider == GuardrailProviders.Schema))
        {
            if (use.Settings is not { ValueKind: System.Text.Json.JsonValueKind.Object } s || !s.TryGetProperty("schema", out var schema)
                || schema.ValueKind is not (System.Text.Json.JsonValueKind.Object or System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False))
                throw new RegistryException(400, "INVALID_GUARDRAILS", "The schema guardrail needs settings.schema: a JSON Schema for the arguments (input) or the result (output).");
            try
            {
                // Its own registry, so a $id in the tool's schema can't clash with anything else's.
                global::Json.Schema.JsonSchema.Build(schema, new global::Json.Schema.BuildOptions { SchemaRegistry = new global::Json.Schema.SchemaRegistry() },
                    new Uri("https://decision-gateway.local/guardrails/schema/check"));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                throw new RegistryException(400, "INVALID_GUARDRAILS", "settings.schema is not a valid JSON Schema: " + ex.Message);
            }
        }
    }

    private void AddVersion(string type, string id, IRegistryItem row, string manifest, string actor, DateTimeOffset now, bool approved = false)
    {
        row.CurrentVersion++;
        row.UpdatedAt = now;
        db.Versions.Add(new VersionRow
        {
            EntityType = type, EntityId = id, Version = row.CurrentVersion, Manifest = manifest,
            ManifestHash = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(manifest))),
            CreatedBy = actor, CreatedAt = now,
            ApprovedBy = approved ? actor : null, ApprovedAt = approved ? now : null
        });
    }

    private Task AddEventAsync(string actor, string action, string type, string id, int? version, string? reason, object? details)
    {
        var e = new EventRow
        {
            Tenant = _scope.Tenant, At = Now(), Actor = actor, Action = action, EntityType = type, EntityId = id, Version = version, Reason = reason,
            Details = details is null ? null : JsonSerializer.Serialize(details, Json), PrevHash = _lastHash
        };
        e.Hash = Hash(e);
        _lastHash = e.Hash;
        db.Events.Add(e);
        return Task.CompletedTask;
    }

    /// <summary>
    /// Covers every field. The tenant joins the hashed text when it is not the default one, so entries written before
    /// P3.9 (all the default tenant's) still verify.
    /// </summary>
    private static string Hash(EventRow e) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n',
        e.PrevHash, e.At.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ"), e.Actor, e.Action, e.EntityType, e.EntityId,
        e.Version?.ToString() ?? "", e.Reason ?? "", e.Details ?? "") + (e.Tenant is "" or Tenancy.Default ? "" : "\n" + e.Tenant))));

    /// <summary>UTC, truncated to the microseconds PostgreSQL stores, so hashes survive the round trip.</summary>
    private DateTimeOffset Now()
    {
        var t = clock.GetUtcNow().UtcTicks;
        return new DateTimeOffset(t - t % 10, TimeSpan.Zero);
    }

    private static string GrantKey(GrantRow g) => $"{g.AgentId}->{g.ToolId}";

    private static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Json);

    private static ToolDescriptor Normalize(ToolDescriptor t) => t with { Status = LifecycleStatus.Draft, Tenant = null };

    private static void Apply(AgentRow row, AgentSpec spec)
    {
        row.Description = spec.Description;
        row.Owner = spec.Owner;
        row.Autonomy = spec.Autonomy;
        row.RiskTier = spec.RiskTier;
        row.Enforcement = spec.Enforcement;
        row.ReviewBy = spec.ReviewBy;
        row.Limits = spec.Limits is null ? null : Serialize(spec.Limits);
        row.MaxClassification = spec.MaxClassification;
        row.RequireDpop = spec.RequireDpop;
        row.DelegatesTo = spec.DelegatesTo;
        row.MaxDelegationDepth = spec.MaxDelegationDepth;
        row.A2a = spec.A2a is null ? null : Serialize(spec.A2a);
    }

    private static A2aBinding? A2aOf(AgentRow r) => r.A2a is null ? null : JsonSerializer.Deserialize<A2aBinding>(r.A2a, Json);

    private static AgentLimits? LimitsOf(AgentRow r) => r.Limits is null ? null : JsonSerializer.Deserialize<AgentLimits>(r.Limits, Json);

    private static void Apply(ToolRow row, ToolDescriptor tool)
    {
        row.Description = tool.Description;
        row.Owner = tool.Owner;
        row.RiskTier = tool.RiskTier;
        row.SideEffect = tool.SideEffect;
        row.Enforcement = tool.Enforcement;
        row.Manifest = Serialize(Normalize(tool));
    }

    private static AgentSpec SpecOf(AgentRow r) => new()
    {
        Description = r.Description, Owner = r.Owner, Autonomy = r.Autonomy, RiskTier = r.RiskTier, Enforcement = r.Enforcement, ReviewBy = r.ReviewBy,
        Limits = LimitsOf(r), MaxClassification = r.MaxClassification, RequireDpop = r.RequireDpop,
        DelegatesTo = r.DelegatesTo, MaxDelegationDepth = r.MaxDelegationDepth, A2a = A2aOf(r)
    };

    private static AgentSpec SpecOf(AgentDescriptor a) => new()
    {
        Description = a.Description, Owner = a.Owner, Autonomy = a.Autonomy, RiskTier = a.RiskTier, Enforcement = a.Enforcement, Limits = a.Limits,
        MaxClassification = a.MaxClassification, RequireDpop = a.RequireDpop,
        DelegatesTo = a.DelegatesTo, MaxDelegationDepth = a.MaxDelegationDepth, A2a = a.A2a
    };

    public static ToolDescriptor ToDescriptor(ToolRow r) =>
        (JsonSerializer.Deserialize<ToolDescriptor>(r.Manifest, Json) ?? throw new InvalidOperationException($"Tool '{r.Id}' has no manifest."))
        with { Id = r.Id, Status = r.Status, Enforcement = r.Enforcement, RiskTier = r.RiskTier, SideEffect = r.SideEffect, Owner = r.Owner, Description = r.Description };

    private async Task<Dictionary<string, string>> AuthorsAsync(string type, CancellationToken ct, string? id = null)
    {
        var q = db.Versions.AsNoTracking().Where(v => v.EntityType == type);
        if (id is not null) q = q.Where(v => v.EntityId == id);
        return (await q.Select(v => new { v.EntityId, v.Version, v.CreatedBy }).ToListAsync(ct))
            .GroupBy(v => v.EntityId).ToDictionary(g => g.Key, g => g.MaxBy(v => v.Version)!.CreatedBy);
    }

    private async Task<Dictionary<string, string[]>> LiveToolsByAgentAsync(CancellationToken ct, string? agentId = null)
    {
        var now = clock.GetUtcNow();
        var q = db.Grants.AsNoTracking().Where(g => g.Status == GrantStatus.Approved && (g.ExpiresAt == null || g.ExpiresAt > now));
        if (agentId is not null) q = q.Where(g => g.AgentId == agentId);
        return (await q.Select(g => new { g.AgentId, g.ToolId }).ToListAsync(ct))
            .GroupBy(g => g.AgentId).ToDictionary(g => g.Key, g => g.Select(x => x.ToolId).Order().ToArray());
    }

    private static AgentView View(AgentRow r, Dictionary<string, string> authors, Dictionary<string, string[]> tools) => new(
        r.Id, r.Description, r.Owner, r.Autonomy, r.RiskTier, r.Status, r.Enforcement, r.ReviewBy, r.CurrentVersion,
        authors.GetValueOrDefault(r.Id, ""), r.UpdatedAt, tools.GetValueOrDefault(r.Id, []), LimitsOf(r), r.MaxClassification, r.RequireDpop,
        r.DelegatesTo, r.MaxDelegationDepth, A2aOf(r));

    private static ToolView View(ToolRow r, Dictionary<string, string> authors, Dictionary<string, string[]> agents) => new(
        r.Id, r.Description, r.Owner, r.RiskTier, r.SideEffect, r.Status, r.Enforcement, r.CurrentVersion,
        authors.GetValueOrDefault(r.Id, ""), r.UpdatedAt, ToDescriptor(r), agents.GetValueOrDefault(r.Id, []));

    [GeneratedRegex("^[a-z][a-z0-9-]*$")]
    private static partial Regex A2aServerPattern();

    [GeneratedRegex("^sha256:[0-9a-f]{64}$")]
    private static partial Regex A2aPinPattern();

    [GeneratedRegex("^[a-z0-9][a-z0-9._-]{1,62}$")]
    private static partial Regex IdPattern();
}

/// <summary>The FGA model JSON, loaded once.</summary>
public sealed class PolicyModel(string json)
{
    public string Json { get; } = json;
}
