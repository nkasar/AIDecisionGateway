using DecisionGateway.Abstractions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace DecisionGateway.Registry.Api.Data;

public enum GrantStatus { Requested, Approved, Rejected, Revoked }

/// <summary>A row that belongs to one tenant (P3.9). Stamped on insert from <see cref="TenantScope"/>, never from a request body.</summary>
public interface ITenantRow
{
    string Tenant { get; set; }
}

/// <summary>
/// Whose registry this request sees (P3.9): one tenant for people, every tenant for gateway services reading the
/// snapshot. Set once per request by <see cref="RegistryAuth"/>; startup work (migration, seeding) is the default tenant's.
/// </summary>
public sealed class TenantScope
{
    public string Tenant { get; private set; } = Tenancy.Default;

    /// <summary>Gateway services: read every tenant, write none.</summary>
    public bool AllTenants { get; private set; }

    public void Use(string tenant) => (Tenant, AllTenants) = (tenant, false);
    public void UseAll() => AllTenants = true;
}

public interface IRegistryItem : ITenantRow
{
    string Id { get; }
    LifecycleStatus Status { get; set; }
    int CurrentVersion { get; set; }
    DateTimeOffset UpdatedAt { get; set; }
}

public sealed class AgentRow : IRegistryItem
{
    public string Tenant { get; set; } = "";
    public string Id { get; set; } = "";
    public string Owner { get; set; } = "";
    public string Description { get; set; } = "";
    public AgentAutonomy Autonomy { get; set; }
    public int RiskTier { get; set; }
    public LifecycleStatus Status { get; set; }
    public EnforcementMode Enforcement { get; set; }
    public int CurrentVersion { get; set; }
    public DateOnly? ReviewBy { get; set; }

    /// <summary><see cref="AgentLimits"/> as JSON; null when the agent has no agent-wide limits.</summary>
    public string? Limits { get; set; }
    public DataClassification? MaxClassification { get; set; }
    public bool? RequireDpop { get; set; }

    /// <summary>Agents it may ask to act for it (P3.5).</summary>
    public string[] DelegatesTo { get; set; } = [];
    public int? MaxDelegationDepth { get; set; }

    /// <summary><see cref="A2aBinding"/> as JSON (P3.5); null when other agents can't ask it.</summary>
    public string? A2a { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}

public sealed class ToolRow : IRegistryItem
{
    public string Tenant { get; set; } = "";
    public string Id { get; set; } = "";
    public string Owner { get; set; } = "";
    public string Description { get; set; } = "";
    public int RiskTier { get; set; }
    public SideEffect SideEffect { get; set; }
    public LifecycleStatus Status { get; set; }
    public EnforcementMode Enforcement { get; set; }
    public int CurrentVersion { get; set; }

    /// <summary>The whole tool descriptor as JSON (status lives in <see cref="Status"/>).</summary>
    public string Manifest { get; set; } = "{}";
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}

/// <summary>
/// A shared domain list (P3.2), e.g. <c>internal</c>. Changed only by GitOps apply; always in force (no review state:
/// the pull request that changes domains.json is the review).
/// </summary>
public sealed class DomainListRow : IRegistryItem
{
    public string Tenant { get; set; } = "";
    public string Id { get; set; } = "";
    public string Description { get; set; } = "";

    /// <summary>The domains as a JSON array.</summary>
    public string Domains { get; set; } = "[]";
    public LifecycleStatus Status { get; set; } = LifecycleStatus.Approved;
    public int CurrentVersion { get; set; }
    public DateTimeOffset UpdatedAt { get; set; }
}

/// <summary>One version of an agent or tool manifest. Append-only.</summary>
public sealed class VersionRow : ITenantRow
{
    public string Tenant { get; set; } = "";
    public string EntityType { get; set; } = "";   // agent | tool
    public string EntityId { get; set; } = "";
    public int Version { get; set; }
    public string Manifest { get; set; } = "{}";
    public string ManifestHash { get; set; } = "";
    public string CreatedBy { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public string? ApprovedBy { get; set; }
    public DateTimeOffset? ApprovedAt { get; set; }
}

/// <summary>One agent's access to one tool.</summary>
public sealed class GrantRow : ITenantRow
{
    public string Tenant { get; set; } = "";
    public Guid Id { get; set; }
    public string AgentId { get; set; } = "";
    public string ToolId { get; set; } = "";
    public GrantStatus Status { get; set; }
    public string? Reason { get; set; }
    public string RequestedBy { get; set; } = "";
    public DateTimeOffset RequestedAt { get; set; }
    public string? DecidedBy { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
    public string? DecisionReason { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }
}

/// <summary>Change log entry. Append-only and hash-chained: each hash covers the previous one.</summary>
public sealed class EventRow : ITenantRow
{
    public long Revision { get; set; }

    /// <summary>The tenant whose registry changed. The hash chain spans every tenant (one change log per deployment).</summary>
    public string Tenant { get; set; } = "";
    public DateTimeOffset At { get; set; }
    public string Actor { get; set; } = "";
    public string Action { get; set; } = "";
    public string EntityType { get; set; } = "";
    public string EntityId { get; set; } = "";
    public int? Version { get; set; }
    public string? Reason { get; set; }
    /// <summary>JSON text (not jsonb, which would reformat it and break the hash).</summary>
    public string? Details { get; set; }
    public string PrevHash { get; set; } = "";
    public string Hash { get; set; } = "";
}

public sealed class RegistryDbContext(DbContextOptions<RegistryDbContext> options, TenantScope? scope = null) : DbContext(options)
{
    private readonly TenantScope _scope = scope ?? new TenantScope();

    // Read by the query filters at query time (EF parameterises them per context instance).
    private string ScopeTenant => _scope.Tenant;
    private bool AllTenants => _scope.AllTenants;

    public DbSet<AgentRow> Agents => Set<AgentRow>();
    public DbSet<ToolRow> Tools => Set<ToolRow>();
    public DbSet<VersionRow> Versions => Set<VersionRow>();
    public DbSet<GrantRow> Grants => Set<GrantRow>();
    public DbSet<EventRow> Events => Set<EventRow>();
    public DbSet<DomainListRow> DomainLists => Set<DomainListRow>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<AgentRow>(e =>
        {
            e.ToTable("agents");
            e.HasKey(x => new { x.Tenant, x.Id });
            e.HasQueryFilter(x => AllTenants || x.Tenant == ScopeTenant);
            e.Property(x => x.Autonomy).HasConversion<string>();
            e.Property(x => x.MaxClassification).HasConversion<string>();
            e.Property(x => x.Status).HasConversion<string>();
            e.Property(x => x.Enforcement).HasConversion<string>();
        });
        b.Entity<ToolRow>(e =>
        {
            e.ToTable("tools");
            e.HasKey(x => new { x.Tenant, x.Id });
            e.HasQueryFilter(x => AllTenants || x.Tenant == ScopeTenant);
            e.Property(x => x.SideEffect).HasConversion<string>();
            e.Property(x => x.Status).HasConversion<string>();
            e.Property(x => x.Enforcement).HasConversion<string>();
            e.Property(x => x.Manifest).HasColumnType("jsonb");
        });
        b.Entity<DomainListRow>(e =>
        {
            e.ToTable("domain_lists");
            e.HasKey(x => new { x.Tenant, x.Id });
            e.HasQueryFilter(x => AllTenants || x.Tenant == ScopeTenant);
            e.Property(x => x.Status).HasConversion<string>();
            e.Property(x => x.Domains).HasColumnType("jsonb");
        });
        b.Entity<VersionRow>(e =>
        {
            e.ToTable("versions");
            e.HasKey(x => new { x.Tenant, x.EntityType, x.EntityId, x.Version });
            e.HasQueryFilter(x => AllTenants || x.Tenant == ScopeTenant);
            e.Property(x => x.Manifest).HasColumnType("jsonb");
        });
        b.Entity<GrantRow>(e =>
        {
            e.ToTable("grants");
            e.HasKey(x => x.Id);
            e.HasQueryFilter(x => AllTenants || x.Tenant == ScopeTenant);
            e.Property(x => x.Status).HasConversion<string>();
            // At most one live (requested or approved) grant per agent and tool.
            e.HasIndex(x => new { x.Tenant, x.AgentId, x.ToolId }).IsUnique()
                .HasFilter("\"Status\" IN ('Requested', 'Approved')").HasDatabaseName("ux_grants_live");
        });
        b.Entity<EventRow>(e =>
        {
            e.ToTable("events");
            e.HasKey(x => x.Revision);
            e.Property(x => x.Revision).UseIdentityAlwaysColumn();
            e.HasIndex(x => new { x.Tenant, x.EntityType, x.EntityId });
            e.HasQueryFilter(x => AllTenants || x.Tenant == ScopeTenant);
        });
        foreach (var t in b.Model.GetEntityTypes())
            if (t.FindProperty(nameof(ITenantRow.Tenant)) is { } tenant) tenant.SetMaxLength(63);
    }

    /// <summary>New rows belong to the request's tenant; a scope that reads every tenant writes none.</summary>
    public override Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        foreach (var entry in ChangeTracker.Entries<ITenantRow>())
        {
            if (entry.State == EntityState.Added)
            {
                if (_scope.AllTenants) throw new InvalidOperationException("A scope that reads every tenant cannot write.");
                entry.Entity.Tenant = _scope.Tenant;
            }
            else if (entry.State is EntityState.Modified or EntityState.Deleted && entry.Entity.Tenant != _scope.Tenant)
                throw new InvalidOperationException("A row of another tenant cannot be changed.");
        }
        return base.SaveChangesAsync(cancellationToken);
    }
}

/// <summary>For <c>dotnet ef migrations add</c> only; never connects.</summary>
public sealed class DesignTimeFactory : IDesignTimeDbContextFactory<RegistryDbContext>
{
    public RegistryDbContext CreateDbContext(string[] args) => new(new DbContextOptionsBuilder<RegistryDbContext>()
        .UseNpgsql("Host=localhost;Database=registrydb;Username=gateway").Options);
}
