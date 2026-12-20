using DecisionGateway.Abstractions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace DecisionGateway.Approvals.Api.Data;

/// <summary>One call that needs a human decision, from request to use of its grant.</summary>
public sealed class ApprovalRow
{
    public string Id { get; set; } = "";
    public ApprovalStatus Status { get; set; }

    /// <summary>An approval by someone else, or the user's own confirmation on their device (CIBA).</summary>
    public ApprovalKind Kind { get; set; } = ApprovalKind.Approval;

    /// <summary>The call met step-up when the request was opened; the grant says so.</summary>
    public bool StepUpMet { get; set; }
    public string Tenant { get; set; } = "";
    public string DecisionId { get; set; } = "";

    /// <summary>The user the agent acts for (<c>user:alice</c>), or the agent itself when autonomous.</summary>
    public string Subject { get; set; } = "";
    public string[] Actors { get; set; } = [];
    public string Agent { get; set; } = "";
    public string? AgentOwner { get; set; }
    public string Tool { get; set; } = "";
    public int RiskTier { get; set; }

    /// <summary>The exact arguments (jsonb) and their canonical hash, which the grant is bound to.</summary>
    public string Arguments { get; set; } = "{}";
    public string ArgumentsHash { get; set; } = "";
    public string? Resource { get; set; }
    public string Reasons { get; set; } = "[]";
    public string Summary { get; set; } = "";
    public string[] Approvers { get; set; } = [];

    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public string? DecidedBy { get; set; }
    public DateTimeOffset? DecidedAt { get; set; }
    public string? Note { get; set; }

    /// <summary>Set on approval: the grant's id (single use) and when it stops being accepted.</summary>
    public string? GrantJti { get; set; }
    public DateTimeOffset? GrantExpiresAt { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
    public string? UsedByDecisionId { get; set; }

    /// <summary>Confirmations only: Keycloak's CIBA request id (polled), the code shown on the device, and when to poll next.</summary>
    public string? CibaRequestId { get; set; }
    public string? BindingMessage { get; set; }
    public DateTimeOffset? CibaNextPollAt { get; set; }
    public int CibaIntervalSeconds { get; set; }
}

/// <summary>Approval log entry. Append-only and hash-chained, like the registry's change log.</summary>
public sealed class EventRow
{
    public long Revision { get; set; }
    public DateTimeOffset At { get; set; }
    public string Actor { get; set; } = "";
    public string Action { get; set; } = "";
    public string ApprovalId { get; set; } = "";
    public string? Details { get; set; }
    public string PrevHash { get; set; } = "";
    public string Hash { get; set; } = "";
}

public sealed class ApprovalsDbContext(DbContextOptions<ApprovalsDbContext> options) : DbContext(options)
{
    public DbSet<ApprovalRow> Approvals => Set<ApprovalRow>();
    public DbSet<EventRow> Events => Set<EventRow>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<ApprovalRow>(e =>
        {
            e.ToTable("approvals");
            e.HasKey(x => x.Id);
            e.Property(x => x.Status).HasConversion<string>();
            e.Property(x => x.Kind).HasConversion<string>();
            e.Property(x => x.Arguments).HasColumnType("jsonb");
            e.Property(x => x.Reasons).HasColumnType("jsonb");
            e.HasIndex(x => new { x.Status, x.ExpiresAt });
            // At most one open request per exact call: a retried call finds the request it already opened.
            // Of one tenant, made by one chain of agents (P3.10): names may repeat across tenants.
            e.HasIndex(x => new { x.Tenant, x.Kind, x.Subject, x.Agent, x.Actors, x.Tool, x.ArgumentsHash }).IsUnique()
                .HasFilter("\"Status\" = 'Pending'").HasDatabaseName("ux_approvals_open_call");
            e.HasIndex(x => x.GrantJti).IsUnique();
        });
        b.Entity<EventRow>(e =>
        {
            e.ToTable("events");
            e.HasKey(x => x.Revision);
            e.Property(x => x.Revision).UseIdentityAlwaysColumn();
            e.HasIndex(x => x.ApprovalId);
        });
    }
}

/// <summary>For <c>dotnet ef migrations add</c> only; never connects.</summary>
public sealed class DesignTimeFactory : IDesignTimeDbContextFactory<ApprovalsDbContext>
{
    public ApprovalsDbContext CreateDbContext(string[] args) => new(new DbContextOptionsBuilder<ApprovalsDbContext>()
        .UseNpgsql("Host=localhost;Database=approvaldb;Username=gateway").Options);
}
