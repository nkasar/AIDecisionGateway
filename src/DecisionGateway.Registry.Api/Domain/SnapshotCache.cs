using DecisionGateway.Abstractions;

namespace DecisionGateway.Registry.Api.Domain;

/// <summary>
/// The last built snapshot of every tenant (P3.9), reused while the change log has no new entries and no grant has expired since. A poll
/// from an enforcement point then costs one indexed <c>max(revision)</c> query.
/// </summary>
public sealed class SnapshotCache(TimeProvider clock)
{
    private sealed record Entry(long Revision, DateTimeOffset? NextExpiry, RegistrySnapshot Snapshot);
    private volatile Entry? _entry;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public async Task<RegistrySnapshot> GetAsync(RegistryService registry, CancellationToken ct)
    {
        var revision = await registry.MaxRevisionAsync(ct);
        if (Fresh(_entry, revision) is { } hit) return hit;
        await _gate.WaitAsync(ct);
        try
        {
            if (Fresh(_entry, revision) is { } again) return again;
            var (snapshot, nextExpiry) = await registry.BuildSnapshotAsync(ct, allTenants: true);
            _entry = new Entry(revision, nextExpiry, snapshot);
            return snapshot;
        }
        finally { _gate.Release(); }
    }

    /// <summary>When the cached snapshot stops being valid (a grant expires) even without a change; null: never.</summary>
    public DateTimeOffset? NextExpiry => _entry?.NextExpiry;

    private RegistrySnapshot? Fresh(Entry? e, long revision) =>
        e is not null && e.Revision == revision && (e.NextExpiry is null || clock.GetUtcNow() < e.NextExpiry) ? e.Snapshot : null;
}
