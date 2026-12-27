using DecisionGateway.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Infrastructure.KillSwitch;

/// <summary>
/// Kill switch shared by every replica: PostgreSQL keeps it (when the audit is there), Redis is the fast copy and tells
/// the other replicas about a change (P3.7). It errs towards stopping calls:
/// <list type="bullet">
/// <item>A switch counts while <b>either</b> store has it, so a Redis that comes back empty releases nothing. The store
/// that misses one gets it back.</item>
/// <item>Engaging needs one store, so it works while the other is down. Releasing needs both.</item>
/// <item>A store that can't be read keeps its last known switches. Until the lasting one was read once, every lookup
/// throws <see cref="KillSwitchUnavailableException"/>: a new replica never takes "I don't know" for "nothing is stopped".</item>
/// </list>
/// Each replica reads the stores at most once per <see cref="KillSwitchOptions.CacheSeconds"/>, and a slow store holds a
/// decision up for <see cref="LookupWait"/> at most.
/// </summary>
internal sealed class SharedKillSwitch(IFastKillSwitchStore fast, IDurableKillSwitchStore? durable, IOptions<KillSwitchOptions> options,
    ILogger<SharedKillSwitch> logger) : BackgroundService, IKillSwitch
{
    private sealed class Source(string name, IKillSwitchStore store)
    {
        public string Name => name;
        public IKillSwitchStore Store => store;
        public IReadOnlyDictionary<string, KillSwitchEntry> Entries = new Dictionary<string, KillSwitchEntry>();
        public bool Loaded, Failing;
        public long Started, Applied;   // reads are numbered as they start: an older one never replaces a newer one
    }

    /// <summary>The longest one read or write of a store may take.</summary>
    internal TimeSpan StoreLimit { get; init; } = TimeSpan.FromSeconds(2);
    /// <summary>The longest a decision waits for a newer state when it has one already.</summary>
    internal TimeSpan LookupWait { get; init; } = TimeSpan.FromMilliseconds(250);

    private readonly Source _fast = new("Redis", fast);
    private readonly Source? _durable = durable is null ? null : new("PostgreSQL", durable);
    private readonly Lock _gate = new();
    private volatile IReadOnlyDictionary<string, KillSwitchEntry> _entries = new Dictionary<string, KillSwitchEntry>();
    private DateTimeOffset _readAt = DateTimeOffset.MinValue;
    private long _changes;                              // goes up with every known change
    private (Task Task, long Changes)? _reading;
    private int _listening, _repairing;

    private Source Lasting => _durable ?? _fast;

    public async ValueTask<KillSwitchEntry?> FindActiveAsync(string tenant, string? agent, string tool, CancellationToken ct = default)
    {
        await FreshenAsync(ct);
        var entries = _entries;
        foreach (var key in KillSwitchKeys.Candidates(tenant, agent, tool))
            if (entries.TryGetValue(key, out var e)) return e;
        return null;
    }

    public async ValueTask<IReadOnlyList<KillSwitchEntry>> ListAsync(CancellationToken ct = default)
    {
        await ReadAsync(Volatile.Read(ref _changes)).WaitAsync(ct);
        if (!Lasting.Loaded) throw new KillSwitchUnavailableException();
        return _entries.Values.OrderBy(e => e.ActivatedAt).ToList();
    }

    public async ValueTask ActivateAsync(KillSwitchEntry entry, CancellationToken ct = default)
    {
        // Not the caller's token: a closed browser must not leave an emergency stop half done.
        var writes = Sources().Select(async s =>
        {
            try
            {
                await LimitedAsync(async t => { await s.Store.PutAsync(entry, onlyIfMissing: false, t); return true; });
                lock (_gate)
                {
                    // Known here at once, even if the store can't be read back.
                    s.Entries = new Dictionary<string, KillSwitchEntry>(s.Entries) { [KillSwitchKeys.Field(entry)] = entry };
                    s.Applied = ++s.Started;
                    Merge();
                }
                return (Exception?)null;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Could not store the kill switch on {Scope} {Target} in {Store}", entry.Scope, entry.Target, s.Name);
                return ex;
            }
        }).ToList();
        var failures = (await Task.WhenAll(writes)).OfType<Exception>().ToList();
        if (failures.Count == writes.Count) throw new KillSwitchUnavailableException("No store took the kill switch: it is not engaged.", failures[0]);
        await ChangedAsync();
    }

    public async ValueTask<bool> DeactivateAsync(KillSwitchScope scope, string target, string tenant, CancellationToken ct = default)
    {
        var field = KillSwitchKeys.Field(scope, target, tenant);
        // Both or neither: a copy left in one store would bring the switch back. Redis goes first, inside PostgreSQL's
        // transaction, so whatever fails, PostgreSQL still has it. The lock keeps a repair from copying it back meanwhile.
        var removed = durable is null
            ? await fast.RemoveAsync(field, ct)
            : await durable.ExclusiveAsync(async d =>
            {
                var there = await d.RemoveAsync(field, ct);
                return await fast.RemoveAsync(field, ct) || there;
            }, ct);
        await ChangedAsync();
        return removed;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Known before the first call, and repaired without waiting for one.
        while (!stoppingToken.IsCancellationRequested)
        {
            await ReadAsync(Volatile.Read(ref _changes));
            try { await Task.Delay(TimeSpan.FromSeconds(Lasting.Loaded ? 5 : 1), stoppingToken); } catch (OperationCanceledException) { return; }
        }
    }

    private IEnumerable<Source> Sources() => _durable is null ? [_fast] : [_durable, _fast];

    private async ValueTask FreshenAsync(CancellationToken ct)
    {
        Listen();
        bool loaded;
        lock (_gate)
        {
            loaded = Lasting.Loaded;
            if (loaded && DateTimeOffset.UtcNow - _readAt < TimeSpan.FromSeconds(options.Value.CacheSeconds)) return;
        }
        try { await ReadAsync(Volatile.Read(ref _changes)).WaitAsync(loaded ? LookupWait : StoreLimit + LookupWait, ct); }
        catch (TimeoutException)
        {
            // The read goes on; until it is done, don't hold every call up for it.
            lock (_gate) _readAt = DateTimeOffset.UtcNow;
        }
        if (!Lasting.Loaded) throw new KillSwitchUnavailableException();
    }

    /// <summary>Reads both stores; callers that know of the same changes share one read. Never throws.</summary>
    private Task ReadAsync(long changes)
    {
        lock (_gate)
        {
            if (_reading is { } r && r.Changes >= changes && !r.Task.IsCompleted) return r.Task;
            var task = ReadCoreAsync(changes);
            _reading = (task, changes);
            return task;
        }
    }

    private async Task ReadCoreAsync(long changes)
    {
        await Task.Yield();   // not under the caller's lock
        var at = DateTimeOffset.UtcNow;
        var read = await Task.WhenAll(Sources().Select(LoadAsync));
        bool differ;
        lock (_gate)
        {
            if (changes == _changes && at > _readAt) _readAt = at;
            differ = _durable is not null && read.All(ok => ok) && !_durable.Entries.Keys.ToHashSet().SetEquals(_fast.Entries.Keys);
        }
        if (differ && Interlocked.Exchange(ref _repairing, 1) == 0) _ = RepairAsync();
    }

    private async Task<bool> LoadAsync(Source s)
    {
        long number;
        lock (_gate) number = ++s.Started;
        try
        {
            var entries = await LimitedAsync(s.Store.ReadAsync);
            lock (_gate)
            {
                if (number <= s.Applied) return true;
                (s.Entries, s.Applied, s.Loaded) = (entries, number, true);
                Merge();
                if (s.Failing) logger.LogInformation("{Store} answers again for kill switches", s.Name);
                s.Failing = false;
            }
            return true;
        }
        catch (Exception ex)
        {
            lock (_gate)
            {
                if (!s.Failing) logger.LogWarning("{Store} can't be read for kill switches ({Error}); {State}", s.Name, ex.Message,
                    Lasting.Loaded ? "using the last known ones" : "none are known yet, refusing calls");
                s.Failing = true;
            }
            return false;
        }
    }

    /// <summary>Gives each store the switches only the other has. Read again under the lock, so a release in progress stays released.</summary>
    private async Task RepairAsync()
    {
        try
        {
            var copied = await LimitedAsync(t => durable!.ExclusiveAsync(async d =>
            {
                var (kept, quick) = (await d.ReadAsync(t), await fast.ReadAsync(t));
                var (toDurable, toFast) = (quick.Where(e => !kept.ContainsKey(e.Key)).ToList(), kept.Where(e => !quick.ContainsKey(e.Key)).ToList());
                foreach (var (_, e) in toDurable) await d.PutAsync(e, onlyIfMissing: true, t);
                foreach (var (_, e) in toFast) await fast.PutAsync(e, onlyIfMissing: true, t);
                return (ToDurable: toDurable.Count, ToFast: toFast.Count);
            }, t));
            if (copied is not (0, 0))
                logger.LogWarning("Kill switches missing from one store were copied back: {ToDurable} to PostgreSQL, {ToFast} to Redis", copied.ToDurable, copied.ToFast);
        }
        catch (Exception ex) { logger.LogWarning("Could not copy kill switches between the stores ({Error}); trying again", ex.Message); }
        finally { Interlocked.Exchange(ref _repairing, 0); }
    }

    /// <summary>Under the lock. The newer entry wins where both stores have one.</summary>
    private void Merge()
    {
        var all = new Dictionary<string, KillSwitchEntry>(_fast.Entries);
        foreach (var (key, e) in _durable?.Entries ?? all)
            if (!all.TryGetValue(key, out var other) || e.ActivatedAt > other.ActivatedAt) all[key] = e;
        _entries = all;
    }

    private async Task ChangedAsync()
    {
        await ReadAsync(Stale());
        try { await fast.AnnounceAsync(); }
        catch (Exception ex)
        {
            logger.LogWarning("Could not announce a kill switch change ({Error}); other nodes see it within {Seconds} s", ex.Message, options.Value.CacheSeconds);
        }
    }

    private long Stale()
    {
        lock (_gate)
        {
            _readAt = DateTimeOffset.MinValue;
            return ++_changes;
        }
    }

    private void Listen()
    {
        if (Interlocked.Exchange(ref _listening, 1) == 1) return;
        _ = ListenAsync();

        async Task ListenAsync()
        {
            try { await fast.ListenAsync(() => Stale()); }
            catch (Exception ex)
            {
                logger.LogWarning("Not subscribed to kill switch changes ({Error})", ex.Message);
                Interlocked.Exchange(ref _listening, 0);   // try again on the next lookup
            }
        }
    }

    /// <summary>Stops waiting after <see cref="StoreLimit"/>, also for a store that ignores its token.</summary>
    private async Task<T> LimitedAsync<T>(Func<CancellationToken, Task<T>> work)
    {
        using var limit = new CancellationTokenSource(StoreLimit);
        return await work(limit.Token).WaitAsync(StoreLimit + TimeSpan.FromMilliseconds(100));
    }
}
