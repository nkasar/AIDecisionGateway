using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DecisionGateway.Abstractions;
using Wasmtime;

namespace DecisionGateway.Policy;

/// <summary>
/// The Cedar engine (Rust, <c>engine/cedar</c>) compiled to WebAssembly and run in-process with Wasmtime.
/// The module is compiled once; each <see cref="CedarPolicySet"/> keeps a pool of instances, because an instance
/// runs one call at a time.
/// </summary>
public sealed class CedarWasm : IDisposable
{
    private const string ResourceName = "DecisionGateway.Policy.gateway_cedar.wasm";

    private readonly Engine _engine;
    private readonly Module _module;

    public CedarWasm()
    {
        _engine = new Engine(new Config().WithOptimizationLevel(OptimizationLevel.Speed));
        using var stream = typeof(CedarWasm).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException($"Embedded resource {ResourceName} is missing; build engine/cedar first.");
        _module = Module.FromStream(_engine, "gateway_cedar", stream);
    }

    /// <summary>Parses and validates a bundle. The result holds the errors, or the loaded policies.</summary>
    public (CedarPolicySet? Set, CedarLoadResult Result) Load(PolicyBundle bundle)
    {
        var input = JsonSerializer.SerializeToUtf8Bytes(new { schema = bundle.Schema, policies = bundle.Policies }, CedarJson.Options);
        var first = new CedarInstance(_engine, _module);
        var result = JsonSerializer.Deserialize<CedarLoadResult>(first.Call(first.LoadBundle, input), CedarJson.Options)!;
        if (!result.Ok)
        {
            first.Dispose();
            return (null, result);
        }
        return (new CedarPolicySet(this, bundle, input, result, first), result);
    }

    internal CedarInstance NewInstance() => new(_engine, _module);

    public void Dispose()
    {
        _module.Dispose();
        _engine.Dispose();
    }
}

public sealed record CedarLoadResult(bool Ok, string[] Errors, CedarPolicyInfo[] Policies);

public sealed record CedarPolicyInfo(string Id, string Effect, Dictionary<string, string> Annotations);

internal sealed record CedarAuthorizeResult(string Decision, string[] Determining, string[] Shadow, string[] Errors);

internal static class CedarJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };
}

/// <summary>A loaded, validated bundle. Thread-safe: each call borrows an instance from the pool.</summary>
public sealed class CedarPolicySet : IDisposable
{
    private readonly CedarWasm _runtime;
    private readonly byte[] _loadInput;
    private readonly ConcurrentBag<CedarInstance> _idle = [];
    private readonly Dictionary<string, PolicyRule> _rules;
    private volatile bool _disposed;

    internal CedarPolicySet(CedarWasm runtime, PolicyBundle bundle, byte[] loadInput, CedarLoadResult loaded, CedarInstance first)
    {
        _runtime = runtime;
        _loadInput = loadInput;
        Bundle = bundle;
        _rules = loaded.Policies.ToDictionary(p => p.Id, p => new PolicyRule(p.Id, p.Effect, p.Annotations));
        _idle.Add(first);
    }

    public PolicyBundle Bundle { get; }

    public IReadOnlyCollection<PolicyRule> Rules => _rules.Values;

    public PolicyResult Evaluate(PolicyRequest request)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var input = JsonSerializer.SerializeToUtf8Bytes(new
        {
            principal = new { type = request.Principal.Type, id = request.Principal.Id, attrs = request.Principal.Attrs },
            action = request.Action,
            resource = new { type = request.Resource.Type, id = request.Resource.Id, attrs = request.Resource.Attrs },
            context = request.Context
        }, CedarJson.Options);

        if (!_idle.TryTake(out var instance)) instance = NewLoadedInstance();
        CedarAuthorizeResult result;
        try
        {
            result = JsonSerializer.Deserialize<CedarAuthorizeResult>(instance.Call(instance.Authorize, input), CedarJson.Options)!;
        }
        catch
        {
            instance.Dispose(); // a trapped instance is not reused
            throw;
        }
        if (_disposed) instance.Dispose(); else _idle.Add(instance);

        return new PolicyResult(
            result.Decision == "allow",
            [.. result.Determining.Select(Rule)],
            [.. result.Shadow.Select(Rule)],
            result.Errors,
            Bundle.Version);
    }

    private PolicyRule Rule(string id) =>
        _rules.TryGetValue(id, out var r) ? r : new PolicyRule(id, "unknown", new Dictionary<string, string>());

    private CedarInstance NewLoadedInstance()
    {
        var instance = _runtime.NewInstance();
        var loaded = JsonSerializer.Deserialize<CedarLoadResult>(instance.Call(instance.LoadBundle, _loadInput), CedarJson.Options)!;
        if (!loaded.Ok) throw new InvalidOperationException("Bundle failed to load in a new instance: " + string.Join("; ", loaded.Errors));
        return instance;
    }

    public void Dispose()
    {
        _disposed = true;
        while (_idle.TryTake(out var i)) i.Dispose();
    }
}

/// <summary>One module instance: its own store and memory. Not thread-safe.</summary>
internal sealed class CedarInstance : IDisposable
{
    private readonly Store _store;
    private readonly Memory _memory;
    private readonly Func<int, int> _alloc;
    private readonly Action<int, int> _dealloc;
    internal readonly Func<int, int, long> LoadBundle;
    internal readonly Func<int, int, long> Authorize;

    public CedarInstance(Engine engine, Module module)
    {
        _store = new Store(engine);
        var instance = new Linker(engine).Instantiate(_store, module);
        _memory = instance.GetMemory("memory") ?? throw new InvalidOperationException("module exports no memory");
        _alloc = instance.GetFunction<int, int>("alloc") ?? throw Missing("alloc");
        _dealloc = instance.GetAction<int, int>("dealloc") ?? throw Missing("dealloc");
        LoadBundle = instance.GetFunction<int, int, long>("load_bundle") ?? throw Missing("load_bundle");
        Authorize = instance.GetFunction<int, int, long>("authorize") ?? throw Missing("authorize");
    }

    private static InvalidOperationException Missing(string name) => new($"module does not export {name}");

    public byte[] Call(Func<int, int, long> function, ReadOnlySpan<byte> input)
    {
        var ptr = _alloc(input.Length);
        input.CopyTo(_memory.GetSpan(ptr, input.Length));
        var packed = function(ptr, input.Length);
        _dealloc(ptr, input.Length);

        var outPtr = (int)((ulong)packed >> 32);
        var outLen = (int)(packed & 0xFFFFFFFF);
        var output = _memory.GetSpan(outPtr, outLen).ToArray();
        _dealloc(outPtr, outLen);
        return output;
    }

    public void Dispose() => _store.Dispose();
}
