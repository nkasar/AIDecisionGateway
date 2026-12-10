using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DecisionGateway.Abstractions;
using DecisionGateway.Policy;

namespace DecisionGateway.PolicyTool;

internal static class Cli
{
    private const string Usage = """
        policy validate <dir>                      parse the policies and check them against the schema
        policy test <dir> [--cases <dir>]          run the policy tests (default <dir>/tests/*.json)
        policy pack <dir> --out <bundle.json> [--version v] [--source s] [--key <private.pem>]
                                                   build a bundle; with --key also write <bundle.json>.sig
        policy sign <bundle.json> --key <private.pem>
        policy verify <bundle.json> --key <public.pem>
        policy keygen --out <dir>                  new ECDSA P-256 key pair (signing.key.pem, signing.pub.pem)
        policy replay <dir|bundle.json> --audit <records.jsonl> [--markdown <out.md>] [--fail-on-change]
                                                   re-decide recorded decisions with these policies and list what changes
        policy export --pdp <url> --days <n> --out <records.jsonl>
                                                   download audited decisions that carry a policy trace
                                                   (token from POLICY_EXPORT_TOKEN: audit.reader or gateway.admin)
        """;

    public static async Task<int> RunAsync(string[] args, TextWriter stdout, TextWriter stderr)
    {
        if (args.Length == 0) { stderr.WriteLine(Usage); return 2; }
        var a = new Args(args[1..]);
        try
        {
            switch (args[0])
            {
                case "validate": return Validate(a.Positional(0), stdout, stderr);
                case "test": return PolicyTests.Run(a.Positional(0), a.Option("cases"), stdout, stderr);
                case "pack": return Pack(a, stdout);
                case "sign":
                {
                    var path = a.Positional(0);
                    File.WriteAllText(path + ".sig", BundleSignature.Sign(File.ReadAllBytes(path), File.ReadAllText(a.Required("key"))));
                    stdout.WriteLine($"Signed {path} -> {path}.sig");
                    return 0;
                }
                case "verify":
                {
                    var path = a.Positional(0);
                    var ok = BundleSignature.Verify(File.ReadAllBytes(path), File.ReadAllText(path + ".sig"), File.ReadAllText(a.Required("key")));
                    var bundle = PolicyBundle.Parse(File.ReadAllBytes(path));
                    stdout.WriteLine(ok ? $"OK: {bundle.Version} ({bundle.Digest}) is signed by this key." : "FAILED: the signature does not match this key.");
                    return ok ? 0 : 1;
                }
                case "keygen":
                {
                    var dir = a.Required("out");
                    Directory.CreateDirectory(dir);
                    var (priv, pub) = BundleSignature.NewKeyPair();
                    File.WriteAllText(Path.Combine(dir, "signing.key.pem"), priv);
                    File.WriteAllText(Path.Combine(dir, "signing.pub.pem"), pub);
                    stdout.WriteLine($"Wrote {dir}/signing.key.pem (keep secret) and {dir}/signing.pub.pem");
                    return 0;
                }
                case "replay": return Replay.Run(a.Positional(0), a.Required("audit"), a.Option("markdown"), a.Flag("fail-on-change"), stdout, stderr);
                case "export": return await ExportAsync(a, stdout);
                default: stderr.WriteLine(Usage); return 2;
            }
        }
        catch (ArgumentException ex)
        {
            stderr.WriteLine(ex.Message);
            stderr.WriteLine(Usage);
            return 2;
        }
    }

    internal static PolicyBundle LoadBundle(string path) =>
        Directory.Exists(path) ? PolicyBundle.FromDirectory(path) : PolicyBundle.Parse(File.ReadAllBytes(path));

    private static int Validate(string dir, TextWriter stdout, TextWriter stderr)
    {
        using var wasm = new CedarWasm();
        var bundle = LoadBundle(dir);
        var (set, result) = wasm.Load(bundle);
        if (set is null)
        {
            foreach (var e in result.Errors) stderr.WriteLine("error: " + e);
            return 1;
        }
        using (set)
        {
            stdout.WriteLine($"{bundle.Policies.Count} files, {set.Rules.Count} policies, valid against the schema ({bundle.Digest}):");
            foreach (var r in set.Rules.OrderBy(r => r.Id, StringComparer.Ordinal))
            {
                var tags = new List<string> { r.Effect };
                if (r.Advice is { } adv) tags.Add("advice " + adv);
                if (r.IsShadow) tags.Add("shadow");
                stdout.WriteLine($"  {r.Id,-32} {string.Join(", ", tags)}");
            }
        }
        return 0;
    }

    private static int Pack(Args a, TextWriter stdout)
    {
        var dir = a.Positional(0);
        var bundle = PolicyBundle.FromDirectory(dir, a.Option("version"), a.Option("source"));
        using (var wasm = new CedarWasm())
        {
            var (set, result) = wasm.Load(bundle);
            if (set is null) throw new ArgumentException("The policies are not valid; run validate: " + string.Join("; ", result.Errors));
            set.Dispose();
        }
        var outPath = a.Required("out");
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
        var bytes = bundle.ToBytes();
        File.WriteAllBytes(outPath, bytes);
        stdout.WriteLine($"Wrote {outPath}: {bundle.Version} ({bundle.Digest}), {bundle.Policies.Count} files");
        if (a.Option("key") is { } key)
        {
            File.WriteAllText(outPath + ".sig", BundleSignature.Sign(bytes, File.ReadAllText(key)));
            stdout.WriteLine($"Signed -> {outPath}.sig");
        }
        return 0;
    }

    private static async Task<int> ExportAsync(Args a, TextWriter stdout)
    {
        var pdp = a.Required("pdp").TrimEnd('/');
        var days = int.Parse(a.Option("days") ?? "7");
        var outPath = a.Required("out");
        var token = Environment.GetEnvironmentVariable("POLICY_EXPORT_TOKEN")
            ?? throw new ArgumentException("Set POLICY_EXPORT_TOKEN to a token with audit.reader or gateway.admin.");
        using var http = new HttpClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var from = DateTimeOffset.UtcNow.AddDays(-days).ToString("O");
        long? before = null;
        var lines = new List<string>();
        do
        {
            var url = $"{pdp}/v1/audit/decisions?from={Uri.EscapeDataString(from)}&limit=200" + (before is { } b ? $"&before={b}" : "");
            var page = await http.GetFromJsonAsync<JsonObject>(url) ?? throw new InvalidOperationException("empty page");
            foreach (var item in page["items"]!.AsArray())
                if (item?["policy"] is not null) lines.Add(item.ToJsonString());
            before = page["next"]?.GetValue<long>();
        } while (before is not null);
        lines.Reverse(); // oldest first
        await File.WriteAllLinesAsync(outPath, lines, new UTF8Encoding(false));
        stdout.WriteLine($"Wrote {lines.Count} decisions with a policy trace from the last {days} days to {outPath}");
        return 0;
    }
}

internal sealed class Args(string[] args)
{
    private readonly List<string> _positional = [.. Positionals(args)];

    private static IEnumerable<string> Positionals(string[] args)
    {
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i].StartsWith("--", StringComparison.Ordinal))
            {
                if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal) && !IsFlag(args[i])) i++;
                continue;
            }
            yield return args[i];
        }
    }

    private static bool IsFlag(string name) => name is "--fail-on-change";

    public string Positional(int i) => i < _positional.Count ? _positional[i] : throw new ArgumentException("Missing argument.");

    public string? Option(string name)
    {
        var i = Array.IndexOf(args, "--" + name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    public string Required(string name) => Option(name) ?? throw new ArgumentException($"--{name} is required.");

    public bool Flag(string name) => args.Contains("--" + name);
}
