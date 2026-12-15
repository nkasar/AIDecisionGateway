namespace DecisionGateway.Registry.Client;

public sealed class RegistryOptions
{
    public const string Section = "Gateway:Registry";

    /// <summary><c>File</c> (default: the git manifests, read once) or <c>Http</c> (the registry service, live).</summary>
    public string Provider { get; set; } = "File";

    // ---- File ----
    public string AgentsPath { get; set; } = "policies/manifests/agents.json";
    public string ToolsPath { get; set; } = "policies/manifests/tools.json";

    /// <summary>Shared domain lists (P3.2); optional.</summary>
    public string DomainsPath { get; set; } = "policies/manifests/domains.json";

    // ---- Http ----
    /// <summary>Registry service base URL, e.g. <c>http://registry:8080</c>.</summary>
    public string Url { get; set; } = "http://localhost:5500";

    /// <summary>How often to ask the registry service for changes (a 304 when nothing changed).</summary>
    public double PollSeconds { get; set; } = 2;

    /// <summary>
    /// P3.7: how long the registry may hold a snapshot request until something changes (long polling; 0 turns it
    /// off). Changes then arrive within milliseconds; <see cref="PollSeconds"/> applies to a registry that doesn't wait.
    /// Kept under the HTTP clients' 10 s attempt timeout (standard resilience handler).
    /// </summary>
    public int WaitSeconds { get; set; } = 8;

    /// <summary>Gateway STS token endpoint; this service authenticates with client credentials.</summary>
    public string TokenUrl { get; set; } = "http://localhost:5100/connect/token";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";
    public string Audience { get; set; } = "registry";
    public string Scope { get; set; } = "registry.read";

    public bool IsHttp => Provider.Equals("Http", StringComparison.OrdinalIgnoreCase);
}
