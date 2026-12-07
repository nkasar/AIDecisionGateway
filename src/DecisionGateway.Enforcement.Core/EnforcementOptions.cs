namespace DecisionGateway.Enforcement.Core;

public sealed class EnforcementOptions
{
    public const string Section = "Gateway:Enforcement";

    /// <summary>Decision service base URL, e.g. <c>http://pdp:8080</c>.</summary>
    public string PdpUrl { get; set; } = "http://localhost:5200";

    /// <summary>Gateway STS token endpoint.</summary>
    public string StsTokenUrl { get; set; } = "http://localhost:5100/connect/token";

    /// <summary>This enforcement point's own client (grants: client_credentials + tool-token).</summary>
    public string ClientId { get; set; } = "gateway-proxy";
    public string ClientSecret { get; set; } = "";
    public string PepScope { get; set; } = "gateway.pep";

    /// <summary>Largest JSON body read for decision arguments; bigger bodies are refused.</summary>
    public int MaxBodyBytes { get; set; } = 64 * 1024;
}
