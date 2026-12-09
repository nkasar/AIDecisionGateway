namespace DecisionGateway.Approvals.Client;

/// <summary><c>Gateway:Approvals</c>: where the approval service is and how the decision service authenticates to it.</summary>
public sealed class ApprovalsOptions
{
    public const string Section = "Gateway:Approvals";

    /// <summary>Base URL of the approval service. Empty: approvals are not wired (RequireApproval simply stops the call).</summary>
    public string Url { get; set; } = "";

    public string TokenUrl { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";
    public string Audience { get; set; } = "approvals";
    public string Scope { get; set; } = "approvals.write";

    /// <summary>Issuer and audience the approval service puts in grants (must match its <c>Approvals:Grants</c> settings).</summary>
    public string GrantIssuer { get; set; } = "https://approvals.decision-gateway.local";
    public string GrantAudience { get; set; } = "decision-gateway";

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Url);
}
