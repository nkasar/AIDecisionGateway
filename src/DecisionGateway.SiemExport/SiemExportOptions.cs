namespace DecisionGateway.SiemExport;

/// <summary><c>SiemExport</c>: where to read, where to send, and how batches are signed.</summary>
public sealed class SiemExportOptions
{
    public const string Section = "SiemExport";

    /// <summary>The SIEM's webhook. Each batch is POSTed as a compact JWS (<c>application/jose</c>).</summary>
    public string WebhookUrl { get; set; } = "";

    /// <summary>Optional bearer token the webhook expects.</summary>
    public string? WebhookToken { get; set; }

    /// <summary>The Gateway STS token endpoint and this exporter's client (audiences decision-gateway, approvals, registry).</summary>
    public string TokenUrl { get; set; } = "";
    public string ClientId { get; set; } = "siem-export";
    public string ClientSecret { get; set; } = "";

    /// <summary>The decision service (decision audit). Empty: not exported.</summary>
    public string? DecisionsUrl { get; set; }
    /// <summary>The approval service (approval log). Empty: not exported.</summary>
    public string? ApprovalsUrl { get; set; }
    /// <summary>The registry service (change log). Empty: not exported.</summary>
    public string? RegistryUrl { get; set; }

    /// <summary>Folder for the ES256 signing key, so the SIEM's trust in it survives a restart. Empty: an ephemeral key.</summary>
    public string KeysPath { get; set; } = "";

    /// <summary>Where each stream's position is kept, so the export resumes where it stopped. Empty: in memory only.</summary>
    public string StatePath { get; set; } = "";

    /// <summary>The <c>iss</c> of every batch.</summary>
    public string Issuer { get; set; } = "https://siem-export.decision-gateway.local";

    /// <summary>Records per batch (1–1000).</summary>
    public int BatchSize { get; set; } = 200;

    /// <summary>How often to look for new records once a stream has caught up.</summary>
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>The longest wait between attempts while a source or the SIEM is down.</summary>
    public TimeSpan MaxBackoff { get; set; } = TimeSpan.FromSeconds(30);
}
