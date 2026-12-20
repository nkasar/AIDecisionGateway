using System.Net.Mail;
using System.Threading.Channels;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Approvals.Api.Domain;

/// <summary><c>Approvals:Notifications</c>: who hears about new requests, and how (ADR 0005: portal + email).</summary>
public sealed class NotificationOptions
{
    public const string Section = "Approvals:Notifications";

    /// <summary>SMTP server (Mailpit in compose). Empty: no email; the portal badge still shows new requests.</summary>
    public string SmtpHost { get; set; } = "";
    public int SmtpPort { get; set; } = 25;
    public string From { get; set; } = "decision-gateway@contoso.test";

    /// <summary>Link to the request in the admin portal; <c>{id}</c> is replaced.</summary>
    public string PortalUrl { get; set; } = "http://localhost:5600/#calls/{id}";

    /// <summary>
    /// Email addresses per approver entry, e.g. <c>{ "Approver": "role:gateway.approver", "Emails": ["bob@contoso.test"] }</c>
    /// (a list, not a dictionary: configuration keys can't contain the ':' of <c>role:</c>).
    /// </summary>
    public List<RecipientList> Recipients { get; set; } = [];
}

public sealed class RecipientList
{
    /// <summary>The tenant whose requests go to these addresses; another tenant's never do (P3.10).</summary>
    public string Tenant { get; set; } = DecisionGateway.Abstractions.Tenancy.Default;
    public string Approver { get; set; } = "";
    public string[] Emails { get; set; } = [];
}

/// <summary>One message about an approval request. Teams or Slack would be other <see cref="INotifier"/>s.</summary>
public sealed record ApprovalNotice(string ApprovalId, string Tenant, string Summary, string Tool, string Subject, string Agent,
    int RiskTier, string[] Approvers, DateTimeOffset ExpiresAt, IReadOnlyList<string> Reasons);

public interface INotifier
{
    Task NotifyAsync(ApprovalNotice notice, CancellationToken ct);
}

/// <summary>
/// Queues notices so a slow or broken mail server never delays or fails a tool call; a background service
/// hands them to every <see cref="INotifier"/>. Notices are best effort: the inbox is the source of truth.
/// </summary>
public sealed class NotificationQueue
{
    private readonly Channel<ApprovalNotice> _channel = Channel.CreateBounded<ApprovalNotice>(
        new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropOldest });

    public void Enqueue(ApprovalNotice notice) => _channel.Writer.TryWrite(notice);
    public IAsyncEnumerable<ApprovalNotice> ReadAllAsync(CancellationToken ct) => _channel.Reader.ReadAllAsync(ct);
}

public sealed class NotificationService(NotificationQueue queue, IEnumerable<INotifier> notifiers, ILogger<NotificationService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var notice in queue.ReadAllAsync(stoppingToken))
            foreach (var n in notifiers)
            {
                try { await n.NotifyAsync(notice, stoppingToken); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogWarning(ex, "Could not send a notice for approval {ApprovalId} with {Notifier}", notice.ApprovalId, n.GetType().Name);
                }
            }
    }
}

/// <summary>Email to the addresses configured for the request's approvers.</summary>
public sealed class EmailNotifier(IOptions<NotificationOptions> options, ILogger<EmailNotifier> logger) : INotifier
{
    internal static List<string> RecipientsOf(NotificationOptions o, ApprovalNotice n) =>
        [.. o.Recipients.Where(r => r.Tenant == n.Tenant && n.Approvers.Contains(r.Approver, StringComparer.Ordinal))
            .SelectMany(r => r.Emails).Distinct(StringComparer.OrdinalIgnoreCase)];

    public async Task NotifyAsync(ApprovalNotice n, CancellationToken ct)
    {
        var o = options.Value;
        if (string.IsNullOrWhiteSpace(o.SmtpHost)) return;
        var to = RecipientsOf(o, n);
        if (to.Count == 0) return;

        var link = o.PortalUrl.Replace("{id}", Uri.EscapeDataString(n.ApprovalId));
        using var mail = new MailMessage { From = new MailAddress(o.From), Subject = $"Approval needed: {n.Tool} for {n.Subject}" };
        foreach (var address in to) mail.To.Add(address);
        mail.Body = $"""
            {n.Summary}

            Agent: {n.Agent} (acting for {n.Subject})
            Tool: {n.Tool} (risk tier {n.RiskTier})
            Why: {string.Join("; ", n.Reasons)}
            Decide by: {n.ExpiresAt:yyyy-MM-dd HH:mm} UTC

            Review it in the admin portal: {link}

            You can't decide calls you are the user of, or calls from agents your team owns.
            """;
        using var smtp = new SmtpClient(o.SmtpHost, o.SmtpPort);
        await smtp.SendMailAsync(mail, ct);
        logger.LogInformation("Emailed {Count} approver(s) about {ApprovalId}", to.Count, n.ApprovalId);
    }
}
