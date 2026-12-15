using System.Net.Mail;
using System.Threading.Channels;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Infrastructure.Risk;

/// <summary><c>Gateway:Alerts</c>: how agents' owners hear about limits at 80% and error storms (P3.6).</summary>
public sealed class OwnerAlertOptions
{
    public const string Section = "Gateway:Alerts";

    /// <summary>SMTP server (Mailpit in compose). Empty: alerts are only logged.</summary>
    public string SmtpHost { get; set; } = "";
    public int SmtpPort { get; set; } = 25;
    public string From { get; set; } = "decision-gateway@contoso.test";

    /// <summary>
    /// Addresses per owner, e.g. <c>{ "Owner": "group:finance-engineering", "Emails": ["alice@contoso.test"] }</c>
    /// (a list, not a dictionary: configuration keys can't contain the ':').
    /// </summary>
    public List<OwnerRecipients> Recipients { get; set; } = [];
}

public sealed class OwnerRecipients
{
    public string Owner { get; set; } = "";
    public string[] Emails { get; set; } = [];
}

/// <summary>
/// Queues owner alerts so a slow or broken mail server never delays a decision; a background service sends them.
/// Best effort, like the approval notices: the portal and the audit are the source of truth.
/// </summary>
public sealed class EmailOwnerAlerts(IOptions<OwnerAlertOptions> options, ILogger<EmailOwnerAlerts> logger) : BackgroundService, IOwnerAlerts
{
    private readonly Channel<OwnerAlert> _queue = Channel.CreateBounded<OwnerAlert>(
        new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropOldest });

    public void Send(OwnerAlert alert)
    {
        logger.LogWarning("Owner alert for {Owner} ({Kind}): {Subject}", alert.Owner, alert.Kind, alert.Subject);
        _queue.Writer.TryWrite(alert);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var alert in _queue.Reader.ReadAllAsync(stoppingToken))
        {
            try { await MailAsync(alert, stoppingToken); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Could not email the owner of {Agent} ({Kind})", alert.Agent, alert.Kind);
            }
        }
    }

    private async Task MailAsync(OwnerAlert alert, CancellationToken ct)
    {
        var o = options.Value;
        if (string.IsNullOrWhiteSpace(o.SmtpHost)) return;
        var to = o.Recipients.Where(r => string.Equals(r.Owner, alert.Owner, StringComparison.Ordinal))
            .SelectMany(r => r.Emails).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (to.Count == 0)
        {
            logger.LogWarning("No email address for owner {Owner} of {Agent}; alert only logged", alert.Owner, alert.Agent);
            return;
        }
        using var mail = new MailMessage { From = new MailAddress(o.From), Subject = $"[decision gateway] {alert.Subject}", Body = alert.Body };
        foreach (var address in to) mail.To.Add(address);
        mail.Headers.Add("X-Gateway-Alert", alert.Kind);
        mail.Headers.Add("X-Gateway-Agent", alert.Agent);
        using var smtp = new SmtpClient(o.SmtpHost, o.SmtpPort);
        await smtp.SendMailAsync(mail, ct);
        logger.LogInformation("Emailed {Count} address(es) of {Owner} about {Agent} ({Kind})", to.Count, alert.Owner, alert.Agent, alert.Kind);
    }
}
