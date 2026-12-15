using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Enforcement.Core;

/// <summary>
/// Tells the decision service that the tool of a call this enforcement point let through failed (P3.6: recent errors
/// and error storms). Queued and sent in the background: it never delays or changes the agent's answer, and a report
/// lost while the decision service is down only means one failure goes uncounted.
/// </summary>
public sealed class ToolFailureReporter(IHttpClientFactory clients, PepTokenProvider pep, IOptions<EnforcementOptions> options,
    ILogger<ToolFailureReporter> logger) : BackgroundService
{
    private readonly Channel<(string AgentToken, string DecisionId, int? Status, string? Error)> _queue =
        Channel.CreateBounded<(string, string, int?, string?)>(new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropOldest });

    /// <summary>A tool answered 5xx (<paramref name="status"/>) or couldn't be reached (<paramref name="error"/>).</summary>
    public void Failed(string? agentToken, string decisionId, int? status, string? error = null)
    {
        if (string.IsNullOrEmpty(agentToken)) return;
        _queue.Writer.TryWrite((agentToken, decisionId, status, error));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var http = clients.CreateClient(nameof(ToolFailureReporter));
        await foreach (var (agentToken, decisionId, status, error) in _queue.Reader.ReadAllAsync(stoppingToken))
        {
            try
            {
                using var msg = new HttpRequestMessage(HttpMethod.Post,
                    $"{options.Value.PdpUrl.TrimEnd('/')}/v1/decisions/{Uri.EscapeDataString(decisionId)}/result")
                {
                    Content = JsonContent.Create(new { ok = false, status, error })
                };
                msg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", agentToken);
                msg.Headers.TryAddWithoutValidation("X-Pep-Authorization", "Bearer " + await pep.GetAsync(stoppingToken));
                using var resp = await http.SendAsync(msg, stoppingToken);
                if (!resp.IsSuccessStatusCode)
                    logger.LogWarning("Reporting the failed tool call of {DecisionId} got {Status}", decisionId, (int)resp.StatusCode);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                logger.LogWarning(ex, "Could not report the failed tool call of {DecisionId}", decisionId);
            }
        }
    }
}
