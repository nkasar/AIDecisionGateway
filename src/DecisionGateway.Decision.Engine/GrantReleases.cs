using DecisionGateway.Abstractions;
using Microsoft.Extensions.Logging;

namespace DecisionGateway.Decision.Engine;

/// <summary>
/// Gives an approval back when the decision that spent it didn't permit the call after all: its audit record or run
/// ledger entry couldn't be written, or the caller went away. Otherwise a person would have to approve the same call again.
/// It errs towards an approval that is lost, never one used twice: only the decision that spent it can give it back, and
/// only when nobody was told "permit".
/// </summary>
internal sealed class GrantReleases(IApprovalGateway approvals, TimeProvider clock, ILogger logger)
{
    /// <summary>How long the (already refused) call waits, so that a retry right after it finds the approval usable.</summary>
    internal static readonly TimeSpan Wait = TimeSpan.FromMilliseconds(500);
    /// <summary>The first pause between tries; it doubles up to 30 s.</summary>
    internal TimeSpan FirstPause { get; init; } = TimeSpan.FromSeconds(1);
    /// <summary>Most approvals retried at once: an agent that keeps asking during a long outage adds one each time.</summary>
    internal const int MaxRetrying = 200;
    private int _retrying;

    /// <summary>Never throws. Keeps trying in the background while the grant is valid, as the outage that caused this may last.</summary>
    public async Task ReleaseAsync(ApprovalGrant grant, string decisionId) =>
        await Task.WhenAny(KeepTryingAsync(grant, decisionId), Task.Delay(Wait));

    private async Task KeepTryingAsync(ApprovalGrant grant, string decisionId)
    {
        await Task.Yield();
        var pause = FirstPause;
        var retrying = false;
        try
        {
            while (true)
            {
                try
                {
                    // Not the caller's token: the caller may be gone, which can be why the approval goes back.
                    if (await approvals.ReleaseAsync(grant, decisionId, CancellationToken.None))
                        logger.LogWarning("Approval {ApprovalId} given back: {DecisionId} spent it but didn't permit the call", grant.ApprovalId, decisionId);
                    return;
                }
                catch (Exception ex)
                {
                    if (clock.GetUtcNow() + pause >= grant.ExpiresAt)
                    {
                        logger.LogError(ex, "Approval {ApprovalId}, spent by {DecisionId}, could not be given back before it expired; the call needs a new approval", grant.ApprovalId, decisionId);
                        return;
                    }
                    if (!retrying && (retrying = true) && Interlocked.Increment(ref _retrying) > MaxRetrying)
                    {
                        logger.LogError(ex, "Approval {ApprovalId}, spent by {DecisionId}, is not given back: too many are waiting already", grant.ApprovalId, decisionId);
                        return;
                    }
                    logger.LogWarning("Could not give back approval {ApprovalId} ({Error}); trying again in {Seconds} s", grant.ApprovalId, ex.Message, pause.TotalSeconds);
                }
                await Task.Delay(pause);
                pause = TimeSpan.FromSeconds(Math.Min(30, pause.TotalSeconds * 2));
            }
        }
        finally { if (retrying) Interlocked.Decrement(ref _retrying); }
    }
}
