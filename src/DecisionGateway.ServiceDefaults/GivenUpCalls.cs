using Polly;

namespace Microsoft.Extensions.Hosting;

/// <summary>
/// The resilience handler gives a call up with exceptions of its own: too slow, or not even tried because too many
/// before it failed. To the caller that is a service that can't be reached, so it gets the exception for that,
/// which every client here already handles. Goes outside the resilience handler.
/// </summary>
internal sealed class GivenUpCalls : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        try { return await base.SendAsync(request, ct); }
        catch (ExecutionRejectedException ex)
        {
            throw new HttpRequestException($"No answer from {request.RequestUri?.Authority}: {ex.Message}", ex);
        }
    }
}
