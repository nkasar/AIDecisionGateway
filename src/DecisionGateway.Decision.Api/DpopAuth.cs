using DecisionGateway.Abstractions;
using Microsoft.AspNetCore.Authentication.JwtBearer;

namespace DecisionGateway.Decision.Api;

/// <summary>
/// DPoP for agent tokens at the decision service (P2.8). An agent calling directly (the SDK's in-process check, approval
/// status) sends <c>Authorization: DPoP &lt;token&gt;</c> and a proof for this URL. When an enforcement point forwards the
/// agent's token (with its own valid <c>X-Pep-Authorization</c>), the proof was for the proxy's URL and the proxy has
/// checked it, so it is not checked again here. Bearer tokens that are not bound work as before; whether an agent may
/// use one is the Principal stage's question (<c>DPOP.REQUIRED</c>).
/// </summary>
public static class DpopAuth
{
    private const string ItemKey = "dg.dpop";

    public static JwtBearerEvents Events() => new()
    {
        OnMessageReceived = m =>
        {
            var (scheme, token) = Dpop.ParseAuthorization(m.Request.Headers.Authorization);
            if (scheme == Dpop.Scheme) m.Token = token; // Bearer tokens are read by the handler itself
            return Task.CompletedTask;
        },
        OnTokenValidated = async v =>
        {
            var http = v.HttpContext;
            if (http.Items[ItemKey] is DpopCheck done)
            {
                if (!done.Ok) v.Fail(done.Description!);
                return;
            }
            var check = http.Request.Headers.ContainsKey(PepAuth.Header) && await PepAuth.ResolveAsync(http) is (true, not null)
                ? new DpopCheck(true, null)
                : await Dpop.CheckAsync(http.Request.Headers.Authorization, http.Request.Headers[Dpop.Header].ToArray()!, http.Request.Method,
                    $"{http.Request.Scheme}://{http.Request.Host}{http.Request.PathBase}{http.Request.Path}",
                    (http.RequestServices.GetService<TimeProvider>() ?? TimeProvider.System).GetUtcNow(),
                    http.RequestServices.GetRequiredService<IDpopReplayCache>());
            http.Items[ItemKey] = check;
            if (!check.Ok) v.Fail(check.Description!);
        },
        // Status and challenge only, no body: an endpoint that also accepts people's tokens challenges with a second
        // scheme after this one, which must still be able to answer.
        OnChallenge = c =>
        {
            if (c.HttpContext.Items[ItemKey] is not DpopCheck { Ok: false } failed || c.Response.HasStarted) return Task.CompletedTask;
            c.HandleResponse();
            c.Response.StatusCode = StatusCodes.Status401Unauthorized;
            c.Response.Headers.Append("WWW-Authenticate", Dpop.Challenge(failed.Error!, failed.Description!));
            return Task.CompletedTask;
        }
    };
}
