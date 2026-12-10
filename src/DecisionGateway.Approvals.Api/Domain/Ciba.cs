using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace DecisionGateway.Approvals.Api.Domain;

/// <summary>
/// <c>Approvals:Ciba</c>: Keycloak's Client-Initiated Backchannel Authentication (OpenID CIBA, poll mode), which sends a
/// call to the user's device to confirm (P2.3). Empty <see cref="Realm"/>: confirmations are refused.
/// </summary>
public sealed class CibaOptions
{
    public const string Section = "Approvals:Ciba";

    /// <summary>The realm URL as this service reaches it, e.g. <c>http://keycloak:8080/realms/gateway</c>.</summary>
    public string Realm { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";
    public string Scope { get; set; } = "openid";

    /// <summary>How often the background job looks for confirmations to poll.</summary>
    public int PollSeconds { get; set; } = 2;
}

public sealed record CibaStart(string AuthReqId, int ExpiresInSeconds, int IntervalSeconds);

public enum CibaState { Pending, SlowDown, Confirmed, Denied, Expired }

/// <summary>A poll's result; <see cref="User"/> is who Keycloak says confirmed (<c>preferred_username</c>).</summary>
public sealed record CibaPoll(CibaState State, string? User = null, string? Error = null);

/// <summary>Starts CIBA requests and polls them (an interface so tests can play the user's device).</summary>
public interface ICibaClient
{
    bool Enabled { get; }

    /// <summary>Asks <paramref name="user"/> to confirm on their device; throws <see cref="ApprovalException"/> when the IdP refuses.</summary>
    Task<CibaStart> StartAsync(string user, string bindingMessage, CancellationToken ct);

    Task<CibaPoll> PollAsync(string authReqId, CancellationToken ct);
}

public sealed class KeycloakCibaClient(HttpClient http, IOptions<CibaOptions> options) : ICibaClient
{
    private CibaOptions O => options.Value;
    public bool Enabled => !string.IsNullOrWhiteSpace(O.Realm) && !string.IsNullOrWhiteSpace(O.ClientId);

    public async Task<CibaStart> StartAsync(string user, string bindingMessage, CancellationToken ct)
    {
        using var resp = await SendAsync("protocol/openid-connect/ext/ciba/auth", new()
        {
            ["scope"] = O.Scope, ["login_hint"] = user, ["binding_message"] = bindingMessage
        }, ct);
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>(ct);
        if (!resp.IsSuccessStatusCode)
        {
            var error = body.TryGetProperty("error_description", out var d) ? d.GetString() : $"{(int)resp.StatusCode}";
            throw new ApprovalException(502, "CONFIRMATION_UNAVAILABLE", $"The identity provider did not send the confirmation: {error}.");
        }
        return new CibaStart(body.GetProperty("auth_req_id").GetString()!,
            body.TryGetProperty("expires_in", out var e) ? e.GetInt32() : 120,
            body.TryGetProperty("interval", out var i) ? Math.Max(1, i.GetInt32()) : 5);
    }

    public async Task<CibaPoll> PollAsync(string authReqId, CancellationToken ct)
    {
        using var resp = await SendAsync("protocol/openid-connect/token", new()
        {
            ["grant_type"] = "urn:openid:params:grant-type:ciba", ["auth_req_id"] = authReqId
        }, ct);
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>(ct);
        if (resp.IsSuccessStatusCode)
            return new CibaPoll(CibaState.Confirmed, UserOf(body.GetProperty("access_token").GetString()!));
        var error = body.TryGetProperty("error", out var err) ? err.GetString() : null;
        return error switch
        {
            "authorization_pending" => new CibaPoll(CibaState.Pending),
            "slow_down" => new CibaPoll(CibaState.SlowDown),
            "access_denied" => new CibaPoll(CibaState.Denied, Error: error),
            "expired_token" or "invalid_grant" => new CibaPoll(CibaState.Expired, Error: error),
            _ => throw new HttpRequestException($"CIBA poll failed: {(int)resp.StatusCode} {error}")
        };
    }

    /// <summary>
    /// The token came straight from the IdP's token endpoint over this service's authenticated back channel, so its
    /// payload is read, not re-verified; it is used only to check who confirmed and then thrown away.
    /// </summary>
    internal static string? UserOf(string jwt)
    {
        var parts = jwt.Split('.');
        if (parts.Length < 2) return null;
        var payload = parts[1].Replace('-', '+').Replace('_', '/');
        payload += new string('=', (4 - payload.Length % 4) % 4);
        using var doc = JsonDocument.Parse(Convert.FromBase64String(payload));
        return doc.RootElement.TryGetProperty("preferred_username", out var u) ? u.GetString() : null;
    }

    private async Task<HttpResponseMessage> SendAsync(string path, Dictionary<string, string> form, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{O.Realm.TrimEnd('/')}/{path}") { Content = new FormUrlEncodedContent(form) };
        req.Headers.Authorization = new AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(O.ClientId)}:{Uri.EscapeDataString(O.ClientSecret)}")));
        return await http.SendAsync(req, ct);
    }
}

/// <summary>Polls Keycloak for the confirmations users haven't answered yet, and records each answer.</summary>
public sealed class CibaPollService(IServiceScopeFactory scopes, IOptions<CibaOptions> options, ILogger<CibaPollService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Clamp(options.Value.PollSeconds, 1, 60)));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                using var scope = scopes.CreateScope();
                await scope.ServiceProvider.GetRequiredService<ApprovalService>().PollConfirmationsAsync(stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Polling device confirmations failed; retrying");
            }
        }
    }
}
