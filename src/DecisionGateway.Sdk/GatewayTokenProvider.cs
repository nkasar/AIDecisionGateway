using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Serialization;
using DecisionGateway.Abstractions;

namespace DecisionGateway.Sdk;

/// <summary>Where an agent finds the gateway, and its own client credentials.</summary>
public sealed class GatewayAgentOptions
{
    public const string Section = "Gateway:Agent";

    /// <summary>STS token endpoint, e.g. <c>http://localhost:5100/connect/token</c>.</summary>
    public string StsTokenUrl { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";

    /// <summary>Optional scope to ask for; the STS grants the client's registered scopes when empty.</summary>
    public string? Scope { get; set; }

    /// <summary>Decision service base URL (only needed for in-process checks and <c>tools/visible</c>).</summary>
    public string? PdpUrl { get; set; }

    /// <summary>Gateway HTTP proxy base URL; tool calls go to <c>{ProxyUrl}/tools/...</c>.</summary>
    public string? ProxyUrl { get; set; }

    /// <summary>Gateway MCP proxy endpoint, e.g. <c>http://localhost:5400/mcp</c>.</summary>
    public string? McpUrl { get; set; }

    /// <summary>
    /// DPoP (RFC 9449, P2.8; default on): the SDK holds a key pair in memory for this agent instance, asks for tokens
    /// bound to it and signs a fresh proof for every request, so a token that leaks is useless without the key. Agents
    /// of risk tier 2 and up must use it. Turn it off only for tooling that can't keep a key.
    /// </summary>
    public bool UseDpop { get; set; } = true;

    /// <summary>A cached token is replaced this long before it expires.</summary>
    public TimeSpan RefreshBefore { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Opt-in: how long the agent-framework integrations wait for a person to approve a call that needs
    /// approval, then resubmit the same call with the grant. Null (default): don't wait; the model gets
    /// <c>pending_approval</c> with the approval id, and the app can resume later.
    /// </summary>
    public TimeSpan? ApprovalWait { get; set; }

    /// <summary>First and longest pause between status checks while waiting for approval (it doubles in between).</summary>
    public TimeSpan ApprovalPollMin { get; set; } = TimeSpan.FromSeconds(1);
    public TimeSpan ApprovalPollMax { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>
    /// Opt-in: when a call is refused by a rate, quota or cost limit and the gateway says it could succeed within
    /// this long (<c>retryAfter</c>), the agent-framework integrations wait that long and try once more.
    /// A detected loop is never retried. Null (default): the model gets <c>limit_exceeded</c> with <c>retryAfter</c>.
    /// </summary>
    public TimeSpan? LimitWait { get; set; }

    /// <summary>
    /// Opt-in: signs the user in again when a call needs step-up (RFC 9470), e.g. by asking for their MFA code or
    /// sending them through the identity provider with the challenge's <c>acr_values</c> and <c>max_age</c>.
    /// Return true once the <see cref="ISubjectTokenSource"/> gives the new, stronger user token: the SDK then
    /// exchanges it for a new gateway token and tries the same call once more. Null (default): the model gets
    /// <c>step_up_required</c> with the challenge.
    /// </summary>
    public Func<DecisionGateway.Abstractions.StepUpChallenge, CancellationToken, Task<bool>>? StepUp { get; set; }

    /// <summary>
    /// Opt-in, for a user who may not be at the screen: when a call still needs step-up (no <see cref="StepUp"/> handler, or
    /// it returned false), send the exact call to the user's device to confirm (CIBA) and wait up to this long. Once they
    /// confirm, the same call is resubmitted once with the confirmation grant. Null (default): the model gets
    /// <c>step_up_required</c>.
    /// </summary>
    public TimeSpan? ConfirmOnDevice { get; set; }
}

/// <summary>
/// The signed-in user's token that the agent acts for (from Keycloak or another trusted issuer).
/// When an agent has one, its gateway token is a delegated token (sub = user, act = agent).
/// </summary>
public interface ISubjectTokenSource
{
    ValueTask<string> GetSubjectTokenAsync(CancellationToken ct);
}

public sealed class DelegateSubjectTokenSource(Func<CancellationToken, ValueTask<string>> get) : ISubjectTokenSource
{
    public ValueTask<string> GetSubjectTokenAsync(CancellationToken ct) => get(ct);
}

/// <summary>The gateway could not be reached or refused the agent's credentials. Nothing was executed.</summary>
public sealed class DecisionGatewayException(string message, int? status = null, Exception? inner = null) : Exception(message, inner)
{
    public int? StatusCode { get; } = status;
}

/// <summary>
/// The agent's gateway token: RFC 8693 token exchange when it acts for a user, client credentials when it
/// acts on its own. Cached and replaced shortly before expiry; one refresh at a time.
/// </summary>
public sealed class GatewayTokenProvider
{
    private const string ExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange";
    private const string AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";

    private readonly HttpClient _http;
    private readonly GatewayAgentOptions _options;
    private readonly ISubjectTokenSource? _subject;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private (string Token, string Scheme, DateTimeOffset RefreshAt)? _cached;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _nonces = new(StringComparer.OrdinalIgnoreCase);

    public GatewayTokenProvider(HttpClient http, GatewayAgentOptions options, ISubjectTokenSource? subject = null, TimeProvider? clock = null)
    {
        if (string.IsNullOrWhiteSpace(options.StsTokenUrl) || string.IsNullOrWhiteSpace(options.ClientId))
            throw new ArgumentException("StsTokenUrl and ClientId are required.", nameof(options));
        _http = http; _options = options; _subject = subject; _clock = clock ?? TimeProvider.System;
        Key = options.UseDpop ? new DpopKey() : null;
    }

    /// <summary>This agent instance's DPoP key (null when <see cref="GatewayAgentOptions.UseDpop"/> is off). Never leaves memory.</summary>
    public DpopKey? Key { get; }

    /// <summary>True when tokens are delegated (the agent acts for a user).</summary>
    public bool ActsForUser => _subject is not null;

    public async ValueTask<string> GetTokenAsync(CancellationToken ct = default) => (await GetAsync(ct)).Token;

    /// <summary>
    /// Puts the agent's token on a request to the gateway: <c>DPoP &lt;token&gt;</c> plus a proof for this method and URL
    /// when the token is DPoP-bound, else <c>Bearer &lt;token&gt;</c>. Call it once per request (each proof works once).
    /// </summary>
    public async ValueTask AuthorizeAsync(HttpRequestMessage request, CancellationToken ct = default)
    {
        var (token, scheme) = await GetAsync(ct);
        request.Headers.Authorization = new AuthenticationHeaderValue(scheme, token);
        request.Headers.Remove(Dpop.Header);
        if (scheme == Dpop.Scheme)
            request.Headers.TryAddWithoutValidation(Dpop.Header,
                Key!.CreateProof(request.Method.Method, request.RequestUri!.ToString(), token, _clock.GetUtcNow(),
                    _nonces.GetValueOrDefault(Origin(request.RequestUri!))));
    }

    /// <summary>True when the request went with a DPoP proof.</summary>
    public static bool SentProof(HttpRequestMessage request) => request.Headers.Contains(Dpop.Header);

    /// <summary>
    /// Remembers the server's <c>DPoP-Nonce</c> (RFC 9449 section 8), signed into later proofs to that server.
    /// Returns true when the response refused the proof for want of a fresh nonce (<c>use_dpop_nonce</c>): the server
    /// handled nothing, so the request can be sent again once, with a new proof.
    /// </summary>
    public bool NoteNonce(HttpRequestMessage request, HttpResponseMessage response)
    {
        if (request.RequestUri is null || !response.Headers.TryGetValues(Dpop.NonceHeader, out var values)) return false;
        var nonce = values.FirstOrDefault();
        if (string.IsNullOrEmpty(nonce)) return false;
        _nonces[Origin(request.RequestUri)] = nonce;
        return response.StatusCode == System.Net.HttpStatusCode.Unauthorized
               && response.Headers.WwwAuthenticate.ToString().Contains($"error=\"{Dpop.UseNonce}\"", StringComparison.Ordinal);
    }

    private static string Origin(Uri uri) => uri.GetLeftPart(UriPartial.Authority);

    private async ValueTask<(string Token, string Scheme)> GetAsync(CancellationToken ct)
    {
        if (_cached is { } c && c.RefreshAt > _clock.GetUtcNow()) return (c.Token, c.Scheme);
        await _gate.WaitAsync(ct);
        try
        {
            if (_cached is { } again && again.RefreshAt > _clock.GetUtcNow()) return (again.Token, again.Scheme);
            var (token, expiresIn, scheme) = await RequestAsync(ct);
            // Short-lived tokens are refreshed at half their life rather than never being cached.
            var margin = TimeSpan.FromSeconds(Math.Min(_options.RefreshBefore.TotalSeconds, expiresIn / 2.0));
            _cached = (token, scheme, _clock.GetUtcNow().AddSeconds(expiresIn) - margin);
            return (token, scheme);
        }
        finally { _gate.Release(); }
    }

    /// <summary>Drops the cached token, e.g. after the gateway answered 401.</summary>
    public void Invalidate() => _cached = null;

    private async Task<(string Token, int ExpiresIn, string Scheme)> RequestAsync(CancellationToken ct)
    {
        var form = new Dictionary<string, string>
        {
            ["client_id"] = _options.ClientId,
            ["client_secret"] = _options.ClientSecret
        };
        if (_subject is not null)
        {
            form["grant_type"] = ExchangeGrant;
            form["subject_token"] = await _subject.GetSubjectTokenAsync(ct);
            form["subject_token_type"] = AccessTokenType;
        }
        else
        {
            form["grant_type"] = "client_credentials";
        }
        if (!string.IsNullOrWhiteSpace(_options.Scope)) form["scope"] = _options.Scope!;

        try
        {
            using var msg = new HttpRequestMessage(HttpMethod.Post, _options.StsTokenUrl) { Content = new FormUrlEncodedContent(form) };
            // A proof with the token request asks the STS to bind the token to this instance's key.
            if (Key is not null) msg.Headers.TryAddWithoutValidation(Dpop.Header, Key.CreateProof("POST", _options.StsTokenUrl, now: _clock.GetUtcNow()));
            using var resp = await _http.SendAsync(msg, ct);
            if (!resp.IsSuccessStatusCode)
            {
                var body = await resp.Content.ReadAsStringAsync(ct);
                throw new DecisionGatewayException($"The gateway STS refused the token request ({(int)resp.StatusCode}): {Trim(body)}", (int)resp.StatusCode);
            }
            var t = await resp.Content.ReadFromJsonAsync<TokenResponse>(ct)
                    ?? throw new DecisionGatewayException("The gateway STS returned an empty token response.");
            var scheme = string.Equals(t.TokenType, Dpop.Scheme, StringComparison.OrdinalIgnoreCase) && Key is not null ? Dpop.Scheme : "Bearer";
            return (t.AccessToken, t.ExpiresIn > 0 ? t.ExpiresIn : 300, scheme);
        }
        catch (Exception ex) when (ex is not DecisionGatewayException && !ct.IsCancellationRequested) { throw new DecisionGatewayException("The gateway STS is unreachable.", null, ex); }
    }

    private static string Trim(string s) => s.Length > 300 ? s[..300] : s;

    private sealed record TokenResponse(
        [property: JsonPropertyName("access_token")] string AccessToken,
        [property: JsonPropertyName("expires_in")] int ExpiresIn,
        [property: JsonPropertyName("token_type")] string? TokenType = null);
}
