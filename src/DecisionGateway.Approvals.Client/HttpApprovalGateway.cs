using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using DecisionGateway.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace DecisionGateway.Approvals.Client;

/// <summary>
/// <see cref="IApprovalGateway"/> over the approval service's API. Grants are verified locally against the
/// service's published keys (JWKS, cached; refetched when an unknown key id shows up), so checking a grant
/// costs no call; spending it does.
/// </summary>
public sealed class HttpApprovalGateway(IHttpClientFactory httpFactory, IApprovalTokenSource tokens, IOptions<ApprovalsOptions> options, TimeProvider clock)
    : IApprovalGateway
{
    public const string HttpClientName = "approvals";
    public const string GrantType = "approval+jwt";

    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };
    private static readonly TimeSpan KeysFresh = TimeSpan.FromMinutes(10), KeysRefetchFloor = TimeSpan.FromSeconds(30);

    private readonly SemaphoreSlim _keysGate = new(1, 1);
    private (IReadOnlyList<SecurityKey> Keys, DateTimeOffset FetchedAt)? _keys;

    private ApprovalsOptions O => options.Value;

    public async Task<string> RequestAsync(ApprovalDraft draft, CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Post, "/v1/approvals", draft, ct);
        resp.EnsureSuccessStatusCode();
        var created = await resp.Content.ReadFromJsonAsync<JsonElement>(Json, ct);
        return created.GetProperty("id").GetString()!;
    }

    public async Task<bool> RedeemAsync(ApprovalGrant grant, string decisionId, CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Post, $"/v1/approvals/{Uri.EscapeDataString(grant.ApprovalId)}:redeem",
            new { jti = grant.Jti, decisionId }, ct);
        if (resp.StatusCode is HttpStatusCode.Conflict or HttpStatusCode.NotFound) return false;
        resp.EnsureSuccessStatusCode();
        return true;
    }

    public async Task<bool> ReleaseAsync(ApprovalGrant grant, string decisionId, CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Post, $"/v1/approvals/{Uri.EscapeDataString(grant.ApprovalId)}:release",
            new { jti = grant.Jti, decisionId }, ct);
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<JsonElement>(Json, ct)).GetProperty("released").GetBoolean();
    }

    public async Task<ApprovalStatusView?> GetForRequesterAsync(string approvalId, string tenant, string subject, string agent, CancellationToken ct = default)
    {
        var q = $"?tenant={Uri.EscapeDataString(tenant)}&subject={Uri.EscapeDataString(subject)}&agent={Uri.EscapeDataString(agent)}";
        using var resp = await SendAsync(HttpMethod.Get, $"/v1/approvals/{Uri.EscapeDataString(approvalId)}/requester{q}", null, ct);
        if (resp.StatusCode == HttpStatusCode.NotFound) return null;
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<ApprovalStatusView>(Json, ct);
    }

    public async Task<(ApprovalGrant? Grant, string? Error)> VerifyAsync(string grant, CancellationToken ct = default)
    {
        var handler = new JsonWebTokenHandler { MapInboundClaims = false };
        string? kid;
        try { kid = handler.ReadJsonWebToken(grant).Kid; }
        catch (ArgumentException) { return (null, "not a JWT"); }

        var keys = await KeysAsync(kid, ct);
        var result = await handler.ValidateTokenAsync(grant, new TokenValidationParameters
        {
            ValidIssuer = O.GrantIssuer,
            ValidAudience = O.GrantAudience,
            ValidTypes = [GrantType],
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            IssuerSigningKeys = keys,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromSeconds(30),
            LifetimeValidator = (nbf, exp, _, p) => exp is { } e && e.ToUniversalTime() + p.ClockSkew > clock.GetUtcNow().UtcDateTime
        });
        if (!result.IsValid) return (null, result.Exception?.Message ?? "invalid");

        var t = (JsonWebToken)result.SecurityToken;
        string Claim(string name) => t.TryGetPayloadValue<string>(name, out var v) && !string.IsNullOrEmpty(v) ? v
            : throw new SecurityTokenException($"missing claim {name}");
        try
        {
            var actors = t.TryGetPayloadValue<string[]>("agents", out var a) ? a : [];
            var kind = t.TryGetPayloadValue<string>("kind", out var k) && k == "confirmation" ? ApprovalKind.Confirmation : ApprovalKind.Approval;
            var stepUp = kind == ApprovalKind.Confirmation || t.TryGetPayloadValue<bool>("step_up", out var su) && su;
            return (new ApprovalGrant(Claim("approval_id"), Claim("jti"), Claim("tid"), Claim("tool"), Claim("args_hash"), Claim("sub"), actors,
                new DateTimeOffset(t.ValidTo, TimeSpan.Zero), kind, stepUp), null);
        }
        catch (SecurityTokenException e) { return (null, e.Message); }
    }

    private async Task<IReadOnlyList<SecurityKey>> KeysAsync(string? kid, CancellationToken ct)
    {
        var now = clock.GetUtcNow();
        bool Usable((IReadOnlyList<SecurityKey> Keys, DateTimeOffset FetchedAt)? k) => k is { } c && now - c.FetchedAt < KeysFresh
            && (kid is null || c.Keys.Any(x => x.KeyId == kid) || now - c.FetchedAt < KeysRefetchFloor);
        if (Usable(_keys)) return _keys!.Value.Keys;
        await _keysGate.WaitAsync(ct);
        try
        {
            if (Usable(_keys)) return _keys!.Value.Keys;
            var json = await httpFactory.CreateClient(HttpClientName).GetStringAsync(O.Url.TrimEnd('/') + "/.well-known/jwks.json", ct);
            var keys = new JsonWebKeySet(json).GetSigningKeys();
            _keys = (keys.ToList(), now);
            return _keys.Value.Keys;
        }
        finally { _keysGate.Release(); }
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            using var req = new HttpRequestMessage(method, O.Url.TrimEnd('/') + path);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await tokens.GetTokenAsync(ct));
            if (body is not null) req.Content = JsonContent.Create(body, options: Json);
            var resp = await httpFactory.CreateClient(HttpClientName).SendAsync(req, ct);
            if (resp.StatusCode != HttpStatusCode.Unauthorized || attempt > 0) return resp;
            resp.Dispose();
            tokens.Invalidate(); // expired or rotated: one retry with a fresh token
        }
    }
}
