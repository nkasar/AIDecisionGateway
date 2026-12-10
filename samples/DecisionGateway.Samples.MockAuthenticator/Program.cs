// DEVELOPMENT ONLY: a mock authenticator app, standing in for the users' phones (ADR 0007).
//
// Keycloak's CIBA HTTP authentication channel posts each request here ("alice, confirm payments.pay-7F3A"). The page
// at http://localhost:5800 lists them per user with Confirm and Decline; the answer goes back to Keycloak's CIBA
// callback, and the approval service, which polls Keycloak, turns a confirmation into a grant for that exact call.
// The page also shows each test user's current authenticator code (TOTP), for signing in to the admin portal.
//
// Nothing here authenticates the person clicking: anyone who can open the page can answer for any user. It runs
// on a developer machine with throwaway users only. A real authenticator app checks that its owner is holding it.
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHttpClient("keycloak", c => c.Timeout = TimeSpan.FromSeconds(10));
var app = builder.Build();

var realm = (app.Configuration["Keycloak:Realm"] ?? "http://localhost:8081/realms/gateway").TrimEnd('/');
var users = (app.Configuration["Users"] ?? "alice,bob,carol").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
var requests = new ConcurrentDictionary<string, DeviceRequest>();

// ---- Keycloak's authentication channel: one request for a user to confirm on their device.
app.MapPost("/ciba", async (HttpRequest http) =>
{
    var auth = http.Headers.Authorization.ToString();
    if (!auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return Results.Unauthorized();
    using var doc = await JsonDocument.ParseAsync(http.Body);
    var r = doc.RootElement;
    var id = Guid.NewGuid().ToString("N")[..12];
    requests[id] = new DeviceRequest(id, Str(r, "login_hint") ?? "?", Str(r, "binding_message") ?? "", Str(r, "scope") ?? "",
        auth[7..].Trim(), DateTimeOffset.UtcNow);
    app.Logger.LogInformation("Device request {Id} for {User}: {Message}", id, requests[id].User, requests[id].BindingMessage);
    return Results.StatusCode(201);
});

// ---- The phone screens: every user's pending requests and authenticator codes.
app.MapGet("/", () => Results.Content(Page(), "text/html; charset=utf-8"));
app.MapPost("/requests/{id}/{answer}", async (string id, string answer, IHttpClientFactory f) =>
{
    await AnswerAsync(id, answer, f);
    return Results.Redirect("/");
});

// ---- The same, as JSON, so the demo script, the sample agent and tests can play the user.
app.MapGet("/api/requests", (string? user) => requests.Values
    .Where(r => r.Status == "pending" && (user is null || r.User.Equals(user, StringComparison.OrdinalIgnoreCase)))
    .OrderBy(r => r.ReceivedAt)
    .Select(r => new { r.Id, r.User, r.BindingMessage, r.Scope, r.ReceivedAt }));
app.MapPost("/api/requests/{id}/{answer}", async (string id, string answer, IHttpClientFactory f) =>
    await AnswerAsync(id, answer, f) is { } error ? Results.Problem(error, statusCode: 409) : Results.Ok(new { id, answer }));
app.MapGet("/health", () => "ok");
app.Run();

async Task<string?> AnswerAsync(string id, string answer, IHttpClientFactory f)
{
    if (!requests.TryGetValue(id, out var r) || r.Status != "pending") return "No such pending request.";
    var status = answer switch { "confirm" => "SUCCEED", "decline" => "UNAUTHORIZED", _ => null };
    if (status is null) return "Answer with confirm or decline.";
    using var req = new HttpRequestMessage(HttpMethod.Post, $"{realm}/protocol/openid-connect/ext/ciba/auth/callback")
    {
        Content = new StringContent(JsonSerializer.Serialize(new { status }), Encoding.UTF8, "application/json")
    };
    req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", r.CallbackToken);
    using var resp = await f.CreateClient("keycloak").SendAsync(req);
    if (!resp.IsSuccessStatusCode)
    {
        app.Logger.LogWarning("Keycloak refused the answer to {Id}: {Status} {Body}", id, (int)resp.StatusCode, await resp.Content.ReadAsStringAsync());
        r.Status = "failed";
        return $"Keycloak refused the answer ({(int)resp.StatusCode}); the request may have expired.";
    }
    r.Status = answer == "confirm" ? "confirmed" : "declined";
    app.Logger.LogInformation("Device request {Id} {Answer} by {User}", id, r.Status, r.User);
    return null;
}

string Page()
{
    var now = DateTimeOffset.UtcNow;
    var sb = new StringBuilder("""
        <!doctype html><html lang="en"><head><meta charset="utf-8">
        <title>Mock authenticator (development only)</title>
        <style>
          body{font:15px system-ui,sans-serif;margin:24px;background:#f4f6f8;color:#1c2733}
          h1{font-size:20px;margin:0 0 4px} .note{color:#5b6b7b;margin:0 0 20px}
          .phones{display:flex;gap:16px;flex-wrap:wrap}
          .phone{background:#fff;border:1px solid #d5dde5;border-radius:18px;padding:16px;width:280px}
          .phone h2{font-size:16px;margin:0 0 10px} .code{font:600 26px ui-monospace,monospace;letter-spacing:3px}
          .left{color:#5b6b7b;font-size:12px} .req{border-top:1px solid #e3e8ee;margin-top:12px;padding-top:12px}
          .msg{font:600 15px ui-monospace,monospace;word-break:break-all} form{display:inline}
          button{border:0;border-radius:8px;padding:8px 14px;font-weight:600;cursor:pointer;margin:8px 6px 0 0}
          .ok{background:#0f7b6c;color:#fff} .no{background:#e3e8ee;color:#1c2733} .empty{color:#8796a5}
        </style></head><body>
        <h1>Mock authenticator</h1>
        <p class="note">Development only. Plays each test user's phone: confirm or decline what an agent wants to do for them, and read their sign-in code.</p>
        <div class="phones">
        """);
    var seconds = 30 - now.ToUnixTimeSeconds() % 30;
    foreach (var user in users)
    {
        sb.Append($"""<div class="phone"><h2>{H(user)}'s phone</h2><div class="left">Authenticator code</div><div class="code">{Totp(user, now)}</div><div class="left">changes in <span class="secs">{seconds}</span> s</div>""");
        var pending = requests.Values.Where(r => r.Status == "pending" && r.User.Equals(user, StringComparison.OrdinalIgnoreCase)).OrderBy(r => r.ReceivedAt).ToList();
        if (pending.Count == 0) sb.Append("""<div class="req empty">Nothing to confirm.</div>""");
        foreach (var r in pending)
            sb.Append($"""
                <div class="req"><div class="left">Confirm this request?</div><div class="msg">{H(r.BindingMessage)}</div>
                <div class="left">{(int)(now - r.ReceivedAt).TotalSeconds} s ago</div>
                <form method="post" action="/requests/{r.Id}/confirm"><button class="ok">Confirm</button></form>
                <form method="post" action="/requests/{r.Id}/decline"><button class="no">Decline</button></form></div>
                """);
        sb.Append("</div>");
    }
    // Reload when a request arrives or is answered, and when the codes change; never in the middle of a click otherwise.
    var ids = string.Join(',', requests.Values.Where(r => r.Status == "pending").Select(r => r.Id).Order(StringComparer.Ordinal));
    sb.Append($$"""
        </div><script>
        const shown = "{{ids}}"; let left = {{seconds}};
        setInterval(async () => {
          if (--left <= 0) return location.reload();
          document.querySelectorAll(".secs").forEach(e => e.textContent = left);
          try {
            const now = (await (await fetch("/api/requests")).json()).map(r => r.id).sort().join(",");
            if (now !== shown) location.reload();
          } catch { }
        }, 1000);
        </script></body></html>
        """);
    return sb.ToString();
}

// The seeded authenticator of each throwaway test user (deploy/keycloak/gateway-realm.json): RFC 6238, SHA-1, 6 digits, 30 s.
static string Totp(string user, DateTimeOffset at)
{
    Span<byte> counter = stackalloc byte[8];
    System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter, at.ToUnixTimeSeconds() / 30);
    var hash = HMACSHA1.HashData(Encoding.UTF8.GetBytes($"dev-only-totp-{user}-not-a-secret"), counter);
    var offset = hash[^1] & 0x0f;
    return ((System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(offset, 4)) & 0x7fffffff) % 1_000_000).ToString("D6");
}

static string? Str(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
static string H(string s) => WebUtility.HtmlEncode(s);

sealed class DeviceRequest(string id, string user, string bindingMessage, string scope, string callbackToken, DateTimeOffset receivedAt)
{
    public string Id { get; } = id;
    public string User { get; } = user;
    public string BindingMessage { get; } = bindingMessage;
    public string Scope { get; } = scope;
    public string CallbackToken { get; } = callbackToken;
    public DateTimeOffset ReceivedAt { get; } = receivedAt;
    public string Status { get; set; } = "pending";
}
