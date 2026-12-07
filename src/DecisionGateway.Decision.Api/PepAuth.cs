using Microsoft.AspNetCore.Authentication;

namespace DecisionGateway.Decision.Api;

/// <summary>Optional second identity on a decision request: the enforcement point asking for the agent.</summary>
public static class PepAuth
{
    public const string Scheme = "pep";
    public const string Header = "X-Pep-Authorization";
    public const string Scope = "gateway.pep";

    /// <returns>(true, null) when no PEP header was sent; (true, sub) for a valid PEP token; (false, null) otherwise.</returns>
    public static async Task<(bool Ok, string? Pep)> ResolveAsync(HttpContext http)
    {
        if (!http.Request.Headers.ContainsKey(Header)) return (true, null);
        var result = await http.AuthenticateAsync(Scheme);
        if (!result.Succeeded) return (false, null);
        var user = result.Principal;
        var hasScope = user.FindAll("scope").Any(s => s.Value.Split(' ').Contains(Scope));
        var sub = user.FindFirst("sub")?.Value;
        return hasScope && sub is not null ? (true, sub) : (false, null);
    }

    public static IResult Rejected() =>
        Results.Json(new { error = "invalid_pep_token", error_description = $"{Header} must carry a valid token with the {Scope} scope." }, statusCode: 401);
}
