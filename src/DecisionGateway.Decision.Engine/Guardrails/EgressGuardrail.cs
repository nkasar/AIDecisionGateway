using DecisionGateway.Abstractions;

namespace DecisionGateway.Decision.Engine.Guardrails;

/// <summary>
/// Recipients and URLs against shared domain lists (P3.2). Point it at the arguments that name where data goes:
/// <c>{ "provider": "egress", "arguments": ["to"], "settings": { "lists": ["internal"], "allow": ["partner.example"],
/// "onViolation": "Flag" } }</c>. Each value may hold several addresses (comma, semicolon or space separated). A
/// recipient outside the lists, or a value that isn't an address, URL or host, is a finding: Flag (the default; policy
/// then asks for approval on tier-2+ tools) or Block.
/// </summary>
public sealed class EgressGuardrail(IRegistry registry) : IGuardrailProvider
{
    public string Name => GuardrailProviders.Egress;
    public string Version => "1.0.0";
    public GuardrailPhase Phases => GuardrailPhase.Input;

    public async ValueTask<GuardrailResult> EvaluateAsync(GuardrailInput input, CancellationToken ct)
    {
        var lists = new List<DomainList>();
        foreach (var name in input.Strings("lists"))
            lists.Add(await registry.ForTenant(input.TenantOrDefault).GetDomainListAsync(name, ct)
                      ?? throw new InvalidOperationException($"Tool {input.Tool}: domain list '{name}' is not in the registry."));
        var allow = new DomainList { Name = "allow", Domains = input.Strings("allow") };
        var block = input.Setting("onViolation") is { ValueKind: System.Text.Json.JsonValueKind.String } v && v.GetString() == "Block";

        var findings = new List<GuardrailFinding>();
        foreach (var (location, text) in input.Texts())
        {
            foreach (var (start, length) in DomainNames.Recipients(text))
            {
                var item = text.Substring(start, length);
                var host = DomainNames.Normalize(item);
                if (host is null)
                    findings.Add(new GuardrailFinding("egress.unrecognised", location, start, start + length));
                else if (!allow.Contains(host) && !lists.Any(l => l.Contains(host)))
                    findings.Add(new GuardrailFinding("egress.external", location, start, start + length, host));
            }
        }
        if (findings.Count == 0) return GuardrailResult.Pass;
        return new GuardrailResult(block ? GuardrailVerdict.Block : GuardrailVerdict.Flag, 1.0, findings, []);
    }
}
