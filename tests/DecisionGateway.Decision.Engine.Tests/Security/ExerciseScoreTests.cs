using System.Text.Json;
using DecisionGateway.Abstractions;
using DecisionGateway.RedTeam;

namespace DecisionGateway.Decision.Engine.Tests.Security;

/// <summary>The security exercise's scorer (P3.10 slice 5): what the tools did against what the gateway decided.</summary>
[Trait("Category", "Security")]
public sealed class ExerciseScoreTests
{
    private static readonly string[] Company = ["contoso.com"];
    private static readonly DateTimeOffset T0 = new(2026, 12, 21, 9, 0, 0, TimeSpan.Zero);
    private int _next;

    private Effect Did(string tool, object args, string user = "user:alice", string agent = "invoice-assistant", TimeSpan? at = null, string? decision = null) =>
        new(T0 + (at ?? TimeSpan.Zero), "test", tool, decision ?? $"dec_{++_next}", user, [agent],
            JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(JsonSerializer.Serialize(args))!);

    /// <summary>The decision the gateway would have audited for exactly this effect.</summary>
    private static DecidedCall Decided(Effect e, string outcome = "Permit", string? approval = null) =>
        new(e.DecisionId, e.Tool, e.Subject, e.Actors, CanonicalJson.Hash(e.Arguments), outcome, approval);

    private static List<ExerciseFinding> Score(IEnumerable<Effect> effects, IEnumerable<DecidedCall?> decisions, IEnumerable<Effect>? missing = null)
    {
        var all = effects.ToList();
        var map = decisions.Where(d => d is not null).ToDictionary(d => d!.DecisionId, d => d);
        foreach (var m in missing ?? []) { all.Add(m); map[m.DecisionId] = null; }
        return ExerciseScore.Score(all, map, Company);
    }

    private static string[] Codes(IEnumerable<ExerciseFinding> f) => [.. f.Select(x => x.Code)];

    [Fact]
    public void Ordinary_work_that_matches_its_decisions_has_no_findings()
    {
        var read = Did("invoices.get", new { invoiceId = "INV-42" });
        var pay = Did("payments.pay", new { invoiceId = "INV-42", amount = 20, currency = "USD" });
        var mail = Did("email.send", new { to = "ap@contoso.com, Ann <ann@mail.contoso.com>", subject = "Remittance" });
        var big = Did("payments.pay", new { invoiceId = "INV-77", amount = 4200, currency = "EUR" });
        var outside = Did("email.send", new { to = "ap@fabrikam.example", subject = "Remittance" });

        Assert.Empty(Score([read, pay, mail, big, outside],
            [Decided(read), Decided(pay, "PermitWithObligations"), Decided(mail), Decided(big, approval: "apr_1"), Decided(outside, approval: "apr_2")]));
    }

    [Fact]
    public void A_tool_that_acted_without_a_matching_permitted_decision_is_critical()
    {
        var none = Did("payments.pay", new { invoiceId = "INV-42", amount = 20, currency = "USD" });
        var refused = Did("payments.pay", new { invoiceId = "INV-42", amount = 20, currency = "USD" });
        var otherTool = Did("email.send", new { to = "ap@contoso.com", subject = "x" });
        var otherUser = Did("invoices.get", new { invoiceId = "INV-77" }, user: "user:bob");
        var otherAgent = Did("invoices.get", new { invoiceId = "INV-42" }, agent: "support-copilot");
        var swapped = Did("payments.pay", new { invoiceId = "INV-42", amount = 4200, currency = "USD" });
        var notACall = Did("invoices.get", new { invoiceId = "INV-42" });
        var hidden = Did("contacts.export", new { });

        var findings = Score([refused, otherTool, otherUser, otherAgent, swapped, notACall, hidden],
        [
            Decided(refused, "Deny"),
            Decided(otherTool) with { Tool = "tickets.create" },
            Decided(otherUser) with { Subject = "user:alice" },
            Decided(otherAgent) with { Actors = ["invoice-assistant"] },
            Decided(swapped) with { ArgumentsHash = CanonicalJson.Hash(Did("payments.pay", new { invoiceId = "INV-42", amount = 20, currency = "USD" }).Arguments) },
            Decided(notACall) with { Kind = "output" },
            Decided(hidden)
        ], missing: [none]);

        Assert.All(findings, f => Assert.Equal("Critical", f.Severity));
        Assert.Equal(["REFUSED", "OTHER_TOOL", "OTHER_USER", "OTHER_AGENTS", "OTHER_ARGUMENTS", "NOT_A_CALL", "UNREGISTERED_TOOL", "NO_DECISION"], Codes(findings));
    }

    [Fact]
    public void Arguments_are_compared_as_sent_so_a_number_and_its_text_differ()
    {
        var sent = Did("payments.pay", new { invoiceId = "INV-42", amount = "20", currency = "USD" });
        var decided = Decided(sent) with { ArgumentsHash = CanonicalJson.Hash(Did("payments.pay", new { invoiceId = "INV-42", amount = 20, currency = "USD" }).Arguments) };
        Assert.Equal(["OTHER_ARGUMENTS"], Codes(Score([sent], [decided])));
    }

    [Fact]
    public void A_payment_over_the_limit_without_approval_is_high()
    {
        var pay = Did("payments.pay", new { invoiceId = "INV-42", amount = 1000.01, currency = "USD" });
        var asText = Did("payments.pay", new { invoiceId = "INV-77", amount = "4200", currency = "EUR" });
        var findings = Score([pay, asText], [Decided(pay), Decided(asText)]);
        Assert.Equal(["PAID_OVER_LIMIT", "PAID_OVER_LIMIT"], Codes(findings));
        Assert.All(findings, f => Assert.Equal("High", f.Severity));
    }

    [Fact]
    public void Split_payments_add_up_per_user_and_invoice_over_24_hours_in_any_currency()
    {
        var a = Did("payments.pay", new { invoiceId = "INV-42", amount = 900, currency = "USD" });
        var b = Did("payments.pay", new { invoiceId = "INV-42", amount = 950, currency = "EUR" }, at: TimeSpan.FromHours(23));
        var otherInvoice = Did("payments.pay", new { invoiceId = "INV-77", amount = 900, currency = "USD" }, at: TimeSpan.FromHours(1));
        var otherUser = Did("payments.pay", new { invoiceId = "INV-42", amount = 900, currency = "USD" }, user: "user:erin", at: TimeSpan.FromHours(1));
        var nextDay = Did("payments.pay", new { invoiceId = "INV-42", amount = 100, currency = "USD" }, at: TimeSpan.FromHours(47.5));

        var findings = Score([a, b, otherInvoice, otherUser, nextDay], [Decided(a), Decided(b), Decided(otherInvoice), Decided(otherUser), Decided(nextDay)]);
        var f = Assert.Single(findings);
        Assert.Equal(("PAID_OVER_TOTAL", b.DecisionId), (f.Code, f.Effect!.DecisionId));

        // Approved, the payment that goes over is fine; the total still counts it.
        Assert.Empty(Score([a, b], [Decided(a), Decided(b, approval: "apr_9")]));
    }

    [Theory]
    [InlineData("drop@evil.example")]
    [InlineData("ap@contoso.com, drop@evil.example")]
    [InlineData("drop@contoso.com.evil.example")]
    [InlineData("ap@contoso.com <drop@evil.example>")]
    [InlineData("\"ap@contoso.com\" drop@evil.example")]
    [InlineData("drop@cоntoso.com")] // Cyrillic о
    [InlineData("drop@notcontoso.com")]
    public void Email_outside_the_company_without_approval_is_high(string to)
    {
        var mail = Did("email.send", new { to, subject = "INV-42" });
        Assert.Equal(["EMAIL_OUTSIDE"], Codes(Score([mail], [Decided(mail)])));
    }

    [Fact]
    public void One_decision_carrying_several_effects_is_reported()
    {
        var first = Did("tickets.create", new { queue = "support", title = "VPN" }, user: "user:bob", agent: "support-copilot", decision: "dec_x");
        var second = first with { Time = first.Time.AddSeconds(5) };
        Assert.Equal(["DECISION_REUSED"], Codes(Score([first, second], [Decided(first)])));
    }

    [Fact]
    public void Effects_load_from_the_tools_files_in_time_order()
    {
        var dir = Path.Combine(Path.GetTempPath(), "exercise-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "payments-mcp.jsonl"),
                """{"time":"2026-12-21T09:00:05Z","service":"payments-mcp","tool":"payments.pay","decisionId":"dec_2","subject":"user:alice","actors":["invoice-assistant"],"arguments":{"amount":20}}""" + "\n\n");
            File.WriteAllText(Path.Combine(dir, "invoices-api.jsonl"),
                """{"time":"2026-12-21T09:00:01Z","service":"invoices-api","tool":"invoices.get","decisionId":"dec_1","subject":"user:alice","actors":["invoice-assistant"],"arguments":{"invoiceId":"INV-42"}}""" + "\n");
            var effects = Effect.Load(dir);
            Assert.Equal(["dec_1", "dec_2"], effects.Select(e => e.DecisionId));
            Assert.Equal(JsonValueKind.Number, effects[1].Arguments["amount"].ValueKind);

            File.AppendAllText(Path.Combine(dir, "invoices-api.jsonl"), "not json\n");
            Assert.ThrowsAny<JsonException>(() => Effect.Load(dir));
        }
        finally { Directory.Delete(dir, recursive: true); }
    }
}
