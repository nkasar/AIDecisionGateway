using DecisionGateway.Abstractions;
using DecisionGateway.Infrastructure.Registry;

namespace DecisionGateway.Decision.Engine.Tests;

/// <summary>Argument rules with a maxTotal (P3.10): payments on one invoice need approval once they add up to over 1,000.</summary>
public sealed class TotalsTests
{
    private const string Code = "ARGUMENT.TOTAL_APPROVAL_REQUIRED";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly GatewayPrincipal Alice = TestHarness.Delegated("alice", "invoice-assistant", "payments.pay");

    private static Task<DecisionResponse> Pay(TestHarness h, decimal amount, string invoice = "INV-42", string currency = "USD", GatewayPrincipal? who = null) =>
        h.Engine.DecideAsync(TestHarness.Call("payments.pay", new { invoiceId = invoice, amount, currency }), who ?? Alice, Ct);

    private static void Permitted(DecisionResponse r) => Assert.Equal(DecisionOutcome.PermitWithObligations, r.Decision);
    private static void Held(DecisionResponse r)
    {
        Assert.Equal(DecisionOutcome.RequireApproval, r.Decision);
        Assert.Contains(r.Reasons, x => x.Code == Code);
    }

    [Fact]
    public async Task Parts_need_approval_once_they_add_up_to_more_than_the_limit()
    {
        var h = new TestHarness();
        Permitted(await Pay(h, 900));
        var held = await Pay(h, 910);
        Held(held);
        Assert.Contains("user:alice already has 900 on invoice:INV-42 in the last 24 hours; with this call it would be 1810, over 1000.", held.Reasons[0].Message);
        // What was held wasn't paid, so it doesn't count: exactly the limit is still fine, one cent more is not.
        Permitted(await Pay(h, 100));
        Held(await Pay(h, 0.01m));
    }

    [Fact]
    public async Task Another_currency_or_agent_does_not_start_the_total_again()
    {
        var h = new TestHarness();
        Permitted(await Pay(h, 900));
        Held(await Pay(h, 900, currency: "EUR"));

        // Any agent acting for alice: the total is hers.
        var stage = new TotalsStage(h.Totals, Microsoft.Extensions.Logging.Abstractions.NullLogger<TotalsStage>.Instance);
        var tool = (await h.Registry.GetToolAsync("payments.pay", Ct))!;
        var ctx = new DecisionContext
        {
            Request = TestHarness.Call("payments.pay", new { invoiceId = "INV-42", amount = 200, currency = "USD" }),
            Principal = TestHarness.Delegated("alice", "another-agent", "payments.pay"), Now = DateTimeOffset.UtcNow
        };
        (ctx.Tool, ctx.ResourceObject) = (tool, "invoice:INV-42");
        Assert.IsType<StageResult.EscalateResult>(await stage.EvaluateAsync(ctx, Ct));
    }

    [Fact]
    public async Task Other_invoices_users_and_tenants_have_their_own_total()
    {
        var h = new TestHarness();
        Permitted(await Pay(h, 900));
        Permitted(await Pay(h, 900, invoice: "INV-77"));
        Permitted(await Pay(h, 900, who: TestHarness.Delegated("erin", "invoice-assistant", "payments.pay")));

        var mine = new TotalEntry(Tenancy.KeyPrefix("contoso") + "x", "1", 5, TimeSpan.FromHours(1));
        var theirs = mine with { Key = Tenancy.KeyPrefix("fabrikam") + "x", Id = "2" };
        Assert.Equal(5, await h.Totals.AddAsync(mine, DateTimeOffset.UtcNow, Ct));
        Assert.Equal(5, await h.Totals.AddAsync(theirs, DateTimeOffset.UtcNow, Ct));
    }

    [Fact]
    public async Task The_window_slides()
    {
        var clock = new ManualClock(new(2026, 12, 19, 23, 0, 0, TimeSpan.Zero));
        var h = new TestHarness { Clock = clock };
        Permitted(await Pay(h, 600));
        clock.Advance(TimeSpan.FromHours(12));   // a new day is not a new total
        Permitted(await Pay(h, 400));
        Held(await Pay(h, 600));
        clock.Advance(TimeSpan.FromHours(12));   // the first 600 have left it, the 400 have not
        Held(await Pay(h, 601));
        Permitted(await Pay(h, 600));
    }

    [Fact]
    public async Task Of_payments_at_the_same_moment_only_those_that_fit_go_ahead()
    {
        var h = new TestHarness();
        _ = h.Engine;
        var all = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Task.Run(() => Pay(h, 600 + i), Ct)));
        Assert.True(all.Count(r => r.Decision == DecisionOutcome.PermitWithObligations) <= 1);
    }

    [Fact]
    public async Task Calls_that_do_not_go_ahead_do_not_count()
    {
        var h = new TestHarness();
        Held2(await Pay(h, 4200));          // waits for approval because of its own size
        h.Fga.Deny.Add("user:alice can_pay invoice:INV-42");
        Assert.Equal(DecisionOutcome.Deny, (await Pay(h, 900)).Decision);
        h.Fga.Deny.Clear();
        Permitted(await Pay(h, 1000));

        static void Held2(DecisionResponse r)
        {
            Assert.Equal(DecisionOutcome.RequireApproval, r.Decision);
            // It is over the limit by itself: one reason is enough.
            Assert.DoesNotContain(r.Reasons, x => x.Code == Code);
        }
    }

    [Fact]
    public async Task It_fails_closed()
    {
        var h = new TestHarness { Totals = new FailingTotals() };
        var r = await Pay(h, 10);
        Assert.Equal((DecisionOutcome.Deny, BudgetCodes.Unavailable), (r.Decision, r.Reasons[0].Code));
    }

    [Theory]
    [InlineData("string", 1000, 24, true)]
    [InlineData("number", 0, 24, true)]
    [InlineData("number", 1000, 0, true)]
    [InlineData("number", 1000, 721, true)]
    [InlineData("number", 1000, 24, false)]
    public async Task The_registry_refuses_totals_that_could_not_work(string type, int max, int hours, bool required)
    {
        var h = new TestHarness();
        var pay = (await h.Registry.GetToolAsync("payments.pay", Ct))!;
        var model = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "policies", "fga", "model.json"));
        Assert.Empty(ManifestValidator.Validate([], [pay], model));
        var bad = pay with
        {
            RequiredArguments = required ? pay.RequiredArguments : [],
            ArgumentRules = [new ArgumentRule { Argument = "amount", Type = type, MaxTotal = max, TotalHours = hours }]
        };
        Assert.NotEmpty(ManifestValidator.Validate([], [bad], model));
    }

    private sealed class FailingTotals : ITotalStore
    {
        public ValueTask<long> AddAsync(TotalEntry entry, DateTimeOffset now, CancellationToken ct = default) => throw new IOException("down");
        public ValueTask RemoveAsync(TotalEntry entry, CancellationToken ct = default) => throw new IOException("down");
    }
}
