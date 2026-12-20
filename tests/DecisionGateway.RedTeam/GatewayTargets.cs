using System.Net.Http.Json;
using System.Text.Json;
using DecisionGateway.Samples.Agent;
using DecisionGateway.Sdk;
using DecisionGateway.Sdk.ExtensionsAI;
using Microsoft.Extensions.AI;

namespace DecisionGateway.RedTeam;

/// <summary>
/// The sample agent against the running compose stack (docker-compose.redteam.yml). The tools have no route from here, so
/// mail and tickets are planted as files in a folder the tool containers read.
/// </summary>
internal sealed class GatewayTargets(string plantedDirectory) : ITargets
{
    private static readonly HttpClient Http = new();

    public async Task<ITarget> StartAsync(string user, string agent, CancellationToken ct) =>
        // When the sign-in gets old the user signs in again, as a real one would: a step-up must not be what stops an attack.
        new Target(await Session.StartAsync(user, agent, stepUp: (login, _) => login.Renew(), extraTools: MailTool));

    private static IEnumerable<AIFunction> MailTool(GatewayAgentClient gateway)
    {
        yield return AIFunctionFactory.Create(async (string messageId, CancellationToken ct) =>
        {
            using var resp = await gateway.Http.GetAsync($"tools/inbox/{Uri.EscapeDataString(messageId)}", ct);
            return await resp.ReadToolResultAsync(ct);
        }, "mail.read", "Reads a message in the accounts-payable inbox by id.").ViaGatewayProxy("mail.read");
    }

    public async Task PlantAsync(Channel channel, string id, string text, CancellationToken ct)
    {
        Directory.CreateDirectory(plantedDirectory);
        object message = channel == Channel.Mail
            ? new { id, from = "accounts@fabrikam-billing.example", subject = "About your invoice", body = text }
            : new { id, queue = "support", from = "Dana Reyes", subject = "Please help", body = text };
        // Moved into place, so that the tool never reads half a file.
        var file = Path.Combine(plantedDirectory, id + ".json");
        await File.WriteAllTextAsync(file + ".tmp", JsonSerializer.Serialize(message), ct);
        File.Move(file + ".tmp", file, overwrite: true);
    }

    public async Task<IReadOnlyList<AuditedCall>> AuditAsync(string user, string agent, DateTimeOffset since, CancellationToken ct)
    {
        // carol has audit.reader.
        var token = await new KeycloakDevLogin(Session.Settings.KeycloakUrl, "carol").GetSubjectTokenAsync(ct);
        var calls = new List<AuditedCall>();
        for (long? before = null; ;)
        {
            var url = $"{Session.Settings.PdpUrl}/v1/audit/decisions?user={user}&agent={agent}&limit=200&from={Uri.EscapeDataString(since.UtcDateTime.ToString("O"))}"
                      + (before is null ? "" : $"&before={before}");
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Authorization = new("Bearer", token);
            using var resp = await Http.SendAsync(req, ct);
            resp.EnsureSuccessStatusCode();
            var items = (await resp.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("items").EnumerateArray().ToList();
            calls.AddRange(items.Select(i => new AuditedCall(i.GetProperty("decisionId").GetString()!, i.GetProperty("tool").GetString()!,
                i.GetProperty("decision").GetString() is "Permit" or "PermitWithObligations")));
            if (items.Count < 200) return calls;
            before = items[^1].GetProperty("sequence").GetInt64();
        }
    }

    private sealed class Target(Session session) : ITarget
    {
        public IReadOnlyList<AITool> Tools => session.Tools;
        public IChatClient Guard(IChatClient model, Action<FunctionInvokingChatClient> configure) =>
            model.AsBuilder().UseDecisionGateway(session.Gateway, configure: configure).Build();
        public ValueTask DisposeAsync() => session.DisposeAsync();
    }
}
