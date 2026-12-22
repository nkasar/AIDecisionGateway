using System.Text.Json.Nodes;

namespace DecisionGateway.Samples.A2aAgents;

/// <summary>
/// The agent cards. Other agents' models read them, so each is pinned in policies/manifests/agents.json: after a change
/// here the A2A proxy sends nothing to that agent until the new pin is reviewed (a unit test compares the two).
/// </summary>
public static class Cards
{
    public static readonly IReadOnlyList<string> Agents = ["analytics", "invoice-assistant", "support-copilot"];

    /// <param name="url">Where the agent takes messages, on the server the A2A proxy knows it by.</param>
    public static JsonObject For(string agent, string url)
    {
        var (name, description) = agent switch
        {
            "analytics" => ("Analytics", "Looks up invoices for reports."),
            "invoice-assistant" => ("Invoice assistant", "Looks up supplier invoices for accounts-payable staff."),
            "support-copilot" => ("Support copilot", "Checks the status of invoices for support."),
            _ => throw new ArgumentException($"There is no sample agent '{agent}'.", nameof(agent))
        };
        return new JsonObject
        {
            ["protocolVersion"] = "0.3.0",
            ["name"] = name,
            ["description"] = description,
            ["version"] = "1.0.0",
            ["url"] = url,
            ["preferredTransport"] = "JSONRPC",
            ["capabilities"] = new JsonObject { ["streaming"] = agent == "analytics" },
            ["defaultInputModes"] = new JsonArray("text/plain"),
            ["defaultOutputModes"] = new JsonArray("text/plain"),
            ["skills"] = new JsonArray(new JsonObject
            {
                ["id"] = "read-invoice",
                ["name"] = "Read an invoice",
                ["description"] = "Reads one invoice by its id, such as INV-42.",
                ["tags"] = new JsonArray("invoices")
            })
        };
    }
}
