// Policy tool: validate, test, pack, sign and replay Cedar policy bundles. Run from the repository root:
//   dotnet run --project tools/DecisionGateway.PolicyTool -- <command> ...
using DecisionGateway.PolicyTool;

return await Cli.RunAsync(args, Console.Out, Console.Error);
