using System.Runtime.CompilerServices;

namespace DecisionGateway.Decision.Engine.Tests;

internal static class TestSetup
{
    /// <summary>
    /// The suite runs hundreds of decisions in parallel, some blocking at start (Cedar compile). Guardrail providers
    /// run on the thread pool within 150 ms each, so a pool still growing would time them out: start it larger.
    /// </summary>
    [ModuleInitializer]
    internal static void Init() => ThreadPool.SetMinThreads(Math.Max(64, Environment.ProcessorCount * 4), 64);
}
