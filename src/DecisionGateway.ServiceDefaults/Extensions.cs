using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace Microsoft.Extensions.Hosting;

/// <summary>Shared defaults: OpenTelemetry, health checks and resilient HTTP clients.</summary>
public static class ServiceDefaultsExtensions
{
    public static TBuilder AddServiceDefaults<TBuilder>(this TBuilder builder) where TBuilder : IHostApplicationBuilder
    {
        // One successful call to another service is not worth a log line: it is a span in the trace already, and at a few
        // hundred decisions a second these lines compete with the audit's commits for the disk (docs/perf). Retries,
        // failures and warnings are still logged. Lowest priority: appsettings and Logging__LogLevel__* override these.
        ((IConfigurationBuilder)builder.Configuration).Sources.Insert(0, new MemoryConfigurationSource
        {
            InitialData = new Dictionary<string, string?>
            {
                ["Logging:LogLevel:Polly"] = "Warning",
                ["Logging:LogLevel:System.Net.Http.HttpClient"] = "Warning",
                ["Logging:LogLevel:Microsoft.AspNetCore"] = "Warning"
            }
        });
        builder.Logging.AddOpenTelemetry(o => { o.IncludeFormattedMessage = true; o.IncludeScopes = true; });

        var prometheus = builder.Configuration[Monitoring.UrlSetting];
        builder.Services.AddOpenTelemetry()
            .ConfigureResource(r => r.AddAttributes(Monitoring.Instance(builder.Configuration["OTEL_RESOURCE_ATTRIBUTES"])))
            .WithMetrics(m =>
            {
                m.AddAspNetCoreInstrumentation().AddHttpClientInstrumentation().AddRuntimeInstrumentation()
                    .AddMeter("DecisionGateway.*");   // decisions, stages, FGA cache, enforcement overhead
                if (!string.IsNullOrWhiteSpace(prometheus)) m.AddReader(Monitoring.PrometheusReader(prometheus));   // for the alerts
            })
            .WithTracing(t => t
                .AddSource(builder.Environment.ApplicationName)
                .AddSource("DecisionGateway.*")
                .AddSource("Experimental.ModelContextProtocol")   // MCP SDK spans (proxy and sample servers)
                .AddAspNetCoreInstrumentation(o => o.Filter = ctx =>
                    !ctx.Request.Path.StartsWithSegments("/health") && !ctx.Request.Path.StartsWithSegments("/alive"))
                .AddHttpClientInstrumentation());

        // Export only when an OTLP endpoint is configured (Aspire dashboard, collector, Azure Monitor agent).
        if (!string.IsNullOrWhiteSpace(builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]))
            builder.Services.AddOpenTelemetry().UseOtlpExporter();

        builder.Services.AddHealthChecks().AddCheck("self", () => HealthCheckResult.Healthy(), ["live"]);
        builder.Services.ConfigureHttpClientDefaults(http =>
        {
            http.AddHttpMessageHandler(() => new GivenUpCalls());
            // One circuit breaker per service called. Without this all clients of a process share one, and a tool server
            // that keeps failing would stop the calls to the decision service too.
            http.AddStandardResilienceHandler().SelectPipelineByAuthority();
        });
        return builder;
    }

    public static WebApplication MapDefaultEndpoints(this WebApplication app)
    {
        app.MapHealthChecks("/health");
        app.MapHealthChecks("/alive", new HealthCheckOptions { Predicate = r => r.Tags.Contains("live") });
        return app;
    }
}
