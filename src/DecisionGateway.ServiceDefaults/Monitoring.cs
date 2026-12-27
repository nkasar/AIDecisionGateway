using System.Diagnostics.Metrics;
using OpenTelemetry;
using OpenTelemetry.Exporter;
using OpenTelemetry.Metrics;

namespace Microsoft.Extensions.Hosting;

/// <summary>
/// What the alerts need (deploy/alerts): every service says that it runs, under a name of its own per replica, and sends
/// its metrics to Prometheus as well when <c>Telemetry:PrometheusUrl</c> is set.
/// </summary>
internal static class Monitoring
{
    public const string UrlSetting = "Telemetry:PrometheusUrl";
    private const string InstanceId = "service.instance.id";

    // Static: a meter that nothing holds on to stops being observed.
    private static readonly Meter Meter = new("DecisionGateway.Service");
    private static readonly ObservableGauge<int> Up = Meter.CreateObservableGauge("gateway.up", () => 1, null, "1 while the service runs. A replica that stops or freezes stops sending it.");

    /// <summary>Replicas need different names, or their numbers overwrite each other. Unless whoever starts them names them.</summary>
    public static IEnumerable<KeyValuePair<string, object>> Instance(string? named)
    {
        _ = Up;
        return named?.Contains(InstanceId + "=", StringComparison.Ordinal) == true ? [] : [new(InstanceId, Environment.MachineName)];
    }

    /// <summary>Prometheus's own OTLP address. While it doesn't answer, the numbers of that time are lost; nothing waits for it.</summary>
    public static MetricReader PrometheusReader(string url) => new PeriodicExportingMetricReader(
        new OtlpMetricExporter(new OtlpExporterOptions
        {
            Endpoint = new Uri(url.TrimEnd('/') + "/api/v1/otlp/v1/metrics"), Protocol = OtlpExportProtocol.HttpProtobuf, TimeoutMilliseconds = 5_000
        }), exportIntervalMilliseconds: 10_000, exportTimeoutMilliseconds: 5_000);
}
