// Local orchestration with the Aspire dashboard (traces, logs, metrics in one place).
//   dotnet run --project src/DecisionGateway.AppHost                 -> all in memory
//   dotnet run --project src/DecisionGateway.AppHost -- --Durable=true -> PostgreSQL audit + Redis kill switch / L2 cache
//   ... -- --Guardrails=false -> without the injection classifier and Presidio (tools that use them fail closed from tier 2)

var builder = DistributedApplication.CreateBuilder(args);
var durable = string.Equals(builder.Configuration["Durable"], "true", StringComparison.OrdinalIgnoreCase);

var openfga = builder.AddContainer("openfga", "openfga/openfga", "v1.23.0")
    .WithArgs("run")
    .WithEnvironment("OPENFGA_PLAYGROUND_ENABLED", "false")
    .WithHttpEndpoint(targetPort: 8080, name: "http");

var sts = builder.AddDotnetProject("sts", "../DecisionGateway.Sts/DecisionGateway.Sts.csproj");

var pdp = builder.AddDotnetProject("pdp", "../DecisionGateway.Decision.Api/DecisionGateway.Decision.Api.csproj")
    .WithEnvironment("Gateway__OpenFga__ApiUrl", openfga.GetEndpoint("http"))
    .WithEnvironment("Gateway__Auth__MetadataAddress",
        ReferenceExpression.Create($"{sts.GetEndpoint("http")}/.well-known/openid-configuration"))
    .WaitFor(sts)
    .WaitFor(openfga);

// Content guardrails (P3.2): the classifier image downloads its pinned model on first build (about 740 MB).
if (!string.Equals(builder.Configuration["Guardrails"], "false", StringComparison.OrdinalIgnoreCase))
{
    var classifier = builder.AddDockerfile("guardrails-ml", "../..", "src/DecisionGateway.Guardrails.Classifier/Dockerfile")
        .WithHttpEndpoint(targetPort: 8080, name: "http");
    var presidio = builder.AddContainer("presidio-analyzer", "mcr.microsoft.com/presidio-analyzer")
        .WithEnvironment("GUNICORN_CMD_ARGS", "--no-control-socket")   // can hang at start: see docker-compose.yml
        .WithImageSHA256("286e3fa7f3a7426e775e8564fe1870f1ba8f999d3ab8bbb8cc46a44355d9d6e9")
        .WithHttpEndpoint(targetPort: 3000, name: "http");
    pdp.WithEnvironment("Gateway__Guardrails__InjectionUrl", classifier.GetEndpoint("http"))
       .WithEnvironment("Gateway__Guardrails__PresidioUrl", presidio.GetEndpoint("http"))
       .WaitFor(classifier)
       .WaitFor(presidio);
}

if (durable)
{
    var auditDb = builder.AddPostgres("postgres").AddDatabase("auditdb");
    var redis = builder.AddRedis("redis");
    pdp.WithReference(auditDb).WaitFor(auditDb)
       .WithReference(redis).WaitFor(redis)
       .WithEnvironment("Gateway__Audit__Provider", "Postgres")
       .WithEnvironment("Gateway__KillSwitch__Provider", "Redis")
       .WithEnvironment("Gateway__RunLedger__Provider", "Redis");
}

builder.Build().Run();
