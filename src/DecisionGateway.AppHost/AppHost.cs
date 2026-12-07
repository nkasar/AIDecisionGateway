// Local orchestration with the Aspire dashboard (traces, logs, metrics in one place).
//   dotnet run --project src/DecisionGateway.AppHost                 -> all in memory
//   dotnet run --project src/DecisionGateway.AppHost -- --Durable=true -> PostgreSQL audit + Redis kill switch / L2 cache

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

if (durable)
{
    var auditDb = builder.AddPostgres("postgres").AddDatabase("auditdb");
    var redis = builder.AddRedis("redis");
    pdp.WithReference(auditDb).WaitFor(auditDb)
       .WithReference(redis).WaitFor(redis)
       .WithEnvironment("Gateway__Audit__Provider", "Postgres")
       .WithEnvironment("Gateway__KillSwitch__Provider", "Redis");
}

builder.Build().Run();
