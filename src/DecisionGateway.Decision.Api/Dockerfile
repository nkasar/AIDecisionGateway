# Build context: the SourceCode folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Restore first, so package downloads are cached until a project file changes.
COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/DecisionGateway.Abstractions/DecisionGateway.Abstractions.csproj src/DecisionGateway.Abstractions/
COPY src/DecisionGateway.Approvals.Client/DecisionGateway.Approvals.Client.csproj src/DecisionGateway.Approvals.Client/
COPY src/DecisionGateway.Decision.Engine/DecisionGateway.Decision.Engine.csproj src/DecisionGateway.Decision.Engine/
COPY src/DecisionGateway.Decision.Fga/DecisionGateway.Decision.Fga.csproj src/DecisionGateway.Decision.Fga/
COPY src/DecisionGateway.Enforcement.Core/DecisionGateway.Enforcement.Core.csproj src/DecisionGateway.Enforcement.Core/
COPY src/DecisionGateway.Registry.Client/DecisionGateway.Registry.Client.csproj src/DecisionGateway.Registry.Client/
COPY src/DecisionGateway.Infrastructure/DecisionGateway.Infrastructure.csproj src/DecisionGateway.Infrastructure/
COPY src/DecisionGateway.ServiceDefaults/DecisionGateway.ServiceDefaults.csproj src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.Policy/DecisionGateway.Policy.csproj src/DecisionGateway.Policy/
COPY src/DecisionGateway.Decision.Api/DecisionGateway.Decision.Api.csproj src/DecisionGateway.Decision.Api/
COPY tools/DecisionGateway.PolicyTool/DecisionGateway.PolicyTool.csproj tools/DecisionGateway.PolicyTool/
RUN dotnet restore src/DecisionGateway.Decision.Api/DecisionGateway.Decision.Api.csproj \
 && dotnet restore tools/DecisionGateway.PolicyTool/DecisionGateway.PolicyTool.csproj

COPY src/ src/
COPY tools/ tools/
COPY policies/ policies/
COPY deploy/policy/ deploy/policy/
RUN dotnet publish src/DecisionGateway.Decision.Api/DecisionGateway.Decision.Api.csproj -c Release -o /app --no-restore /p:UseAppHost=false \
 # Wasmtime ships native libraries for every OS; this image only needs Linux.
 && rm -rf /app/runtimes/win-* /app/runtimes/osx-*

# The starter policy bundle, signed with the throwaway dev key (deploy/policy). Replace /app/policy/bundle.json and
# its .sig in a running container (docker compose cp) and the service hot-reloads it.
ARG POLICY_VERSION=compose
RUN dotnet run --project tools/DecisionGateway.PolicyTool -c Release --no-restore -- \
      pack policies/cedar --out /app/policy/bundle.json --version "$POLICY_VERSION" --key deploy/policy/dev-only-signing.key.pem \
 && cp deploy/policy/dev-only-signing.pub.pem /app/policy/signing.pub.pem \
 # For the demo (scripts/demo.ps1): the same policies with the shadow policy switched on, to hot-load and roll back.
 && mkdir -p /tmp/enforce && cp policies/cedar/*.cedar policies/cedar/schema.cedarschema /tmp/enforce/ \
 && sed -i '/@mode("shadow")/d' /tmp/enforce/starter.cedar \
 && dotnet run --project tools/DecisionGateway.PolicyTool -c Release --no-build -- \
      pack /tmp/enforce --out /app/policy/demo/enforce-autonomous-confidential.json --version "$POLICY_VERSION-enforce" --key deploy/policy/dev-only-signing.key.pem

# Chiseled runtime: no shell or package manager, runs as non-root user "app".
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "DecisionGateway.Decision.Api.dll"]
