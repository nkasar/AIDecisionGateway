# Build context: the SourceCode folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/DecisionGateway.Abstractions/DecisionGateway.Abstractions.csproj src/DecisionGateway.Abstractions/
COPY src/DecisionGateway.ServiceDefaults/DecisionGateway.ServiceDefaults.csproj src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.Approvals.Api/DecisionGateway.Approvals.Api.csproj src/DecisionGateway.Approvals.Api/
RUN dotnet restore src/DecisionGateway.Approvals.Api/DecisionGateway.Approvals.Api.csproj

COPY src/ src/
RUN dotnet publish src/DecisionGateway.Approvals.Api/DecisionGateway.Approvals.Api.csproj -c Release -o /app --no-restore /p:UseAppHost=false \
 && mkdir -p /keys

# Chiseled runtime: no shell or package manager, runs as non-root user "app".
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
# Grant signing key folder, owned by the non-root 'app' user (uid 1654) so a named volume mounted here is writable.
COPY --from=build --chown=1654:1654 /keys /keys
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "DecisionGateway.Approvals.Api.dll"]
