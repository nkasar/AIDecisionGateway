# Build context: the SourceCode folder (see docker-compose.auditbot.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json Directory.Build.props Directory.Packages.props ./
COPY tools/DecisionGateway.AuditBot/ tools/DecisionGateway.AuditBot/
RUN dotnet publish tools/DecisionGateway.AuditBot/DecisionGateway.AuditBot.csproj -c Release -o /app /p:UseAppHost=false

# Chiseled runtime: no shell or package manager, runs as non-root user "app". Nothing listens, so no port.
FROM mcr.microsoft.com/dotnet/runtime:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
ENTRYPOINT ["dotnet", "DecisionGateway.AuditBot.dll"]
