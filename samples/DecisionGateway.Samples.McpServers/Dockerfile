# Build context: the SourceCode folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/DecisionGateway.ServiceDefaults/DecisionGateway.ServiceDefaults.csproj src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.Sdk.AspNetCore/DecisionGateway.Sdk.AspNetCore.csproj src/DecisionGateway.Sdk.AspNetCore/
COPY samples/DecisionGateway.Samples.McpServers/DecisionGateway.Samples.McpServers.csproj samples/DecisionGateway.Samples.McpServers/
RUN dotnet restore samples/DecisionGateway.Samples.McpServers/DecisionGateway.Samples.McpServers.csproj

COPY src/DecisionGateway.ServiceDefaults/ src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.Sdk.AspNetCore/ src/DecisionGateway.Sdk.AspNetCore/
COPY samples/DecisionGateway.Samples.McpServers/ samples/DecisionGateway.Samples.McpServers/
COPY samples/Shared/ samples/Shared/
RUN dotnet publish samples/DecisionGateway.Samples.McpServers/DecisionGateway.Samples.McpServers.csproj -c Release -o /app --no-restore /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "DecisionGateway.Samples.McpServers.dll"]
