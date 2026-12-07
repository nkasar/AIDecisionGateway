# Build context: the SourceCode folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/DecisionGateway.Abstractions/DecisionGateway.Abstractions.csproj src/DecisionGateway.Abstractions/
COPY src/DecisionGateway.Sdk/DecisionGateway.Sdk.csproj src/DecisionGateway.Sdk/
COPY src/DecisionGateway.Sdk.ExtensionsAI/DecisionGateway.Sdk.ExtensionsAI.csproj src/DecisionGateway.Sdk.ExtensionsAI/
COPY samples/DecisionGateway.Samples.Agent/DecisionGateway.Samples.Agent.csproj samples/DecisionGateway.Samples.Agent/
RUN dotnet restore samples/DecisionGateway.Samples.Agent/DecisionGateway.Samples.Agent.csproj

COPY src/DecisionGateway.Abstractions/ src/DecisionGateway.Abstractions/
COPY src/DecisionGateway.Sdk/ src/DecisionGateway.Sdk/
COPY src/DecisionGateway.Sdk.ExtensionsAI/ src/DecisionGateway.Sdk.ExtensionsAI/
COPY samples/DecisionGateway.Samples.Agent/ samples/DecisionGateway.Samples.Agent/
RUN dotnet publish samples/DecisionGateway.Samples.Agent/DecisionGateway.Samples.Agent.csproj -c Release -o /app --no-restore /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/runtime:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
ENTRYPOINT ["dotnet", "DecisionGateway.Samples.Agent.dll"]
