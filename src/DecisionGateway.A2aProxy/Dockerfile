# Build context: the SourceCode folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/DecisionGateway.Abstractions/DecisionGateway.Abstractions.csproj src/DecisionGateway.Abstractions/
COPY src/DecisionGateway.Enforcement.Core/DecisionGateway.Enforcement.Core.csproj src/DecisionGateway.Enforcement.Core/
COPY src/DecisionGateway.Registry.Client/DecisionGateway.Registry.Client.csproj src/DecisionGateway.Registry.Client/
COPY src/DecisionGateway.ServiceDefaults/DecisionGateway.ServiceDefaults.csproj src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.A2aProxy/DecisionGateway.A2aProxy.csproj src/DecisionGateway.A2aProxy/
RUN dotnet restore src/DecisionGateway.A2aProxy/DecisionGateway.A2aProxy.csproj

COPY src/ src/
COPY policies/ policies/
RUN dotnet publish src/DecisionGateway.A2aProxy/DecisionGateway.A2aProxy.csproj -c Release -o /app --no-restore /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "DecisionGateway.A2aProxy.dll"]
