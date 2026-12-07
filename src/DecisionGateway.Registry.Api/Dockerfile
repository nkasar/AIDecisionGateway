# Build context: the SourceCode folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/DecisionGateway.Abstractions/DecisionGateway.Abstractions.csproj src/DecisionGateway.Abstractions/
COPY src/DecisionGateway.Registry.Client/DecisionGateway.Registry.Client.csproj src/DecisionGateway.Registry.Client/
COPY src/DecisionGateway.Infrastructure/DecisionGateway.Infrastructure.csproj src/DecisionGateway.Infrastructure/
COPY src/DecisionGateway.ServiceDefaults/DecisionGateway.ServiceDefaults.csproj src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.Registry.Api/DecisionGateway.Registry.Api.csproj src/DecisionGateway.Registry.Api/
RUN dotnet restore src/DecisionGateway.Registry.Api/DecisionGateway.Registry.Api.csproj

COPY src/ src/
COPY policies/ policies/
RUN dotnet publish src/DecisionGateway.Registry.Api/DecisionGateway.Registry.Api.csproj -c Release -o /app --no-restore /p:UseAppHost=false

# Chiseled runtime: no shell or package manager, runs as non-root user "app".
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "DecisionGateway.Registry.Api.dll"]
