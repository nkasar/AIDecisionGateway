# Build context: the SourceCode folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/DecisionGateway.ServiceDefaults/DecisionGateway.ServiceDefaults.csproj src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.Abstractions/DecisionGateway.Abstractions.csproj src/DecisionGateway.Abstractions/
COPY src/DecisionGateway.Registry.Client/DecisionGateway.Registry.Client.csproj src/DecisionGateway.Registry.Client/
COPY src/DecisionGateway.Enforcement.Core/DecisionGateway.Enforcement.Core.csproj src/DecisionGateway.Enforcement.Core/
COPY src/DecisionGateway.Sts/DecisionGateway.Sts.csproj src/DecisionGateway.Sts/
RUN dotnet restore src/DecisionGateway.Sts/DecisionGateway.Sts.csproj

COPY src/DecisionGateway.ServiceDefaults/ src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.Abstractions/ src/DecisionGateway.Abstractions/
COPY src/DecisionGateway.Registry.Client/ src/DecisionGateway.Registry.Client/
COPY src/DecisionGateway.Enforcement.Core/ src/DecisionGateway.Enforcement.Core/
COPY src/DecisionGateway.Sts/ src/DecisionGateway.Sts/
RUN dotnet publish src/DecisionGateway.Sts/DecisionGateway.Sts.csproj -c Release -o /app --no-restore /p:UseAppHost=false \
 && mkdir -p /keys

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
# Signing keys folder, owned by the non-root 'app' user (uid 1654) so a named volume mounted here is writable.
COPY --from=build --chown=1654:1654 /keys /keys
ENV ASPNETCORE_HTTP_PORTS=8080 \
    Sts__KeysPath=/keys
EXPOSE 8080
ENTRYPOINT ["dotnet", "DecisionGateway.Sts.dll"]
