# Build context: the SourceCode folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/DecisionGateway.ServiceDefaults/DecisionGateway.ServiceDefaults.csproj src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.SiemExport/DecisionGateway.SiemExport.csproj src/DecisionGateway.SiemExport/
RUN dotnet restore src/DecisionGateway.SiemExport/DecisionGateway.SiemExport.csproj

COPY src/DecisionGateway.ServiceDefaults/ src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.SiemExport/ src/DecisionGateway.SiemExport/
RUN dotnet publish src/DecisionGateway.SiemExport/DecisionGateway.SiemExport.csproj -c Release -o /app --no-restore /p:UseAppHost=false \
 && mkdir -p /keys /state

# Chiseled runtime: no shell or package manager, runs as non-root user "app".
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
# Signing key and positions, owned by the non-root 'app' user (uid 1654) so named volumes mounted here are writable.
COPY --from=build --chown=1654:1654 /keys /keys
COPY --from=build --chown=1654:1654 /state /state
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "DecisionGateway.SiemExport.dll"]
