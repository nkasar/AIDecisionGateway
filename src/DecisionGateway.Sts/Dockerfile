# Build context: the SourceCode folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/DecisionGateway.ServiceDefaults/DecisionGateway.ServiceDefaults.csproj src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.Sts/DecisionGateway.Sts.csproj src/DecisionGateway.Sts/
RUN dotnet restore src/DecisionGateway.Sts/DecisionGateway.Sts.csproj

COPY src/DecisionGateway.ServiceDefaults/ src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.Sts/ src/DecisionGateway.Sts/
RUN dotnet publish src/DecisionGateway.Sts/DecisionGateway.Sts.csproj -c Release -o /app --no-restore /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "DecisionGateway.Sts.dll"]
