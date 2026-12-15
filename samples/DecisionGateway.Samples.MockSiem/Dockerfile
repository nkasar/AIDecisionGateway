# Build context: the SourceCode folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props ./
COPY samples/DecisionGateway.Samples.MockSiem/DecisionGateway.Samples.MockSiem.csproj samples/DecisionGateway.Samples.MockSiem/
RUN dotnet restore samples/DecisionGateway.Samples.MockSiem/DecisionGateway.Samples.MockSiem.csproj

COPY samples/DecisionGateway.Samples.MockSiem/ samples/DecisionGateway.Samples.MockSiem/
RUN dotnet publish samples/DecisionGateway.Samples.MockSiem/DecisionGateway.Samples.MockSiem.csproj -c Release -o /app --no-restore /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "DecisionGateway.Samples.MockSiem.dll"]
