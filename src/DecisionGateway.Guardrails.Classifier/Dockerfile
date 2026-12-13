# Build context: the SourceCode folder (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/DecisionGateway.ServiceDefaults/DecisionGateway.ServiceDefaults.csproj src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.Guardrails.Classifier/DecisionGateway.Guardrails.Classifier.csproj src/DecisionGateway.Guardrails.Classifier/
RUN dotnet restore src/DecisionGateway.Guardrails.Classifier/DecisionGateway.Guardrails.Classifier.csproj -r linux-x64

COPY src/DecisionGateway.ServiceDefaults/ src/DecisionGateway.ServiceDefaults/
COPY src/DecisionGateway.Guardrails.Classifier/ src/DecisionGateway.Guardrails.Classifier/
RUN dotnet publish src/DecisionGateway.Guardrails.Classifier/DecisionGateway.Guardrails.Classifier.csproj -c Release -r linux-x64 --self-contained false -o /app --no-restore /p:UseAppHost=false

# The model (ADR 0009) is not in git: it is downloaded here from the pinned Hugging Face commit and checked against
# its SHA-256, so the image can't silently pick up a different model.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS model
ARG MODEL_REPO=protectai/deberta-v3-base-prompt-injection-v2
ARG MODEL_REVISION=90c9989b1a342275dd0d1a95aad283c04e075671
WORKDIR /models/injection
RUN curl -fsSL -o model.onnx "https://huggingface.co/${MODEL_REPO}/resolve/${MODEL_REVISION}/onnx/model.onnx" \
 && curl -fsSL -o spm.model "https://huggingface.co/${MODEL_REPO}/resolve/${MODEL_REVISION}/onnx/spm.model" \
 && printf '%s  %s\n' \
      f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c model.onnx \
      c679fbf93643d19aab7ee10c0b99e460bdbc02fedf34b92b05af343b4af586fd spm.model \
    | sha256sum -c -

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled AS final
WORKDIR /app
COPY --from=build /app .
COPY --from=model /models /models
ENV ASPNETCORE_HTTP_PORTS=8080 \
    Classifier__ModelDir=/models/injection \
    Classifier__ModelName=deberta-v3-base-prompt-injection-v2@90c9989
EXPOSE 8080
ENTRYPOINT ["dotnet", "DecisionGateway.Guardrails.Classifier.dll"]
