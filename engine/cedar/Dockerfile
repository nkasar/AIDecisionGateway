# Builds the Cedar engine as a WASM module (and, with --target sidecar, the spike's HTTP sidecar).
#   docker build -f engine/cedar/Dockerfile --target wasm --output type=local,dest=engine/cedar/out engine/cedar
#   (scripts/build-cedar.ps1 does this and copies the module into src/DecisionGateway.Policy)
# Pinned so the module is reproducible: CI rebuilds it and compares it with the committed copy.
FROM rust:1.100.1-slim AS build
RUN rustup target add wasm32-unknown-unknown
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    if [ -f Cargo.lock ]; then cargo build --release --locked --lib --target wasm32-unknown-unknown; \
    else cargo build --release --lib --target wasm32-unknown-unknown; fi

FROM scratch AS wasm
COPY --from=build /src/target/wasm32-unknown-unknown/release/gateway_cedar.wasm /gateway_cedar.wasm
COPY --from=build /src/Cargo.lock /Cargo.lock

FROM build AS sidecar-build
RUN --mount=type=cache,target=/usr/local/cargo/registry cargo build --release --features sidecar --bin cedar-sidecar

FROM debian:bookworm-slim AS sidecar
COPY --from=sidecar-build /src/target/release/cedar-sidecar /usr/local/bin/cedar-sidecar
ENTRYPOINT ["cedar-sidecar"]
