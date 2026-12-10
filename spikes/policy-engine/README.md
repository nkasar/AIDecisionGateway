# Policy engine spike (P2.0, run in P2.7)

The same three starter policies (`policies/starter.cedar`, and `starter.rego` here for OPA) evaluated three ways, for
the same 12 requests: 20,000 timed decisions each after 2,000 warm-up, one at a time for latency, then 8 threads for
throughput. Run on a 14-core Windows laptop, December 2026. The sidecars ran in Docker Desktop, whose port forwarding
adds some of their latency; on Linux next to the PDP they would be a little faster, but still a network hop.

| Engine | p50 | p99 | Decisions/s (8 threads) | Runs as |
|---|---|---|---|---|
| **Cedar in-process (WASM, Wasmtime)** | **0.15 ms** | **0.41 ms** | **~55,000** | part of the decision service |
| Cedar sidecar (Rust, HTTP) | 0.42 ms | 1.09 ms | ~6,600 | an extra container |
| OPA 1.23 sidecar (HTTP) | 0.63 ms | 1.71 ms | ~4,800 | an extra container |

In-process costs: a 4.5 MB module, compiled in about 1.3 s at start-up; loading and validating a bundle takes about
0.1 s. Each concurrent call uses its own module instance (a pool that grows to the peak concurrency).

**Result:** Cedar in-process through WASM. See the amendment in `docs/adr/0002-policy-engine-cedar.md`.

## Run it

```powershell
# Cedar engine as WASM (also what the decision service embeds) and as an HTTP sidecar
docker build -f engine/cedar/Dockerfile --target sidecar -t dg-cedar-sidecar:spike engine/cedar
docker run -d --name dg-spike-cedar -p 18180:8180 -v ${PWD}/policies:/policies:ro dg-cedar-sidecar:spike /policies
docker run -d --name dg-spike-opa -p 18181:8181 -v ${PWD}/spikes/policy-engine:/p:ro openpolicyagent/opa:latest run --server --addr :8181 /p/starter.rego
dotnet run -c Release --project spikes/policy-engine/Bench -- policies http://localhost:18180 http://localhost:18181
docker rm -f dg-spike-cedar dg-spike-opa
```
