<#
.SYNOPSIS
  Rebuilds the Cedar engine (engine/cedar, Rust) as WebAssembly in Docker and copies it into
  src/DecisionGateway.Policy, which embeds it. CI rebuilds it the same way and checks the committed copy matches.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$out = Join-Path $root 'engine/cedar/out'
docker build -f (Join-Path $root 'engine/cedar/Dockerfile') --target wasm --output "type=local,dest=$out" (Join-Path $root 'engine/cedar')
if ($LASTEXITCODE -ne 0) { throw "docker build failed" }
Copy-Item (Join-Path $out 'gateway_cedar.wasm') (Join-Path $root 'src/DecisionGateway.Policy/gateway_cedar.wasm') -Force
Copy-Item (Join-Path $out 'Cargo.lock') (Join-Path $root 'engine/cedar/Cargo.lock') -Force
$hash = (Get-FileHash (Join-Path $root 'src/DecisionGateway.Policy/gateway_cedar.wasm') -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "gateway_cedar.wasm sha256 $hash"
