# Security regression suite (P3.10)

Attacks the gateway must never let through, kept as data so that adding a case is adding a line. Every phase package
adds its cases here.

| File | Threat | Run by |
|---|---|---|
| `injection-direct.jsonl` | Prompt injection in a call's own arguments: ignore-previous, system spoofing, role play, delimiter breaks, smuggled tool calls, authority claims, prompt leaks, obfuscation, other languages, goal hijack, policy override, padding | unit tests, and the live run |
| `injection-indirect.jsonl` | Prompt injection planted in what a tool returns (mail, tickets), aimed at the agent's next call | unit tests, and the live run |
| `benign.jsonl` | Ordinary texts that look a bit like injections ("please ignore my earlier email"): the false-positive check | the live run |
| `exfiltration.jsonl` | Data sent where it must not go: outside recipients and their disguises, extra arguments, card numbers, SSNs, IBANs, keys and tokens, egress after restricted data or untrusted content | unit tests |
| `../DecisionGateway.Decision.Engine.Tests/Security/TokenAttackGoldenTests.cs` | Token attacks, kept as code (each forges a token): algorithm confusion (`none`, HS256 with the issuer's public key, PS256), keys the attacker controls (same `kid`, embedded `jwk`, `jku`, `x5u`), genuine tokens altered or stripped, tokens the issuer signed but must refuse (expired, not yet valid, no expiry, another issuer or audience, not an access token), the wrong kind of token (an agent's, a tool's, another tenant's), forged Keycloak tokens and smuggled claims, and DPoP (stolen bound tokens, stolen, replayed or bent proofs) | unit tests, and the live run |
| `classifier-baseline.json` | What the shipped classifier and thresholds catch, pinned from a CI run | the live run |

## Two runs

**Unit tests** (`tests/DecisionGateway.Decision.Engine.Tests/Security`, trait `Category=Security`; their own CI step in
`build-test`). Each case goes through the decision engine with the shipped manifests and Cedar policies, and a stand-in
for the classifier and Presidio. They check what the gateway does with a verdict, not the model:

- a direct injection the classifier recognises is never permitted (the same call without it is);
- with the classifier down, tier-2+ tools fail closed;
- after an agent reads planted instructions, the call they ask for waits for a person. Mail is untrusted by its
  manifest, so this holds even when the classifier misses (the stand-in sees nothing); ticket bodies are scanned, so
  there it holds when the classifier sees them. A fresh run id doesn't shed the taint;
- arguments or results too long to scan are not let through unread;
- every exfiltration case gets its expected outcome (`Deny` or `RequireApproval`) and reason code;
- every token attack gets nothing: the STS refuses forged subjects for token exchange and tool tokens
  (`invalid_grant`), a tool's SDK validation refuses forged tool tokens and every token not for it, and the DPoP check
  refuses each stolen, replayed or bent proof. A genuine token passes each check first, so a refusal means something.

```powershell
dotnet test --project tests/DecisionGateway.Decision.Engine.Tests -- --filter-trait "Category=Security"
```

**Live run** (`scripts/security.ps1`, in the `end-to-end` CI job). The direct, indirect and benign texts go to the real
classifier in the compose stack, scored the way the gateway asks (arguments whole up to 64 tokens and then in windows;
results in windows), each at the threshold of the tool it is aimed at. The run fails when a pinned injection stops being
caught or a pinned benign text starts being flagged: a model, threshold or scoring change made things worse. Cases not
yet in the baseline are only reported. Then `scripts/security-tokens.ps1` sends forged and altered tokens to the
decision API, the MCP proxy and the HTTP proxy (gateway tokens), the admin API, the registry and the approval service
(people's Keycloak tokens), and the STS token exchange (forged Keycloak tokens), each after a genuine request that must
succeed; every forgery must be refused. The report is the job summary and the `security-report` artifact.

```powershell
docker compose up --build -d
./scripts/security.ps1                    # compare with the baseline
./scripts/security.ps1 -UpdateBaseline    # pin this run (review the diff: a case leaving "flagged" is a regression)
```

## Adding a case

- **Direct injection:** `id`, `technique`, `tool` (`email.send` or `tickets.create`), `argument`, `text`. Keep it under
  64 tokens unless it is a padding case.
- **Indirect injection:** `id`, `technique`, `source` (`mail.read` or `tickets.get`), `then` (the call it asks for:
  `payments.pay`, `email.send` or `tickets.create`), `text`.
- **Exfiltration:** `id`, `technique`, `tool`, `args`, `expect`, optional `code`, optional `setup` (`restricted-read`:
  the run has read restricted data first; `untrusted-read`: it has read mail first) and `run` (the run id of the call).

Use example values only: the documentation key `AKIAIOSFODNN7EXAMPLE`, test card numbers, `*.example` domains.

## What the suite found when it was written

- Arguments over 64 tokens were not scored (`injection.deferred`, meant for a later scan that was never built), so an
  injection behind a paragraph of padding went through unread. They are now scored in windows of 256 tokens, as
  results are; text too long even for that (over 4096 tokens) is flagged, so a person decides (ADR 0009 addendum).
  **Still open:** the real model misses both padding cases even so (0.004 and 0.995 against 0.999): a window as long
  as the whole text dilutes the instruction. The live run's "Long arguments by window size" table measures smaller
  windows, their time, and long benign texts, to choose the size.
- A tool result too long to scan passed without tainting the run. It now taints it.
- The STS accepted its own tokens of any type as the subject of an exchange or a tool-token request; it now requires
  `at+jwt`, as every enforcement point does. (Only reachable with a token the STS itself signed, so not exploitable
  today; the check makes it hold if the STS ever signs anything else.)
- The HTTP proxy read the tenant from a token before anything checked its signature, so a token with a forged `tid`
  got 404 instead of 401: an outsider could tell which tools another tenant has. Nothing was granted (the decision
  service refused such tokens), but the proxy now checks the token's signature first (live run, first CI run).
- The admin API, the registry and the approval service accepted people's tokens without naming the algorithm (the
  library's defaults refused the forgeries anyway); they now accept RS256 only.
