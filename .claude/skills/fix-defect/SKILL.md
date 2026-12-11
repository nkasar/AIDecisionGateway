---
name: fix-defect
description: Troubleshoot a defect in the Decision Gateway, find the root cause, fix it with a regression test, verify it against the real stack, and open a pull request. Use when asked to investigate or fix a bug, a failing test, a failing CI job, an issue number, or behaviour that doesn't match the README.
---

# Fix a defect and open a PR

Work from evidence: reproduce first, then fix the cause (not the symptom), prove it with a test that failed before the fix, and open a PR that explains all three. Never weaken a security check (fail closed, DPoP, step-up, consent, limits, audit) to make a symptom go away: if the check is right and the caller is wrong, fix the caller.

## Inputs

- A GitHub issue (`#123` or a URL), a failing CI run, a failing test, or a description of what went wrong.
- If none of these says what "correct" looks like, ask before changing behaviour.

## 1. Understand the report

- Issue: `gh issue view <n> --comments`.
- CI run: `gh run list --limit 5`, then `gh run view <id> --log-failed`. CI is `.github/workflows/ci.yml`: jobs `build-test`, `policy`, `cedar-wasm`, `registry-ui`, `integration`, `end-to-end`.
- Find the code involved with Grep/Glob; read the README section for the feature. It describes the intended behaviour, and the plan docs explain why.

## 2. Reproduce

Pick the cheapest level that shows the defect, and keep the reproduction as the regression test:

| Area | Test project | Needs |
|---|---|---|
| Decision stages, STS, proxies, SDK, DPoP, limits, policy | `tests/DecisionGateway.Decision.Engine.Tests` | nothing |
| STS + decision service with real Keycloak and OpenFGA, admin and consent APIs | `tests/DecisionGateway.IntegrationTests` | Docker |
| Registry API, rules, migrations | `tests/DecisionGateway.Registry.Tests` | Docker |
| Approval service | `tests/DecisionGateway.Approvals.Tests` | Docker |
| Admin portal (React) | `ui/registry-admin` (vitest) | Docker (no Node on this machine) |
| End to end | `scripts/demo.ps1` and the sample agent against compose | Docker |

Run one project: `dotnet test --project tests/<Project>`. Filter with `-- --filter-method "*Name*"`.

The portal, without Node installed (Git Bash):
`MSYS_NO_PATHCONV=1 docker run --rm -v "$PWD/ui/registry-admin:/app" -w /app node:22-alpine sh -c "npm ci && npx tsc --noEmit -p . && npx vitest run"`

If Docker isn't running (`docker info` fails), start Docker Desktop and wait for `docker info` to succeed.

## 3. Find the root cause

- Say in one or two sentences why it happens before writing the fix. If you can't, keep investigating: logs (`docker compose logs <service>`), traces in the Aspire dashboard (http://localhost:18888), the audit record of a decision (`/v1/audit/decisions/{id}`).
- Check whether the same mistake exists elsewhere (Grep for the pattern) and fix every copy.
- Defects this repo has had before:
  - **Windows vs Linux:** CI runs `demo.ps1` with PowerShell 7 on Linux, and developers run it with Windows PowerShell 5.1. Avoid Windows-only .NET types such as `ECDsaCng`, and read response headers in a way that works in both.
  - **`.gitignore`:** it ignores every `bin/` folder, so a source file under a `bin` folder can be missing from git.
  - **Line endings:** files are CRLF on Windows checkouts and LF in CI.
  - **Registry fields:** a manifest field that isn't stored in the registry's database is lost.
  - **Exact limit windows:** limits must count exact sliding windows.

## 4. Fix

- Keep the change as small as the cause allows, in the code's existing style. Comments say why, not what.
- Add or change a test that fails without the fix. Run it before and after.
- A database change in `src/DecisionGateway.Registry.Api` needs an EF migration (`Data/Migrations`, plus its `.Designer.cs` and the model snapshot). The registry tests migrate a real PostgreSQL database, so they check it.
- Changed behaviour that the README describes: update the README in the same change.

## 5. Verify

1. `dotnet build DecisionGateway.sln` with no new warnings.
2. The test projects for the areas you touched, then all four if the change is in shared code (`Abstractions`, `Enforcement.Core`, `Sdk`).
3. If services changed, run the stack end to end:
   `docker compose build`, then `docker compose up -d --wait`, then `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/demo.ps1`. The last line should say every scenario matched.
   Then run `docker compose --profile agent run --rm --build sample-agent`.
4. If `scripts/*.ps1` changed, also run it under PowerShell 7 on Linux, as CI does:
   `MSYS_NO_PATHCONV=1 docker run --rm --network host -v "$PWD:/repo" -w /repo mcr.microsoft.com/powershell:latest pwsh -NoProfile -File ./scripts/demo.ps1`
   The policy part of the demo calls `docker`, so mount the Docker socket and the CLI (see the end-to-end job).

Report the actual results (counts, failures). Never claim a run you didn't do.

## 6. Branch, commit, PR

- Branch from an up-to-date `main`: `git switch -c fix/<issue-or-topic>`.
- Stage only your files: `git add <paths>`. Never stage the untracked Visual Studio `Properties/launchSettings.json` files.
- Commit with the repo's configured identity. The message says what was wrong, the cause and the fix; end it with the attribution line from the session.
- **Ask the user before pushing or opening the PR**, unless they already asked for a PR in this request. This is a public repo: check the diff for secrets first. Only the throwaway `dev-only-*` values may appear.
- Push with `git push -u origin <branch>`, then open the PR:
  ```
  gh pr create --base main --title "<what was fixed>" --body-file <file>
  ```
  Body sections:
  - **Problem:** what the user or CI saw.
  - **Root cause.**
  - **Fix.**
  - **Tests:** the new test and the suites you ran, with their counts.
  - `Fixes #<n>` when there is an issue.

  End the body with the attribution line from the session.
- Give the user the PR URL. Don't merge it, and don't enable auto-merge.

If `gh` says you're not logged in, ask the user to run `gh auth login`; it signs in through the browser.
