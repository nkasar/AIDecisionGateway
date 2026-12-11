---
name: review-pr
description: Review a Decision Gateway pull request for correctness and security defects against this project's rules, then post the findings as inline comments on the PR after the user approves. Use when asked to review a PR, a branch or a diff, or to comment on a pull request.
---

# Review a pull request and post comments

The gateway decides whether AI agents may call tools, so a defect is often a security hole: a check that fails open, a token or proof that is accepted when it shouldn't be, an audit record that is skipped. Review for those first, then for correctness, then tests and docs. Report only what you can back with a line of the diff and a concrete failure. Style preferences are not findings.

## 1. Get the change

```
gh pr view <n> --json number,title,body,author,baseRefName,headRefName,headRefOid,files,url
gh pr diff <n>
gh pr checks <n>
```

Read every changed file in full where the diff alone isn't enough (Read the file at the PR's head: `gh pr checkout <n>` in a clean tree, or `git fetch origin pull/<n>/head:pr-<n>`). Don't run code from a PR by someone outside the project before the user agrees.

## 2. What to check

**Security (highest severity)**
- **Fail closed:** an exception, a timeout or an unreachable dependency (OpenFGA, Redis, the registry, approvals) must deny, except where the README documents fail-open (limits for tier 0–1).
- **The decision pipeline:**
  - stage order and how outcomes combine: deny wins, then approval, then step-up;
  - shadow mode never overrides the kill switch, consent or an unknown agent.
- **Tokens:**
  - JwtBearer validation covers issuer, audience and lifetime;
  - DPoP: a bound token needs the `DPoP` scheme and one unused proof (`htm`, `htu`, `iat`, `ath`, `jti`) from the bound key;
  - an `X-Pep-Authorization` header is trusted only after `PepAuth` verifies it;
  - tool tokens are bound to one tool and one decision.
- **Approval grants** are bound to the exact call, used once, and never override a deny.
- **Step-up and consent:**
  - tier-3 calls and approvals need MFA from the last 10 minutes;
  - consent is checked from OpenFGA, never from cache;
  - revoking an agent's consent refuses its older tokens.
- **Registry:** loosening an agent or tool sends it back for review (`Rules.cs`), and every manifest field is stored in the database.
- **Audit:** every decision, grant, revoke and operator action is in the hash chain.
- **Secrets:** this is a public repo. Only the throwaway `dev-only-*` values may appear; no real keys, tokens or personal data.

**Correctness**
- Concurrency in counters and caches; the time windows (sliding windows must be exact); time zones and the clock (`TimeProvider`).
- EF migrations come with their `.Designer.cs` and an updated model snapshot.
- Scripts must run under both Windows PowerShell 5.1 and PowerShell 7 on Linux (CI): no Windows-only .NET types.
- Files under a `bin/` folder are git-ignored by `.gitignore`.

**Tests and docs**
- A behaviour change comes with a test that would fail without it, at the right level (unit, integration, demo scenario).
- The README describes behaviour, endpoints, counts and shortcuts; the PR updates it when those change.

## 3. Report to the user first

List the findings, most severe first. For each give:
- `file:line`;
- what is wrong;
- the concrete scenario that breaks (inputs → wrong result);
- a suggested fix.

Also say what you checked and found fine, and the PR's CI state. If nothing survived verification, say so; don't invent findings.

Then ask: "Post these N comments on PR #<n>?" Posting is public and notifies the author, so **wait for a yes**. The user may drop or edit findings first.

## 4. Post the review

Post one review with inline comments, as `COMMENT`. Never `APPROVE` or `REQUEST_CHANGES` unless the user asks for that. Write the payload to a scratch file, then send it:

```json
{
  "commit_id": "<headRefOid>",
  "event": "COMMENT",
  "body": "Review summary: <one line per finding>",
  "comments": [
    { "path": "src/…/File.cs", "line": 42, "side": "RIGHT", "body": "**Fails open:** … Scenario: … Suggested fix: …" }
  ]
}
```

```
gh api repos/{owner}/{repo}/pulls/<n>/reviews --method POST --input review.json
```

- `line` must be a line in the diff on the new side. For a line outside the diff, put the finding in `body` instead.
- `{owner}/{repo}` is filled from the checkout's remote (nkasar/AIDecisionGateway).
- Write `@name` only for a real GitHub login you mean to notify.
- Report the review's URL (`html_url` in the response).

If `gh` says you're not logged in, ask the user to run `gh auth login`.

The built-in `/code-review <PR> --comment` is an alternative engine. This skill adds the project's checklist and a confirmation before posting.
