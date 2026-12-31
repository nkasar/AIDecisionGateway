"""Moves code up the environment branches (promote.yml) and audits each move (promotion-audit.yml).

  promotion.py open    opens the pull request; never approves or merges it
  promotion.py find    lists the pull requests an event is about
  promotion.py audit   checks one pull request against fixed rules (no AI), writes the record, posts the result

The audit runs from the default branch and only reads the change as data, so a change can't alter its own audit.
"""
import datetime
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse

from bots import clean, for_github, for_slack, post_github, post_slack, send

SOURCE = {"QA": "Dev", "Release": "QA", "Preprod": "Release", "Prod": "Preprod", "main": "Prod"}   # target: from
CHECKS = ["build-test", "policy", "cedar-wasm", "registry-ui", "integration", "end-to-end", "high-availability"]
MARKER = "<!-- promotion-audit -->"
MERGED = "<!-- promotion-record -->"
REQUESTER = re.compile(r"^<!-- promotion requested-by=([A-Za-z0-9-]{1,39}) -->")
LATE = 15   # seconds
ICONS = {"pass": "\u2705", "fail": "\u274c", "wait": "\u23f3"}
WORDS = {"pass": "passed", "fail": "failed", "wait": "waiting for the checks"}

# Real-looking secrets only; the documentation's example key is allowed.
SECRET = re.compile(r"sk-ant-[\w-]{40,}|gh[a-z]_[A-Za-z0-9]{36}|github_pat_\w{60,}|xox[a-z]-[A-Za-z0-9-]{20,}"
                    r"|AKIA(?!IOSFODNN7EXAMPLE)[A-Z0-9]{16}|hooks\.slack\.com/services/T\w+/B\w+/\w+"
                    r"|^-----BEGIN[A-Z ]*PRIVATE KEY-----")
LOOK = {"database": r"/Migrations/|\.sql$",
        "security policies": r"^policies/|^deploy/policy/|^deploy/keycloak/|openfga|\.fga$",
        "settings": r"^docker-compose|^deploy/|appsettings[^/]*\.json$",
        "packages": r"Directory\.Packages\.props$|package(-lock)?\.json$|(^|/)Dockerfile",
        "checks and bots": r"^\.github/|^scripts/(bots|promotion|review-post)|AuditBot/|auditbot"}


def api(env, path, body=None, method=None):
    url = path if path.startswith("http") else f"{env['GITHUB_API_URL']}/repos/{env['GITHUB_REPOSITORY']}{path}"
    raw = send(url, body, method or ("GET" if body is None else "POST"), env["GITHUB_TOKEN"])
    return json.loads(raw or b"null")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, encoding="utf-8", errors="replace").stdout


def output(env, name, value):
    with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as file:
        file.write(f"{name}={value}\n")


# ---- open

def who_asked(env):
    """Whoever pressed the button. Only the bot may name someone else: it checked that person in Slack."""
    actor, bot = env["GITHUB_ACTOR"], env.get("PROMOTION_BOT", "")
    if not bot or actor != f"{bot}[bot]":
        return actor
    person = env.get("REQUESTED_BY", "")
    return person if re.fullmatch(r"[A-Za-z0-9-]{1,39}", person) else None


def open_promotion(env):
    target, owner = env["TARGET"], env["GITHUB_REPOSITORY"].split("/")[0]
    source = SOURCE[target]
    actor = who_asked(env)
    if not actor:
        print("::error::The bot didn't say who asked.")
        return 1
    change = api(env, f"/compare/{target}...{source}?per_page=1")
    if change["ahead_by"] == 0:
        print(f"::error::Nothing to promote: {target} already has everything in {source}.")
        return 1
    query = urllib.parse.urlencode({"state": "open", "base": target, "head": f"{owner}:{source}"})
    existing = api(env, f"/pulls?{query}")
    if existing:
        print(f"::notice::Already open: {existing[0]['html_url']}")
        return 0
    reason = for_github(env.get("REASON", ""), 1000) or "none given"
    body = (f"<!-- promotion requested-by={actor} -->\n**{source} \u2192 {target}**, {change['ahead_by']} commits.\n\n"
            f"Requested by: @{actor}\nReason: {reason}\n\n"
            "The audit posts its result below. A person approves and merges, with a merge commit (not squash).")
    pull = api(env, "/pulls", {"title": f"Promote {source} to {target}", "head": source, "base": target, "body": body})
    print(f"::notice::Opened {pull['html_url']}")
    return 0


# ---- find

def merged(env, run):
    query = urllib.parse.urlencode({"state": "closed", "base": run["head_branch"], "sort": "updated", "direction": "desc", "per_page": 50})
    return [p for p in api(env, f"/pulls?{query}")
            if p["merged_at"] and p["merge_commit_sha"] == run["head_sha"] and p["base"]["ref"] in SOURCE]


def find(env):
    """The promotions a ci run belongs to: the open ones of its commit, or the one whose merge pushed it."""
    run = api(env, f"/actions/runs/{int(env['RUN_ID'])}")
    if run["event"] == "push":
        pulls = merged(env, run)
        if not pulls and run["head_branch"] in SOURCE:
            time.sleep(LATE)   # GitHub may show the merge a moment after the push; a direct push has none
            pulls = merged(env, run)
    else:
        owner = ((run["head_repository"] or {}).get("owner") or {}).get("login", "")
        query = urllib.parse.urlencode({"state": "open", "head": f"{owner}:{run['head_branch']}"})
        pulls = [p for p in api(env, f"/pulls?{query}") if p["base"]["ref"] in SOURCE and p["head"]["sha"] == run["head_sha"]]
    output(env, "numbers", json.dumps([p["number"] for p in pulls]))
    output(env, "sha", run["head_sha"])
    return 0


# ---- audit

def check_order(pull, repository):
    source, target = pull["head"]["ref"], pull["base"]["ref"]
    if ((pull["head"]["repo"] or {}).get("full_name") or "").lower() != repository.lower():
        return "fail", "the change comes from another repository"
    if source != SOURCE[target]:
        return "fail", f"{target} takes changes from {SOURCE[target]}, not from {clean(source, 100)}"
    return "pass", f"{source} \u2192 {target}"


def check_history(env, pull):
    """Everything on the source branch came in through a promotion of its own, not by a direct push."""
    source = pull["head"]["ref"]
    if source not in SOURCE:
        return "pass", f"{clean(source, 100)} is where work starts"
    commits = git("rev-list", "--first-parent", f"{pull['base']['sha']}..{pull['head']['sha']}").split()
    stray = []
    for sha in commits:
        pulls = api(env, f"/commits/{sha}/pulls")
        if not any(p["merged_at"] and p["merge_commit_sha"] == sha and p["base"]["ref"] == source
                   and p["head"]["ref"] == SOURCE[source] for p in pulls):
            stray.append(sha[:7])
    if stray:
        return "fail", f"reached {source} without a promotion from {SOURCE[source]}: {', '.join(stray[:10])}"
    return "pass", f"all of it came to {source} from {SOURCE[source]}"


def check_tests(env, pull):
    """The ci run of this pull request, on exactly this commit. A push run doesn't count: it didn't test the merge."""
    sha = pull["head"]["sha"]
    runs = api(env, f"/actions/workflows/ci.yml/runs?event=pull_request&head_sha={sha}&per_page=50")["workflow_runs"]
    named = [r for r in runs if any(p["number"] == pull["number"] for p in r["pull_requests"])]
    runs = named or [r for r in runs if not r["pull_requests"]]   # GitHub drops the link once a pull request closes
    if not runs:
        return "wait", "the checks haven't started"
    run = max(runs, key=lambda r: r["id"])
    jobs = {j["name"]: j for j in api(env, f"/actions/runs/{run['id']}/jobs?per_page=100")["jobs"]}
    bad = [name for name in CHECKS if name in jobs and jobs[name]["status"] == "completed" and jobs[name]["conclusion"] != "success"]
    missing = [name for name in CHECKS if name not in jobs]
    if bad:
        return "fail", "did not pass: " + ", ".join(bad)
    if run["status"] != "completed":
        return "wait", f"{sum(jobs[n]['status'] == 'completed' for n in CHECKS if n in jobs)} of {len(CHECKS)} finished"
    if missing:
        return "fail", "did not run: " + ", ".join(missing)
    return "pass", f"all {len(CHECKS)} passed on {sha[:7]}"


def check_packages(env):
    """Found by a job of its own, which holds no secrets because it runs the change's build files."""
    if env.get("PACKAGES_DONE") != "true":
        return "fail", "the package scan did not finish"
    found = clean(env.get("PACKAGES", ""), 1000)
    return ("fail", f"known vulnerabilities: {found}") if found else ("pass", "none with a known vulnerability")


def check_secrets(base, head):
    file, line, header, found = "", 0, False, []
    for text in git("diff", "--unified=0", "--text", "--no-color", "--no-ext-diff", "--no-textconv", f"{base}...{head}").split("\n"):
        if text.startswith("diff --git "):
            header = True
        elif header and text.startswith("+++ "):   # only here: an added line can look the same
            file = text[6:]
        elif text.startswith("@@"):
            header, line = False, int(re.search(r"\+(\d+)", text).group(1))
        elif text.startswith("+"):
            if SECRET.search(text[1:]) and "/dev-only-" not in file:
                found.append(f"{clean(file, 200)}:{line}")   # where, never what
            line += 1
    return ("fail", "looks like a secret in " + ", ".join(found[:10])) if found else ("pass", "none found in the new lines")


def look_closer(base, head):
    files = git("diff", "--name-only", "--no-renames", f"{base}...{head}").splitlines()
    return {name: sorted(f for f in files if re.search(pattern, f)) for name, pattern in LOOK.items()
            if any(re.search(pattern, f) for f in files)}, len(files)


def requester(env, pull):
    """The bot writes who pressed the button; in anyone else's pull request that line proves nothing."""
    author, bot = pull["user"]["login"], env.get("PROMOTION_BOT", "")
    line = REQUESTER.match(pull["body"] or "")
    return line.group(1) if line and bot and author == f"{bot}[bot]" else author


def audit(env):
    number = int(env["PR_NUMBER"])
    pull = api(env, f"/pulls/{number}")
    source, target = pull["head"]["ref"], pull["base"]["ref"]
    base, head = pull["base"]["sha"], pull["head"]["sha"]
    if target not in SOURCE:
        print("Not a promotion.")
        return 0
    if (pull["head"]["repo"] or {}).get("full_name") != pull["base"]["repo"]["full_name"]:
        git("fetch", "--quiet", "origin", f"refs/pull/{number}/head")
    rules = [("Right order", *check_order(pull, env["GITHUB_REPOSITORY"]))]
    rules.append(("No skipped steps", *(check_history(env, pull) if rules[0][1] == "pass" else ("fail", "not checked: wrong order"))))
    rules += [("Tested", *check_tests(env, pull)), ("Packages", *check_packages(env)), ("Secrets", *check_secrets(base, head))]
    if pull["merged"]:
        rules = [(n, "fail", "merged before the checks finished") if r == "wait" else (n, r, d) for n, r, d in rules]
    results = [r[1] for r in rules]
    result = "fail" if "fail" in results else "wait" if "wait" in results else "pass"
    look, files = look_closer(base, head)
    commits = git("log", "--no-merges", "--format=%h %s", f"{base}..{head}").splitlines()
    record = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "pull_request": number,
              "from": source, "to": target, "base": base, "head": head, "requested_by": requester(env, pull),
              "result": result, "rules": [{"rule": n, "result": r, "detail": d} for n, r, d in rules],
              "look_closer": look, "files": files, "commits": commits,
              "audited_by": env.get("GITHUB_SHA", ""), "run": env.get("GITHUB_RUN_ID", "")}
    if pull["merged"]:
        reviews = api(env, f"/pulls/{number}/reviews?per_page=100")
        latest = {r["user"]["login"]: r for r in reviews if r["user"] and r["state"] in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED")}
        record["approved_by"] = sorted(who for who, r in latest.items() if r["state"] == "APPROVED" and r["commit_id"] == head)
        record["merged_by"] = (pull["merged_by"] or {}).get("login", "unknown")
        record["merge_commit"] = pull["merge_commit_sha"]
        people = set(record["approved_by"]) | {record["merged_by"]}
        record["second_person"] = bool(people - {record["requested_by"]})
    with open(env["RECORD"], "w", encoding="utf-8") as file:
        json.dump(record, file, indent=2)

    ok = True
    try:
        if not pull["merged"]:
            state = {"pass": "success", "fail": "failure", "wait": "pending"}[result]
            api(env, f"/statuses/{head}", {"state": state, "context": f"promotion-audit ({target})", "description": f"Audit {WORDS[result]}"[:140]})
        post_github(env, comment(record), MERGED if pull["merged"] else MARKER)
    except urllib.error.URLError as error:
        print(f"::error::GitHub refused the result ({getattr(error, 'code', error.reason)}).")
        ok = False
    print(f"Audit {WORDS[result]}: " + "; ".join(f"{n}={r}" for n, r, _ in rules))
    if result == "wait" and not pull["merged"]:
        return 0 if ok else 1   # Slack hears the outcome, not each step
    return 0 if post_slack(env, slack_message(env, record, pull)) and ok else 1


def people_line(record):
    line = f"Merged by {record['merged_by']}; approved by {', '.join(record['approved_by']) or 'nobody'}."
    return line if record["second_person"] else line + " No second person was involved."


def comment(record):
    merged = "merged_by" in record
    parts = [MERGED if merged else MARKER, f"### Promotion audit: {WORDS[record['result']]}", "",
             f"{for_github(record['from'], 100)} \u2192 {record['to']}, {len(record['commits'])} commits, {record['files']} files. "
             f"Requested by {for_github(record['requested_by'], 60)}."]
    if merged:
        parts += ["", f"**{for_github(people_line(record), 500)}**"]
    parts += ["", "| Rule | Result | Detail |", "|---|---|---|"]
    parts += [f"| {r['rule']} | {ICONS[r['result']]} {WORDS[r['result']] if r['result'] != 'wait' else 'waiting'} | "
              f"{for_github(r['detail'], 1200).replace('|', '&#124;')} |" for r in record["rules"]]
    if record["look_closer"]:
        parts += ["", "**Look closer** (not a failure):"]
        parts += [f"- {name}: {len(found)} files, such as {for_github(', '.join(found[:3]), 400)}" for name, found in record["look_closer"].items()]
    if not merged and record["commits"]:
        parts += ["", "<details><summary>Commits</summary>", ""] + [f"- {for_github(c, 150)}" for c in record["commits"][:50]]
        parts += [f"- and {len(record['commits']) - 50} more"] if len(record["commits"]) > 50 else []
        parts += ["", "</details>"]
    parts += ["", f"<sub>Report only for now: this doesn't block the merge. Commit {record['head'][:7]}, {record['time']}. The full record is attached to workflow run {record['run']}.</sub>"]
    return "\n".join(parts)


def slack_message(env, record, pull):
    url = f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/pull/{record['pull_request']}"
    name = f"{for_slack(record['from'], 100)} \u2192 {record['to']}"
    head = f"{name} {'merged, audit' if 'merged_by' in record else 'audit'} {WORDS[record['result']]}"
    lines = [f"{ICONS[record['result']]} *<{url}|#{record['pull_request']}> {head}*",
             f"{len(record['commits'])} commits, requested by {for_slack(record['requested_by'], 60)}"]
    lines += [f"{ICONS[r['result']]} {r['rule']}: {for_slack(r['detail'], 400)}" for r in record["rules"] if r["result"] != "pass"]
    if record["look_closer"]:
        lines.append("Look closer: " + ", ".join(f"{k} ({len(v)})" for k, v in record["look_closer"].items()))
    lines.append(for_slack(people_line(record), 500) if "merged_by" in record
                 else "Ready for a person to approve on GitHub." if record["result"] == "pass" else "See the pull request for details.")
    return {"text": f"#{record['pull_request']} {head}", "unfurl_links": False,
            "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": line}} for line in lines]}


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        sys.exit({"open": open_promotion, "find": find, "audit": audit}[sys.argv[1]](os.environ))
    except urllib.error.HTTPError as error:
        print(f"::error::GitHub answered {error.code}: {clean(error.read().decode(errors='replace'), 300)}")
        sys.exit(1)
