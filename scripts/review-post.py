"""Posts the review bot's result to the pull request and to Slack (.github/workflows/review-bot.yml).

Claude's answer and the pull request's title are untrusted text: they can't mention people, notify a channel, hide a
link behind other words or carry a token. Without PR_NUMBER it sends a test message to Slack instead.
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request

MARKER = "<!-- review-bot -->"
ICONS = {"high": "\U0001f534", "medium": "\U0001f7e0", "low": "\U0001f7e1"}
ORDER = list(ICONS)
ROOM = 60000     # characters in a comment; GitHub takes 65536
MOST_SLACK = 5   # findings in Slack; the rest are behind the link
SECRETS = re.compile(
    r"sk-ant-[\w-]{8,}|gh[a-z]_\w{16,}|github_pat_\w{16,}|xox[a-z]-[\w-]{8,}|AKIA[A-Z0-9]{16}"
    r"|https://hooks\.slack\.com/\S+|eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*|-----BEGIN[^-]*PRIVATE KEY-----.*", re.S)


def clean(text, limit):
    text = SECRETS.sub("[removed]", str(text))
    text = "".join(c for c in text if c in "\n\t" or c.isprintable()).strip()
    return text if len(text) <= limit else text[:limit - 1] + "\u2026"


def for_github(text, limit):
    text = clean(text, limit).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\[\]!])", r"\\\1", text)           # no links or images
    text = re.sub(r"(?i)\b(https?):(?=//)", "\\1\u200b:", text)
    text = re.sub(r"(?i)\bwww\.", "www\u200b.", text)
    return re.sub(r"@(?=\w)", "@\u200b", text)            # nobody is notified


def for_slack(text, limit):
    text = " ".join(clean(text, limit).split())
    text = re.sub(r"[*_~`]", "", text)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def parse(raw):
    review = json.loads(raw)
    findings = [f for f in review["findings"] if f.get("severity") in ORDER]
    findings.sort(key=lambda f: ORDER.index(f["severity"]))
    return review["summary"], findings


def place(finding):
    file = re.sub(r"[^\w./ +-]", "", clean(finding["file"], 200))
    return f"{file}:{int(finding['line'])}"


def counts(findings):
    if not findings:
        return "no problems found"
    each = [(s, sum(f["severity"] == s for f in findings)) for s in ORDER]
    return ", ".join(f"{n} {s}" for s, n in each if n)


def github_body(summary, findings, sha):
    parts = [MARKER, f"### Claude review: {counts(findings)}", "", for_github(summary, 1000)]
    shown = 0
    for f in findings:
        part = ["", f"{ICONS[f['severity']]} **{for_github(f['title'], 200)}** (`{place(f)}`)", "",
                  for_github(f["detail"], 1500), "", f"**Suggestion:** {for_github(f['suggestion'], 1500)}"]
        if len("\n".join(parts + part)) > ROOM:
            break
        parts += part
        shown += 1
    if shown < len(findings):
        parts += ["", f"{len(findings) - shown} more, no more serious than these, are left out."]
    parts += ["", f"<sub>Reviewed {sha[:7]}. Advice only: a person decides. Reopen the pull request for a new review.</sub>"]
    return "\n".join(parts)


def slack_message(summary, findings, pr):
    title = for_slack(pr["title"], 150)
    lines = [f"*<{pr['url']}|#{pr['number']}> {title}*",
             f"{for_slack(pr['author'], 60)} \u00b7 {for_slack(pr['head'], 80)} \u2192 {for_slack(pr['base'], 80)}",
             f"*Claude review: {counts(findings)}*", for_slack(summary, 500)]
    for f in findings[:MOST_SLACK]:
        lines.append(f"{ICONS[f['severity']]} {for_slack(f['title'], 150)} (`{place(f)}`)\n"
                     f"      _Suggestion:_ {for_slack(f['suggestion'], 250)}")
    if len(findings) > MOST_SLACK:
        lines.append(f"{len(findings) - MOST_SLACK} more on the pull request.")
    blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": line[:2900]}} for line in lines]
    return {"text": f"Review of #{pr['number']}: {counts(findings)}", "blocks": blocks, "unfurl_links": False}


def send(url, body, method="POST", token=None):
    headers = {"Content-Type": "application/json", "User-Agent": "review-bot"}
    if token:
        headers |= {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    with urllib.request.urlopen(request, timeout=20) as response:
        return response.read()


def post_github(env, body):
    api = f"{env['GITHUB_API_URL']}/repos/{env['GITHUB_REPOSITORY']}/issues"
    token, page, mine = env["GITHUB_TOKEN"], 1, None
    while mine is None:
        found = json.loads(send(f"{api}/{env['PR_NUMBER']}/comments?per_page=100&page={page}", None, "GET", token))
        mine = next((c for c in found if (c["body"] or "").startswith(MARKER)
                     and c["user"]["login"] == "github-actions[bot]"), None)
        if len(found) < 100:
            break
        page += 1
    if mine:
        send(f"{api}/comments/{mine['id']}", {"body": body}, "PATCH", token)
    else:
        send(f"{api}/{env['PR_NUMBER']}/comments", {"body": body}, token=token)


def post_slack(env, message):
    webhook = env.get("SLACK_WEBHOOK_URL", "")
    if not webhook:
        print("::notice::No SLACK_REVIEW_WEBHOOK_URL secret: nothing sent to Slack.")
        return True
    try:
        send(webhook, message)
        print("Sent to Slack.")
        return True
    except (urllib.error.URLError, ValueError, OSError) as error:   # the address is a secret: name only the kind
        print(f"::error::Slack refused the message ({getattr(error, 'code', type(error).__name__)}).")
        return False


def main(env):
    if not env.get("PR_NUMBER"):
        return 0 if post_slack(env, {"text": "Test message from the review bot: Slack is connected."}) else 1
    summary, findings = parse(env["REVIEW"])
    pr = {"number": int(env["PR_NUMBER"]), "title": env["PR_TITLE"], "author": env["PR_AUTHOR"],
          "head": env["PR_HEAD"], "base": env["PR_BASE"],
          "url": f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/pull/{int(env['PR_NUMBER'])}"}
    sent = True
    try:
        post_github(env, github_body(summary, findings, env["HEAD_SHA"]))
        print("Posted on the pull request.")
    except urllib.error.URLError as error:   # Slack still gets the review
        print(f"::error::GitHub refused the comment ({getattr(error, 'code', error.reason)}).")
        sent = False
    return 0 if post_slack(env, slack_message(summary, findings, pr)) and sent else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main(os.environ))
