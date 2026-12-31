"""Posts the review bot's result to the pull request and to Slack (.github/workflows/review-bot.yml).

Claude's answer and the pull request's title are untrusted text: they can't mention people, notify a channel, hide a
link behind other words or carry a token. Without PR_NUMBER it sends a test message to Slack instead.
"""
import json
import os
import re
import sys
import urllib.error

from bots import clean, for_github, for_slack, post_github, post_slack

MARKER = "<!-- review-bot -->"
ICONS = {"high": "\U0001f534", "medium": "\U0001f7e0", "low": "\U0001f7e1"}
ORDER = list(ICONS)
ROOM = 60000     # characters in a comment; GitHub takes 65536
MOST_SLACK = 5   # findings in Slack; the rest are behind the link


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


def main(env):
    if not env.get("PR_NUMBER"):
        return 0 if post_slack(env, {"text": "Test message from the review bot: Slack is connected."}) else 1
    summary, findings = parse(env["REVIEW"])
    pr = {"number": int(env["PR_NUMBER"]), "title": env["PR_TITLE"], "author": env["PR_AUTHOR"],
          "head": env["PR_HEAD"], "base": env["PR_BASE"],
          "url": f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/pull/{int(env['PR_NUMBER'])}"}
    sent = True
    try:
        post_github(env, github_body(summary, findings, env["HEAD_SHA"]), MARKER)
        print("Posted on the pull request.")
    except urllib.error.URLError as error:   # Slack still gets the review
        print(f"::error::GitHub refused the comment ({getattr(error, 'code', error.reason)}).")
        sent = False
    return 0 if post_slack(env, slack_message(summary, findings, pr)) and sent else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main(os.environ))
