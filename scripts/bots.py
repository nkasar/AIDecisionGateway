"""What the review bot and the promotion bots share: making untrusted text safe to post, and posting it."""
import json
import re
import urllib.error
import urllib.request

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


def send(url, body, method="POST", token=None):
    headers = {"Content-Type": "application/json", "User-Agent": "review-bot"}
    if token:
        headers |= {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    with urllib.request.urlopen(request, timeout=20) as response:
        return response.read()


def post_github(env, body, marker):
    api = f"{env['GITHUB_API_URL']}/repos/{env['GITHUB_REPOSITORY']}/issues"
    token, page, mine = env["GITHUB_TOKEN"], 1, None
    while mine is None:
        found = json.loads(send(f"{api}/{env['PR_NUMBER']}/comments?per_page=100&page={page}", None, "GET", token))
        mine = next((c for c in found if (c["body"] or "").startswith(marker)
                     and c["user"]["login"] == "github-actions[bot]"), None)
        if len(found) < 100:
            break
        page += 1
    if mine:
        send(f"{api}/comments/{mine['id']}", {"body": body}, "PATCH", token)
    else:
        send(f"{api}/{env['PR_NUMBER']}/comments", {"body": body}, token=token)


def slack_reason(error):
    """Why the message was refused: the status and Slack's one-word reason, and nothing else the reply may hold."""
    reason = str(getattr(error, "code", type(error).__name__))
    try:
        word = error.read(200).decode("ascii", "replace").strip()
    except (AttributeError, OSError, ValueError):
        return reason
    return f"{reason} {word}" if re.fullmatch(r"[a-z]+(_[a-z]+){0,6}", word) else reason


def post_slack(env, message):
    webhook = env.get("SLACK_WEBHOOK_URL", "")
    if not webhook:
        print("::notice::No Slack webhook secret: nothing sent to Slack.")
        return True
    try:
        send(webhook, message)
        print("Sent to Slack.")
        return True
    except (urllib.error.URLError, ValueError, OSError) as error:   # the address is a secret: name only the kind
        print(f"::error::Slack refused the message ({slack_reason(error)}).")
        return False
