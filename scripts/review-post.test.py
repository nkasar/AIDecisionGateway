"""Tests for review-post.py against a small stand-in for GitHub and Slack:  python scripts/review-post.test.py"""
import contextlib
import http.server
import importlib.util
import io
import json
import pathlib
import threading
import unittest

spec = importlib.util.spec_from_file_location("review_post", pathlib.Path(__file__).with_name("review-post.py"))
bot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bot)


def finding(severity="low", **more):
    return {"severity": severity, "file": "src/A.cs", "line": 7, "title": "T", "detail": "D", "suggestion": "S"} | more


class ReviewPost(unittest.TestCase):
    def setUp(self):
        test = self
        self.calls, self.comments, self.broken, self.refusal = [], [], set(), b"{}"

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(size)) if size else None
                test.calls.append((self.command, self.path, body, self.headers.get("Authorization")))
                failed = any(self.path.startswith(p) for p in test.broken)
                self.send_response(500 if failed else 200)
                self.end_headers()
                self.wfile.write(json.dumps(test.comments).encode() if self.command == "GET"
                                 else test.refusal if failed else b"{}")
            do_GET = do_POST = do_PATCH = answer

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        root = f"http://127.0.0.1:{self.server.server_port}"
        self.env = {"GITHUB_API_URL": root, "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "o/r",
                    "GITHUB_TOKEN": "t0ken", "SLACK_WEBHOOK_URL": root + "/slack/private", "PR_NUMBER": "5",
                    "PR_TITLE": "Add things", "PR_AUTHOR": "sam", "PR_BASE": "Dev", "PR_HEAD": "work",
                    "HEAD_SHA": "abcdef0123"}

    def run_bot(self, *findings, summary="Fine."):
        self.env["REVIEW"] = json.dumps({"summary": summary, "findings": findings})
        return self.run_main()

    def run_main(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = bot.main(self.env)
        self.output = out.getvalue()
        return code

    def sent(self, method, start):
        return [c for c in self.calls if c[0] == method and c[1].startswith(start)]

    def test_posts_to_both_with_the_most_serious_first(self):
        self.assertEqual(0, self.run_bot(finding(title="minor"), finding("high", title="major")))
        body = self.sent("POST", "/repos/o/r/issues/5/comments")[0][2]["body"]
        self.assertLess(body.index("major"), body.index("minor"))
        self.assertIn("1 high, 1 low", body)
        self.assertIn("`src/A.cs:7`", body)
        slack = self.sent("POST", "/slack")[0]
        self.assertIn("https://github.com/o/r/pull/5", json.dumps(slack[2]))
        self.assertIsNone(slack[3], "Slack must not get the GitHub token")

    def test_updates_its_own_comment_and_nobody_elses(self):
        self.comments = [{"id": 1, "body": bot.MARKER, "user": {"login": "mallory"}},
                         {"id": 2, "body": bot.MARKER + " old", "user": {"login": "github-actions[bot]"}}]
        self.run_bot()
        self.assertEqual("/repos/o/r/issues/comments/2", self.sent("PATCH", "/")[0][1])
        self.assertFalse(self.sent("POST", "/repos"))

    def test_untrusted_text_cannot_notify_link_or_leak(self):
        nasty = "<!channel> @team [ok](https://evil.example) <https://evil.example|ok> sk-ant-abcdefghijkl ghs_" + "a" * 20
        self.env["PR_TITLE"] = nasty
        self.run_bot(finding(title=nasty, detail=nasty, suggestion=nasty, file="a`<!here>.cs"), summary=nasty)
        slack = json.dumps(self.sent("POST", "/slack")[0][2])
        comment = self.sent("POST", "/repos")[0][2]["body"]
        for text in (slack, comment):
            for bad in ("<!channel", "<!here", "<https://evil", "sk-ant-", "ghs_"):
                self.assertNotIn(bad, text)
        self.assertNotIn("@team", comment)
        self.assertNotRegex(comment, r"(?<!\\)\]\(")
        self.assertNotIn("https://evil", comment)

    def test_long_reviews_fit(self):
        self.assertEqual(0, self.run_bot(*[finding(detail="x" * 9000, suggestion="&" * 9000)] * 60, summary="y" * 9000))
        self.assertLess(len(self.sent("POST", "/repos")[0][2]["body"]), 65536)
        message = self.sent("POST", "/slack")[0][2]
        self.assertTrue(all(len(b["text"]["text"]) <= 3000 for b in message["blocks"]))
        self.assertIn("55 more", json.dumps(message))

    def test_no_webhook_still_posts_on_github(self):
        self.env["SLACK_WEBHOOK_URL"] = ""
        self.assertEqual(0, self.run_bot())
        self.assertTrue(self.sent("POST", "/repos"))
        self.assertFalse(self.sent("POST", "/slack"))

    def test_a_failure_shows_but_the_other_side_is_still_told(self):
        self.broken = {"/repos"}
        self.assertEqual(1, self.run_bot())
        self.assertTrue(self.sent("POST", "/slack"))
        self.broken = {"/slack"}
        self.assertEqual(1, self.run_bot())
        self.assertTrue(self.sent("POST", "/repos"))
        self.assertNotIn("private", self.output, "the webhook address is a secret")

    def test_a_refusal_gives_slacks_reason_and_nothing_else(self):
        self.broken = {"/slack"}
        for reply, shown in ((b"channel_is_archived", "(500 channel_is_archived)"), (b"<p>/slack/private</p>", "(500)"),
                             (b"no_team\n::error::x", "(500)"), (b"", "(500)")):
            self.refusal = reply
            self.assertEqual(1, self.run_bot())
            self.assertIn(shown, self.output)

    def test_by_hand_sends_only_a_test_message(self):
        self.env |= {"PR_NUMBER": "", "REVIEW": ""}
        self.assertEqual(0, self.run_main())
        self.assertEqual(["/slack/private"], [c[1] for c in self.calls])


if __name__ == "__main__":
    unittest.main()
