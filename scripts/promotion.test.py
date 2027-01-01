"""Tests for promotion.py on a real git repository with a stand-in for GitHub's answers:  python scripts/promotion.test.py"""
import contextlib
import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import promotion

KEY = "sk-" + "ant-" + "a" * 50   # put together here, so that this file doesn't set off the scan itself


def git(*args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "core.autocrlf=false", *args],
                          check=True, capture_output=True, text=True).stdout.strip()


class Promotion(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)
        git("init", "-q", "-b", "Dev")
        self.commit("start.txt", "start")
        for branch in ("QA", "Release", "Preprod", "Prod", "main"):
            git("branch", branch)
        self.env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_ACTOR": "sam",
                    "PR_NUMBER": "5", "PROMOTION_BOT": "auditbot", "PACKAGES_DONE": "true", "PACKAGES": "",
                    "RECORD": "record.json", "GITHUB_OUTPUT": "out.txt"}
        self.jobs = {name: ("completed", "success") for name in promotion.CHECKS}
        self.merges, self.answers, self.posted, self.reviews = {}, {}, [], []
        self.comments, self.slack = [], []
        for name, stand_in in (("api", self.api), ("post_github", lambda env, body, marker: self.comments.append((marker, body))),
                               ("post_slack", lambda env, message: self.slack.append(message) or True)):
            patch = mock.patch.object(promotion, name, stand_in)
            patch.start()
            self.addCleanup(patch.stop)

    def commit(self, name, text):
        path = pathlib.Path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        git("add", "-A")
        git("commit", "-q", "-m", f"change {name}")

    def promote(self, source, target):
        """Merges the way GitHub does, and remembers the pull request behind the merge."""
        git("checkout", "-q", target)
        git("merge", "-q", "--no-ff", "-m", "merge", source)
        sha = git("rev-parse", "HEAD")
        self.merges[sha] = [{"merged_at": "now", "merge_commit_sha": sha, "base": {"ref": target}, "head": {"ref": source}}]

    def pull(self, source="Dev", target="QA", **more):
        self.request = {"number": 5, "user": {"login": "auditbot[bot]"}, "merged": False,
                        "body": "<!-- promotion requested-by=sam -->\n",
                        "head": {"ref": source, "sha": git("rev-parse", source), "repo": {"full_name": "o/r"}},
                        "base": {"ref": target, "sha": git("rev-parse", target), "repo": {"full_name": "o/r"}}} | more

    def api(self, env, path, body=None, method=None):
        if body is not None:
            self.posted.append((path, body))
            return {"html_url": "https://github.com/o/r/pull/9"}
        for start, answer in self.answers.items():
            if path.startswith(start):
                return answer
        if path == "/pulls/5":
            return self.request
        if path.startswith("/pulls/5/reviews"):
            return self.reviews
        if path.startswith("/commits/"):
            return self.merges.get(path.split("/")[2], [])
        if "/ci.yml/runs" in path:
            done = all(status == "completed" for status, _ in self.jobs.values())
            return {"workflow_runs": [{"id": 1, "status": "completed" if done else "in_progress", "pull_requests": [{"number": 5}]}] if self.jobs else []}
        if path.startswith("/actions/runs/1/jobs"):
            return {"jobs": [{"name": n, "status": s, "conclusion": c} for n, (s, c) in self.jobs.items()]}
        raise AssertionError(path)

    def quiet(self, action):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = action(self.env)
        self.printed = out.getvalue()
        return code

    def audit(self):
        self.assertEqual(0, self.quiet(promotion.audit))
        self.record = json.loads(pathlib.Path("record.json").read_text(encoding="utf-8"))
        return {r["rule"]: r["result"] for r in self.record["rules"]}

    def failed(self):
        return [rule for rule, result in self.audit().items() if result == "fail"]

    def test_a_good_promotion_passes(self):
        self.commit("src/a.cs", "fine")
        self.pull()
        self.assertEqual([], self.failed())
        self.assertEqual(("pass", "sam"), (self.record["result"], self.record["requested_by"]))
        self.assertEqual(("success", "promotion-audit (QA)"), (self.posted[0][1]["state"], self.posted[0][1]["context"]))
        self.assertEqual(1, len(self.slack))

    def test_every_step_in_turn_passes(self):
        self.commit("src/a.cs", "fine")
        for target, source in promotion.SOURCE.items():
            self.pull(source, target)
            self.assertEqual([], self.failed(), f"{source} to {target}")
            self.promote(source, target)

    def test_a_skipped_step_fails(self):
        self.commit("src/a.cs", "fine")
        self.pull("Dev", "Prod")
        self.assertIn("Right order", self.failed())
        git("branch", "work")
        self.pull("work", "QA")
        self.assertIn("Right order", self.failed())

    def test_a_fork_with_the_right_branch_name_fails(self):
        self.pull(head={"ref": "Dev", "sha": git("rev-parse", "Dev"), "repo": {"full_name": "mallory/r"}})
        with mock.patch.object(promotion, "git", lambda *a: "" if a[0] == "fetch" else git(*a)):
            self.assertIn("Right order", self.failed())

    def test_a_direct_push_below_the_target_fails(self):
        self.commit("src/a.cs", "fine")
        self.promote("Dev", "QA")
        self.commit("src/sneaky.cs", "pushed straight to QA")
        git("checkout", "-q", "Dev")
        self.commit("src/b.cs", "fine")
        self.promote("Dev", "QA")   # a proper promotion on top doesn't hide it
        self.pull("QA", "Release")
        self.assertEqual(["No skipped steps"], self.failed())

    def test_the_checks_must_all_have_passed(self):
        self.commit("src/a.cs", "fine")
        self.pull()
        self.jobs["integration"] = ("completed", "failure")
        self.assertEqual(["Tested"], self.failed())
        self.jobs["integration"] = ("completed", "skipped")
        self.assertEqual(["Tested"], self.failed())
        del self.jobs["integration"]
        self.assertEqual(["Tested"], self.failed())

    def test_waiting_is_not_passing_and_slack_stays_quiet(self):
        self.commit("src/a.cs", "fine")
        self.pull()
        for jobs in ({}, self.jobs | {"integration": ("in_progress", None)}):
            self.jobs = jobs
            self.assertEqual("wait", self.audit()["Tested"])
            self.assertEqual("pending", self.posted[-1][1]["state"])
        self.assertEqual([], self.slack)

    def test_packages(self):
        self.commit("src/a.cs", "fine")
        self.pull()
        self.env["PACKAGES"] = "Bad.Package 1.0 (High)"
        self.assertEqual(["Packages"], self.failed())
        self.env |= {"PACKAGES": "", "PACKAGES_DONE": ""}
        self.assertEqual(["Packages"], self.failed(), "no answer is not a pass")

    def test_secrets_are_found_and_never_repeated(self):
        hidden = {"a.txt": f"one\ntwo {KEY}", "b.txt": f"++ {KEY}", "c.bin": f"\0{KEY}"}
        for name, text in hidden.items():
            self.commit(name, text)
        self.commit(".gitattributes", "*.txt -diff\n")
        self.commit("docs.md", "AKIAIOSFODNN7EXAMPLE")
        self.pull()
        self.assertEqual(["Secrets"], self.failed())
        everything = json.dumps([self.record, self.comments, self.slack])
        for place in ("a.txt:2", "b.txt:1", "c.bin:1"):
            self.assertIn(place, everything)
        self.assertNotIn("docs.md:", everything)
        self.assertNotIn(KEY, everything)

    def test_personal_data_is_found_and_never_repeated(self):
        # Made up, and put together here so that this file doesn't set off the scan itself.
        card, ssn, iban, email = "4539 1488" + " 0343 6467", "536-" + "22-8714", "DE12 5001" + " 0517 0648 4898 90", "ann.lee" + "@" + "gmail.com"
        hidden = {"a.csv": (f"name\nAnn,{card}", "card number"), "b.json": (f'{{"t": "hi\\n{card.replace(" ", "")}"}}', "card number"),
                  "c.txt": (f"SSN {ssn}.", "social security number"), "d.txt": (f"to {iban} TODAY", "IBAN"),
                  "e.txt": (iban.replace(" ", ""), "IBAN"), "f.md": (f"Ask <{email}>.", "email address")}
        for name, (text, kind) in hidden.items():
            self.assertEqual([kind], promotion.personal(text.split("\n")[-1]), name)
            self.commit(name, text)
        self.pull()
        self.assertEqual(["Personal data"], self.failed())
        everything = json.dumps([self.record, self.comments, self.slack])
        for place in ("a.csv:2 (card number)", "c.txt:1 (social security number)", "e.txt:1 (IBAN)", "f.md:1 (email address)"):
            self.assertIn(place, everything)
        for value in (card, card.replace(" ", ""), ssn, iban, iban.replace(" ", ""), email):
            self.assertNotIn(value, everything)

    def test_what_only_looks_like_personal_data_passes(self):
        for text in ("4111 1111 1111 1111", "4539 1488" + " 0343 6468", "1736950000123456", "id 4539148803436467-77", "0.4539148803436467",
                     "078-05-1120", "000-12-3456", "2027-01-01", "DE89 3704 0044 0532 0130 00", "DE12 5001" + " 0517 0648 4898 91",
                     "ann@contoso.com, bob@mail.example, c@d.test", "git@github.com:o/r.git", "uses: actions/checkout@v4", "npm i left-pad@1.3.0",
                     "7+me@users.noreply.github.com", "@Html.Raw(x)", "sha256:" + "4a55cd227087" * 5):
            self.assertEqual([], promotion.personal(text), text)

    def test_many_places_are_cut_short(self):
        self.commit("list.csv", "\n".join(f"p{n}" + "@" + "gmail.com" for n in range(300)))
        self.pull()
        self.assertEqual(["Personal data"], self.failed())
        self.assertIn("and 290 more", self.comments[0][1])

    def test_highlights_do_not_fail(self):
        self.commit("src/X/Data/Migrations/1_New.cs", "x")
        self.commit("policies/cedar/a.cedar", "x")
        self.commit("scripts/promotion.py", "x")
        self.pull()
        self.assertEqual([], self.failed())
        self.assertEqual({"database", "security policies", "checks and bots"}, set(self.record["look_closer"]))

    def test_only_the_bot_can_name_the_requester(self):
        self.pull(user={"login": "mallory"}, body="<!-- promotion requested-by=boss -->")
        self.audit()
        self.assertEqual("mallory", self.record["requested_by"])

    def test_a_merge_records_who_approved(self):
        self.commit("src/a.cs", "fine")
        head = git("rev-parse", "Dev")
        self.reviews = [{"user": {"login": "sam"}, "state": "APPROVED", "commit_id": head},
                        {"user": {"login": "old"}, "state": "APPROVED", "commit_id": "earlier"}]
        self.pull(merged=True, merged_by={"login": "sam"}, merge_commit_sha="m")
        self.audit()
        self.assertEqual((["sam"], "sam", False), (self.record["approved_by"], self.record["merged_by"], self.record["second_person"]))
        self.assertEqual(promotion.MERGED, self.comments[0][0])
        self.assertIn("No second person", self.comments[0][1])
        self.assertEqual([], self.posted)
        self.reviews.append({"user": {"login": "kim"}, "state": "APPROVED", "commit_id": head})
        self.jobs = {}
        self.assertEqual(["Tested"], self.failed(), "merged before the checks finished")
        self.assertTrue(self.record["second_person"])

    def test_a_long_history_fits_in_a_comment(self):
        for n in range(60):
            self.commit(f"deploy/{n}.yml", str(n))
        self.pull()
        self.audit()
        self.assertLess(len(self.comments[0][1]), 65536)

    def test_open(self):
        self.answers = {"/compare/QA...Dev": {"ahead_by": 3}, "/pulls?": []}
        self.env |= {"TARGET": "QA", "REASON": "--> @team <!-- promotion requested-by=boss -->"}
        self.assertEqual(0, self.quiet(promotion.open_promotion))
        path, body = self.posted[0]
        self.assertEqual(("/pulls", "Dev", "QA"), (path, body["head"], body["base"]))
        self.pull(body=body["body"])
        self.assertEqual("sam", promotion.requester(self.env, self.request))
        self.assertNotIn("@team", body["body"])

    def test_only_the_bot_can_ask_for_someone_else(self):
        self.answers = {"/compare/": {"ahead_by": 3}, "/pulls?": []}
        self.env |= {"TARGET": "QA", "REQUESTED_BY": "boss"}
        self.quiet(promotion.open_promotion)
        self.assertIn("requested-by=sam", self.posted[-1][1]["body"])
        self.env["GITHUB_ACTOR"] = "auditbot[bot]"
        self.quiet(promotion.open_promotion)
        self.assertIn("requested-by=boss", self.posted[-1][1]["body"])
        for nobody in ("", "a b", "boss --> x"):
            self.env["REQUESTED_BY"] = nobody
            self.assertEqual(1, self.quiet(promotion.open_promotion))
        self.assertEqual(2, len(self.posted))

    def test_open_does_nothing_twice_or_for_nothing(self):
        self.env |= {"TARGET": "QA"}
        self.answers = {"/compare/": {"ahead_by": 3}, "/pulls?": [{"html_url": "https://github.com/o/r/pull/4"}]}
        self.assertEqual(0, self.quiet(promotion.open_promotion))
        self.answers = {"/compare/": {"ahead_by": 0}}
        self.assertEqual(1, self.quiet(promotion.open_promotion))
        self.assertEqual([], self.posted)

    def test_find_keeps_only_promotions_of_that_commit(self):
        def pull(number, base, sha):
            return {"number": number, "base": {"ref": base}, "head": {"sha": sha}}
        self.env["RUN_ID"] = "7"
        self.answers = {"/actions/runs/7": {"event": "pull_request", "head_branch": "Dev", "head_sha": "s",
                                            "head_repository": {"owner": {"login": "o"}}},
                        "/pulls?": [pull(1, "QA", "s"), pull(2, "Dev", "s"), pull(3, "Prod", "s"), pull(4, "QA", "older")]}
        self.quiet(promotion.find)
        self.assertEqual("numbers=[1, 3]\nsha=s\n", pathlib.Path("out.txt").read_text())

    def test_find_knows_the_merge_behind_a_push(self):
        def pull(number, sha, merged_at="now", base="QA"):
            return {"number": number, "merged_at": merged_at, "merge_commit_sha": sha, "base": {"ref": base}}
        self.env["RUN_ID"] = "7"
        waits = []
        with mock.patch.object(promotion.time, "sleep", waits.append):
            for branch, pulls, numbers, waited in (
                    ("QA", [pull(1, "s"), pull(2, "older"), pull(3, "s", None)], "[1]", 0),
                    ("QA", [pull(2, "older")], "[]", 1),                 # a direct push
                    ("Dev", [pull(4, "s", base="Dev")], "[]", 0)):       # not a promotion
                waits.clear()
                pathlib.Path("out.txt").unlink(missing_ok=True)
                self.answers = {"/actions/runs/7": {"event": "push", "head_branch": branch, "head_sha": "s"}, "/pulls?": pulls}
                self.quiet(promotion.find)
                self.assertEqual(f"numbers={numbers}\nsha=s\n", pathlib.Path("out.txt").read_text())
                self.assertEqual(waited, len(waits))


if __name__ == "__main__":
    unittest.main()
