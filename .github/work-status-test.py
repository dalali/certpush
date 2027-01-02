#!/usr/bin/env python3
"""Synthetic, network-free tests of the status writer and synchronize gate."""
import copy
import json
import os
import sys
import tempfile
from unittest.mock import patch
import importlib.util
import pathlib
import textwrap
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("work_status", HERE / "work-status.py")
status = importlib.util.module_from_spec(spec)
spec.loader.exec_module(status)

NOW = "2027-01-01T12:00:00Z"
EARLIER = "2027-01-01T11:00:00Z"
HEAD = "a" * 40
BASE = "b" * 40
BOT = {"login": "github-actions[bot]", "type": "Bot", "id": status.BOT_ID}
OWN_REPO = {"id": 1, "fork": False}
MALICIOUS = "`$(touch /tmp/fixture)` [click](https://fixture.example.test) @fixture"

def bot_issue(**changes):
    value = {"number": 99, "title": status.TITLE, "user": BOT, "locked": False,
             "state": "open", "body": "old", "comments": 0}
    value.update(changes)
    return value

def pr(number=3, repo=OWN_REPO, title="[dalali-gpt] Fix Redfish mutation (#618)", ref="codex/redfish-outcome-618"):
    return {"number": number, "title": title, "state": "open", "draft": False,
            "auto_merge": {"merge_method": "squash"}, "updated_at": NOW,
            "head": {"repo": repo, "sha": HEAD, "ref": ref},
            "base": {"repo": OWN_REPO, "sha": BASE, "ref": "main"}}

class Fake(status.API):
    def __init__(self):
        super().__init__("fixture/repo")
        self.calls = []
        self.issue = bot_issue()
        self.own = pr()
        self.fork = pr(4, {"id": 2, "fork": True}, MALICIOUS, MALICIOUS)
        self.merged = dict(pr(123, title=MALICIOUS), state="closed", merged_at=EARLIER,
                           merge_commit_sha=BASE, body=MALICIOUS)

    def get(self, path, **params):
        self.calls.append((path, params))
        if path == "commits":
            return [{"sha": BASE, "commit": {"message": "Fixture (#999)\n\n" + MALICIOUS,
                                            "committer": {"date": NOW}}}]
        if path == "commits/" + BASE + "/pulls":
            return [self.merged]
        if path == "commits/" + HEAD:
            return {"commit": {"committer": {"date": EARLIER}}}
        if path == "pulls":
            return [self.own, self.fork]
        if path == "pulls/3":
            return self.own
        if path == "events":
            return [{"type": "PushEvent", "created_at": NOW,
                     "payload": {"ref": "refs/heads/codex/redfish-outcome-618", "head": HEAD}}]
        if path.startswith("actions/workflows/"):
            if path == "actions/workflows/ci.yml/runs":
                if params.get("branch") == "main":
                    return {"workflow_runs": [
                        {"id": 11, "head_sha": BASE, "head_branch": "main", "event": "push",
                         "head_repository": {"id": 2}, "status": "completed", "conclusion": "failure",
                         "updated_at": NOW},
                        {"id": 12, "head_sha": BASE, "head_branch": "main", "event": "push",
                         "head_repository": OWN_REPO, "status": "completed", "conclusion": "success",
                         "updated_at": EARLIER}]}
                return {"workflow_runs": [{"id": 10, "head_sha": HEAD, "status": "completed",
                                           "conclusion": "failure", "updated_at": NOW, "head_repository": OWN_REPO}]}
            return {"workflow_runs": []}
        if path == "actions/runs/10/jobs":
            return {"jobs": [{"id": 1, "name": "test", "status": "completed", "conclusion": "failure",
                              "check_run_url": "https://api.github.com/repos/fixture/repo/check-runs/1"},
                             {"id": 2, "name": MALICIOUS, "status": "completed", "conclusion": "failure",
                              "check_run_url": "https://api.github.com/repos/other/repo/check-runs/2"},
                             {"id": 3, "name": "staticcheck", "status": "completed", "conclusion": "success"}]}
        if path == "check-runs/1/annotations":
            return [{"title": "TestFixture/Case", "annotation_level": "failure", "message": MALICIOUS},
                    {"title": MALICIOUS, "annotation_level": "failure", "message": "TestNotATitle"}]
        if path == "check-runs/2/annotations":
            return []
        if path == "forks":
            return [{"pushed_at": NOW, "full_name": MALICIOUS}]
        if path == "issues":
            return [self.issue, {"number": 618, "state": "closed"}]
        if path == "issues/99":
            return self.issue
        raise AssertionError("unexpected fixture request")

    def write(self, path, method, data=None):
        self.calls.append((path, method, copy.deepcopy(data)))
        if path == "issues" and method == "POST":
            return self.issue
        if path == "issues/99/lock" and method == "PUT":
            self.issue["locked"] = True
        elif path == "issues/99" and method == "PATCH":
            self.issue.update(data)
        else:
            raise AssertionError("unsafe write")

class StatusTests(unittest.TestCase):
    def test_render_only_allowed_fields(self):
        api = Fake()
        issues = [{"number": 618, "state": "open", "labels": [{"name": "severity:blocking"}],
                   "updated_at": EARLIER, "body": MALICIOUS},
                  {"number": 2, "state": "open", "pull_request": {}, "labels": [{"name": "severity:blocking"}]},
                  bot_issue()]
        body = status.status(api, 1, issues, NOW, {"TestFixture"})
        for text in ("PR 123", "PR 3: [dalali-gpt] Fix Redfish mutation (#618)",
                     "codex/redfish-outcome-618", "last observed push " + NOW,
                     "Main CI (bbbbbbbb): success " + EARLIER,
                     "PR 4: from a fork", "blocking 1", "1 passed", "2 failed",
                     "TestFixture/Case", "Forks: 1", "[other check]"):
            self.assertIn(text, body)
        for text in (MALICIOUS, "https://", "@fixture", "TestNotATitle", "fixture.example", "PR 999"):
            self.assertNotIn(text, body)
        self.assertNotIn("pulls/4", [call[0] for call in api.calls])

    def test_main_pr_attribution_fails_closed(self):
        api = Fake()
        self.assertEqual(status.merged_pr_number(api, BASE, 1), 123)
        for key, value in (
            ("state", "open"), ("merged_at", None), ("merge_commit_sha", HEAD),
            ("head", {"repo": {"id": 2, "fork": True}}),
            ("base", {"repo": OWN_REPO, "ref": "other"}),
            ("base", {"repo": {"id": 2}, "ref": "main"}),
        ):
            with self.subTest(key=key):
                candidate = dict(api.merged, **{key: value})
                with patch.object(api, "pages", return_value=[candidate]):
                    self.assertIsNone(status.merged_pr_number(api, BASE, 1))
        for candidates in ([], [api.merged, api.merged], [api.merged, dict(api.merged, number=124)]):
            with patch.object(api, "pages", return_value=candidates):
                self.assertIsNone(status.merged_pr_number(api, BASE, 1))

    def test_cancelled_checks_held(self):
        api = Fake()
        for concluded, run_jobs, expected in (
            ("cancelled", [{"name": "pii-check", "status": "completed", "conclusion": "cancelled"}],
             "0 passed, 0 running, 0 failed, 1 held (pii-check)"),
            ("cancelled", [], "0 passed, 0 running, 0 failed, 1 held (pii-check)"),
            ("cancelled", [{"name": "pii-check", "status": "completed", "conclusion": "success"}],
             "1 passed, 0 running, 0 failed, 1 held (pii-check)"),
            ("cancelled", [{"name": MALICIOUS, "status": "completed", "conclusion": "cancelled"}],
             "0 passed, 0 running, 0 failed, 1 held ([other check])"),
            ("success", [{"name": "pii-check", "status": "completed", "conclusion": "success"}],
             "1 passed, 0 running, 0 failed, 0 held"),
        ):
            with self.subTest(concluded=concluded, jobs=run_jobs):
                run = {"id": 7, "run_attempt": 1, "head_sha": HEAD, "head_repository": OWN_REPO,
                       "event": "pull_request", "status": "completed", "conclusion": concluded}
                with patch.object(api, "pages", return_value=[run]), \
                     patch.object(status, "latest_run", return_value=None), patch.object(status, "pii_jobs", return_value=run_jobs):
                    body = status.checks(api, HEAD, 1, lambda _: None, set())
                self.assertEqual(body, expected)
                self.assertNotIn(MALICIOUS, body)

    def test_same_head_pii_runs_do_not_hide_held_or_active_checks(self):
        api = Fake()
        def run(run_id, state, conclusion, **extra):
            return dict({"id": run_id, "run_attempt": 1, "head_sha": HEAD,
                         "head_repository": OWN_REPO, "event": "pull_request",
                         "status": state, "conclusion": conclusion}, **extra)
        successful = run(2, "completed", "success")
        excluded = [run(3, "completed", "cancelled", head_repository={"id": 2}),
                    run(4, "completed", "cancelled", head_sha=BASE),
                    run(5, "completed", "cancelled", event="push")]
        for older, expected in (
            (run(1, "in_progress", None), "1 passed, 1 running, 0 failed, 0 held"),
            (run(1, "completed", "cancelled"), "1 passed, 0 running, 0 failed, 1 held (pii-check)"),
        ):
            with self.subTest(older=older):
                def fixture_jobs(_, current):
                    return [{"name": "pii-check", "status": current["status"],
                             "conclusion": current["conclusion"]}]
                with patch.object(api, "pages", return_value=[successful, older] + excluded), \
                     patch.object(status, "latest_run", return_value=None), \
                     patch.object(status, "pii_jobs", side_effect=fixture_jobs):
                    self.assertEqual(status.checks(api, HEAD, 1, lambda _: None, set()), expected)
        old_attempt = run(2, "completed", "cancelled")
        newer_attempt = run(2, "completed", "success", run_attempt=2)
        with patch.object(api, "pages", return_value=[newer_attempt, old_attempt]), \
             patch.object(status, "latest_run", return_value=None), \
             patch.object(status, "pii_jobs", return_value=[{"name": "pii-check", "status": "completed", "conclusion": "success"}]):
            self.assertEqual(status.checks(api, HEAD, 1, lambda _: None, set()),
                             "1 passed, 0 running, 0 failed, 0 held")

    def test_pii_attempt_jobs_pin_and_duplicate_rejection(self):
        api = Fake()
        with patch.object(api, "pages", return_value=[]) as pages:
            status.pii_jobs(api, {"id": 7, "run_attempt": 2})
            pages.assert_called_once_with("actions/runs/7/attempts/2/jobs", "jobs")
            with self.assertRaises(ValueError):
                status.pii_jobs(api, {"id": 7, "run_attempt": 0})
        old = {"id": 7, "run_attempt": 1, "head_sha": HEAD, "head_repository": OWN_REPO,
               "event": "pull_request", "status": "completed", "conclusion": "cancelled"}
        newer = dict(old, run_attempt=2, conclusion="success")
        with patch.object(api, "pages", return_value=[newer, old, old]), \
             patch.object(status, "latest_run", return_value=None):
            with self.assertRaises(RuntimeError):
                list(status.matching_check_runs(api, HEAD, 1))
        active = dict(newer, status="in_progress", conclusion=None)
        with patch.object(api, "pages", return_value=[active]), \
             patch.object(status, "latest_run", return_value=None), \
             patch.object(status, "pii_jobs", return_value=[{"name": "pii-check", "status": "completed", "conclusion": "success"}]):
            self.assertEqual(status.checks(api, HEAD, 1, lambda _: None, set()),
                             "1 passed, 1 running, 0 failed, 0 held")

    def test_main_cancelled_ci_held(self):
        api = Fake()
        get = api.get
        def canceled_main(path, **params):
            if path == "actions/workflows/ci.yml/runs" and params.get("branch") == "main":
                return {"workflow_runs": [{"head_sha": BASE, "head_branch": "main", "event": "push",
                                           "head_repository": OWN_REPO, "status": "completed",
                                           "conclusion": "cancelled", "updated_at": NOW}]}
            return get(path, **params)
        api.get = canceled_main
        self.assertIn("Main CI (bbbbbbbb): held (cancelled)", status.status(api, 1, [], NOW, set()))

    def test_pii_concurrency_group(self):
        # Pin the actual workflow expression. The synthetic cases describe the
        # exact expression's grouping, not a hosted Actions execution.
        yaml = (HERE / "workflows/pii-check.yml").read_text()
        group = [line.strip().removeprefix("group: ") for line in yaml.splitlines()
                 if line.strip().startswith("group: ")]
        expression = "${{ github.event.action == 'edited' && github.run_id || 'push' }}"
        self.assertEqual(group, ["pii-check-${{ github.event.pull_request.number }}-" + expression])
        self.assertIn("  cancel-in-progress: true\n", yaml)
        def key(action, run_id):
            return group[0].replace("${{ github.event.pull_request.number }}", "3").replace(
                expression, str(run_id) if action == "edited" else "push")
        self.assertEqual(key("opened", 10), key("synchronize", 11))
        self.assertEqual(key("reopened", 12), key("synchronize", 13))
        self.assertNotEqual(key("edited", 14), key("synchronize", 13))
        self.assertNotEqual(key("edited", 14), key("edited", 15))

    def test_entry_point_trusted_ref_only(self):
        api = Fake()
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "event.json"
            path.write_text(json.dumps({"repository": {"id": 1, "default_branch": "main",
                                                        "full_name": "fixture/repo"}}))
            env = {"GITHUB_REPOSITORY": "fixture/repo", "GITHUB_EVENT_PATH": str(path),
                   "GITHUB_REF": "refs/heads/main"}
            with patch.object(status, "API", return_value=api), patch.object(sys, "argv", ["work-status.py", "publish"]), patch.dict(os.environ, env):
                status.main()
                self.assertIn("PR 4: from a fork", api.issue["body"])
                writes = len([c for c in api.calls if len(c) == 3])
                os.environ["GITHUB_REF"] = "refs/heads/fixture"
                with self.assertRaises(ValueError):
                    status.main()
                self.assertEqual(len([c for c in api.calls if len(c) == 3]), writes)

    def test_unsafe_own_text_redacted(self):
        for value in (MALICIOUS, "[dalali-gpt] Fix UnknownPersonalWord",
                      "[dalali-gpt] Fix 1234567890", "[dalali-gpt] Fix @fixture",
                      "[dalali-gpt] Fix 1 2 3 4 5 6 7 8 9 0", "[dalali-gpt] Fix 123456",
                      "[dalali-gpt] Fix #123456") :
            self.assertEqual(status.safe_text(value), "[redacted]")
        self.assertEqual(status.safe_text("codex/Fix-UnknownPersonalWord", True), "[redacted]")
        self.assertEqual(status.safe_text("codex/Fix-123456789", True), "[redacted]")
        self.assertEqual(status.safe_text("codex/Fix-123456", True), "[redacted]")
        self.assertEqual(status.safe_text("codex/Fix-1-2-3-4-5-6", True, {6}), "[redacted]")
        self.assertEqual(status.safe_text("[dalali-gpt] Fix #618", allowed_numbers={618}), "[dalali-gpt] Fix #618")

    def test_identity_and_publish(self):
        api = Fake()
        outsider = bot_issue(number=7, user={"login": "fixture", "type": "User"})
        same_login_wrong_type = bot_issue(number=8, user={"login": BOT["login"], "type": "User"})
        self.assertIsNone(status.select_issue([outsider, same_login_wrong_type,
            bot_issue(user=dict(BOT, id=2))]))
        self.assertEqual(status.select_issue([outsider, api.issue]), api.issue)
        with self.assertRaises(RuntimeError):
            status.select_issue([api.issue, bot_issue(number=100)])
        status.publish(api, [outsider], "new body")
        self.assertEqual(api.issue["body"], "new body")
        self.assertEqual(api.issue["state"], "closed")
        self.assertTrue(api.issue["locked"])
        self.assertEqual([c[0] for c in api.calls if len(c) == 3],
                         ["issues", "issues/99/lock", "issues/99", "issues/99"])
        api.calls.clear()
        status.publish(api, [api.issue, outsider], "other body")
        self.assertEqual([c[0] for c in api.calls if len(c) == 3], ["issues/99"])

    def test_comment_during_initial_lock(self):
        api = Fake()
        write = api.write
        def comment_before_lock(path, method, data=None):
            if path.endswith("/lock"):
                api.issue["comments"] = 1
            return write(path, method, data)
        api.write = comment_before_lock
        with self.assertRaises(RuntimeError):
            status.publish(api, [], "new body")
        self.assertTrue(api.issue["locked"])
        self.assertEqual(api.issue["state"], "closed")
        self.assertEqual(api.issue["body"], "old")
        self.assertFalse(any(len(c) == 3 and isinstance(c[2], dict) and c[2].get("body") == "new body" for c in api.calls))

    def test_identity_recheck(self):
        api = Fake()
        old = api.issue
        api.issue = bot_issue(user={"login": "fixture", "type": "User"})
        with self.assertRaises(RuntimeError):
            status.publish(api, [old], "new")
        self.assertFalse(any(len(c) == 3 for c in api.calls))

    def test_pagination(self):
        api = status.API("fixture/repo")
        pages = []
        def get(path, **params):
            pages.append(params["page"])
            return {"items": list(range(100)) if params["page"] == 1 else [100]}
        api.get = get
        self.assertEqual(api.pages("items", "items"), list(range(101)))
        self.assertEqual(pages, [1, 2])

    def test_annotation_privacy(self):
        for title, level in (("TestUnknownPrivateWord", "failure"),
                             ("TestExample/UnknownPrivateWord", "failure"),
                             ("TestExample/Case1", "warning"), ("TestExample/Case123456", "failure"),
                             ("TestExample/Case_1_2_3_4_5_6", "failure")):
            self.assertIsNone(status.test_name({"title": title, "annotation_level": level}, {"TestExample"}))
        self.assertTrue(status.known_tests())

    def test_failure_names(self):
        self.assertEqual(status.test_name({"title": "TestExample/Case1", "annotation_level": "failure"}, {"TestExample"}), "TestExample/Case1")
        for bad in ("TestName with space", "TestShell;command", "Test123456789", "Test", MALICIOUS):
            self.assertIsNone(status.test_name({"title": bad, "annotation_level": "failure"}, {"TestExample"}))

class AutoMergeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Execute the actual workflow's inline entry point (not a second
        # implementation). Never invoke the real GraphQL transport.
        text = (HERE / "workflows/auto-merge-off.yml").read_text()
        code = text.split("python3 - <<'PY'\n", 1)[1].rsplit("\n          PY", 1)[0]
        namespace = {"__name__": "fixture"}
        exec(compile(textwrap.dedent(code), "auto-merge-off.yml", "exec"), namespace)
        cls.disable = staticmethod(namespace["disable"])

    def fixture(self):
        event = {"action": "synchronize", "repository": OWN_REPO,
                 "pull_request": dict(pr(), node_id="PR_fixture")}
        current = {"id": "PR_fixture", "state": "OPEN", "number": 3,
                   "headRefOid": HEAD, "baseRefOid": BASE, "headRefName": "codex/redfish-outcome-618",
                   "baseRefName": "main", "headRepository": {"databaseId": 1},
                   "baseRepository": {"databaseId": 1}, "autoMergeRequest": {"enabledAt": EARLIER}}
        return event, current

    def run_case(self, event, current):
        calls = []
        def query(text, variables):
            calls.append((text, variables))
            if text.startswith("query"):
                return {"node": current}
            return {"disablePullRequestAutoMerge": {"pullRequest": {"id": "PR_fixture"}}}
        self.disable(event, query)
        return calls

    def test_disables_only_matching_old_request(self):
        event, current = self.fixture()
        calls = self.run_case(event, current)
        self.assertEqual(len(calls), 2)
        self.assertIn("disablePullRequestAutoMerge", calls[1][0])
        self.assertEqual(calls[1][1], {"id": "PR_fixture"})

    def test_fork_no_auto_or_other_event(self):
        for change in ("fork", "off", "opened"):
            event, current = self.fixture()
            if change == "fork":
                event["pull_request"]["head"]["repo"] = {"id": 2, "fork": True}
            elif change == "off":
                event["pull_request"]["auto_merge"] = None
            else:
                event["action"] = "opened"
            self.assertEqual(self.run_case(event, current), [])

    def test_base_moved_or_same_second(self):
        event, current = self.fixture()
        current["baseRefOid"] = "c"*40
        current["autoMergeRequest"] = {"enabledAt": NOW}
        self.assertEqual(len(self.run_case(event, current)), 2)

    def test_stale_or_reenabled(self):
        for key, value in (("headRefOid", "c"*40), ("baseRefName", "different"),
                           ("baseRepository", {"databaseId": 2}), ("state", "MERGED"),
                           ("autoMergeRequest", {"enabledAt": "2027-01-01T12:00:01Z"}), ("autoMergeRequest", None)):
            event, current = self.fixture()
            current[key] = value
            self.assertEqual(len(self.run_case(event, current)), 1)

if __name__ == "__main__":
    unittest.main()
