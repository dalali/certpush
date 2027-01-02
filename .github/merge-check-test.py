#!/usr/bin/env python3
"""Synthetic inputs and local Git projections; no network."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("merge_check", Path(__file__).with_name("merge-check.py"))
mc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mc)
A, B = "a" * 40, "b" * 40

class Inputs(unittest.TestCase):
    def test_numbers(self):
        self.assertEqual(mc.numbers("123 456  789 10"), [123, 456, 789, 10])
        for raw in ("", "0", "01", "1 1", "1;ls", "1\n2", "1\t2", " 1",
                    "1 ", "1 2 3 4 5", "１２", "-1", "1" * 11, "1,2", None):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                mc.numbers(raw)

    def test_prs(self):
        repo = {"full_name": mc.REPO, "id": 7}
        import copy
        original = {"number": 12, "state": "open", "merged_at": None,
                    "base": {"repo": repo, "ref": "main"},
                    "head": {"repo": repo, "ref": "codex/work", "sha": A}}
        self.assertEqual(mc.pr_head(original, 12, 7), A)
        for location, key, value in (
            ("", "number", 11), ("", "state", "closed"),
            ("", "merged_at", "now"), ("base", "ref", "dev"),
            ("head", "repo", None), ("head", "repo", {"full_name":"other/fork","id":8}),
            ("base", "repo", {"full_name":mc.REPO,"id":8}),
            ("head", "sha", "bad"), ("head", "ref", "main"),
        ):
            candidate = copy.deepcopy(original)
            (candidate[location] if location else candidate)[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                mc.pr_head(candidate, 12, 7)

    def test_refs_rechecked(self):
        repo = {"full_name": mc.REPO, "id": 7}
        pr = {"number": 12, "state": "open", "merged_at": None,
              "base": {"repo": repo, "ref": "main"},
              "head": {"repo": repo, "ref": "codex/work", "sha": B}}
        with patch.object(mc, "api", side_effect=[{"commit": {"sha": A}}, pr]):
            mc.verify_refs(7, A, [(12, B)])
        with patch.object(mc, "api", side_effect=[{"commit": {"sha": B}}]):
            with self.assertRaises(ValueError):
                mc.verify_refs(7, A, [(12, B)])
        with patch.object(mc, "api", side_effect=[{"commit": {"sha": A}}, pr]):
            with self.assertRaises(ValueError):
                mc.verify_refs(7, A, [(12, A)])

    def test_trusted_identity(self):
        text = (mc.TRUSTED / "sub-agent.md").read_text(encoding="utf-8")
        name, email = mc.identity(text)
        self.assertEqual(name, "dalali-gpt")
        self.assertEqual(email.split("@"), ["noreply", "openai.com"])
        name_line = "git config user.name " + name
        email_line = "git config user.email " + email
        for bad in ("", text.replace(name_line, ""), text.replace(email_line, ""),
                    text + "\n" + email_line, text + "\n" + name_line,
                    text.replace(name_line, name_line + " extra"),
                    text.replace(email_line, email_line + " extra")):
            with self.assertRaises(ValueError):
                mc.identity(bad)

    def test_project_env(self):
        forbidden = ["GH_TOKEN", "GITHUB_TOKEN", "GITHUB_ENV", "GITHUB_OUTPUT",
                     "GITHUB_STEP_SUMMARY", "GITHUB_PATH", "PII_DENY_HASHES",
                     "GIT_ASKPASS", "SSH_AUTH_SOCK", "GIT_CONFIG_COUNT"]
        with patch.dict(os.environ, dict.fromkeys(forbidden, "fixture")):
            env = mc.child_env()
            self.assertTrue(set(forbidden).isdisjoint(env))

    def test_gates(self):
        self.assertTrue(mc.gate(".", [["python3", "-c", "pass"]]))
        self.assertFalse(mc.gate(".", [["python3", "-c", "raise SystemExit(1)"]]))
        self.assertFalse(mc.gate(".", [["python3", "-c", "print('private')"]], True))

    def test_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "summary"
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(p)}):
                mc.summary(["main: " + A, "PR heads: #1 " + B, "tree: " + A,
                            "merge: pass; privacy: pass (local checks; no name deny list)"], "w")
                with patch.object(mc, "gate", side_effect=[True, False, False]), patch.object(mc, "staticcheck_gate", return_value=True):
                    self.assertFalse(mc.gates("."))
                lines = p.read_text().splitlines()
                self.assertEqual(len(lines), 8)
                self.assertIn("vet: fail", lines)
                self.assertIn("race: fail", lines)

class Projection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.source = self.root / "project"
        self.repo.mkdir()
        mc.git(self.repo, "init", "-q", "-b", "main")
        (self.repo / ".github").mkdir()
        checker = Path(__file__).with_name("pii-check.sh")
        (self.repo / ".github/pii-check.sh").write_bytes(checker.read_bytes())
        (self.repo / "example").write_text("first\n")
        mc.git(self.repo, "add", ".")
        mc.git(self.repo, "commit", "-qm", "base")
        self.base = mc.object_sha(self.repo, "HEAD")

    def branch(self, n, file, content):
        mc.git(self.repo, "checkout", "-q", "--detach", self.base)
        (self.repo / file).write_text(content)
        mc.git(self.repo, "add", file)
        mc.git(self.repo, "commit", "-qm", "synthetic")
        head = mc.object_sha(self.repo, "HEAD")
        mc.git(self.repo, "update-ref", f"refs/pull/{n}/head", head)
        mc.git(self.repo, "checkout", "-q", "main")
        return head

    def test_two_ordered_heads(self):
        h1, h2 = self.branch(1, "first", "one\n"), self.branch(2, "second", "two\n")
        tree = mc.project(self.repo, self.source, str(self.repo), self.base, [(1,h1),(2,h2)])
        self.assertEqual(tree, mc.object_sha(self.source, "HEAD^{tree}"))
        self.assertEqual(mc.object_sha(self.source, "HEAD^2"), h2)
        self.assertEqual(mc.object_sha(self.source, "HEAD^1^2"), h1)
        self.assertEqual((self.source / "first").read_text(), "one\n")

    def test_ref_changed(self):
        h1 = self.branch(1, "first", "one\n")
        self.branch(1, "first", "new\n")
        with self.assertRaises(ValueError):
            mc.project(self.repo, self.source, str(self.repo), self.base, [(1,h1)])

    def test_main_changed(self):
        old = self.base
        (self.repo / "changed").write_text("new\n")
        mc.git(self.repo,"add","changed")
        mc.git(self.repo,"commit","-qm","new main")
        with self.assertRaises(ValueError):
            mc.project(self.repo,self.source,str(self.repo),old,[])

    def test_conflict(self):
        h1, h2 = self.branch(1, "example", "one\n"), self.branch(2, "example", "two\n")
        with self.assertRaises(subprocess.CalledProcessError):
            mc.project(self.repo,self.source,str(self.repo),self.base,[(1,h1),(2,h2)])

    def test_privacy_rejected(self):
        # Checker detects a non-allowlisted address without emitting it.
        h1 = self.branch(1, "first", "synthetic@" + "unlisted-domain.test.invalidx\n")
        with self.assertRaises(mc.PrivacyFailure):
            mc.project(self.repo,self.source,str(self.repo),self.base,[(1,h1)])

if __name__ == "__main__":
    unittest.main()
