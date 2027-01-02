#!/usr/bin/env python3
"""Synthetic entry-point and gate tests; no network, real appliance or logs."""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ci_shards", HERE / "ci-shards.py")
shards = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shards)
HEAD = "a" * 40
RID = "123"
ATTEMPT = "2"
PKG = shards.PREFIX + "/devices/fixture"
FILE = "devices/fixture/fixture_test.go"
UNSAFE = "fixture-private-data ::error file=other,title=TestUnsafe::untrusted%0A"


def name(index):
    return "TestFixture" + chr(ord("A") + index)


def events(*entries):
    return [json.dumps(dict(Package=PKG, **entry)) for entry in entries]


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = pathlib.Path(self.temp.name)
        self.source = self.directory / "source"
        self.trusted = self.directory / "trusted"
        self.entries = {PKG: 1, **{PKG + str(i): 1 for i in range(1, 4)}}
        self.plan = shards.partition(list(self.entries))
        for root in (self.source, self.trusted):
            for pkg in self.entries:
                path = shards.package_dir(root, pkg) / "fixture_test.go"
                path.parent.mkdir(parents=True)
                path.write_text("package fixture\n" + "".join(
                    f"func {name(i)}(t *testing.T) {{}}\n" for i in range(26)))
            (root / ".github").mkdir()
            shutil.copyfile(HERE / "work-status.py", root / ".github/work-status.py")
        self.policy = shards.SourcePolicy(self.source, self.trusted)
        self.artifacts = self.directory / "artifacts"

    def record(self, index, **changes):
        record = {"part": index, "head": HEAD, "run": RID, "attempt": ATTEMPT,
                  "plan": shards.plan_digest(self.plan),
                  "counts": [1, 1, 1, 1], "total": 4, "passed": True, "annotations": []}
        record.update(changes)
        path = self.artifacts / f"ci-test-part-{ATTEMPT}-{index}" / "result.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record))
        return path

    def all_records(self, **changes):
        for index in range(4):
            self.record(index, **changes)

    def aggregate(self, matrix="success", annotate=True):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch.object(shards, "inventory", return_value=self.entries):
            result = shards.aggregate(self.source, self.trusted, self.artifacts,
                                      HEAD, RID, ATTEMPT, matrix, annotate)
        return result, out.getvalue()


class PartitionTests(unittest.TestCase):
    def test_exact_disjoint_stable(self):
        names = [shards.PREFIX] + [
            shards.PREFIX + "/" + p for p in shards.WEIGHTS] + [
            shards.PREFIX + f"/internal/fixture{i}" for i in range(20)]
        groups = shards.partition(names)
        self.assertEqual(groups, shards.partition(list(reversed(names))))
        self.assertEqual(len(groups), 4)
        self.assertTrue(all(groups))
        combined = [name for group in groups for name in group]
        self.assertEqual(sorted(names), sorted(combined))
        self.assertEqual(len(combined), len(set(combined)))
        self.assertEqual(len({next(i for i, group in enumerate(groups)
                                   if shards.PREFIX + "/" + p in group)
                              for p in ("devices/ciscoftd", "devices/ciscoiosxe",
                                        "devices/sshdev", "devices/ciscoasa")}), 4)

    def test_bad_inventory(self):
        names = [shards.PREFIX + f"/fixture{i}" for i in range(4)]
        for broken in (names[:3], names + [names[0]], names + ["other/repo/pkg"],
                       names + [shards.PREFIX + "/../bad"]):
            with self.assertRaises(ValueError):
                shards.partition(broken)


class EventTests(Fixture):
    def test_terminal_pass_and_legitimate_no_tests(self):
        self.assertEqual(shards.parse_events(events({"Action": "pass"}), {PKG: 1}, None),
                         (True, []))
        self.assertEqual(shards.parse_events(events({"Action": "skip"}), {PKG: 0}, None),
                         (True, []))
        self.assertFalse(shards.parse_events(events({"Action": "skip"}), {PKG: 1}, None)[0])

    def test_missing_duplicate_invalid_and_wrong_package(self):
        for lines in ([], events({"Action": "pass"}, {"Action": "pass"}),
                      ["not JSON"], [json.dumps({"Package": "other/repo", "Action": "pass"})],
                      events({"Action": "fail"}), events({"Action": "output"}),
                      events({"Action": "fail", "Test": name(0)}, {"Action": "pass"}),
                      ['{"Package":"' + PKG + '","Action":"fail","Action":"pass"}'],
                      [json.dumps({"Package": PKG, "Action": "pass", "x": 0})[:-1] +
                       ',"x":{"a":1,"a":2}}']):
            self.assertFalse(shards.parse_events(lines, {PKG: 1}, None)[0])

    def test_failure_location_and_no_raw_message(self):
        lines = events(
            {"Action": "output", "Test": name(0), "Output": "    fixture_test.go:2: " + UNSAFE},
            {"Action": "fail", "Test": name(0)},
            {"Action": "fail", "Test": name(0)},  # no duplicate annotation
            {"Action": "fail"})
        passed, annotations = shards.parse_events(lines, {PKG: 1}, self.policy)
        self.assertFalse(passed)
        self.assertEqual(annotations, [{"package": PKG, "test": name(0), "file": FILE, "line": 2}])
        self.assertNotIn(UNSAFE, json.dumps(annotations))

    def test_untrusted_names_and_locations(self):
        lines = events(
            {"Action": "output", "Test": name(0), "Output": "../../private.go:99: " + UNSAFE},
            {"Action": "fail", "Test": name(0)},  # known declaration fallback
            {"Action": "fail", "Test": "TestUnknownPrivateWord"},
            {"Action": "fail", "Test": name(0) + "/Case123456"},
            {"Action": "fail", "Test": name(0) + "/Case%0A"},
            {"Action": "fail"})
        passed, annotations = shards.parse_events(lines, {PKG: 1}, self.policy)
        self.assertFalse(passed)
        self.assertEqual(annotations, [{"package": PKG, "test": name(0), "file": FILE, "line": 2}])
        self.assertIsNone(self.policy.location(PKG, "fixture_test.go", 99999))
        self.assertIsNone(self.policy.location(PKG, "fixture_test.go\n::error", 2))

    def test_fork_no_annotation(self):
        passed, annotations = shards.parse_events(events(
            {"Action": "output", "Test": name(0), "Output": UNSAFE},
            {"Action": "fail", "Test": name(0)}, {"Action": "fail"}), {PKG: 1}, None)
        self.assertFalse(passed)
        self.assertEqual(annotations, [])


class AggregateTests(Fixture):
    def test_success_gate_and_all_bad_matrix_results(self):
        self.all_records()
        self.assertTrue(self.aggregate()[0])
        for result in ("failure", "skipped", "cancelled", "", "unknown"):
            self.assertFalse(self.aggregate(matrix=result)[0])
        self.record(2, passed=False)
        self.assertFalse(self.aggregate()[0])

    def test_missing_extra_wrong_run_wrong_plan_and_count(self):
        for change in ({"head": "c" * 40}, {"run": "456"}, {"attempt": "1"}, {"plan": "c" * 64},
                       {"counts": [2, 1, 1, 1], "total": 5},
                       {"part": 3}, {"counts": [0, 1, 1, 1], "total": 3}):
            self.all_records()
            self.record(2, **change)
            self.assertFalse(self.aggregate()[0])
        self.all_records()
        self.record(2).unlink()
        self.assertFalse(self.aggregate()[0])
        self.all_records()
        (self.artifacts / "unexpected").mkdir()
        self.assertFalse(self.aggregate()[0])

    def test_forged_consistent_records_cross_part_and_duplicates(self):
        self.all_records(plan="c" * 64, counts=[2, 2, 2, 2], total=8)
        self.assertFalse(self.aggregate()[0])
        self.all_records()
        self.record(1, passed=False, annotations=[self.policy.annotation(self.plan[0][0], name(0))])
        self.assertFalse(self.aggregate(matrix="failure")[0])
        self.all_records()
        path = self.record(1)
        path.write_text(path.read_text().replace('"passed": true', '"passed": false, "passed": true'))
        self.assertFalse(self.aggregate()[0])
        self.all_records()
        path = self.record(0, passed=False, annotations=[self.policy.annotation(self.plan[0][0], name(0))])
        path.write_text(path.read_text().replace('"line": 2', '"line": 3, "line": 2'))
        self.assertFalse(self.aggregate(matrix="failure")[0])
        self.assertNotIn("::error", self.aggregate(matrix="failure")[1])
        self.all_records()
        path = self.record(3)
        path.parent.rename(self.artifacts / "ci-test-part-1-3")
        self.assertFalse(self.aggregate()[0])

    def test_global_cap_dedup_and_privacy(self):
        self.all_records()
        first, second = self.plan[0][0], self.plan[1][0]
        entries = [self.policy.annotation(first, name(i)) for i in range(19)]
        self.record(0, passed=False, annotations=entries + [entries[0]])
        self.record(1, passed=False, annotations=[self.policy.annotation(second, name(i)) for i in range(7)])
        passed, output = self.aggregate(matrix="failure")
        self.assertFalse(passed)
        self.assertEqual(output.count("::error "), 20)
        self.assertEqual(sum(line.endswith(f"title=TestFixtureA::{first}") for line in output.splitlines()), 1)
        self.assertIn(f"file={FILE},line=2,title={name(0)}::{PKG}", output)
        self.assertNotIn(UNSAFE, output)

    def test_malformed_artifact_annotations_and_fork(self):
        self.all_records()
        for change in ({"file": "../fixture.go"}, {"test": "TestUnknownPrivateWord"},
                       {"line": 9999}, {"package": PKG + "/unknown"},
                       {"test": None}, {"line": True}, {"raw": UNSAFE}):
            entry = self.policy.annotation(self.plan[1][0], name(0))
            entry.update(change)
            self.record(1, passed=False, annotations=[entry])
            passed, output = self.aggregate(matrix="failure")
            self.assertFalse(passed)
            self.assertNotIn("::error", output)
            self.assertNotIn(UNSAFE, output)
        self.record(1, passed=False, annotations=[self.policy.annotation(self.plan[1][0], name(0))])
        self.assertFalse(self.aggregate(annotate=False)[0])


class DiagnosticTests(Fixture):
    def setUp(self):
        super().setUp()
        self.truenas_pkg = shards.PREFIX + "/devices/truenas"
        self.truenas_file = "devices/truenas/restart_outcome_test.go"
        for root in (self.source, self.trusted):
            path = root / self.truenas_file
            path.parent.mkdir(parents=True)
            path.write_text("package truenas\nfunc TestRestart(t *testing.T) {}\n")
        subprocess.run(["git", "init", "-q", str(self.trusted)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.trusted), "add", "devices"], check=True,
                       capture_output=True)
        self.diagnostics = shards.SafeDiagnostics(self.policy)

    def emit(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.diagnostics.emit()
        return out.getvalue()

    def test_truenas_representative_cleanup_class_only(self):
        # Synthetic representative of the restart assertion, not a device trace.
        message = ("    restart_outcome_test.go:2: unexpected restart result: "
                   "truenas: requested cleanup skipped because served certificate was not confirmed: "
                   "publication acknowledged, cleanup incomplete; check cleanup manually: " + UNSAFE)
        lines = [json.dumps({"Package": self.truenas_pkg, "Action": "output",
                             "Test": "TestRestart", "Output": message}),
                 json.dumps({"Package": self.truenas_pkg, "Action": "fail", "Test": "TestRestart"}),
                 json.dumps({"Package": self.truenas_pkg, "Action": "fail"})]
        passed, annotations = shards.parse_events(lines, {self.truenas_pkg: 1}, self.policy, self.diagnostics)
        self.assertFalse(passed)
        self.assertEqual(self.emit(), f"CI diagnostic: cleanup-incomplete at {self.truenas_file}:2\n")
        self.assertEqual(len(annotations), 1)  # existing annotation evidence unchanged
        self.assertNotIn(UNSAFE, self.emit())

    def test_unknown_and_injected_messages_never_copied(self):
        for value in ("private-prefix publication outcome unknown", UNSAFE,
                      "CERTPUSH_CI_FAILURE:renewal:outcome-unknown:not-an-allowed-reason",
                      "CERTPUSH_CI_FAILURE:renewal:unknown", "private-prefix panic: unsafe"):
            self.assertIsNone(shards.error_class(value))
        for value, category in (
                ("CERTPUSH_CI_FAILURE:renewal:outcome-unknown:data-count", "outcome-unknown"),
                ("context canceled: " + UNSAFE, "cancellation"),
                ("context deadline exceeded", "deadline"),
                ("panic: " + UNSAFE, "panic"), ("WARNING: DATA RACE", "race")):
            self.assertEqual(shards.error_class(value), category)
        lines = events({"Action": "output", "Test": name(0), "Output": "fixture_test.go:2: " + UNSAFE},
                       {"Action": "fail", "Test": name(0)}, {"Action": "fail"})
        shards.parse_events(lines, {PKG: 1}, self.policy, self.diagnostics)
        self.assertEqual(self.emit(), f"CI diagnostic: test-assertion at {FILE}:2\n")
        self.assertNotIn(UNSAFE, self.emit())

    def test_duplicate_malformed_passed_and_cap(self):
        bad = '{"Package":"' + PKG + '","Action":"output","Test":"' + name(0) +               '","Output":"panic: private","Output":"WARNING: DATA RACE"}'
        passed, _ = shards.parse_events([bad, '"malformed"', *events({"Action": "pass"})],
                                         {PKG: 1}, self.policy, self.diagnostics)
        self.assertFalse(passed)
        self.assertEqual(self.emit(), "")
        passed, _ = shards.parse_events(events({"Action": "output", "Test": name(0),
            "Output": "panic: " + UNSAFE}, {"Action": "pass", "Test": name(0)}, {"Action": "pass"}),
            {PKG: 1}, self.policy, self.diagnostics)
        self.assertTrue(passed)
        self.assertEqual(self.emit(), "")
        lines = []
        for i in range(12):
            lines += events({"Action": "output", "Test": name(i),
                "Output": f"fixture_test.go:{i+2}: " + UNSAFE},
                {"Action": "fail", "Test": name(i)})
        shards.parse_events(lines + events({"Action": "fail"}), {PKG: 1}, self.policy, self.diagnostics)
        self.assertEqual(len(self.emit().splitlines()), shards.DIAG_LIMIT)
        self.assertNotIn(UNSAFE, self.emit())

    def test_untracked_bad_col_and_outside_source(self):
        private = self.source / "devices/fixture/untracked.go"
        private.write_text("package fixture")
        (self.trusted / "devices/fixture/untracked.go").write_text("package fixture")
        self.assertIsNone(self.diagnostics.source_path(PKG, "untracked.go"))
        self.assertIsNone(self.diagnostics.location(PKG, "fixture_test.go", 2, 99999))
        self.assertIsNone(self.diagnostics.source_path(PKG, "../../private.go"))

    def test_gate_entrypoint_failure_and_fork_quiet(self):
        # Use real CLI wrapper with fixed-path fixture process output.
        executable = self.directory / "go"
        executable.write_text("""#!/usr/bin/env python3
import os, sys
print("devices/fixture/fixture_test.go:2:7: fixture-private-data ::error fake")
print("devices/fixture/fixture_test.go:2:9999: fixture-private-data")
print("devices/fixture/untracked.go:1:1: fixture-private-data")
if os.environ.get("FIXTURE_MANY"):
    for i in range(3, 9):
        print(f"devices/fixture/fixture_test.go:{i}:1: fixture-private-data")
sys.exit(int(os.environ["FIXTURE_EXIT"]))
""")
        executable.chmod(0o755)
        formatter = self.directory / "gofmt"
        formatter.write_text("""#!/usr/bin/env python3
print("devices/fixture/fixture_test.go")
print("devices/fixture/untracked.go")
print("fixture-private-data ::error fake")
""")
        formatter.chmod(0o755)
        env = dict(os.environ, PATH=str(self.directory) + os.pathsep + os.environ["PATH"],
                   CI_HEAD=HEAD, GITHUB_RUN_ID=RID, GITHUB_RUN_ATTEMPT=ATTEMPT,
                   CI_ANNOTATE="true", CI_TRUSTED_ROOT=str(self.trusted), FIXTURE_EXIT="7")
        def run_gate(gate):
            return subprocess.run([sys.executable, str(HERE / "ci-shards.py"), "gate", gate],
                                  cwd=self.source, env=env, capture_output=True, text=True)
        for gate in ("vet", "vet-e2e", "build"):
            result = run_gate(gate)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, f"CI diagnostic: {gate} at {FILE}:2:7\n")
            self.assertNotIn("fixture-private-data", result.stdout + result.stderr)
        result = run_gate("format")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, f"CI diagnostic: format at {FILE}\n")
        env["FIXTURE_MANY"] = "1"
        result = run_gate("vet")
        self.assertEqual(len(result.stdout.splitlines()), shards.GATE_DIAG_LIMIT)
        self.assertNotIn("fixture-private-data", result.stdout)
        del env["FIXTURE_MANY"]
        env["FIXTURE_EXIT"] = "0"
        self.assertEqual(run_gate("vet").returncode, 0)
        self.assertEqual(run_gate("vet").stdout, "")
        env["CI_ANNOTATE"] = "false"
        env["FIXTURE_EXIT"] = "7"
        self.assertEqual(run_gate("vet").returncode, 1)
        self.assertEqual(run_gate("vet").stdout, "")
        self.assertEqual(run_gate("format").returncode, 1)
        self.assertEqual(run_gate("format").stdout, "")


class EntryPointTests(Fixture):
    def test_cli_fake_go_failure_no_raw_output(self):
        executable = self.directory / "go"
        executable.write_text("""#!/usr/bin/env python3
import json, os, sys
if sys.argv[1] == "list":
    for i in range(4):
        print("github.com/dalali/certpush/devices/fixture" + str(i) + " 1 0")
elif sys.argv[1] == "test":
    if "GITHUB_OUTPUT" in os.environ:
        open(os.environ["GITHUB_OUTPUT"], "a").write("fixture-private-data")
    for pkg in sys.argv[4:]:
        print(json.dumps({"Package": pkg, "Action": "output", "Test": "TestUnknown",
                          "Output": "fixture-private-data ::error fake"}))
        print(json.dumps({"Package": pkg, "Action": "fail"}))
    sys.exit(1)
else:
    sys.exit(2)
""")
        executable.chmod(0o755)
        env = dict(os.environ, PATH=str(self.directory) + os.pathsep + os.environ["PATH"],
                   CI_HEAD=HEAD, GITHUB_RUN_ID=RID, GITHUB_RUN_ATTEMPT=ATTEMPT, CI_ANNOTATE="false",
                   CI_TRUSTED_ROOT=str(self.trusted), GITHUB_OUTPUT=str(self.directory / "github-output"))
        result = subprocess.run([sys.executable, str(HERE / "ci-shards.py"), "part",
                                 "0", str(self.artifacts)], cwd=self.source,
                                env=env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        body = (self.artifacts / "result.json").read_text()
        self.assertFalse(json.loads(body)["passed"])
        self.assertNotIn("fixture-private-data", body + result.stdout + result.stderr)
        self.assertNotIn("::error", result.stdout)
        self.assertEqual(json.loads(body)["annotations"], [])
        self.assertEqual((self.directory / "github-output").read_text(), "record_ready=true\n")


if __name__ == "__main__":
    unittest.main()
