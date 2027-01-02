#!/usr/bin/env python3
"""Run one complete disjoint race-test shard; aggregate only bounded safe facts."""
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

PARTS = 4
LIMIT = 20
PREFIX = "github.com/dalali/certpush"
# Estimated runner seconds from prior CI and local full provider runs.
# Heaviest cases get spread first; new packages receive the default weight.
WEIGHTS = {
    "devices/ciscoftd": 427, "devices/ciscoiosxe": 240, "devices/ciscoasa": 180,
    "devices/sshdev": 200, "internal/devtest": 135, "devices/sonicwall": 133,
    "devices/paloalto": 90, "devices/kemp": 90, "devices/netapp": 75,
    "devices/netscaler": 60, "devices/datapower": 60, "devices/oneview": 70,
}
SHA = re.compile(r"[a-f0-9]{40}")
DIGEST = re.compile(r"[a-f0-9]{64}")
PACKAGE = re.compile(r"github\.com/dalali/certpush(?:/[a-zA-Z0-9_-]+)*")
FILE = re.compile(r"(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.go")
LOCATION = re.compile(r"^\s*([A-Za-z0-9_./-]+\.go):([1-9][0-9]{0,5}):")
DECLARATION = re.compile(r"^func (Test[A-Za-z0-9_]+)\(")


def strict_json(text):
    def object_pairs(pairs):
        value = {}
        for key, entry in pairs:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = entry
        return value
    def constant(_):
        raise ValueError("unsupported JSON constant")
    return json.loads(text, object_pairs_hook=object_pairs, parse_constant=constant)


def package(path):
    return isinstance(path, str) and len(path) <= 200 and PACKAGE.fullmatch(path) is not None


def package_dir(root, name):
    if not package(name):
        raise ValueError("invalid package")
    return root / name[len(PREFIX):].lstrip("/")


def run_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", value):
        raise ValueError("invalid run")
    return value


def partition(names):
    if len(names) != len(set(names)) or not all(package(n) for n in names) or len(names) < PARTS:
        raise ValueError("invalid package inventory")
    plan = [[] for _ in range(PARTS)]
    weights = [0] * PARTS
    def weight(name):
        return WEIGHTS.get(name[len(PREFIX):].lstrip("/"), 15)
    for name in sorted(names, key=lambda n: (-weight(n), n)):
        part = min(range(PARTS), key=lambda p: (weights[p], p))
        plan[part].append(name)
        weights[part] += weight(name)
    return [sorted(group) for group in plan]


def inventory(root):
    result = subprocess.run(
        ["go", "list", "-f", "{{.ImportPath}} {{len .TestGoFiles}} {{len .XTestGoFiles}}", "./..."],
        cwd=root, capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError("package inventory failed")
    entries = {}
    for line in result.stdout.splitlines():
        fields = line.split()
        if (len(fields) != 3 or not package(fields[0]) or fields[0] in entries
                or not all(re.fullmatch(r"[0-9]{1,6}", x) for x in fields[1:])):
            raise ValueError("invalid inventory entry")
        entries[fields[0]] = int(fields[1]) + int(fields[2])
    return entries


def plan_digest(plan):
    return hashlib.sha256(json.dumps(plan, separators=(",", ":")).encode()).hexdigest()


class SourcePolicy:
    """Only annotated tests and source paths already known to trusted main."""
    def __init__(self, root, trusted):
        self.root = root.resolve()
        self.trusted = trusted.resolve()
        self.declarations = {}
        spec = importlib.util.spec_from_file_location("work_status_policy", trusted / ".github/work-status.py")
        self.policy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.policy)

    def declarations_for(self, pkg):
        if pkg not in self.declarations:
            found = {}
            directory = package_dir(self.trusted, pkg)
            for file in sorted(directory.glob("*_test.go")):
                if file.is_symlink() or not file.is_file():
                    continue
                relative = file.relative_to(self.trusted).as_posix()
                candidate = self.root / relative
                if not FILE.fullmatch(relative) or not candidate.is_file() or candidate.is_symlink():
                    continue
                names = set()
                for line in file.read_text(encoding="utf-8").splitlines():
                    match = DECLARATION.match(line)
                    if match:
                        names.add(match[1])
                for line_no, line in enumerate(candidate.read_text(encoding="utf-8").splitlines(), 1):
                    match = DECLARATION.match(line)
                    if match and match[1] in names:
                        found[match[1]] = (relative, line_no)
            self.declarations[pkg] = found
        return self.declarations[pkg]

    def test(self, pkg, title):
        if not package(pkg):
            return None
        declarations = self.declarations_for(pkg)
        return self.policy.test_name({"title": title, "annotation_level": "failure"}, set(declarations))

    def location(self, pkg, value, line):
        if not isinstance(value, str) or not isinstance(line, int) or not 1 <= line <= 999999:
            return None
        path = Path(value)
        path = path if path.is_absolute() else package_dir(self.root, pkg) / path
        try:
            relative = path.resolve(strict=True).relative_to(self.root).as_posix()
        except (OSError, ValueError):
            return None
        if not FILE.fullmatch(relative):
            return None
        candidate, trusted = self.root / relative, self.trusted / relative
        if (candidate.is_symlink() or trusted.is_symlink() or not candidate.is_file()
                or not trusted.is_file() or trusted.resolve() != trusted):
            return None
        if line > len(candidate.read_text(encoding="utf-8").splitlines()):
            return None
        return relative, line

    def annotation(self, pkg, title, location=None):
        title = self.test(pkg, title)
        if title is None:
            return None
        if location is None:
            # When Go only reports a failed subtest/parent without a source
            # line, use its declared test location, not a fabricated failure.
            location = self.declarations_for(pkg)[title.split("/")[0]]
        path, line = location
        valid = self.location(pkg, str(self.root / path), line)
        if valid != (path, line):
            return None
        return {"package": pkg, "test": title, "file": path, "line": line}

    def validate(self, record):
        if not isinstance(record, dict) or set(record) != {"package", "test", "file", "line"}:
            return False
        pkg, title, file, line = (record[k] for k in ("package", "test", "file", "line"))
        if (not package(pkg) or not isinstance(file, str) or not FILE.fullmatch(file)
                or type(line) is not int or not isinstance(title, str) or self.test(pkg, title) != title):
            return False
        return self.location(pkg, str(self.root / file), line) == (file, line)


def parse_events(lines, expected, policy):
    """Consume JSON only; never echo an input line, even on parse failure."""
    outcomes, locations, failures = {}, {}, {}
    invalid = False
    for raw in lines:
        try:
            event = strict_json(raw)
        except (ValueError, TypeError):
            invalid = True
            continue
        if not isinstance(event, dict):
            invalid = True
            continue
        pkg, action, title = event.get("Package"), event.get("Action"), event.get("Test")
        if pkg is None and action == "build-output":
            continue
        if action == "build-fail":
            invalid = True
            continue
        if not isinstance(pkg, str) or pkg not in expected:
            invalid = True
            continue
        if title is not None and action == "fail":
            invalid = True
        if title is None and action in {"pass", "fail", "skip"}:
            if pkg in outcomes:
                invalid = True
            outcomes[pkg] = action
        elif policy and isinstance(title, str) and len(title) <= 100:
            key = (pkg, title)
            if action == "output" and key not in locations:
                output = event.get("Output")
                match = LOCATION.match(output) if isinstance(output, str) else None
                if match:
                    loc = policy.location(pkg, match[1], int(match[2]))
                    if loc:
                        locations[key] = loc
            elif action in {"pass", "skip"}:
                locations.pop(key, None)
            elif action == "fail" and len(failures) < LIMIT and key not in failures:
                annotation = policy.annotation(pkg, title, locations.pop(key, None))
                if annotation:
                    failures[key] = annotation
    passed = not invalid and set(outcomes) == set(expected) and all(
        outcome == "pass" or (outcome == "skip" and expected[pkg] == 0)
        for pkg, outcome in outcomes.items())
    return passed, list(failures.values())


def run_part(root, trusted, index, output, head, rid, attempt, annotate):
    entries = inventory(root)
    plan = partition(list(entries))
    expected = {name: entries[name] for name in plan[index]}
    policy = SourcePolicy(root, trusted) if annotate else None
    # Test programs should not inherit runner command-file paths. Their
    # output is data to parse, not workflow control.
    env = {k: v for k, v in os.environ.items() if k not in {
        "GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STEP_SUMMARY", "GITHUB_STATE"}}
    with subprocess.Popen(["go", "test", "-race", "-json", *expected],
                          cwd=root, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, errors="replace") as proc:
        passed, annotations = parse_events(proc.stdout, expected, policy)
        code = proc.wait()
    passed = passed and code == 0
    record = {"part": index, "head": head, "run": rid, "attempt": attempt, "plan": plan_digest(plan),
              "counts": [len(p) for p in plan], "total": len(entries),
              "passed": passed, "annotations": annotations}
    output.mkdir(parents=True, exist_ok=False)
    if output.is_symlink():
        raise ValueError("unsafe result directory")
    with (output / "result.json").open("x", encoding="utf-8") as file:
        file.write(json.dumps(record, separators=(",", ":")))
    # Upload only when the parser itself has produced a sanitized record,
    # including legitimate red race runs; not arbitrary partial output.
    if os.environ.get("GITHUB_OUTPUT"):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as file:
            file.write("record_ready=true\n")
    print(f"Race part {index + 1}: {'passed' if passed else 'failed'}; {len(expected)} packages")
    return passed


def load_record(path, index, head, rid, attempt):
    if (not path.is_file() or path.is_symlink() or path.parent.is_symlink()
            or path.stat().st_size > 16384):
        raise ValueError("result missing or oversized")
    record = strict_json(path.read_text(encoding="utf-8"))
    if (not isinstance(record, dict) or set(record) != {
            "part", "head", "run", "attempt", "plan", "counts", "total", "passed", "annotations"}
            or type(record["part"]) is not int or record["part"] != index
            or record["head"] != head or record["run"] != rid or record["attempt"] != attempt
            or not isinstance(record["plan"], str) or not DIGEST.fullmatch(record["plan"])
            or not isinstance(record["counts"], list) or len(record["counts"]) != PARTS
            or not all(type(n) is int and n > 0 for n in record["counts"])
            or type(record["total"]) is not int or sum(record["counts"]) != record["total"]
            or type(record["passed"]) is not bool
            or not isinstance(record["annotations"], list) or len(record["annotations"]) > LIMIT
            or (record["passed"] and record["annotations"])):
        raise ValueError("invalid result")
    return record


def aggregate(root, trusted, artifacts, head, rid, attempt, matrix_result, annotate):
    # Four fixed matrix jobs, all of which must succeed. Require distinct
    # records of this exact run, attempt and commit, independently recompute
    # the package partition from the aggregate's exact checkout, and check
    # all package terminal states. Partial reruns have no current-attempt
    # evidence for prior successful parts: rerun all jobs instead.
    records = []
    try:
        entries = inventory(root)
        plan = partition(list(entries))
        expected_plan = plan_digest(plan)
        expected_counts = [len(group) for group in plan]
        expected_dirs = {f"ci-test-part-{attempt}-{index}" for index in range(PARTS)}
        if {p.name for p in artifacts.iterdir()} != expected_dirs:
            raise ValueError("wrong result directory set")
        for index in range(PARTS):
            path = artifacts / f"ci-test-part-{attempt}-{index}" / "result.json"
            if {p.name for p in path.parent.iterdir()} != {"result.json"}:
                raise ValueError("unexpected artifact files")
            records.append(load_record(path, index, head, rid, attempt))
        if any((r["plan"], r["counts"], r["total"]) !=
               (expected_plan, expected_counts, len(entries)) for r in records):
            raise ValueError("shards disagree with exact checkout")
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        print("Required shard evidence missing or inconsistent; rerun all jobs.")
        return False
    if annotate:
        # Revalidate every candidate against the exact source tree and
        # trusted declarations. No raw annotation or arbitrary text is read
        # back into a workflow command.
        policy = SourcePolicy(root, trusted)
        seen = set()
        for record in records:
            for annotation in record["annotations"]:
                if not policy.validate(annotation) or annotation["package"] not in plan[record["part"]]:
                    print("Invalid sanitized annotation.")
                    return False
                key = annotation["package"], annotation["test"]
                if key in seen or len(seen) >= LIMIT:
                    continue
                seen.add(key)
                print(f"::error file={annotation['file']},line={annotation['line']},"
                      f"title={annotation['test']}::{annotation['package']}")
    elif any(r["annotations"] for r in records):
        print("Unexpected fork annotation.")
        return False
    passed = matrix_result == "success" and all(r["passed"] for r in records)
    print(f"Required test: {'passed' if passed else 'failed'}; {PARTS} parts; "
          f"{records[0]['total']} packages")
    return passed


def main():
    action = sys.argv[1]
    root = Path.cwd()
    head = os.environ["CI_HEAD"]
    rid = run_id(os.environ["GITHUB_RUN_ID"])
    attempt = run_id(os.environ["GITHUB_RUN_ATTEMPT"])
    if not SHA.fullmatch(head):
        raise ValueError("invalid head")
    annotate = os.environ.get("CI_ANNOTATE") == "true"
    trusted = Path(os.environ["CI_TRUSTED_ROOT"])
    if action == "part":
        index = int(sys.argv[2])
        if not 0 <= index < PARTS:
            raise ValueError("invalid part")
        return run_part(root, trusted, index, Path(sys.argv[3]), head, rid, attempt, annotate)
    if action == "aggregate":
        return aggregate(root, trusted, Path(sys.argv[2]), head, rid, attempt,
                         os.environ["CI_MATRIX_RESULT"], annotate)
    raise ValueError("invalid action")


if __name__ == "__main__":
    try:
        sys.exit(0 if main() else 1)
    except Exception:
        sys.exit("Required test failed; no raw test or API data printed.")
