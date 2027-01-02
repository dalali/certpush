#!/usr/bin/env python3
"""Build a bounded, data-only status from GitHub's public repository API."""

import datetime as dt
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlencode

TITLE = "Work status (written by a workflow)"
BOT_ID = 41898282  # Public GitHub Actions app bot account.
WORKFLOWS = ("ci", "pii-check", "e2e-fakes", "e2e-hard",
             "e2e-pfsense", "e2e-truenas", "e2e-xcpng")
SEVERITIES = ("blocking", "high", "medium", "minor", "nit")
MAX_PRS = 20
MAX_TESTS = 20
MAX_PAGES = 100
UNKNOWN = "unknown"
# Fixed vocabulary, not a general Markdown escape. Unknown text is omitted:
# escaping shell/Markdown punctuation alone would still expose names, URLs,
# credentials, or directions for an agent reading this issue.
WORDS = set("""
dalali gpt claudi codex claude classify interrupted mutation receipt receipts
fix fixes correct correction add adds change changes handle preserve reject
accept validate verify validation prevent avoid retry fallback outcome unknown
definite confirmed refusal refusals after acknowledged before during recovery
save binding install installation imported import restart renewal renewals
certificate certificates cert key keys chain chains private public test tests
testing synthetic fixture fixtures fake mock mocked budget deadline timeout
job workflow workflows status work auto merge off actions ci gate gates
read back readback check checks coverage error errors state response replies
reply result results transport cleanup retention update scope scoped safety case cases fixture failure fail failed pass passed success first second third
positive negative wrong expected request requests status timeout close open clean missing
malformed empty nonempty duplicate invalid mismatch match before after timeout cancel cancelled
session login no yes true false keypair pair keychain chain unknown normal error result
server client setup version protocol read write refused definitive partial complete parsed
privacy identity pii fix remove include include flags replay headers redirect redirects
file files docs readme script scripts workflow workflowrun mergecheck gofmt vet staticcheck
strict malformed partial complete incomplete support provider providers
over ssh http https api with without by on in a an the for of to and or
its is as at from while when every step spoiled once use used only always
keep stored find fingerprint writes write enabled disable existing unchanged
full split shard shards annotations annotation summary report counts issue
issues review reviewable plan bounded exact current no more last latest
e2e leaf resource object data netapp ontap ios xe asa ftd palo alto
fortigate fortimanager bigip f5 sonicwall redfish proxmox pve pbs oneview
ome openmanage enterprise kemp checkpoint openssl pem pkcs xml json
""".split())
WORDS.update(p.name for p in (Path(__file__).resolve().parents[1] / "devices").iterdir()
             if p.is_dir() and re.fullmatch(r"[a-z][a-z0-9-]{1,25}", p.name))
# Job names are repository-owned literals or tightly bounded known matrix jobs.
# Never print a new arbitrary job name just because its characters look safe.
JOBS = {"test", "selftest", "pii-check", "staticcheck", "govulncheck",
        "e2e-fakes", "vendors", "hard", "e2e-pebble", "e2e-le-staging",
        "e2e-proxmox (bullseye)", "e2e-proxmox (bookworm)", "e2e-proxmox (trixie)"}
JOBS.update("e2e-" + w for w in WORDS if re.fullmatch(r"[a-z][a-z0-9-]{1,25}", w))
JOBS.update("hard (" + vendor + ")" for vendor in """
adguardhome apisix caddy cockpit dataplane forgejo gitea gitlab grafana haproxy
homeassistant keycloak kong mailcow mikrotik mosquitto npm omv onepanel openwrt
opnsense pdm pfsense pihole pmg portainer proxmox proxmoxbackup rabbitmq redfish
ssh traefik truenas vyos webmin xcpng
""".split())
JOBS.update(("e2e-pihole", "e2e-unifi-os", "e2e-gitlab", "e2e-homeassistant",
             "e2e-rabbitmq", "e2e-mosquitto", "e2e-grafana", "e2e-keycloak",
             "e2e-openwrt", "e2e-vyos", "e2e-cockpit", "e2e-mailcow",
             "e2e-haproxy", "e2e-proxmoxbackup", "e2e-openbmc"))

def number(value):
    if type(value) is not int or not 0 < value <= 2**63 - 1:
        raise ValueError("invalid numeric identifier")
    return value

def timestamp(value):
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
        try:
            dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            return value
        except ValueError:
            pass
    return UNKNOWN

def sha(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{40}", value):
        raise ValueError("invalid commit identifier")
    return value

def safe_text(value, branch=False, allowed_numbers=frozenset()):
    if not isinstance(value, str) or len(value) > 160:
        return "[redacted]"
    text = value
    if branch:
        if not re.fullmatch(r"(?:codex|claude)/[a-zA-Z0-9/-]{1,100}", value):
            return "[redacted]"
        suffix = re.search(r"-([1-9][0-9]{0,5})$", text)
        if suffix:
            if int(suffix[1]) not in allowed_numbers:
                return "[redacted]"
            text = text[:suffix.start()]
    else:
        if not re.fullmatch(r"\[(?:dalali-gpt|dalali-claudi)\] [A-Za-z0-9 #(),:/-]{1,130}", value):
            return "[redacted]"
        refs = re.findall(r"(?<![A-Za-z0-9#])#([1-9][0-9]{0,5})(?![A-Za-z0-9])", text)
        if any(int(ref) not in allowed_numbers for ref in refs) or len(refs) > 3:
            return "[redacted]"
        text = re.sub(r"(?<![A-Za-z0-9#])#([1-9][0-9]{0,5})(?![A-Za-z0-9])", "", text)
        if "#" in text:
            return "[redacted]"
    # Only fixed known project words (including known alphanumeric provider
    # names) and explicitly verified PR/issue references are published.
    # Bare numbers, grouped phone digits, and arbitrary numeric suffixes
    # are not printed.
    for token in re.findall(r"[A-Za-z0-9]+", text):
        if token.lower() not in WORDS:
            return "[redacted]"
    return value

def state(run):
    value = run.get("conclusion") if run.get("status") == "completed" else run.get("status")
    return value if value in {"success", "failure", "cancelled", "skipped", "neutral",
                              "timed_out", "action_required", "stale", "queued",
                              "in_progress", "waiting", "requested", "pending", "startup_failure"} else UNKNOWN

def job_name(job):
    value = job.get("name")
    return value if isinstance(value, str) and value in JOBS else "[other check]"

def known_tests():
    names = set()
    root = Path(__file__).resolve().parents[1]
    for source in root.rglob("*_test.go"):
        if not source.is_file() or source.is_symlink():
            continue
        for match in re.finditer(r"(?m)^func (Test[A-Za-z0-9_]+)\(", source.read_text(encoding="utf-8")):
            names.add(match[1])
    return names

def test_name(annotation, known):

    # Only the structured title, never the annotation message, path, or logs.
    title = annotation.get("title")
    if (annotation.get("annotation_level") == "failure" and isinstance(title, str) and len(title) <= 100
            and re.fullmatch(r"Test[A-Za-z0-9_/]+", title)
            and not re.search(r"\d{7,}", title)):
        parent, *parts = title.split("/")
        if parent not in known:
            return None
        digits = re.findall(r"[0-9]+", "/".join(parts))
        if len(digits) > 1 or any(len(run) > 2 for run in digits):
            return None
        # Only safe, project-known subtest components may appear. A new
        # identifier from PR code could look like a private name or token.
        for part in parts:
            if not part or not all(
                w.lower() in WORDS or re.fullmatch(r"[0-9]{1,2}", w)
                for w in re.findall(r"[A-Z]+(?=[A-Z][a-z]|[0-9_]|$)|[A-Z]?[a-z]+|[0-9]+", part)):
                return None
        return title
    return None

class API:
    def __init__(self, repo):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise ValueError("invalid repository")
        self.repo = repo

    def call(self, path, method="GET", data=None):
        command = ["gh", "api", "--method", method, path,
                   "-H", "Accept: application/vnd.github+json"]
        if data is not None:
            command += ["--input", "-"]
        # No shell expansion, no raw responses/error details in logs.
        result = subprocess.run(command, input=json.dumps(data) if data is not None else None,
                                capture_output=True, text=True, timeout=60, check=False)
        if result.returncode:
            raise RuntimeError("GitHub API request failed")
        return json.loads(result.stdout) if result.stdout.strip() else None

    def get(self, path, **params):
        return self.call("repos/" + self.repo + "/" + path +
                         ("?" + urlencode(params) if params else ""))

    def pages(self, path, key=None, **params):
        result = []
        for page in range(1, MAX_PAGES + 1):
            chunk = self.get(path, per_page=100, page=page, **params)
            chunk = chunk[key] if key else chunk
            if not isinstance(chunk, list):
                raise ValueError("invalid API collection")
            result.extend(chunk)
            if len(chunk) < 100:
                return result
        raise RuntimeError("pagination limit reached")

    def write(self, path, method, data=None):
        return self.call("repos/" + self.repo + "/" + path, method, data)

def latest_run(api, workflow, **params):
    if workflow not in WORKFLOWS:
        raise ValueError("unknown workflow")
    runs = api.get("actions/workflows/" + workflow + ".yml/runs",
                   per_page=1, **params)["workflow_runs"]
    return runs[0] if runs else None

def jobs(api, run):
    return api.pages(f"actions/runs/{number(run['id'])}/jobs", "jobs", filter="latest")

def pii_jobs(api, run):
    # Pin jobs to the selected attempt; "latest" can change during a rerun.
    run_id, attempt = number(run["id"]), number(run["run_attempt"])
    return api.pages(f"actions/runs/{run_id}/attempts/{attempt}/jobs", "jobs")

def matching_check_runs(api, head, repo_id):
    for workflow in WORKFLOWS:
        if workflow == "pii-check":
            # Edited and push runs deliberately have separate groups. GitHub's
            # run API does not establish which action supersedes another run.
            # Inspect every exact matching run, not just the newest edit.
            runs = api.pages("actions/workflows/pii-check.yml/runs", "workflow_runs",
                             head_sha=head, event="pull_request")
            latest = {}
            seen = set()
            for run in runs:
                if (run.get("head_sha") != head or run.get("event") != "pull_request"
                        or (run.get("head_repository") or {}).get("id") != repo_id):
                    continue
                run_id = number(run["id"])
                attempt = number(run["run_attempt"])
                if (run_id, attempt) in seen:
                    raise RuntimeError("ambiguous PII workflow attempt")
                seen.add((run_id, attempt))
                if run_id not in latest or attempt > latest[run_id][0]:
                    latest[run_id] = (attempt, run)
            yield from ((workflow, run) for _, run in latest.values())
        else:
            run = latest_run(api, workflow, head_sha=head, event="pull_request")
            if (run is not None and run.get("head_sha") == head
                    and (run.get("head_repository") or {}).get("id") == repo_id):
                yield workflow, run

def checks(api, head, repo_id, track, known):
    counts = dict(passed=0, running=0, failed=0, held=0)
    failures, holds, tests = set(), set(), set()
    for workflow, run in matching_check_runs(api, head, repo_id):
        track(run.get("updated_at"))
        run_jobs = pii_jobs(api, run) if workflow == "pii-check" else jobs(api, run)
        if not run_jobs and run.get("status") != "completed":
            counts["running"] += 1
        held_before = counts["held"]
        running_before = counts["running"]
        for job in run_jobs:
            track(job.get("completed_at") or job.get("started_at"))
            outcome = state(job)
            if outcome in {"success", "neutral"}:
                counts["passed"] += 1
            elif outcome == "skipped":
                continue
            elif outcome == "cancelled":
                counts["held"] += 1
                holds.add(job_name(job))
            elif job.get("status") != "completed":
                counts["running"] += 1
            else:
                counts["failed"] += 1
                failures.add(job_name(job))
                if job_name(job) != "[other check]" and len(tests) < MAX_TESTS:
                    # The check-run identifier is supplied by the job API,
                    # not assumed equal to the Actions job identifier.
                    link = job.get("check_run_url")
                    prefix = "https://api.github.com/repos/" + api.repo + "/check-runs/"
                    if not isinstance(link, str) or not link.startswith(prefix):
                        continue
                    check_id = link[len(prefix):]
                    if not re.fullmatch(r"[1-9][0-9]{0,18}", check_id):
                        continue
                    for annotation in api.pages(f"check-runs/{number(int(check_id))}/annotations"):
                        name = test_name(annotation, known)
                        if name:
                            tests.add(name)
                        if len(tests) >= MAX_TESTS:
                            break
        if (workflow == "pii-check" and run.get("status") != "completed"
                and run_jobs and counts["running"] == running_before):
            counts["running"] += 1
        if state(run) == "cancelled" and counts["held"] == held_before:
            # A cancelled run can lack a cancelled job receipt (or jobs at all).
            # It is still held; do not present the completed jobs as all-green.
            counts["held"] += 1
            holds.add(workflow)
    return (f"{counts['passed']} passed, {counts['running']} running, "
            f"{counts['failed']} failed" +
            (" (" + ", ".join(sorted(failures)) + ")" if failures else "") +
            f", {counts['held']} held" +
            (" (" + ", ".join(sorted(holds)) + ")" if holds else "") +
            ("; tests " + ", ".join(sorted(tests)) if tests else ""))

def owned_pr(pr, repo_id):
    head = pr.get("head") or {}
    repo = head.get("repo") or {}
    return (repo.get("id") == repo_id and repo.get("fork") is False
            and (pr.get("base", {}).get("repo") or {}).get("id") == repo_id)

def merged_pr_number(api, commit, repo_id):
    # GitHub supplies commit-to-PR association metadata. Never infer attribution
    # by parsing commit messages, PR titles, bodies or other contributed text.
    # https://docs.github.com/en/rest/commits/commits#list-pull-requests-associated-with-a-commit
    commit = sha(commit)
    candidates = []
    for pr in api.pages("commits/" + commit + "/pulls"):
        if (owned_pr(pr, repo_id) and pr.get("state") == "closed"
                and timestamp(pr.get("merged_at")) != UNKNOWN
                and (pr.get("base") or {}).get("ref") == "main"
                and pr.get("merge_commit_sha") == commit):
            candidates.append(number(pr["number"]))
    # Multiple candidates, even duplicate records, cannot prove attribution.
    return candidates[0] if len(candidates) == 1 else None

def bot_owned(issue):
    user = issue.get("user") or {}
    return (issue.get("title") == TITLE and user.get("login") == "github-actions[bot]"
            and user.get("type") == "Bot" and user.get("id") == BOT_ID
            and "pull_request" not in issue)

def select_issue(issues):
    candidates = [i for i in issues if bot_owned(i)]
    if len(candidates) > 1:
        raise RuntimeError("ambiguous status issue")
    return candidates[0] if candidates else None

def status(api, repo_id, issues, now, known=None):
    if known is None:
        known = known_tests()
    times = []
    def track(value):
        value = timestamp(value)
        if value != UNKNOWN:
            times.append(value)
        return value

    commits = api.get("commits", sha="main", per_page=5)
    lines = ["Main (last five commits):"]
    for commit in commits:
        data = commit["commit"]
        head = sha(commit["sha"])
        merged = merged_pr_number(api, head, repo_id)
        lines.append(f"- {head[:8]} " +
                     (f"PR {merged} " if merged is not None else "PR unknown ") +
                     track(data.get("committer", {}).get("date")))
    main_head = sha(commits[0]["sha"])
    runs = api.get("actions/workflows/ci.yml/runs", per_page=20, branch="main",
                   head_sha=main_head)["workflow_runs"]
    run = next((r for r in runs if r.get("head_sha") == main_head
                and (r.get("head_repository") or {}).get("id") == repo_id
                and r.get("head_branch") == "main"
                and r.get("event") in {"push", "schedule", "workflow_dispatch"}), None)
    lines.append(f"Main CI ({main_head[:8]}): " + (("held (cancelled)" if state(run) == "cancelled" else state(run)) + " " +
                 track(run.get("updated_at")) if run else "no matching run"))
    lines.append("Open pull requests:")
    prs = api.pages("pulls", state="open")
    allowed_numbers = {number(i["number"]) for i in issues + prs}
    # GitHub's recent repository events may lag or omit older pushes. Only
    # accept a PushEvent for the exact head and ref, and show unknown otherwise.
    pushes = {}
    if any(owned_pr(pr, repo_id) for pr in prs[:MAX_PRS]):
        for page in range(1, 4):  # GitHub's Events API retains at most 300.
            events = api.get("events", per_page=100, page=page)
            for event in events:
                if event.get("type") == "PushEvent":
                    payload = event.get("payload") or {}
                    ref, head = payload.get("ref"), payload.get("head")
                    if isinstance(ref, str) and isinstance(head, str):
                        when = timestamp(event.get("created_at"))
                        if when != UNKNOWN:
                            pushes[(ref, head)] = max(when, pushes.get((ref, head), ""))
            if len(events) < 100:
                break
    for pr in prs[:MAX_PRS]:
        pr_number = number(pr["number"])
        if not owned_pr(pr, repo_id):
            lines.append(f"- PR {pr_number}: from a fork")
            continue
        head = sha(pr["head"]["sha"])
        # REST's head commit time is a useful proxy, not a push-event time.
        head_commit = api.get("commits/" + head)["commit"]
        changed = track(head_commit.get("committer", {}).get("date"))
        track(pr.get("updated_at"))
        detail = api.get(f"pulls/{pr_number}")
        if (not owned_pr(detail, repo_id) or detail.get("state") != "open"
                or detail.get("head", {}).get("sha") != head):
            lines.append(f"- PR {pr_number}: changed during scan")
            continue
        title = safe_text(detail.get("title"), allowed_numbers=allowed_numbers)
        ref = detail["head"].get("ref")
        branch = safe_text(ref, branch=True, allowed_numbers=allowed_numbers)
        pushed = pushes.get(("refs/heads/" + ref, head), UNKNOWN) if isinstance(ref, str) else UNKNOWN
        track(pushed)
        auto = "on" if detail.get("auto_merge") else "off"
        draft = "draft" if detail.get("draft") is True else "ready"
        lines.append(f"- PR {pr_number}: {title}; {branch}; {head}; {draft}; "
                     f"last observed push {pushed}; head commit {changed}; auto-merge {auto}; {checks(api, head, repo_id, track, known)}")
    if len(prs) > MAX_PRS:
        lines.append(f"- {len(prs) - MAX_PRS} further pull requests omitted")
    counts = dict.fromkeys(SEVERITIES, 0)
    for issue in issues:
        if "pull_request" in issue or issue.get("state") != "open" or bot_owned(issue):
            continue
        track(issue.get("updated_at"))
        labels = {label.get("name") for label in issue.get("labels", [])}
        for severity in SEVERITIES:
            counts[severity] += ("severity:" + severity in labels)
    lines.append("Open issues: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    lines.append("Latest scheduled workflows:")
    for workflow in WORKFLOWS:
        run = latest_run(api, workflow, event="schedule")
        if not run:
            lines.append(f"- {workflow}: none")
            continue
        failure_names = {job_name(j) for j in jobs(api, run)
                         if j.get("status") == "completed"
                         and state(j) not in {"success", "skipped", "neutral"}}
        lines.append(f"- {workflow}: {state(run)} {track(run.get('updated_at'))}" +
                     (" (" + ", ".join(sorted(failure_names)) + ")" if failure_names else ""))
    forks = api.pages("forks", sort="newest")
    pushed = [track(f.get("pushed_at")) for f in forks]
    lines.append(f"Forks: {len(forks)}; newest push " + max(
        (v for v in pushed if v != UNKNOWN), default=UNKNOWN))
    return "\n".join([f"Written: {now}", "Newest observed change: " +
                      max(times, default=UNKNOWN)] + lines) + "\n"

def publish(api, issues, body):
    issue = select_issue(issues)
    if issue is None:
        issue = api.write("issues", "POST", {"title": TITLE, "body": "Status initialization."})
        if select_issue([issue]) is None:
            raise RuntimeError("unexpected issue author")
    issue_id = number(issue["number"])
    # Re-read and validate immediately before issuing writes. Lock before
    # updating so no contributor can comment on the generated content.
    current = api.get(f"issues/{issue_id}")
    if select_issue([current]) is None or number(current["number"]) != issue_id:
        raise RuntimeError("status issue changed")
    if current.get("locked") is not True:
        api.write(f"issues/{issue_id}/lock", "PUT", {})
    if current.get("state") != "closed":
        api.write(f"issues/{issue_id}", "PATCH", {"state": "closed"})
    current = api.get(f"issues/{issue_id}")
    if (not bot_owned(current) or number(current["number"]) != issue_id
            or current.get("state") != "closed" or current.get("locked") is not True
            or current.get("comments") != 0):
        # Creation and locking cannot be atomic. Never publish beside an
        # outsider's comment, and never delete comments to clear this gate.
        raise RuntimeError("status issue is not closed, locked and comment-free")
    api.write(f"issues/{issue_id}", "PATCH", {"body": body})
    current = api.get(f"issues/{issue_id}")
    if (select_issue([current]) is None or current.get("state") != "closed"
            or current.get("locked") is not True or current.get("comments") != 0
            or current.get("body") != body):
        raise RuntimeError("status issue not verified")

def main():
    if len(sys.argv) != 2 or sys.argv[1] != "publish":
        raise ValueError("expected publish")
    api = API(os.environ["GITHUB_REPOSITORY"])
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    repo_id = number(event["repository"]["id"])
    if (os.environ.get("GITHUB_REF") != "refs/heads/main"
            or event["repository"].get("default_branch") != "main"
            or event["repository"].get("full_name") != api.repo):
        raise ValueError("untrusted workflow ref")
    issues = api.pages("issues", state="all")
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = status(api, repo_id, issues, now)
    if len(body) > 12000:
        raise RuntimeError("status exceeds size limit")
    publish(api, issues, body)

if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Work status failed; no raw API data was printed.")
