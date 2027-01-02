#!/usr/bin/env python3
"""Manual projection of own open PRs. Only bounded facts enter public logs."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.request

REPO = "dalali/certpush"
SHA = re.compile(r"[0-9a-f]{40}")
MAX_PRS = 4
TRUSTED = Path(__file__).resolve().parent.parent
STATICCHECK_MODULE = "honnef.co/go/tools/cmd/staticcheck"
STATICCHECK_VERSION = "v0.8.2"
DEVNULL = subprocess.DEVNULL


class PrivacyFailure(ValueError):
    pass


def require(condition):
    if not condition:
        raise ValueError("invalid merge-check input or state")


def numbers(value):
    require(isinstance(value, str) and len(value) <= 43)
    require(re.fullmatch(r"[1-9][0-9]{0,9}(?: +[1-9][0-9]{0,9}){0,3}", value))
    result = [int(x) for x in value.split()]
    require(len(result) <= MAX_PRS and len(set(result)) == len(result))
    return result


def sha(value):
    require(isinstance(value, str) and SHA.fullmatch(value))
    return value


def own_repo(repo, repo_id):
    return isinstance(repo, dict) and repo.get("full_name") == REPO and repo.get("id") == repo_id


def pr_head(data, number, repo_id):
    require(type(data["number"]) is int and data["number"] == number
            and data["state"] == "open" and data.get("merged_at") is None)
    require(own_repo(data["base"]["repo"], repo_id) and data["base"]["ref"] == "main")
    require(own_repo(data["head"]["repo"], repo_id))
    require(data["head"]["ref"] != "main")
    return sha(data["head"]["sha"])


def api(path):
    # Never follow a redirect carrying credentials; these fixed API routes
    # resolve directly for this repository. No arbitrary URL is accepted.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    request = urllib.request.Request(
        "https://api.github.com/repos/" + REPO + "/" + path,
        headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"],
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28"},
    )
    with urllib.request.build_opener(NoRedirect).open(request, timeout=20) as response:
        require(response.status == 200)
        body = response.read(2_000_001)
        require(len(body) <= 2_000_000)
        return json.loads(body)


def identity(text):
    # The repository's trusted working agreement defines the synthetic
    # identity. Parse only its literal Git configuration declarations,
    # never execute them or consult the projected branch.
    names = re.findall(r"(?m)^git config user[.]name ([^\n]+)$", text)
    emails = re.findall(r"(?m)^git config user[.]email ([^\n]+)$", text)
    require(len(names) == len(emails) == 1 and names[0] == "dalali-gpt")
    require(emails[0].split("@") == ["noreply", "openai.com"])
    return names[0], emails[0]


def child_env():
    # No workflow command files, token, secrets, deploy credentials, or
    # checkout auth reach the projected programs. Git/Go ordinary local
    # settings are sufficient for a public repository.
    result = {k: os.environ[k] for k in (
        "PATH", "HOME", "TMPDIR", "TEMP", "TMP", "GOROOT", "GOPATH",
        "GOMODCACHE", "GOCACHE", "GOTOOLCHAIN", "STATICCHECK_CACHE",
    ) if k in os.environ}
    name, email = identity((TRUSTED / "sub-agent.md").read_text(encoding="utf-8"))
    result.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                  GIT_TERMINAL_PROMPT="0", GIT_AUTHOR_NAME=name,
                  GIT_AUTHOR_EMAIL=email,
                  GIT_COMMITTER_NAME=name,
                  GIT_COMMITTER_EMAIL=email, GOTELEMETRY="off",
                  GOTOOLCHAIN="local", LC_ALL="C")
    return result


def run(args, cwd, *, capture=False, data=None):
    return subprocess.run(args, cwd=cwd, env=child_env(), input=data,
                          stdin=DEVNULL if data is None else None,
                          stdout=subprocess.PIPE if capture else DEVNULL,
                          stderr=DEVNULL, check=True).stdout


def git(cwd, *args, capture=False):
    return run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd, capture=capture)


def object_sha(cwd, ref):
    return sha(git(cwd, "rev-parse", "--verify", ref, capture=True).decode().strip())


def fetch(cwd, remote, ref, expected):
    git(cwd, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", remote, ref)
    require(object_sha(cwd, "FETCH_HEAD^{commit}") == expected)


def privacy(trusted, source, base, head):
    try:
        run(["bash", str(trusted / ".github/pii-check.sh"), base, head], source)
    except (OSError, subprocess.SubprocessError):
        raise PrivacyFailure("privacy check failed") from None


def project(trusted, source, remote, main, heads):
    # A standalone checkout so candidate paths cannot replace trusted scripts.
    git(trusted, "clone", "--quiet", "--no-checkout", "--no-hardlinks", str(trusted), str(source))
    fetch(source, remote, "refs/heads/main", main)
    git(source, "checkout", "--quiet", "--detach", main)
    for number, head in heads:
        fetch(source, remote, f"refs/pull/{number}/head", head)
        base = object_sha(source, "HEAD")
        fork = sha(git(source, "merge-base", main, head, capture=True).decode().strip())
        privacy(trusted, source, fork, head)
        git(source, "merge", "--quiet", "--no-ff", "--no-edit", "--no-stat", head)
        # Includes the synthetic merge commit, so conflict-resolved added
        # lines and metadata are checked as well as the original PR commits.
        privacy(trusted, source, base, object_sha(source, "HEAD"))
    return object_sha(source, "HEAD^{tree}")


def resolve(trusted, event):
    require(os.environ["GITHUB_REF"] == "refs/heads/main")
    require(os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch")
    require(object_sha(trusted, "HEAD") == sha(os.environ["GITHUB_SHA"]))
    repo_id = event["repository"]["id"]
    require(type(repo_id) is int and repo_id > 0)
    require(own_repo(event["repository"], repo_id))
    require(event["repository"]["default_branch"] == "main")
    selected = numbers(event["inputs"]["pull_requests"])
    main = sha(api("branches/main")["commit"]["sha"])
    heads = [(n, pr_head(api(f"pulls/{n}"), n, repo_id)) for n in selected]
    return repo_id, main, heads


def verify_refs(repo_id, main, heads):
    # Fail closed if a ref moved or the PR was closed during projection.
    require(sha(api("branches/main")["commit"]["sha"]) == main)
    require(heads == [(n, pr_head(api(f"pulls/{n}"), n, repo_id)) for n, _ in heads])


def summary(lines, mode="a"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], mode, encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")


def gate(source, commands, empty=False):
    try:
        for command in commands:
            if run(command, source, capture=empty) and empty:
                return False
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def staticcheck_gate(trusted, source):
    try:
        run(["go", "install", f"{STATICCHECK_MODULE}@{STATICCHECK_VERSION}"], trusted)
        gopath = run(["go", "env", "GOPATH"], trusted, capture=True).decode().strip()
        require(bool(gopath))
        executable = str(Path(gopath.split(os.pathsep)[0]) / "bin/staticcheck")
        return gate(source, [[executable, "./..."], [executable, "-tags=e2e", "./..."]])
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def gates(source, trusted=None):
    if trusted is None:
        trusted = Path(__file__).resolve().parent.parent
    checks = [
        ("gofmt", [["gofmt", "-l", "."]], True),
        ("vet", [["go", "vet", "./..."], ["go", "vet", "-tags=e2e", "./..."]], False),
        ("staticcheck", None, False),
        ("race", [["go", "test", "-race", "-count=1", "./..."]], False),
    ]
    results = []
    for label, commands, empty in checks:
        ok = staticcheck_gate(trusted, source) if label == "staticcheck" else gate(source, commands, empty)
        results.append(ok)
        summary([f"{label}: {'pass' if ok else 'fail'}"])
    return all(results)


def main():
    trusted = Path(__file__).resolve().parent.parent
    source = Path(os.environ["RUNNER_TEMP"]) / "merge-check-source"
    if sys.argv[1:] == ["prepare"]:
        try:
            with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as stream:
                event = json.load(stream)
            repo_id, base, heads = resolve(trusted, event)
        except Exception:
            summary(["input/ref validation: fail", "merge/privacy/gofmt/vet/staticcheck/race: not run"], "w")
            return 1
        summary([f"main: {base}", "PR heads: " + " ".join(f"#{n} {h}" for n, h in heads)], "w")
        try:
            tree = project(trusted, source, f"https://github.com/{REPO}.git", base, heads)
            verify_refs(repo_id, base, heads)
        except PrivacyFailure:
            summary(["tree: not established", "merge: incomplete; privacy: fail",
                     "gofmt/vet/staticcheck/race: not run"])
            return 1
        except Exception:
            summary(["tree: not established", "merge/ref verification: fail; privacy: incomplete",
                     "gofmt/vet/staticcheck/race: not run"])
            return 1
        summary([f"tree: {tree}", "merge: pass; privacy: pass (local checks; no name deny list)"])
        return 0
    if sys.argv[1:] == ["gates"]:
        return 0 if gates(source) else 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
