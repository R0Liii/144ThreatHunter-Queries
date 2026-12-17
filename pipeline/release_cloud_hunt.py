"""Publish eligible hosted ThreatHunter drafts serially from a trusted runner checkout."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time

from pipeline import render, validate
from pipeline.common import ROOT, load_hunt

REPO = "R0Liii/144ThreatHunter-Queries"
OWNER = "R0Liii"
# One branch per hunt. Date-only branches are still eligible for outstanding drafts.
BRANCH = re.compile(r"hunt/cloud/(\d{4}-\d{2}-\d{2})(?:-([0-9]{4}))?")
GENERATED = {"README.md", "feed/hunts.json", "index/by-platform.md", "index/by-technique.md"}
HUNT_FILES = {"examples.json", "hunt.yml", "query.kql", "query.sigma.yml", "README.md"}
FIELDS = "number,author,baseRefName,headRefName,headRefOid,isCrossRepository,isDraft,labels,reviewDecision,state,url"


def run(*args: str) -> str:
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def gh(*args: str):
    return json.loads(run("gh", *args))


def eligible(pr: dict) -> bool:
    labels = {label["name"].casefold() for label in pr["labels"]}
    return (
        pr["state"] == "OPEN" and pr["baseRefName"] == "main"
        and not pr["isCrossRepository"] and (pr["author"] or {}).get("login") == OWNER
        and BRANCH.fullmatch(pr["headRefName"]) is not None and "daily-hunt" in labels
        and not labels & {"hold", "do-not-merge"} and pr["reviewDecision"] != "CHANGES_REQUESTED"
    )


def check_identity(branch: str, meta: dict) -> None:
    match = BRANCH.fullmatch(branch)
    if not match or str(meta["date"]) != match[1]:
        raise RuntimeError("Cloud branch and hunt date must match")
    if match[2] and meta["id"] != f"TH-{match[1][:4]}-{match[2]}":
        raise RuntimeError("Cloud branch and hunt ID must match")


def hunt_scope(base: str, head: str, branch: str) -> str:
    day = BRANCH.fullmatch(branch).group(1)
    path_pattern = re.compile(rf"(hunts/{day[:4]}/{day}-[a-z0-9-]+)/([^/]+)")
    diff = run("git", "diff", "--no-renames", "--name-status", "-z", f"{base}...{head}")
    changes = diff.removesuffix("\0").split("\0") if diff else []
    folders = set()
    files = set()
    for status, path in zip(changes[::2], changes[1::2], strict=True):
        if path in GENERATED and status == "M":
            if not run("git", "ls-tree", head, "--", path).startswith("100644 blob "):
                raise RuntimeError(f"Expected a regular generated file: {path}")
            continue
        match = path_pattern.fullmatch(path)
        if status != "A" or not match or match[2] not in HUNT_FILES:
            raise RuntimeError(f"Out-of-scope change: {status} {path}")
        if not run("git", "ls-tree", head, "--", path).startswith("100644 blob "):
            raise RuntimeError(f"Expected a regular hunt file: {path}")
        folders.add(match[1])
        files.add(match[2])
    if len(folders) != 1 or not {"hunt.yml", "query.kql", "examples.json"} <= files:
        raise RuntimeError("A cloud PR must add one hunt with metadata, KQL and synthetic examples")
    return folders.pop()


def validation_runs(pr: dict) -> list[dict]:
    result = gh("api", "--method", "GET", f"repos/{REPO}/actions/workflows/validate.yml/runs",
                "-f", "head_sha=" + pr["headRefOid"], "-f", "per_page=30")
    return [
        item for item in result["workflow_runs"]
        if item["head_sha"] == pr["headRefOid"] and item["head_branch"] == pr["headRefName"]
        and (item.get("head_repository") or {}).get("full_name") == REPO
        and item["event"] in {"pull_request", "workflow_dispatch"}
    ]


def wait_for_validation(pr: dict) -> bool:
    for attempt in range(19):
        checks = [
            item for item in validation_runs(pr)
            if item["status"] not in {"waiting", "action_required"}
            and item["conclusion"] != "action_required"
        ]
        completed = [item for item in checks if item["status"] == "completed"]
        if completed:
            print(f"Validation of {pr['headRefOid']}: {completed[0]['conclusion']} ({completed[0]['html_url']})")
            return completed[0]["conclusion"] == "success"
        if attempt == 0 and not checks:
            run("gh", "workflow", "run", "validate.yml", "--ref", pr["headRefName"], "--repo", REPO)
            print(f"Requested checks for {pr['url']} at {pr['headRefOid']}.")
        if attempt < 18:
            time.sleep(5)
    print(f"Validation is still pending for {pr['url']}. The scheduled release check will retry.")
    return False


def prepare(pr: dict, base: str, folder: str) -> str:
    head = pr["headRefOid"]
    branch = pr["headRefName"]
    run("git", "switch", "--detach", head)
    stale = run("git", "merge-base", base, head) != base
    if stale:
        result = subprocess.run(["git", "merge", "--no-commit", "--no-ff", base], cwd=ROOT)
        if result.returncode:
            conflicts = run("git", "diff", "--name-only", "--diff-filter=U").splitlines()
            if not conflicts or not set(conflicts) <= GENERATED:
                raise RuntimeError("Only merge conflicts in generated files can be refreshed")
            run("git", "checkout", "--theirs", "--", *conflicts)
            run("git", "add", "--", *conflicts)

    hunt = load_hunt(ROOT / folder)
    check_identity(branch, hunt.meta)
    if (hunt.meta["status"], hunt.meta["validated"]) != ("experimental", "syntax"):
        raise RuntimeError("Cloud hunts require experimental status and syntax validation metadata")
    code = validate._strip_kql(hunt.kql)
    if not validate.TIME_FILTER.search(code) or re.search(
        r"(^|;)\s*\.|\b(externaldata|evaluate|execute|http_request|getsecret)\b", code, re.I
    ):
        raise RuntimeError("Cloud KQL must use bounded, read-only log analytics")
    render.main()
    if validate.main([]):
        raise RuntimeError("Repository hunt validation failed")

    prior_feed = json.loads(run("git", "show", f"{base}:feed/hunts.json"))["hunts"]
    new_feed = json.loads((ROOT / "feed/hunts.json").read_text(encoding="utf-8"))["hunts"]
    existing = [entry for entry in new_feed if entry["id"] != hunt.meta["id"]]
    if existing != prior_feed or len(new_feed) != len(prior_feed) + 1:
        raise RuntimeError("The refreshed feed must preserve all published hunts and add exactly one hunt")

    if not stale and not run("git", "status", "--porcelain"):
        return head
    run("git", "add", "--", *sorted(GENERATED), f"{folder}/README.md")
    run("git", "diff", "--cached", "--check")
    run("git", "commit", "-m", f"Render {hunt.meta['id']} for cloud release")
    prepared = run("git", "rev-parse", "HEAD")
    hunt_scope(base, prepared, branch)
    run("git", "push", "origin", f"HEAD:refs/heads/{branch}")
    print(f"Rendered {pr['url']} at {prepared}.")
    return prepared


def release(pr: dict) -> bool:
    number = str(pr["number"])
    branch, head = pr["headRefName"], pr["headRefOid"]
    tracking_ref = f"refs/remotes/origin/{branch}"
    run("git", "fetch", "origin", "main", f"refs/heads/{branch}:{tracking_ref}")
    if run("git", "rev-parse", tracking_ref) != head:
        return False
    base = run("git", "rev-parse", "origin/main")
    folder = hunt_scope(base, head, branch)
    if not wait_for_validation(pr):
        return False
    prepared = prepare(pr, base, folder)
    if prepared != head and not wait_for_validation({**pr, "headRefOid": prepared}):
        return False
    head = prepared

    if pr["isDraft"]:
        run("gh", "pr", "ready", number, "--repo", REPO)
    current = gh("pr", "view", number, "--repo", REPO, "--json", FIELDS)
    current_main = gh("api", "--method", "GET", f"repos/{REPO}/branches/main")["commit"]["sha"]
    if not eligible(current) or current["isDraft"] or current["headRefOid"] != head or current_main != base:
        return False
    result = gh("api", "--method", "PUT", f"repos/{REPO}/pulls/{number}/merge",
                "-f", f"sha={head}", "-f", "merge_method=squash")
    if not result["merged"]:
        raise RuntimeError(f"GitHub did not merge {pr['url']}")
    print(f"Merged {pr['url']} at {result['sha']}.")
    run("gh", "workflow", "run", "publish.yml", "--ref", "main", "--repo", REPO)
    return True


def main() -> None:
    queue = gh("pr", "list", "--repo", REPO, "--state", "open", "--label", "daily-hunt", "--json", FIELDS)
    queue = sorted((pr for pr in queue if eligible(pr)), key=lambda pr: pr["number"])
    if os.environ.get("DRY_RUN", "").lower() == "true":
        print(f"Dry run found {len(queue)} eligible cloud pull requests.")
        return
    if not queue:
        print("No eligible cloud hunt pull requests.")
        return

    run("git", "config", "user.name", "github-actions[bot]")
    run("git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    failure = None
    for pr in queue:
        try:
            # Each release fetches main again and validates its own exact revision.
            # A same-day queue can contain several independent hunts.
            release(pr)
        except (RuntimeError, subprocess.CalledProcessError) as exc:
            print(f"Release of {pr['url']} failed: {exc}")
            failure = exc
            # This checkout belongs to a disposable hosted runner.
            run("git", "reset", "--hard")
            run("git", "clean", "-fd", "--", "hunts")
    if failure:
        raise RuntimeError("A cloud hunt could not be released") from failure


if __name__ == "__main__":
    main()
