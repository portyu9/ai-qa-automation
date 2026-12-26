#!/usr/bin/env python3
"""Reconcile missed deletion of fully merged, unchanged Dependabot branches.

No merge, approval, alert dismissal or protection bypass authority is used. The
controller runs from accepted main, never executes candidate code, and uses an
explicit Git lease because DELETE /git/refs has no expected-SHA precondition.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SHA = re.compile(r"[0-9a-f]{40}")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
BRANCH = re.compile(r"dependabot/[A-Za-z0-9_./-]+")
GRACE = timedelta(hours=24)
MAX_PAGES = 20
MAX_DELETIONS = 10


class Blocked(RuntimeError):
    """Evidence was incomplete, changed, or outside the cleanup contract."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise Blocked(reason)


def sha(value: Any) -> str:
    require(isinstance(value, str) and SHA.fullmatch(value) is not None, "invalid SHA")
    return value


def safe_branch(value: Any) -> str:
    require(
        isinstance(value, str) and BRANCH.fullmatch(value) is not None, "not a Dependabot branch"
    )
    require(not any(part in value for part in ("..", "//", "@{")), "unsafe branch")
    require(
        not any(part.startswith(".") or part.endswith((".", ".lock")) for part in value.split("/")),
        "unsafe branch component",
    )
    require(not value.endswith("/"), "unsafe branch suffix")
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Blocked("API redirect refused")


class Api:
    def __init__(self, repository: str, token: str):
        require(REPOSITORY.fullmatch(repository) is not None, "invalid repository")
        require(bool(token), "missing token")
        self.repository = repository
        self.token = token
        self.opener = urllib.request.build_opener(NoRedirect())

    def get(self, path: str) -> Any:
        require(
            path == "" or (path.startswith("/") and not path.startswith("//")), "invalid API path"
        )
        request = urllib.request.Request(
            f"https://api.github.com/repos/{self.repository}{path}",
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with self.opener.open(request, timeout=30) as response:
            return json.load(response)

    def rows(self, path: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        separator = "&" if "?" in path else "?"
        for page in range(1, MAX_PAGES + 1):
            batch = self.get(f"{path}{separator}per_page=100&page={page}")
            require(
                isinstance(batch, list) and all(isinstance(x, dict) for x in batch),
                "invalid collection",
            )
            rows.extend(batch)
            if len(batch) < 100:
                return rows
        raise Blocked("pagination bound reached; completeness not established")


def open_references(prs: list[dict[str, Any]], repository: str) -> set[str]:
    refs: set[str] = set()
    for pr in prs:
        require(pr.get("state") == "open", "unexpected open PR state")
        for side in ("head", "base"):
            info = pr.get(side)
            require(isinstance(info, dict), "incomplete open PR reference")
            repo = info.get("repo")
            if repo is None and side == "head":  # Deleted fork: cannot name a local ref.
                continue
            require(isinstance(repo, dict), "incomplete open PR repository")
            if repo.get("full_name") == repository:
                require(isinstance(info.get("ref"), str), "missing open PR branch")
                refs.add(info["ref"])
    return refs


def candidate(
    pr: dict[str, Any],
    branch: dict[str, Any],
    repository: str,
    default: str,
    now: datetime,
    references: set[str],
) -> tuple[str, str, int]:
    name = safe_branch(branch.get("name"))
    head = sha((branch.get("commit") or {}).get("sha"))
    require(name != default and name not in references, "branch is still in use")
    require(branch.get("protected") is False, "branch is protected or protection unknown")
    require(pr.get("state") == "closed" and pr.get("merged") is True, "PR is not merged")
    require(
        (pr.get("user") or {}).get("login") == "dependabot[bot]"
        and (pr.get("user") or {}).get("id") == 49699333,
        "not canonical Dependabot",
    )
    for side in ("head", "base"):
        require(
            ((pr.get(side) or {}).get("repo") or {}).get("full_name") == repository,
            "cross-repository PR",
        )
    require(pr["base"].get("ref") == default, "PR did not target default branch")
    require(
        pr["head"].get("ref") == name and pr["head"].get("sha") == head,
        "branch no longer matches merged head",
    )
    sha(pr.get("merge_commit_sha"))
    number = pr.get("number")
    require(
        isinstance(number, int) and not isinstance(number, bool) and number > 0, "invalid PR number"
    )
    stamp = pr.get("merged_at")
    require(isinstance(stamp, str), "missing merge timestamp")
    try:
        merged = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Blocked("invalid merge timestamp") from exc
    require(merged.tzinfo is not None and now - merged >= GRACE, "merge grace period")
    return name, head, number


def ancestry(api: Api, ancestor: str, main: str) -> None:
    result = api.get(f"/compare/{sha(ancestor)}...{sha(main)}")
    require(
        isinstance(result, dict)
        and result.get("status") in ("ahead", "identical")
        and (result.get("merge_base_commit") or {}).get("sha") == ancestor,
        "unique or unproven history; preserve branch",
    )


def current_main(api: Api, default: str, control: str) -> None:
    result = api.get("/branches/" + urllib.parse.quote(default, safe=""))
    require(
        sha((result.get("commit") or {}).get("sha")) == control,
        "accepted main moved; retry on a fresh trusted wake",
    )


def lease_command(repository: str, name: str, expected: str) -> list[str]:
    require(REPOSITORY.fullmatch(repository) is not None, "invalid repository")
    ref = "refs/heads/" + safe_branch(name)
    return [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "credential.helper=",
        "-c",
        "http.followRedirects=false",
        "push",
        "--porcelain",
        f"--force-with-lease={ref}:{sha(expected)}",
        f"https://github.com/{repository}.git",
        f":{ref}",
    ]


def delete_with_lease(api: Api, name: str, expected: str) -> None:
    # A clean bare repository prevents candidate hooks/config from running.
    with tempfile.TemporaryDirectory(prefix="merged-branch-hygiene-") as work:
        askpass = Path(work) / "askpass"
        askpass.write_text(
            '#!/bin/sh\ncase "$1" in\n*Username*) printf "%s\\n" x-access-token;;\n*) printf "%s\\n" "$HYGIENE_TOKEN";;\nesac\n'
        )
        askpass.chmod(0o700)
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("GIT_") and key not in ("GITHUB_TOKEN", "GH_TOKEN")
        }
        env.update(
            {
                "GIT_ASKPASS": str(askpass),
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "HYGIENE_TOKEN": api.token,
            }
        )
        subprocess.run(
            ["git", "init", "--bare", "--quiet", work],
            check=True,
            env=env,
            capture_output=True,
            timeout=30,
        )
        result = subprocess.run(
            lease_command(api.repository, name, expected),
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        # Do not echo transport output; never risk disclosing credentials.
        if result.returncode != 0:
            raise RuntimeError(
                "leased deletion failed; branch preserved; inspect permissions or ref race"
            )


def reconcile(
    api: Api,
    control: str,
    *,
    apply: bool,
    now: datetime | None = None,
    deleter: Callable[[Api, str, str], None] = delete_with_lease,
) -> list[dict[str, Any]]:
    now = now or datetime.now(UTC)
    control = sha(control)
    metadata = api.get("")
    require(
        metadata.get("full_name") == api.repository and metadata.get("archived") is False,
        "repository identity or archive state mismatch",
    )
    require(metadata.get("delete_branch_on_merge") is True, "native branch cleanup disabled")
    default = metadata.get("default_branch")
    require(isinstance(default, str) and bool(default), "missing default branch")
    current_main(api, default, control)
    references = open_references(api.rows("/pulls?state=open"), api.repository)
    branches = api.rows("/branches")
    receipts: list[dict[str, Any]] = []
    deleted = 0
    for branch in branches:
        name = branch.get("name", "")
        if not isinstance(name, str) or not name.startswith("dependabot/"):
            continue
        receipt: dict[str, Any] = {"branch": name, "controlSha": control, "decision": "preserve"}
        receipts.append(receipt)
        try:
            safe_branch(name)
            require(name not in references, "branch is still in use")
            query = urllib.parse.urlencode(
                {
                    "state": "closed",
                    "head": f"{api.repository.split('/')[0]}:{name}",
                    "base": default,
                    "sort": "updated",
                    "direction": "desc",
                }
            )
            summaries = api.rows("/pulls?" + query)
            found = None
            for summary in summaries:
                number = summary.get("number")
                require(
                    isinstance(number, int) and not isinstance(number, bool) and number > 0,
                    "invalid PR summary",
                )
                pr = api.get(f"/pulls/{number}")
                try:
                    found = candidate(pr, branch, api.repository, default, now, references)
                except Blocked:
                    continue
                break
            require(found is not None, "no eligible exact-head merged Dependabot PR")
            name, head, number = found
            ancestry(api, head, control)
            ancestry(api, pr["merge_commit_sha"], control)
            receipt.update({"headSha": head, "pr": number, "mergeSha": pr["merge_commit_sha"]})
            if not apply:
                receipt["decision"] = "eligible-dry-run"
                continue
            require(deleted < MAX_DELETIONS, "per-run deletion limit")
            # Refresh PR state, all consumers, branch and default ref before mutation.
            live_pr = api.get(f"/pulls/{number}")
            live_branch = api.get("/branches/" + urllib.parse.quote(name, safe=""))
            live_refs = open_references(api.rows("/pulls?state=open"), api.repository)
            require(
                candidate(live_pr, live_branch, api.repository, default, now, live_refs) == found,
                "candidate changed during reconciliation",
            )
            require(live_pr["merge_commit_sha"] == pr["merge_commit_sha"], "merge identity changed")
            current_main(api, default, control)
            deleter(api, name, head)
            deleted += 1
            receipt["decision"] = "deleted-with-exact-head-lease"
        except Blocked as exc:
            receipt["reason"] = str(exc)
    return receipts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Delete only proven eligible refs")
    args = parser.parse_args()
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    api = Api(repository, os.environ.get("GITHUB_TOKEN", ""))
    # API root is empty suffix; all other calls are repository-relative paths.
    receipts = reconcile(api, os.environ.get("GITHUB_SHA", ""), apply=args.apply)
    document = json.dumps({"repository": repository, "receipts": receipts}, indent=2)
    print(document)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as handle:
            handle.write("## Merged Dependabot branch hygiene\n```json\n" + document + "\n```\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
