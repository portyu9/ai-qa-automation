#!/usr/bin/env python3
"""Bounded, fail-closed cleanup of fully integrated, unchanged owner PR heads.

Runs only from the accepted-main protected merger or its independent post-merge-
qualified cleanup job. Never deletes a branch based on its name alone.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

from auto_trusted_preflight import (
    EXPECTED_DEFAULT_BRANCH,
    EXPECTED_OWNER,
    EXPECTED_OWNER_ID,
    EXPECTED_REPOSITORY,
    GitHubAPI,
    _current_main,
    _require_dict,
    _require_sha,
)

SAFE_BRANCH = re.compile(r"[A-Za-z0-9_.\-/]+", flags=re.ASCII)
IMMUTABLE_BRANCHES = frozenset({"main", "generated", "activity-metrics"})
API_ROOT = "https://api.github.com"


def safe_branch(name: Any) -> bool:
    return (
        isinstance(name, str)
        and SAFE_BRANCH.fullmatch(name) is not None
        and name not in IMMUTABLE_BRANCHES
        and not name.startswith("/")
        and not name.endswith("/")
        and "//" not in name
        and all(part not in {".", ".."} for part in name.split("/"))
    )


def eligible_closed_owner_pr(pr: Any, *, name: str, sha: str) -> bool:
    if not isinstance(pr, dict):
        return False
    user, head, base = pr.get("user"), pr.get("head"), pr.get("base")
    return bool(
        pr.get("state") == "closed"
        and isinstance(pr.get("merged_at"), str)
        and pr["merged_at"]
        and isinstance(pr.get("merge_commit_sha"), str)
        and re.fullmatch(r"[0-9a-f]{40}", pr["merge_commit_sha"])
        and isinstance(user, dict)
        and user.get("login") == EXPECTED_OWNER
        and user.get("id") == EXPECTED_OWNER_ID
        and user.get("type") == "User"
        and isinstance(head, dict)
        and head.get("ref") == name
        and head.get("sha") == sha
        and isinstance(head.get("repo"), dict)
        and head["repo"].get("full_name") == EXPECTED_REPOSITORY
        and isinstance(base, dict)
        and base.get("ref") == EXPECTED_DEFAULT_BRANCH
        and isinstance(base.get("repo"), dict)
        and base["repo"].get("full_name") == EXPECTED_REPOSITORY
    )


def fully_integrated(comparison: Any, *, main_sha: str, subject_sha: str) -> bool:
    """GitHub compare base=main, head=old-branch must contain zero unique commits."""
    return bool(
        isinstance(comparison, dict)
        and comparison.get("status") in {"behind", "identical"}
        and type(comparison.get("ahead_by")) is int
        and comparison["ahead_by"] == 0
        and type(comparison.get("behind_by")) is int
        and comparison["behind_by"] >= 0
        and isinstance(comparison.get("base_commit"), dict)
        and comparison["base_commit"].get("sha") == main_sha
        and isinstance(comparison.get("merge_base_commit"), dict)
        and comparison["merge_base_commit"].get("sha") == subject_sha
    )


def _live_branch(api: Any, name: str) -> dict[str, Any]:
    path = urllib.parse.quote(name, safe="/")
    return _require_dict(
        api.get(f"/repos/{EXPECTED_REPOSITORY}/branches/{path}"),
        label="live merged owner branch",
    )


def _live_open_heads(api: Any) -> set[str]:
    rows = api.list_all(f"/repos/{EXPECTED_REPOSITORY}/pulls?state=open&base=main", max_pages=3)
    heads = set()
    for row in rows:
        pr = _require_dict(row, label="live open PR")
        head = _require_dict(pr.get("head"), label="live open PR head")
        repo = _require_dict(head.get("repo"), label="live open PR repository")
        if repo.get("full_name") == EXPECTED_REPOSITORY:
            name = head.get("ref")
            if not isinstance(name, str) or not name:
                raise ValueError("open PR head is malformed")
            heads.add(name)
    return heads


def _delete_ref(token: str, name: str) -> None:
    if not token or not safe_branch(name):
        raise ValueError("delete requires a trusted token and safe branch ref")
    # The GitHub REST DELETE-ref API offers no conditional SHA lease. The
    # final live ref check below minimizes (but cannot eliminate) that race.
    path = urllib.parse.quote(name, safe="/")
    request = urllib.request.Request(
        f"{API_ROOT}/repos/{EXPECTED_REPOSITORY}/git/refs/heads/{path}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "yp-merged-owner-branch-reconciliation",
        },
        method="DELETE",
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status != 204:
                raise ValueError("GitHub did not acknowledge merged-branch deletion")
    except urllib.error.HTTPError as exc:
        # A native GitHub auto-delete race is a harmless already-absent ref.
        if exc.code != 404:
            raise RuntimeError(f"merged-branch delete refused: HTTP {exc.code}") from exc


def reconcile_integrated_owner_branches(
    api: Any,
    token: str,
    main_sha: str,
    *,
    delete_ref: Callable[[str, str], None] = _delete_ref,
) -> dict[str, int]:
    """Delete only heads already integrated into the *unchanged* accepted main."""
    _require_sha(main_sha, label="cleanup accepted main")
    if not token or _current_main(api) != main_sha:
        raise ValueError("cleanup must run against exact unchanged trusted main")
    branches = api.list_all(f"/repos/{EXPECTED_REPOSITORY}/branches", max_pages=3)
    open_heads = _live_open_heads(api)
    deleted = 0
    preserved = 0
    for summary in branches:
        branch = _require_dict(summary, label="branch inventory")
        name = branch.get("name")
        if not safe_branch(name) or name in open_heads or branch.get("protected") is not False:
            continue
        sha = _require_sha(
            _require_dict(branch.get("commit"), label="branch commit").get("sha"),
            label="branch commit SHA",
        )
        # This GitHub REST endpoint independently binds a commit to its PR(s);
        # refuse ambiguous associations rather than infer from a branch name.
        related = api.get(f"/repos/{EXPECTED_REPOSITORY}/commits/{sha}/pulls?per_page=100")
        if not isinstance(related, list) or len(related) != 1:
            preserved += 1
            continue
        pr = related[0]
        if not eligible_closed_owner_pr(pr, name=name, sha=sha):
            preserved += 1
            continue
        number = pr.get("number")
        if type(number) is not int or number <= 0:
            raise ValueError("merged owner PR number is malformed")
        merge_sha = _require_sha(pr["merge_commit_sha"], label="merged commit")
        comparison = api.get(f"/repos/{EXPECTED_REPOSITORY}/compare/{main_sha}...{sha}")
        merged_comparison = api.get(
            f"/repos/{EXPECTED_REPOSITORY}/compare/{main_sha}...{merge_sha}"
        )
        if not (
            fully_integrated(comparison, main_sha=main_sha, subject_sha=sha)
            and fully_integrated(merged_comparison, main_sha=main_sha, subject_sha=merge_sha)
        ):
            preserved += 1
            continue
        # Recheck exact immutable source PR and the branch just before deletion.
        detail = _require_dict(
            api.get(f"/repos/{EXPECTED_REPOSITORY}/pulls/{number}"),
            label="live merged PR",
        )
        try:
            current = _live_branch(api, name)
        except RuntimeError as exc:
            # Native GitHub branch auto-delete can race an inventory read.
            # Only an exact 404 for this already-verified ref is benign.
            missing = (
                f"GitHub API GET failed with HTTP 404: "
                f"/repos/{EXPECTED_REPOSITORY}/branches/{urllib.parse.quote(name, safe='/')}"
            )
            if str(exc) == missing:
                continue
            raise
        if (
            not eligible_closed_owner_pr(detail, name=name, sha=sha)
            or detail["merge_commit_sha"] != merge_sha
            or current.get("name") != name
            or current.get("protected") is not False
            or _require_dict(current.get("commit"), label="live branch commit").get("sha") != sha
            or name in _live_open_heads(api)
            or _current_main(api) != main_sha
        ):
            preserved += 1
            continue
        delete_ref(token, name)
        deleted += 1
        print(
            json.dumps(
                {"mergedOwnerBranchDeleted": name, "pr": number, "recordedHead": sha},
                sort_keys=True,
            ),
            file=__import__("sys").stderr,
        )
    return {"deleted": deleted, "preserved": preserved, "considered": len(branches)}


def main() -> None:
    """Run only from a post-merge-gated job against an exact live main SHA."""
    if (
        os.environ.get("GITHUB_REPOSITORY") != EXPECTED_REPOSITORY
        or os.environ.get("GITHUB_REF") != f"refs/heads/{EXPECTED_DEFAULT_BRANCH}"
        or os.environ.get("GITHUB_RUN_ATTEMPT") != "1"
    ):
        raise ValueError("merged-owner cleanup requires accepted-main first-attempt authority")
    main_sha = _require_sha(os.environ.get("MERGED_SUBJECT_SHA"), label="verified merge SHA")
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        raise ValueError("merged-owner cleanup requires authenticated GitHub token")
    api = GitHubAPI(
        api_url=os.environ.get("GITHUB_API_URL", ""),
        repository=EXPECTED_REPOSITORY,
        token=token,
    )
    outcome = reconcile_integrated_owner_branches(api, token, main_sha)
    print(
        json.dumps(
            {
                "decision": "verified-post-merge-branch-cleanup",
                "acceptedMainSha": main_sha,
                "mergedBranchCleanup": outcome,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
