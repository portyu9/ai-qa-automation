#!/usr/bin/env python3
"""Authenticate independent, owner-scheduled governance liveness wakes.

This is a read-only acceptance check. Only *accepted main* executes this code;
a scheduled wake is never an authority to merge a PR or skip post-merge CI.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from dependency_governance import (
    AUTOMATION_APPROVER_LOGIN,
    AUTOMATION_APPROVER_USER_ID,
    GitHubApi,
    GovernanceError,
)

SHA = re.compile(r"^[0-9a-f]{40}$")
RUN_ID = re.compile(r"^[1-9][0-9]{0,17}$")
# Authenticated names and paths bind existing, independently run owner schedules.
SCHEDULE_WAKE_WORKFLOWS = {
    "Trusted current-main CI wake": ".github/workflows/current-main-ci-wake.yml",
    "Trusted PR Auto Gate — ƳƤ AI QA Automation Framework": ".github/workflows/trusted-pr-auto.yml",
}
MAX_WAKE_AGE = timedelta(hours=4)
MAX_CLOCK_SKEW = timedelta(minutes=2)


class WakeAuthorizationError(ValueError):
    """The wake is not an authenticated owner schedule for current main."""


def require(ok: bool, message: str) -> None:
    if not ok:
        raise WakeAuthorizationError(message)


def verify_scheduled_owner_wake(
    api: Any,
    *,
    run_id: int,
    wake_name: str,
    repository: str,
    current_main_sha: str,
    now: datetime,
) -> str:
    """Prove the canonical GitHub run rather than trusting event payload fields."""
    require(type(run_id) is int and run_id > 0, "invalid source run ID")
    require(repository.count("/") == 1, "malformed repository identity")
    require(SHA.fullmatch(current_main_sha) is not None, "malformed current-main SHA")
    require(now.tzinfo is not None, "wake clock must be timezone-aware")
    expected_path = SCHEDULE_WAKE_WORKFLOWS.get(wake_name)
    require(expected_path is not None, "unreviewed owner schedule wake source")

    main = api.get("/branches/main")
    require(
        isinstance(main, dict)
        and isinstance(main.get("commit"), dict)
        and main["commit"].get("sha") == current_main_sha,
        "main moved after event admission",
    )
    run = api.get(f"/actions/runs/{run_id}")
    require(isinstance(run, dict), "canonical wake run not a JSON object")
    require(
        type(run.get("id")) is int
        and run["id"] == run_id
        and run.get("name") == wake_name
        and run.get("path") == expected_path
        and run.get("event") == "schedule"
        and type(run.get("run_attempt")) is int
        and run["run_attempt"] == 1
        and type(run.get("check_suite_id")) is int
        and run["check_suite_id"] > 0
        and run.get("status") == "completed"
        and run.get("conclusion") == "success"
        and run.get("head_branch") == "main"
        and run.get("head_sha") == current_main_sha,
        "owner schedule is missing canonical completed-run/subject provenance",
    )
    require(
        isinstance(run.get("repository"), dict)
        and run["repository"].get("full_name") == repository
        and isinstance(run.get("head_repository"), dict)
        and run["head_repository"].get("full_name") == repository,
        "source wake repository differs from trusted current main",
    )
    for key in ("actor", "triggering_actor"):
        actor = run.get(key)
        require(
            isinstance(actor, dict)
            and actor.get("login") == AUTOMATION_APPROVER_LOGIN
            and type(actor.get("id")) is int
            and actor["id"] == AUTOMATION_APPROVER_USER_ID,
            f"source wake {key} is not the independent canonical owner",
        )
    stamp = run.get("created_at")
    require(isinstance(stamp, str) and stamp.endswith("Z"), "wake timestamp missing")
    try:
        creation = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise WakeAuthorizationError("wake timestamp malformed") from exc
    age = now.astimezone(UTC) - creation.astimezone(UTC)
    require(-MAX_CLOCK_SKEW <= age <= MAX_WAKE_AGE, "wake is stale or from the future")
    return expected_path


def self_test() -> None:
    """Adversarial no-network identity, freshness and provenance regression tests."""
    sha = "a" * 40
    repository = "fixture/qa-automation"
    now = datetime(2026, 11, 30, 23, 59, tzinfo=UTC)
    selected_id = 987654321
    for name, expected_path in SCHEDULE_WAKE_WORKFLOWS.items():
        canonical = {
            "id": selected_id,
            "name": name,
            "path": expected_path,
            "event": "schedule",
            "run_attempt": 1,
            "check_suite_id": 42569,
            "status": "completed",
            "conclusion": "success",
            "head_branch": "main",
            "head_sha": sha,
            "repository": {"full_name": repository},
            "head_repository": {"full_name": repository},
            "actor": {
                "login": AUTOMATION_APPROVER_LOGIN,
                "id": AUTOMATION_APPROVER_USER_ID,
            },
            "triggering_actor": {
                "login": AUTOMATION_APPROVER_LOGIN,
                "id": AUTOMATION_APPROVER_USER_ID,
            },
            "created_at": (now - timedelta(minutes=2)).isoformat().replace("+00:00", "Z"),
        }

        class Fake:
            def __init__(self, run: dict[str, Any], *, main_sha: str = sha):
                self.run = run
                self.main_sha = main_sha

            def get(self, route: str) -> Any:
                if route == "/branches/main":
                    return {"commit": {"sha": self.main_sha}}
                if route == f"/actions/runs/{selected_id}":
                    return self.run
                raise AssertionError("unexpected API access: " + route)

        require(
            verify_scheduled_owner_wake(
                Fake(canonical),
                run_id=selected_id,
                wake_name=name,
                repository=repository,
                current_main_sha=sha,
                now=now,
            )
            == expected_path,
            "canonical owner schedule rejected",
        )

        changes = {
            "foreign workflow": ("path", ".github/workflows/candidate.yml"),
            "event substitution": ("event", "workflow_run"),
            "pending run": ("status", "in_progress"),
            "unsuccessful run": ("conclusion", "failure"),
            "replayed attempt": ("run_attempt", 2),
            "changed head": ("head_sha", "b" * 40),
            "non-main head": ("head_branch", "feature/pr"),
            "foreign repository": ("repository", {"full_name": "other/repo"}),
            "forked source": ("head_repository", {"full_name": "other/repo"}),
            "wrong actor": ("actor", {"login": "attacker", "id": 0}),
            "owner name forgery": ("actor", {"login": AUTOMATION_APPROVER_LOGIN, "id": 0}),
            "wrong triggering actor": ("triggering_actor", {"login": "attacker", "id": 0}),
            "noncanonical run ID": ("id", selected_id + 1),
            "no check suite": ("check_suite_id", None),
            "stale run": (
                "created_at",
                (now - MAX_WAKE_AGE - timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
            ),
            "future run": (
                "created_at",
                (now + MAX_CLOCK_SKEW + timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
            ),
            "bad timestamp": ("created_at", "now"),
        }
        for label, (field, value) in changes.items():
            modified = deepcopy(canonical)
            modified[field] = value
            try:
                verify_scheduled_owner_wake(
                    Fake(modified),
                    run_id=selected_id,
                    wake_name=name,
                    repository=repository,
                    current_main_sha=sha,
                    now=now,
                )
            except WakeAuthorizationError:
                pass
            else:
                raise AssertionError("unsafe owner wake admitted: " + label)
        for label, fake, changed_name in (
            ("main drift", Fake(canonical, main_sha="c" * 40), name),
            ("wrong caller source name", Fake(canonical), "attacker/workflow"),
        ):
            try:
                verify_scheduled_owner_wake(
                    fake,
                    run_id=selected_id,
                    wake_name=changed_name,
                    repository=repository,
                    current_main_sha=sha,
                    now=now,
                )
            except WakeAuthorizationError:
                pass
            else:
                raise AssertionError("unsafe owner wake admitted: " + label)
    print("Owner-scheduled dependency governance wake: fail-closed fixtures PASS")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--run-id")
    parser.add_argument("--name")
    parser.add_argument("--main-sha")
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args()
    if args.self_test:
        if any((args.run_id, args.name, args.main_sha, args.github_output)):
            parser.error("--self-test must not authorize a live wake")
        self_test()
        return 0
    require(
        os.environ.get("GITHUB_EVENT_NAME") == "workflow_run"
        and os.environ.get("GITHUB_REF") == "refs/heads/main"
        and os.environ.get("GITHUB_SHA") == args.main_sha
        and os.environ.get("GITHUB_REPOSITORY", "").count("/") == 1,
        "wake admission invoked outside trusted exact-main workflow_run",
    )
    require(
        isinstance(args.run_id, str) and RUN_ID.fullmatch(args.run_id) is not None,
        "invalid wake run identifier",
    )
    require(
        args.github_output is not None
        and str(args.github_output) == os.environ.get("GITHUB_OUTPUT"),
        "workflow output binding differs from GitHub-provided output path",
    )
    repo = os.environ["GITHUB_REPOSITORY"]
    api = GitHubApi(os.environ.get("GITHUB_TOKEN", ""), repo)
    path = verify_scheduled_owner_wake(
        api,
        run_id=int(args.run_id),
        wake_name=args.name,
        repository=repo,
        current_main_sha=args.main_sha,
        now=datetime.now(UTC),
    )
    with args.github_output.open("a", encoding="utf-8") as handle:
        handle.write("verified=true\n")
    print(json.dumps({"decision": "authenticated-owner-schedule-wake", "source": path}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (WakeAuthorizationError, GovernanceError, OSError) as exc:
        print("BLOCKED: owner schedule wake: " + str(exc), file=sys.stderr)
        raise SystemExit(1) from exc
