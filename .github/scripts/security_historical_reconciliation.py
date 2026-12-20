"""Current-state dispositions, not retroactive success for failed historical checks.

Only an exact binding-only failure is eligible. Original approval/merge proofs are
supplied by the existing controller; this module independently checks retained
Git objects, current native qualification, CodeQL analysis and durable writers.
It never merges, dismisses an alert, reruns a job, or changes a workflow setting.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from typing import Any

REPOSITORY = "portyu9/ai-qa-automation"
PREFIX = "<!-- aiqa-security-history-current-state:v1 "
SUFFIX = " -->"
KIND = "historical-binding-failure-retained-repair-current-state"
BRIDGE_NAME = "Post-Merge CI — ƳƤ AI QA Automation Framework"
BRIDGE_PATH = ".github/workflows/post-merge-ci.yml"
BIND_JOB = "Bind exact governed main advance"
VALIDATION_JOBS = {
    "Validate exact governed main CI",
    "Validate exact governed main CodeQL",
    "Post-Merge Required Gate",
}
ISSUER_NAME = "Security Auto-Heal"
ISSUER_PATH = ".github/workflows/security-autoheal.yml"
CODEQL_WORKFLOWS = {
    ".github/workflows/codeql.yml",
    ".github/workflows/post-merge-ci.yml",
    ".github/workflows/current-main-ci-wake.yml",
    ".github/workflows/protected-maintenance-merge.yml",
    ".github/workflows/dependency-trusted-merge.yml",
    ".github/workflows/protected-security-remediation.yml",
}
NATIVE_EVENTS = {"push", "schedule", "workflow_run", "workflow_dispatch"}


class HistoricalEvidenceError(RuntimeError):
    """Evidence is unavailable or violates the narrowly reviewed disposition."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise HistoricalEvidenceError(message)


def _positive(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _sha(value: Any) -> str:
    _require(
        isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None,
        "historical evidence SHA must be canonical",
    )
    return str(value)


def _object(value: Any) -> bool:
    return isinstance(value, dict)


def _repo_matches(run: dict[str, Any]) -> bool:
    return all(
        _object(run.get(key)) and run[key].get("full_name") == REPOSITORY
        for key in ("repository", "head_repository")
    )


def _jobs(api: Any, run_id: int) -> list[dict[str, Any]]:
    _require(_positive(run_id), "invalid native job-list run identity")
    data = api.get(f"/actions/runs/{run_id}/jobs?filter=latest&per_page=100")
    rows = data.get("jobs") if _object(data) else None
    count = data.get("total_count") if _object(data) else None
    _require(
        isinstance(rows, list)
        and isinstance(count, int)
        and not isinstance(count, bool)
        and count == len(rows)
        and 0 < count <= 100
        and all(
            _object(row) and _positive(row.get("id")) and row.get("run_id") == run_id
            for row in rows
        )
        and len({row["id"] for row in rows}) == len(rows),
        "native jobs must be a complete, bounded evidence set",
    )
    return rows


def binding_only_failure(
    api: Any, rows: list[dict[str, Any]], merge_sha: str
) -> dict[str, Any] | None:
    """Return no exception for any actual validation failure or ambiguous run set."""
    merge_sha = _sha(merge_sha)
    failed = []
    for row in rows:
        if not _object(row):
            return None
        if not (
            row.get("path") == BRIDGE_PATH
            and row.get("name") == BRIDGE_NAME
            and row.get("head_sha") == merge_sha
            and row.get("head_branch") == "main"
            and row.get("event") == "workflow_run"
            and _positive(row.get("run_attempt"))
            and row.get("run_attempt") == 1
            and _positive(row.get("workflow_id"))
            and _positive(row.get("id"))
            and row.get("status") == "completed"
        ):
            return None
        if row.get("conclusion") == "skipped":
            jobs = _jobs(api, row["id"])
            if any(
                job.get("status") != "completed" or job.get("conclusion") != "skipped"
                for job in jobs
            ):
                return None
            continue
        if row.get("conclusion") != "failure":
            return None
        failed.append(row)
    if len(failed) != 1:
        return None
    row = failed[0]
    jobs = _jobs(api, row["id"])
    if len(jobs) != 4 or {job.get("name") for job in jobs} != VALIDATION_JOBS | {BIND_JOB}:
        return None
    bind = next(job for job in jobs if job["name"] == BIND_JOB)
    if any(job.get("status") != "completed" for job in jobs):
        return None
    if bind.get("conclusion") != "failure":
        return None
    steps = bind.get("steps")
    if not isinstance(steps, list) or any(not _object(step) for step in steps):
        return None
    failures = [step for step in steps if step.get("conclusion") == "failure"]
    if len(failures) != 1 or failures[0].get("name") != "Bind exact governed merge":
        return None
    for job in jobs:
        if job["name"] in VALIDATION_JOBS and (
            job.get("conclusion") != "skipped" or job.get("steps") not in (None, [])
        ):
            return None
    run = api.get(f"/actions/runs/{row['id']}")
    if not _object(run) or not _repo_matches(run):
        return None
    keys = (
        "id",
        "workflow_id",
        "path",
        "name",
        "head_sha",
        "head_branch",
        "event",
        "run_attempt",
        "status",
        "conclusion",
    )
    if any(run.get(key) != row.get(key) for key in keys):
        return None
    return {
        "runId": row["id"],
        "workflowId": row["workflow_id"],
        "runAttempt": 1,
        "bindJobId": bind["id"],
        "requiredJobId": next(
            job["id"] for job in jobs if job["name"] == "Post-Merge Required Gate"
        ),
        "outcome": "binding-failed-validation-not-executed",
    }


def retained_file(
    api: Any, path: str, base_sha: str, head_sha: str, merge_sha: str, main_sha: str
) -> dict[str, str]:
    """Bind Git modes and blobs, without contents-API symlink dereferencing."""
    _require(
        isinstance(path, str)
        and len(path) <= 500
        and not path.startswith("/")
        and "\\" not in path
        and "\x00" not in path
        and all(part not in {"", ".", ".."} for part in path.split("/")),
        "unsafe repair path",
    )
    cache: dict[str, Any] = {}

    def get(endpoint: str) -> Any:
        if endpoint not in cache:
            cache[endpoint] = api.get(endpoint)
        return cache[endpoint]

    def entry(ref: str) -> dict[str, str]:
        ref = _sha(ref)
        commit = get(f"/git/commits/{ref}")
        _require(_object(commit) and commit.get("sha") == ref, "repair commit drifted")
        tree_sha = _sha((commit.get("tree") or {}).get("sha"))
        parts = path.split("/")
        for index, part in enumerate(parts):
            tree = get(f"/git/trees/{tree_sha}")
            rows = tree.get("tree") if _object(tree) else None
            _require(
                _object(tree)
                and tree.get("sha") == tree_sha
                and tree.get("truncated") is False
                and isinstance(rows, list)
                and len(rows) <= 10000
                and all(_object(item) for item in rows),
                "repair tree is incomplete or malformed",
            )
            matches = [item for item in rows if item.get("path") == part]
            _require(len(matches) == 1, "repair path missing or ambiguous")
            item = matches[0]
            if index < len(parts) - 1:
                _require(
                    item.get("type") == "tree" and item.get("mode") == "040000",
                    "repair parent must be an actual Git tree",
                )
                tree_sha = _sha(item.get("sha"))
            else:
                _require(
                    item.get("type") == "blob" and item.get("mode") in {"100644", "100755"},
                    "repair must remain a regular Git file, not a link or submodule",
                )
                return {"blobSha": _sha(item.get("sha")), "mode": item["mode"]}
        raise HistoricalEvidenceError("empty repair path")

    before, repair, merged, current = [
        entry(ref) for ref in (base_sha, head_sha, merge_sha, main_sha)
    ]
    _require(before != repair, "historical repair made no retained file change")
    _require(repair == merged == current, "historical repair content or mode is not retained")
    return {"path": path, **current}


def native_qualification(
    api: Any, main_sha: str, filename: str, name: str, gate: str
) -> dict[str, Any]:
    main_sha = _sha(main_sha)
    workflow = api.get(f"/actions/workflows/{filename}")
    _require(
        _object(workflow)
        and _positive(workflow.get("id"))
        and workflow.get("name") == name
        and workflow.get("path") == f".github/workflows/{filename}"
        and workflow.get("state") == "active",
        "current qualification workflow identity is unavailable",
    )
    data = api.get(
        f"/actions/workflows/{workflow['id']}/runs?head_sha={main_sha}&branch=main&per_page=100"
    )
    rows = data.get("workflow_runs") if _object(data) else None
    count = data.get("total_count") if _object(data) else None
    _require(
        isinstance(rows, list)
        and isinstance(count, int)
        and not isinstance(count, bool)
        and count == len(rows)
        and 0 < count <= 100
        and all(_object(row) and _positive(row.get("id")) for row in rows),
        "current qualification runs are absent, truncated, or malformed",
    )
    eligible = [row for row in rows if row.get("event") in NATIVE_EVENTS]
    _require(bool(eligible), "no current-main native qualification run")
    latest = max(eligible, key=lambda row: row["id"])
    run = api.get(f"/actions/runs/{latest['id']}")
    _require(
        _object(run)
        and _repo_matches(run)
        and run.get("id") == latest["id"]
        and run.get("workflow_id") == workflow["id"]
        and run.get("name") == name
        and run.get("path") == workflow["path"]
        and run.get("head_sha") == main_sha
        and run.get("head_branch") == "main"
        and run.get("event") in NATIVE_EVENTS
        and _positive(run.get("run_attempt"))
        and run.get("status") == "completed"
        and run.get("conclusion") == "success",
        "latest current-main qualification is not an exact successful native run",
    )
    jobs = _jobs(api, run["id"])
    matches = [job for job in jobs if job.get("name") == gate]
    _require(
        len(matches) == 1
        and matches[0].get("status") == "completed"
        and matches[0].get("conclusion") == "success",
        "latest current-main required gate did not execute successfully",
    )
    return {
        "runId": run["id"],
        "runAttempt": run["run_attempt"],
        "workflowId": workflow["id"],
        "workflowPath": workflow["path"],
        "gateJobId": matches[0]["id"],
        "gateName": gate,
    }


def exact_codeql_analyses(api: Any, main_sha: str) -> list[dict[str, Any]]:
    main_sha = _sha(main_sha)
    rows = api.list_all(
        "/code-scanning/analyses?ref=refs%2Fheads%2Fmain&tool_name=CodeQL",
        max_pages=2,
        max_items=100,
    )
    _require(
        isinstance(rows, list) and all(_object(row) for row in rows),
        "CodeQL analysis inventory is malformed",
    )
    selected: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in rows:
        if row.get("commit_sha") != main_sha:
            continue
        key, environment, category = (
            row.get(field) for field in ("analysis_key", "environment", "category")
        )
        _require(
            _positive(row.get("id"))
            and row.get("ref") == "refs/heads/main"
            and _object(row.get("tool"))
            and row["tool"].get("name") == "CodeQL"
            and isinstance(key, str)
            and ":" in key
            and key.split(":", 1)[0] in CODEQL_WORKFLOWS
            and isinstance(environment, str)
            and isinstance(category, str),
            "exact-main CodeQL source identity is not a reviewed native analysis",
        )
        identity = (key, environment, category)
        if identity not in selected or row["id"] > selected[identity]["id"]:
            selected[identity] = row
    _require(bool(selected), "no server-recorded exact-main CodeQL analysis")
    evidence = []
    python_seen = False
    for row in selected.values():
        try:
            environment = json.loads(row["environment"])
        except json.JSONDecodeError as exc:
            raise HistoricalEvidenceError("CodeQL environment is malformed") from exc
        _require(_object(environment), "CodeQL environment must be an object")
        python_seen = (
            python_seen
            or environment.get("language") == "python"
            or (row["category"].endswith("/language:python"))
        )
        _require(
            row.get("error") == ""
            and row.get("warning") == ""
            and isinstance(row.get("results_count"), int)
            and not isinstance(row.get("results_count"), bool)
            and row["results_count"] == 0
            and _positive(row.get("rules_count")),
            "latest exact-main CodeQL analysis is incomplete, warned, failed, or has findings",
        )
        evidence.append(
            {
                "analysisId": row["id"],
                "analysisKey": row["analysis_key"],
                "environment": row["environment"],
                "category": row["category"],
                "rulesCount": row["rules_count"],
                "resultsCount": 0,
            }
        )
    _require(python_seen, "exact-main Python CodeQL analysis is missing")
    return sorted(evidence, key=lambda item: item["analysisId"])


def issuer_evidence(api: Any, run_id: int, main_sha: str, *, allow_current: bool) -> dict[str, int]:
    main_sha = _sha(main_sha)
    _require(_positive(run_id), "invalid disposition issuer run")
    run = api.get(f"/actions/runs/{run_id}")
    _require(
        _object(run)
        and _repo_matches(run)
        and run.get("id") == run_id
        and run.get("workflow_id") == 359898109
        and run.get("name") == ISSUER_NAME
        and run.get("path") == ISSUER_PATH
        and run.get("head_sha") == main_sha
        and run.get("head_branch") == "main"
        and _positive(run.get("run_attempt"))
        and run.get("run_attempt") == 1
        and run.get("event") in {"schedule", "workflow_run", "workflow_dispatch"},
        "disposition issuer is not the exact trusted-main auto-heal run",
    )
    if run.get("status") == "completed":
        _require(run.get("conclusion") == "success", "disposition issuer failed")
    else:
        _require(
            allow_current
            and run.get("status") == "in_progress"
            and os.environ.get("GITHUB_RUN_ID") == str(run_id)
            and os.environ.get("GITHUB_RUN_ATTEMPT") == "1"
            and os.environ.get("GITHUB_SHA") == main_sha
            and os.environ.get("GITHUB_REF") == "refs/heads/main"
            and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
            and os.environ.get("GITHUB_WORKFLOW_REF")
            == f"{REPOSITORY}/{ISSUER_PATH}@refs/heads/main",
            "only the current trusted-main run may publish a pending disposition",
        )
    return {"runId": run_id, "runAttempt": 1, "workflowId": run["workflow_id"]}


def _digest(record: dict[str, Any]) -> str:
    payload = {key: value for key, value in record.items() if key != "recordDigest"}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def render_record(record: dict[str, Any]) -> str:
    return PREFIX + json.dumps(record, sort_keys=True, separators=(",", ":")) + SUFFIX


def reconcile_current_state(
    api: Any,
    *,
    number: int,
    metadata: dict[str, Any],
    merge_sha: str,
    main_sha: str,
    binding: dict[str, Any],
    trusted_gate: dict[str, Any],
    require_ancestor: Callable[[str, str], None],
    require_current_and_fixed: Callable[[], None],
) -> bool:
    """Publish one truthful disposition without changing ordinary closure evidence."""
    _require(_positive(number), "invalid historical PR number")
    _require(
        _object(binding)
        and binding.get("outcome") == "binding-failed-validation-not-executed"
        and all(
            _positive(binding.get(key))
            for key in ("runId", "workflowId", "bindJobId", "requiredJobId")
        )
        and type(binding.get("runAttempt")) is int
        and binding["runAttempt"] == 1,
        "historical disposition requires exact binding-only classification",
    )
    merge_sha, main_sha = _sha(merge_sha), _sha(main_sha)
    _require(merge_sha != main_sha, "current merge must use ordinary post-merge closure")
    require_ancestor(merge_sha, main_sha)
    require_current_and_fixed()
    retained = retained_file(
        api, metadata["path"], metadata["base"], metadata["head"], merge_sha, main_sha
    )
    ci = native_qualification(api, main_sha, "ci.yml", "ci", "Required PR Gate")
    security = native_qualification(api, main_sha, "security.yml", "security", "security-gate")
    codeql = exact_codeql_analyses(api, main_sha)
    invariant = {
        "version": 1,
        "kind": KIND,
        "repository": REPOSITORY,
        "pr": number,
        "baseSha": _sha(metadata["base"]),
        "headSha": _sha(metadata["head"]),
        "mergeSha": merge_sha,
        "path": retained["path"],
        "retainedBlobSha": retained["blobSha"],
        "retainedFileMode": retained["mode"],
        "originalBindingFailure": binding,
        "routeRecordDigest": metadata["routeRecordDigest"],
        "routePlanDigest": metadata["routePlanDigest"],
        "originalRouteArtifactDigest": metadata["routeArtifactDigest"],
        "originalPostMergeVerified": False,
        "originalRouteArtifactRecertified": False,
        "disposition": "retained-repair-current-state-verified-not-original-validation",
        "trustedOriginalGate": trusted_gate,
    }
    comments = api.list_all(f"/issues/{number}/comments", max_pages=4)
    matches = []
    for comment in comments:
        if not _object(comment):
            raise HistoricalEvidenceError("historical comment inventory is malformed")
        body, actor = comment.get("body"), comment.get("user") or {}
        if not isinstance(body, str) or not body.startswith(PREFIX):
            continue
        if actor.get("login") != "github-actions[bot]" or actor.get("id") != 41898282:
            continue
        _require(
            actor.get("type") == "Bot"
            and _positive(comment.get("id"))
            and isinstance(comment.get("created_at"), str)
            and comment.get("created_at") == comment.get("updated_at"),
            "historical disposition must be an unedited canonical bot record",
        )
        _require(body.endswith(SUFFIX) and len(body) <= 50000, "malformed disposition framing")
        try:
            record = json.loads(body[len(PREFIX) : -len(SUFFIX)])
        except json.JSONDecodeError as exc:
            raise HistoricalEvidenceError("malformed disposition JSON") from exc
        _require(
            _object(record)
            and type(record.get("version")) is int
            and render_record(record) == body
            and record.get("recordDigest") == _digest(record),
            "historical disposition canonical bytes or digest drifted",
        )
        _require(
            all(record.get(key) == value for key, value in invariant.items()),
            "historical disposition repair identity or preserved caveats drifted",
        )
        observed = _sha(record.get("observedMainSha"))
        require_ancestor(observed, main_sha)
        issuer = record.get("issuer")
        _require(_object(issuer), "historical disposition lacks issuer")
        checked = issuer_evidence(api, issuer.get("runId"), observed, allow_current=True)
        _require(checked == issuer, "historical disposition issuer identity changed")
        matches.append(record)
    _require(len(matches) <= 1, "ambiguous historical disposition records")
    require_current_and_fixed()
    if matches:
        print(
            json.dumps(
                {
                    "decision": "historical-repair-current-state-verified",
                    "pr": number,
                    "originalPostMergeVerified": False,
                    "disposition": "existing-unedited-record",
                },
                sort_keys=True,
            )
        )
        return True
    raw_run = os.environ.get("GITHUB_RUN_ID", "")
    _require(re.fullmatch(r"[1-9][0-9]*", raw_run) is not None, "missing canonical issuer run id")
    issuer = issuer_evidence(api, int(raw_run), main_sha, allow_current=True)
    record = {
        **invariant,
        "observedMainSha": main_sha,
        "currentCI": ci,
        "currentSecurity": security,
        "currentCodeQLAnalyses": codeql,
        "issuer": issuer,
    }
    record["recordDigest"] = _digest(record)
    require_current_and_fixed()
    api.post(f"/issues/{number}/comments", {"body": render_record(record)})
    require_current_and_fixed()
    print(
        json.dumps(
            {
                "decision": "historical-repair-current-state-verified",
                "pr": number,
                "originalPostMergeVerified": False,
                "disposition": "published-current-state-record",
            },
            sort_keys=True,
        )
    )
    return True
