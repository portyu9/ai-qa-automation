"""Exercise real GitHub collection decoding at the owner-recovery boundary."""

from __future__ import annotations

import copy
import importlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
owner = importlib.import_module("auto_protected_maintenance_authorizer")
gate = importlib.import_module("auto_trusted_preflight")
REPO = "portyu9/ai-qa-automation"
RUN = 817
ENDPOINT = f"/repos/{REPO}/actions/runs/{RUN}/attempts/1/jobs?per_page=100&page=1"


def snapshot() -> dict:
    jobs = [
        {
            "id": index,
            "run_id": RUN,
            "name": name,
            "status": "completed",
            "conclusion": conclusion,
        }
        for index, (name, conclusion) in enumerate(
            (
                ("Automatic Trusted Admission", "success"),
                ("Exact Subject + Protected Authority Guard", "success"),
                ("Automatic Trusted Validation Aggregate", "success"),
                ("Automatic Trusted PR Gate Reporter", "failure"),
            ),
            start=1,
        )
    ]
    return {"total_count": len(jobs), "jobs": jobs}


class NativeJobsAPI(gate.GitHubAPI):
    """Keep the real collection reader; mock only transport JSON, not decoding."""

    def __init__(self, payload: object) -> None:
        super().__init__(api_url="https://api.github.com", token="fixture", repository=REPO)
        self.payload = payload
        self.requests: list[str] = []

    def get(self, path: str) -> object:
        self.requests.append(path)
        return copy.deepcopy(self.payload)


def test_actual_jobs_envelope_reproduces_old_reader_defect_and_new_scoped_success() -> None:
    api = NativeJobsAPI(snapshot())
    with pytest.raises(ValueError, match="unsupported object shape"):
        api.list_all(f"/repos/{REPO}/actions/runs/{RUN}/jobs", max_pages=1)
    api.requests.clear()
    assert owner.read_failed_gate_jobs(api, RUN) == snapshot()["jobs"]
    assert api.requests == [ENDPOINT]


def test_whole_wake_accepts_actual_native_object_without_array_mock(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    base = "a" * 40
    user = {"login": "portyu9", "id": 35150859}
    live = {
        "id": RUN,
        "workflow_id": owner.TRUSTED_GATE_WORKFLOW_ID,
        "name": owner.TRUSTED_GATE_WORKFLOW_NAME,
        "path": ".github/workflows/trusted-pr-auto.yml",
        "run_attempt": 1,
        "head_sha": base,
        "head_branch": "main",
        "event": "issue_comment",
        "status": "completed",
        "conclusion": "failure",
        "repository": {"full_name": REPO},
        "head_repository": {"full_name": REPO},
        "actor": user,
        "triggering_actor": user,
    }
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"action": "completed", "workflow_run": live}))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_run")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_SHA", base)
    api = NativeJobsAPI(snapshot())
    original_get = api.get

    def get(path: str) -> object:
        if path == f"/repos/{REPO}/actions/runs/{RUN}":
            return live
        assert path == ENDPOINT
        return original_get(path)

    monkeypatch.setattr(api, "get", get)
    assert owner.require_verified_owner_wake(api) == "trusted-gate-failure"
    assert api.requests == [ENDPOINT]


@pytest.mark.parametrize(
    "payload",
    [
        [],
        None,
        {},
        {"total_count": 4, "check_runs": []},
        {"total_count": True, "jobs": []},
        {"total_count": "4", "jobs": []},
        {"total_count": -1, "jobs": []},
        {"total_count": 100, "jobs": snapshot()["jobs"] * 25},
        {"total_count": 5, "jobs": snapshot()["jobs"]},
        {"total_count": 3, "jobs": snapshot()["jobs"]},
        {"total_count": 1, "jobs": [None]},
        {"total_count": 1, "jobs": "not-an-array"},
    ],
)
def test_incomplete_unbounded_or_wrong_jobs_envelopes_fail_closed(payload: object) -> None:
    with pytest.raises(ValueError):
        owner.read_failed_gate_jobs(NativeJobsAPI(payload), RUN)


@pytest.mark.parametrize(
    "field,value",
    [
        ("id", True),
        ("id", 0),
        ("id", "1"),
        ("run_id", 818),
        ("run_id", True),
        ("run_id", "817"),
        ("name", ""),
        ("name", None),
        ("status", "in_progress"),
        ("conclusion", None),
        ("conclusion", ""),
    ],
)
def test_job_identity_and_terminal_primitives_are_bound(field: str, value: object) -> None:
    payload = snapshot()
    payload["jobs"][0][field] = value
    with pytest.raises(ValueError, match="job identity or terminal state"):
        owner.read_failed_gate_jobs(NativeJobsAPI(payload), RUN)


def test_duplicate_job_identity_is_not_complete_evidence() -> None:
    payload = snapshot()
    payload["jobs"][1]["id"] = payload["jobs"][0]["id"]
    with pytest.raises(ValueError, match="job identity or terminal state"):
        owner.read_failed_gate_jobs(NativeJobsAPI(payload), RUN)


@pytest.mark.parametrize("run_id", [True, 0, -1, "817"])
def test_invalid_run_identity_never_calls_transport(run_id: object) -> None:
    api = NativeJobsAPI(snapshot())
    with pytest.raises(ValueError, match="run identity"):
        owner.read_failed_gate_jobs(api, run_id)
    assert api.requests == []
