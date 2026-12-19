"""Bounded native Actions jobs keep source validation separate from delivery."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import urllib.error
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / ".github/scripts"
SPEC = importlib.util.spec_from_file_location(
    "native_actions_job_test", SCRIPTS / "dependency_promotion.py"
)
assert SPEC is not None and SPEC.loader is not None
promotion = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = promotion
sys.path.insert(0, str(SCRIPTS))
try:
    SPEC.loader.exec_module(promotion)
finally:
    sys.path.remove(str(SCRIPTS))

NOW = datetime(2026, 12, 19, 0, 30, tzinfo=UTC)
HEAD, BASE, OLD = "a" * 40, "b" * 40, "c" * 40
CONFIG = {"repository": promotion.EXPECTED_REPOSITORY, "baseBranch": "main"}
PAYLOAD = {"package_ecosystem": "github-actions", "directory": "/", "target_branch": "main"}
CANDIDATE = {
    "number": 17,
    "head": HEAD,
    "base": BASE,
    "branch": "dependabot/github_actions/fixture",
    "node_id": "PR_fixture",
    "original_parent": OLD,
    "blobs": {".github/workflows/codeql.yml": "d" * 40},
}
IDENTITY = {
    "login": promotion.PROMOTION_AUTHOR_LOGIN,
    "id": promotion.PROMOTION_AUTHOR_USER_ID,
    "type": "Bot",
}
DOCUMENT = b"""version: 2
updates:
  - package-ecosystem: "pip"
    directory: "/"
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
"""


def job(**changes: Any) -> dict[str, Any]:
    return {
        "job_id": 901,
        "update_config_id": 42,
        "package_ecosystem": "github-actions",
        "directories": ["/"],
        "target_branch": "main",
        "multi_ecosystem_group": None,
        "status": "queued",
        "pull_requests": [],
        "errors": [],
        **changes,
    }


class Api:
    def __init__(self) -> None:
        self.live = {
            "number": 17,
            "state": "open",
            "head": {"sha": HEAD},
        }

    def get(self, path: str) -> dict:
        assert path == "/pulls/17"
        return deepcopy(self.live)


class Author:
    token = "fixture-app-token"

    def __init__(self) -> None:
        self.rows: list[dict] = []
        self.calls: list[tuple[str, str]] = []
        self.fail_patch = False

    def list_all(self, path: str, *, max_pages: int) -> list[dict]:
        assert path == "/issues/17/comments" and max_pages == 2
        return deepcopy(self.rows)

    def post(self, path: str, payload: dict) -> dict:
        assert path == "/issues/17/comments"
        self.calls.append(("POST", path))
        row = {
            "id": len(self.rows) + 1,
            "user": deepcopy(IDENTITY),
            "body": payload["body"],
            "created_at": NOW.isoformat().replace("+00:00", "Z"),
        }
        self.rows.append(row)
        return deepcopy(row)

    def request(self, method: str, path: str, payload: dict) -> dict:
        assert method == "PATCH" and path.startswith("/issues/comments/")
        comment_id = int(path.rsplit("/", 1)[-1])
        assert 1 <= comment_id <= len(self.rows)
        self.calls.append((method, path))
        if self.fail_patch:
            self.fail_patch = False
            raise promotion.GovernanceError("injected receipt write interruption")
        self.rows[comment_id - 1]["body"] = payload["body"]
        return deepcopy(self.rows[comment_id - 1])


@pytest.fixture
def setup(monkeypatch: pytest.MonkeyPatch) -> tuple:
    api, author = Api(), Author()
    proof = Mock(return_value=deepcopy(CANDIDATE))
    transport = Mock(return_value=job())
    monkeypatch.setattr(promotion, "_native_rebase_preflight", proof)
    monkeypatch.setattr(promotion, "_contents_bytes", lambda *_: DOCUMENT)
    monkeypatch.setattr(promotion, "_native_actions_job_request", transport)
    return api, author, proof, transport


def run(setup: tuple, *, now: datetime = NOW, candidate: dict | None = None) -> dict:
    api, author, _, _ = setup
    return promotion._native_actions_job(
        api, author, candidate or CANDIDATE, CONFIG, observed_at=now
    )


def test_job_identity_is_durable_and_reconciliations_monitor_without_resubmission(
    setup: tuple,
) -> None:
    api, author, proof, transport = setup
    first = run(setup)
    assert first["decision"] == "native-actions-job-observed"
    assert first["jobId"] == 901
    assert len(author.rows) == 1
    assert json.loads(author.rows[0]["body"].splitlines()[1])["state"] == "submitted"
    assert transport.call_args.kwargs == {"payload": PAYLOAD}
    assert "@dependabot" not in author.rows[0]["body"]
    second = run(setup, now=NOW + timedelta(seconds=60))
    assert second["jobId"] == 901
    assert transport.call_args.kwargs == {"job_id": 901}
    assert len(author.calls) == 2
    assert all(call.kwargs["monitored_job"] is True for call in proof.call_args_list)
    assert api.live["head"]["sha"] == HEAD


def test_main_movement_does_not_reset_same_source_job_receipt(setup: tuple) -> None:
    _, author, proof, transport = setup
    run(setup)
    candidate = {**CANDIDATE, "base": "e" * 40}
    proof.return_value = deepcopy(candidate)
    run(setup, candidate=candidate, now=NOW + timedelta(seconds=60))
    assert transport.call_args.kwargs == {"job_id": 901}
    assert len(author.rows) == 1


@pytest.mark.parametrize("status", ["queued", "running", "in_progress", "completed"])
def test_unchanged_source_cannot_be_reported_as_recovered_forever(
    setup: tuple, status: str
) -> None:
    _, _, _, transport = setup
    transport.return_value = job(status=status)
    run(setup)
    with pytest.raises(promotion.GovernanceError, match="observation lease"):
        run(setup, now=NOW + timedelta(seconds=promotion.NATIVE_ACTIONS_JOB_LEASE_SECONDS))
    assert transport.call_args.kwargs == {"job_id": 901}


def test_new_head_is_progress_but_never_a_merge_approval(setup: tuple) -> None:
    api, author, _, transport = setup
    run(setup)
    api.live["head"]["sha"] = "e" * 40
    transport.return_value = job(status="completed", pull_requests=[17])
    outcome = run(setup, now=NOW + timedelta(seconds=60))
    assert outcome["decision"] == "native-actions-source-advanced"
    assert "independent exact-head" in outcome["next"]
    assert all("/reviews" not in path and "/merge" not in path for _, path in author.calls)


@pytest.mark.parametrize(
    "changes",
    [
        {"job_id": True},
        {"update_config_id": 0},
        {"package_ecosystem": "pip"},
        {"directories": ["/other"]},
        {"target_branch": "feature"},
        {"multi_ecosystem_group": "unexpected"},
        {"status": "unknown"},
        {"errors": None},
        {"pull_requests": [False]},
        {"pull_requests": ["17"]},
    ],
)
def test_wrong_native_job_scope_is_not_persisted_as_submitted(setup: tuple, changes: dict) -> None:
    _, author, _, transport = setup
    transport.return_value = job(**changes)
    with pytest.raises(promotion.GovernanceError, match="identity or scope"):
        run(setup)
    assert json.loads(author.rows[0]["body"].splitlines()[1])["state"] == "intent"


@pytest.mark.parametrize(
    "changes",
    [{"status": "failed"}, {"status": "cancelled"}, {"errors": [{"error_type": "denied"}]}],
)
def test_native_failures_stay_visible_without_mutation_replay(setup: tuple, changes: dict) -> None:
    _, _, _, transport = setup
    transport.return_value = job(**changes)
    with pytest.raises(promotion.GovernanceError, match="update job failed"):
        run(setup)
    with pytest.raises(promotion.GovernanceError, match="update job failed"):
        run(setup, now=NOW + timedelta(seconds=60))
    assert transport.call_args.kwargs == {"job_id": 901}


def test_monitor_refuses_another_job_identity(setup: tuple) -> None:
    _, _, _, transport = setup
    run(setup)
    transport.return_value = job(job_id=902)
    with pytest.raises(promotion.GovernanceError, match="another job"):
        run(setup, now=NOW + timedelta(seconds=60))


@pytest.mark.parametrize("late", [False, True])
def test_interrupted_job_receipt_is_bounded_by_native_coalescing(setup: tuple, late: bool) -> None:
    _, author, _, transport = setup
    author.fail_patch = True
    with pytest.raises(promotion.GovernanceError, match="interruption"):
        run(setup)
    calls = transport.call_count
    if late:
        with pytest.raises(promotion.GovernanceError, match="outside coalescing window"):
            run(setup, now=NOW + timedelta(seconds=30))
        assert transport.call_count == calls
    else:
        run(setup, now=NOW + timedelta(seconds=5))
        assert transport.call_args.kwargs == {"payload": PAYLOAD}
        assert json.loads(author.rows[0]["body"].splitlines()[1])["jobId"] == 901
    assert len(author.rows) == 1


@pytest.mark.parametrize("field", ["head", "base", "blobs", "branch"])
def test_live_full_subject_drift_blocks_before_any_write(setup: tuple, field: str) -> None:
    _, author, proof, transport = setup
    proof.return_value[field] = {} if field == "blobs" else "e" * 40
    with pytest.raises(promotion.PolicyBlock, match="proof changed"):
        run(setup)
    assert not author.calls
    transport.assert_not_called()


def test_signature_veto_or_overlap_refusal_is_not_waived(setup: tuple) -> None:
    _, author, proof, transport = setup
    proof.side_effect = promotion.PolicyBlock("signature or veto or overlap rejected")
    with pytest.raises(promotion.PolicyBlock):
        run(setup)
    assert not author.calls
    transport.assert_not_called()


@pytest.mark.parametrize("kind", ["duplicate", "scope", "head", "blob", "job", "extra-line"])
def test_ambiguous_or_changed_receipts_fail_closed(setup: tuple, kind: str) -> None:
    _, author, _, transport = setup
    run(setup)
    calls = transport.call_count
    row = author.rows[0]
    data = json.loads(row["body"].splitlines()[1])
    if kind == "duplicate":
        author.rows.append({**deepcopy(row), "id": 2})
    elif kind == "extra-line":
        row["body"] += "\nInjected text"
    else:
        if kind == "scope":
            data["request"]["directory"] = "/other"
        elif kind == "head":
            data["head"] = OLD
        elif kind == "blob":
            data["blobs"] = {}
        else:
            data["jobId"] = True
        lines = row["body"].splitlines()
        lines[1] = json.dumps(data, sort_keys=True)
        row["body"] = "\n".join(lines)
    with pytest.raises((promotion.GovernanceError, promotion.PolicyBlock)):
        run(setup, now=NOW + timedelta(seconds=60))
    assert transport.call_count == calls


def test_forged_receipt_cannot_suppress_authentic_app_submission(setup: tuple) -> None:
    _, author, _, transport = setup
    run(setup)
    author.rows[0]["user"]["id"] = 1
    transport.reset_mock()
    run(setup, now=NOW + timedelta(seconds=1))
    assert transport.call_args.kwargs == {"payload": PAYLOAD}
    assert len(author.rows) == 2
    assert author.rows[1]["user"] == IDENTITY


@pytest.mark.parametrize("stamp", ["invalid", "2026-12-20T00:00:00Z"])
def test_bad_receipt_clock_never_grants_retry(setup: tuple, stamp: str) -> None:
    _, author, _, transport = setup
    run(setup)
    author.rows[0]["created_at"] = stamp
    calls = transport.call_count
    with pytest.raises((promotion.GovernanceError, promotion.PolicyBlock)):
        run(setup, now=NOW + timedelta(seconds=60))
    assert transport.call_count == calls


def test_payload_is_derived_from_accepted_root_actions_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reads = Mock(return_value=DOCUMENT)
    monkeypatch.setattr(promotion, "_contents_bytes", reads)
    assert promotion._native_actions_job_payload(object(), CANDIDATE, CONFIG) == PAYLOAD
    assert reads.call_args.args[1:] == (".github/dependabot.yml", BASE)


@pytest.mark.parametrize(
    "document",
    [
        DOCUMENT.replace(b'    directory: "/"', b'    directory: "/other"'),
        DOCUMENT + b'  - package-ecosystem: "github-actions"\n    directory: "/"\n',
        DOCUMENT + b'    target-branch: "feature"\n',
        DOCUMENT + b'    directories: ["/"]\n',
        DOCUMENT + b"    multi-ecosystem-group: shared\n",
        DOCUMENT + b"    target-branch: main\n",
        DOCUMENT + b"    directory: /other\n",
    ],
)
def test_ambiguous_or_wrong_update_config_is_not_submitted(
    monkeypatch: pytest.MonkeyPatch, document: bytes
) -> None:
    monkeypatch.setattr(promotion, "_contents_bytes", lambda *_: document)
    with pytest.raises(promotion.PolicyBlock):
        promotion._native_actions_job_payload(object(), CANDIDATE, CONFIG)


def test_http_transport_is_fixed_scope_version_and_never_retries_a_post(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []

    class Response:
        def __enter__(self) -> io.BytesIO:
            return io.BytesIO(json.dumps(job()).encode())

        def __exit__(self, *_: Any) -> None:
            return None

    def accepted(request: Any, *, timeout: int) -> Response:
        calls.append(request)
        assert timeout == 30
        assert request.get_header("X-github-api-version") == "2026-03-10"
        return Response()

    monkeypatch.setattr(promotion.urllib.request, "urlopen", accepted)
    promotion._native_actions_job_request("fixture", CONFIG["repository"], payload=PAYLOAD)
    promotion._native_actions_job_request("fixture", CONFIG["repository"], job_id=901)
    assert calls[0].full_url.endswith("/dependabot/updates")
    assert calls[0].get_method() == "POST" and json.loads(calls[0].data) == PAYLOAD
    assert calls[1].full_url.endswith("/dependabot/updates/901")
    assert calls[1].get_method() == "GET"

    failed = Mock(side_effect=urllib.error.URLError("ambiguous submit"))
    monkeypatch.setattr(promotion.urllib.request, "urlopen", failed)
    with pytest.raises(promotion.GovernanceError, match="no blind replay"):
        promotion._native_actions_job_request("fixture", CONFIG["repository"], payload=PAYLOAD)
    assert failed.call_count == 1


def test_actual_preflight_still_runs_original_ancestry_blob_and_veto_regressions() -> None:
    promotion._selftest_native_stale_rebase()
