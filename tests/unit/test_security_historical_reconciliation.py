from __future__ import annotations

import importlib.util
import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/security_historical_reconciliation.py"
spec = importlib.util.spec_from_file_location("historical_reconciliation_test", SCRIPT)
assert spec is not None and spec.loader is not None
history = importlib.util.module_from_spec(spec)
spec.loader.exec_module(history)

BASE, HEAD, MERGE, MAIN = (letter * 40 for letter in "abce")
OLD_BLOB, REPAIR_BLOB = "1" * 40, "2" * 40
BRIDGE, CI, SECURITY, ISSUER = 8001, 8002, 8003, 8004
NUMBER = 123
PATH = "tests/unit/repair.py"
STAMP = "2026-12-19T20:00:00Z"


def run(run_id: int, name: str, path: str, sha: str, workflow: int) -> dict[str, Any]:
    return {
        "id": run_id,
        "name": name,
        "path": path,
        "workflow_id": workflow,
        "head_sha": sha,
        "head_branch": "main",
        "event": "workflow_run",
        "run_attempt": 1,
        "status": "completed",
        "conclusion": "success",
        "repository": {"full_name": history.REPOSITORY},
        "head_repository": {"full_name": history.REPOSITORY},
        "created_at": STAMP,
        "updated_at": STAMP,
    }


def job(job_id: int, name: str, conclusion: str) -> dict[str, Any]:
    return {
        "id": job_id,
        "name": name,
        "status": "completed",
        "conclusion": conclusion,
        "steps": [],
    }


class Api:
    def __init__(self) -> None:
        self.runs = {
            BRIDGE: run(BRIDGE, history.BRIDGE_NAME, history.BRIDGE_PATH, MERGE, 900),
            CI: run(CI, "ci", ".github/workflows/ci.yml", MAIN, 901),
            SECURITY: run(SECURITY, "security", ".github/workflows/security.yml", MAIN, 902),
            ISSUER: run(ISSUER, history.ISSUER_NAME, history.ISSUER_PATH, MAIN, 359898109),
        }
        self.runs[BRIDGE]["conclusion"] = "failure"
        self.runs[ISSUER]["status"] = "in_progress"
        self.runs[ISSUER]["conclusion"] = None
        bind = job(10001, history.BIND_JOB, "failure")
        bind["steps"] = [
            {"name": "Set up job", "conclusion": "success"},
            {"name": "Bind exact governed merge", "conclusion": "failure"},
        ]
        self.jobs = {
            BRIDGE: [bind]
            + [
                job(10002 + i, name, "skipped")
                for i, name in enumerate(sorted(history.VALIDATION_JOBS))
            ],
            CI: [job(11001, "Required PR Gate", "success")],
            SECURITY: [job(11002, "security-gate", "success")],
        }
        self.workflows = {
            "ci.yml": {
                "id": 901,
                "name": "ci",
                "path": ".github/workflows/ci.yml",
                "state": "active",
            },
            "security.yml": {
                "id": 902,
                "name": "security",
                "path": ".github/workflows/security.yml",
                "state": "active",
            },
        }
        self.inventory = {901: [self.runs[CI]], 902: [self.runs[SECURITY]]}
        self.analyses = [
            {
                "id": 12001,
                "commit_sha": MAIN,
                "ref": "refs/heads/main",
                "analysis_key": ".github/workflows/protected-maintenance-merge.yml:qualified-codeql",
                "environment": '{"language":"python"}',
                "category": "/language:python",
                "tool": {"name": "CodeQL", "version": "2.27.0"},
                "rules_count": 200,
                "results_count": 0,
                "error": "",
                "warning": "",
            }
        ]
        self.commits: dict[str, Any] = {}
        self.trees: dict[str, Any] = {}
        for index, ref in enumerate([BASE, HEAD, MERGE, MAIN], start=1):
            hashes = [f"{index * 10 + offset:040x}" for offset in range(3)]
            self.commits[ref] = {"sha": ref, "tree": {"sha": hashes[0]}}
            for depth, component in enumerate(["tests", "unit", "repair.py"]):
                entry = {
                    "path": component,
                    "type": "tree",
                    "mode": "040000",
                    "sha": hashes[depth + 1] if depth < 2 else REPAIR_BLOB,
                }
                if depth == 2:
                    entry.update(
                        type="blob", mode="100644", sha=OLD_BLOB if ref == BASE else REPAIR_BLOB
                    )
                self.trees[hashes[depth]] = {
                    "sha": hashes[depth],
                    "truncated": False,
                    "tree": [entry],
                }
        self.comments: list[dict[str, Any]] = []
        self.posts: list[tuple[str, Any]] = []
        self.gets: list[str] = []
        self.main = MAIN
        self.fixed = True
        self.ancestry_ok = True
        self.after_post: Any = None
        self.extra_job_count = 0

    def get(self, endpoint: str) -> Any:
        self.gets.append(endpoint)
        if endpoint.startswith("/actions/workflows/"):
            part = endpoint.split("/")[3]
            if part in self.workflows:
                return deepcopy(self.workflows[part])
            rows = deepcopy(self.inventory[int(part)])
            return {"total_count": len(rows), "workflow_runs": rows}
        if endpoint.startswith("/actions/runs/"):
            run_id = int(endpoint.split("/")[3])
            if "/jobs?" in endpoint:
                rows = deepcopy(self.jobs[run_id])
                for row in rows:
                    row.setdefault("run_id", run_id)
                return {"total_count": len(rows) + self.extra_job_count, "jobs": rows}
            return deepcopy(self.runs[run_id])
        if endpoint.startswith("/git/commits/"):
            return deepcopy(self.commits[endpoint.rsplit("/", 1)[1]])
        if endpoint.startswith("/git/trees/"):
            return deepcopy(self.trees[endpoint.rsplit("/", 1)[1]])
        raise AssertionError("unexpected read: " + endpoint)

    def list_all(self, endpoint: str, **limits: Any) -> list[dict[str, Any]]:
        assert limits["max_pages"] <= 4
        if endpoint.startswith("/code-scanning/analyses?"):
            assert limits["max_items"] == 100
            return deepcopy(self.analyses)
        assert endpoint == f"/issues/{NUMBER}/comments"
        return deepcopy(self.comments)

    def post(self, endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert endpoint == f"/issues/{NUMBER}/comments"
        self.posts.append((endpoint, deepcopy(payload)))
        comment = {
            "id": 13001 + len(self.comments),
            "body": payload["body"],
            "created_at": STAMP,
            "updated_at": STAMP,
            "user": {"login": "github-actions[bot]", "id": 41898282, "type": "Bot"},
        }
        self.comments.append(comment)
        if self.after_post:
            self.after_post()
        return deepcopy(comment)

    def require_ancestor(self, ancestor: str, subject: str) -> None:
        if not self.ancestry_ok or subject != MAIN or ancestor not in {MERGE, MAIN}:
            raise history.HistoricalEvidenceError("not an exact ancestor")

    def require_current_and_fixed(self) -> None:
        if self.main != MAIN or not self.fixed:
            raise history.HistoricalEvidenceError("main moved or alert is not fixed")

    def repair_tree(self, ref: str) -> dict[str, Any]:
        tree = self.trees[self.commits[ref]["tree"]["sha"]]
        tree = self.trees[tree["tree"][0]["sha"]]
        return self.trees[tree["tree"][0]["sha"]]


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> Api:
    for key, value in {
        "GITHUB_RUN_ID": str(ISSUER),
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_SHA": MAIN,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_REPOSITORY": history.REPOSITORY,
        "GITHUB_WORKFLOW_REF": f"{history.REPOSITORY}/{history.ISSUER_PATH}@refs/heads/main",
    }.items():
        monkeypatch.setenv(key, value)
    return Api()


def binding(api: Api) -> dict[str, Any] | None:
    return history.binding_only_failure(api, [deepcopy(api.runs[BRIDGE])], MERGE)


def reconcile(api: Api) -> bool:
    candidate = binding(api)
    assert candidate is not None
    return history.reconcile_current_state(
        api,
        number=NUMBER,
        metadata={
            "path": PATH,
            "base": BASE,
            "head": HEAD,
            "routeRecordDigest": "4" * 64,
            "routePlanDigest": "5" * 64,
            "routeArtifactDigest": "sha256:" + "6" * 64,
        },
        merge_sha=MERGE,
        main_sha=MAIN,
        binding=candidate,
        trusted_gate={"trustedGateRunId": 14001, "trustedStatusId": 14002},
        require_ancestor=api.require_ancestor,
        require_current_and_fixed=api.require_current_and_fixed,
    )


def test_binding_only_disposition_is_truthful_durable_and_idempotent(api: Api) -> None:
    assert reconcile(api)
    assert len(api.posts) == 1
    text = api.comments[0]["body"]
    record = json.loads(text[len(history.PREFIX) : -len(history.SUFFIX)])
    assert record["originalPostMergeVerified"] is False
    assert record["originalRouteArtifactRecertified"] is False
    assert record["disposition"] == "retained-repair-current-state-verified-not-original-validation"
    assert record["mergeSha"] == MERGE and record["observedMainSha"] == MAIN
    assert record["retainedBlobSha"] == REPAIR_BLOB
    assert record["currentCI"]["runId"] == CI
    assert record["currentSecurity"]["runId"] == SECURITY
    assert record["currentCodeQLAnalyses"][0]["resultsCount"] == 0
    assert not any("artifacts" in endpoint for endpoint in api.gets)
    api.runs[ISSUER].update(status="completed", conclusion="success")
    assert reconcile(api)
    assert len(api.posts) == 1


@pytest.mark.parametrize(
    "field,value",
    [
        ("run_attempt", 2),
        ("run_attempt", True),
        ("head_sha", HEAD),
        ("head_branch", "feature"),
        ("event", "pull_request"),
        ("status", "in_progress"),
        ("conclusion", "success"),
        ("path", ".github/workflows/unreviewed.yml"),
        ("workflow_id", False),
        ("id", False),
    ],
)
def test_original_binding_identity_drift_never_gets_a_disposition(
    api: Api, field: str, value: Any
) -> None:
    api.runs[BRIDGE][field] = value
    assert binding(api) is None
    assert api.posts == []


@pytest.mark.parametrize("result", ["failure", "cancelled", "success", "timed_out"])
def test_actual_historical_validation_is_never_overridden(api: Api, result: str) -> None:
    api.jobs[BRIDGE][1]["conclusion"] = result
    assert binding(api) is None


def test_hidden_executed_step_inside_skipped_job_is_rejected(api: Api) -> None:
    api.jobs[BRIDGE][1]["steps"] = [{"name": "test", "conclusion": "failure"}]
    assert binding(api) is None


def test_ambiguous_failed_bridge_set_is_rejected(api: Api) -> None:
    assert history.binding_only_failure(api, [api.runs[BRIDGE], api.runs[BRIDGE]], MERGE) is None


def test_old_required_gate_only_fixture_is_not_misclassified_as_binding_failure(api: Api) -> None:
    api.jobs[BRIDGE] = [job(15001, "Post-Merge Required Gate", "failure")]
    assert binding(api) is None


def test_setup_failure_does_not_match_exact_binding_step(api: Api) -> None:
    api.jobs[BRIDGE][0]["steps"][1]["name"] = "Set up job"
    assert binding(api) is None


@pytest.mark.parametrize("ref", [HEAD, MERGE, MAIN])
@pytest.mark.parametrize("change", ["blob", "mode", "symlink", "submodule", "missing", "truncated"])
def test_retained_git_object_drift_is_blocking(api: Api, ref: str, change: str) -> None:
    tree = api.repair_tree(ref)
    entry = tree["tree"][0]
    if change == "blob":
        entry["sha"] = "9" * 40
    elif change == "mode":
        entry["mode"] = "100755"
    elif change == "symlink":
        entry["mode"] = "120000"
    elif change == "submodule":
        entry.update(mode="160000", type="commit")
    elif change == "missing":
        tree["tree"] = []
    else:
        tree["truncated"] = True
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(api)
    assert api.posts == []


@pytest.mark.parametrize(
    "path",
    [
        "../repair.py",
        "/repair.py",
        "tests//repair.py",
        "tests/./repair.py",
        "tests\\repair.py",
        "tests/\x00repair.py",
    ],
)
def test_unsafe_path_rejected(api: Api, path: str) -> None:
    with pytest.raises(history.HistoricalEvidenceError):
        history.retained_file(api, path, BASE, HEAD, MERGE, MAIN)


@pytest.mark.parametrize("run_id", [CI, SECURITY])
@pytest.mark.parametrize(
    "field,value",
    [
        ("conclusion", "failure"),
        ("status", "in_progress"),
        ("head_sha", HEAD),
        ("head_branch", "feature"),
        ("path", ".github/workflows/forged.yml"),
        ("run_attempt", False),
        ("repository", {"full_name": "other/repo"}),
        ("head_repository", {"full_name": "other/repo"}),
    ],
)
def test_current_qualification_must_be_exact_and_successful(
    api: Api, run_id: int, field: str, value: Any
) -> None:
    api.runs[run_id][field] = value
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(api)
    assert api.posts == []


def test_newer_failed_run_cannot_be_hidden_by_older_green_run(api: Api) -> None:
    newer = deepcopy(api.runs[CI])
    newer.update(id=CI + 100, conclusion="failure")
    api.runs[newer["id"]] = newer
    api.inventory[901].append(newer)
    with pytest.raises(history.HistoricalEvidenceError, match="latest current-main"):
        reconcile(api)


def test_missing_or_skipped_current_required_gate_is_not_success(api: Api) -> None:
    api.jobs[CI][0]["conclusion"] = "skipped"
    with pytest.raises(history.HistoricalEvidenceError, match="gate"):
        reconcile(api)


def test_partial_jobs_inventory_fails_closed(api: Api) -> None:
    api.extra_job_count = 1
    with pytest.raises(history.HistoricalEvidenceError, match="complete, bounded"):
        binding(api)


@pytest.mark.parametrize(
    "field,value",
    [
        ("commit_sha", HEAD),
        ("ref", "refs/pull/1/merge"),
        ("results_count", 1),
        ("results_count", False),
        ("rules_count", 0),
        ("rules_count", True),
        ("error", "failed"),
        ("warning", "incomplete"),
        ("error", None),
        ("tool", {"name": "other"}),
        ("tool", []),
        ("analysis_key", ".github/workflows/forged.yml:x"),
        ("environment", None),
        ("category", None),
        ("id", True),
    ],
)
def test_codeql_requires_real_complete_zero_exact_subject_analysis(
    api: Api, field: str, value: Any
) -> None:
    api.analyses[0][field] = value
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(api)
    assert api.posts == []


def test_later_codeql_findings_are_not_masked_by_older_zero_results(api: Api) -> None:
    newer = deepcopy(api.analyses[0])
    newer.update(id=12002, results_count=1)
    api.analyses.append(newer)
    with pytest.raises(history.HistoricalEvidenceError, match="has findings"):
        reconcile(api)


@pytest.mark.parametrize(
    "field,value",
    [
        ("workflow_id", 999),
        ("run_attempt", 2),
        ("run_attempt", True),
        ("head_sha", HEAD),
        ("event", "pull_request"),
        ("head_branch", "feature"),
        ("path", ".github/workflows/forged.yml"),
        ("repository", {"full_name": "other/repo"}),
    ],
)
def test_writer_must_be_exact_trusted_controller(api: Api, field: str, value: Any) -> None:
    api.runs[ISSUER][field] = value
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(api)
    assert api.posts == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("GITHUB_RUN_ID", ""),
        ("GITHUB_RUN_ATTEMPT", "2"),
        ("GITHUB_SHA", HEAD),
        ("GITHUB_REF", "refs/heads/feature"),
        ("GITHUB_REPOSITORY", "other/repo"),
        ("GITHUB_WORKFLOW_REF", "other/ref"),
    ],
)
def test_pending_writer_requires_actual_current_process_identity(
    api: Api, monkeypatch: pytest.MonkeyPatch, field: str, value: str
) -> None:
    monkeypatch.setenv(field, value)
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(api)
    assert api.posts == []


@pytest.mark.parametrize("failure", ["main", "alert", "ancestry"])
def test_current_main_fixed_alert_and_ancestry_remain_mandatory(api: Api, failure: str) -> None:
    if failure == "main":
        api.main = HEAD
    elif failure == "alert":
        api.fixed = False
    else:
        api.ancestry_ok = False
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(api)
    assert api.posts == []


@pytest.mark.parametrize(
    "change", ["edited", "digest", "caveat", "duplicate", "failed_issuer", "rerun_issuer"]
)
def test_persisted_record_cannot_be_rewritten_or_reused_after_origin_failure(
    api: Api, change: str
) -> None:
    assert reconcile(api)
    api.runs[ISSUER].update(status="completed", conclusion="success")
    comment = api.comments[0]
    if change == "edited":
        comment["updated_at"] = "2026-12-19T20:01:00Z"
    elif change == "digest":
        comment["body"] = comment["body"].replace('"recordDigest":"', '"recordDigest":"0')
    elif change == "caveat":
        record = json.loads(comment["body"][len(history.PREFIX) : -len(history.SUFFIX)])
        record["originalPostMergeVerified"] = True
        record["recordDigest"] = history._digest(record)
        comment["body"] = history.render_record(record)
    elif change == "duplicate":
        api.comments.append(deepcopy(comment))
    elif change == "failed_issuer":
        api.runs[ISSUER]["conclusion"] = "failure"
    else:
        api.runs[ISSUER]["run_attempt"] = 2
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(api)
    assert len(api.posts) == 1


def test_later_alert_recurrence_invalidates_current_state_even_with_a_record(api: Api) -> None:
    assert reconcile(api)
    api.fixed = False
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(api)
    assert len(api.posts) == 1


def test_untrusted_comment_does_not_become_authority(api: Api) -> None:
    api.comments = [{"body": history.PREFIX + "forged", "user": {"login": "someone", "id": 1}}]
    assert reconcile(api)
    assert len(api.posts) == 1


def test_codeql_must_include_python_not_only_another_language(api: Api) -> None:
    api.analyses[0]["environment"] = '{"language":"javascript"}'
    api.analyses[0]["category"] = "/language:javascript"
    with pytest.raises(history.HistoricalEvidenceError, match="Python"):
        reconcile(api)


def test_job_list_cannot_substitute_a_different_native_run(api: Api) -> None:
    api.jobs[CI][0]["run_id"] = CI + 1
    with pytest.raises(history.HistoricalEvidenceError, match="complete, bounded"):
        reconcile(api)
