from __future__ import annotations

import importlib.util
import json
from copy import deepcopy
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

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
        self.workflows[history.RECOVERY_FILE] = {
            "id": 903,
            "name": history.RECOVERY_NAME,
            "path": ".github/workflows/" + history.RECOVERY_FILE,
            "state": "active",
        }
        self.inventory = {901: [self.runs[CI]], 902: [self.runs[SECURITY]], 903: []}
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
            page = int(parse_qs(endpoint.split("?", 1)[1]).get("page", ["1"])[0])
            rows.sort(key=lambda row: row["id"], reverse=True)
            return {
                "total_count": len(rows),
                "workflow_runs": rows[(page - 1) * 100 : page * 100],
            }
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


RECOVERY = 8100


def add_recovery(api: Api, run_id: int = RECOVERY, *, noop: bool = False) -> None:
    native = run(
        run_id,
        history.RECOVERY_NAME,
        ".github/workflows/" + history.RECOVERY_FILE,
        MAIN,
        903,
    )
    native["event"] = "schedule"
    native["referenced_workflows"] = [
        {
            "path": f"{history.REPOSITORY}/.github/workflows/{file}@{MAIN}",
            "sha": MAIN,
            "ref": "refs/heads/main",
        }
        for file in ("reusable-ci.yml", "reusable-codeql.yml")
    ]
    api.runs[run_id] = native
    api.inventory[903].append(native)
    names = (
        {
            history.RECOVERY_PLAN: history.RECOVERY_STEPS[history.RECOVERY_PLAN],
            "Validate exact accepted-main CI": (),
            "Validate exact accepted-main CodeQL": (),
            history.RECOVERY_GATE: (),
        }
        if noop
        else history.RECOVERY_STEPS
    )
    jobs = []
    for index, (name, steps) in enumerate(names.items()):
        current = job(run_id * 10 + index, name, "success" if steps else "skipped")
        current.update(
            head_sha=MAIN,
            steps=[
                {"name": step, "status": "completed", "conclusion": "success"} for step in steps
            ],
        )
        jobs.append(current)
    api.jobs[run_id] = jobs


@pytest.fixture
def recovery_api(api: Api) -> Api:
    api.inventory[901] = []
    api.inventory[902] = []
    add_recovery(api)
    return api


def test_real_reusable_validation_is_recorded_without_inventing_standalone_runs(
    recovery_api: Api,
) -> None:
    assert reconcile(recovery_api)
    record = json.loads(
        recovery_api.comments[0]["body"][len(history.PREFIX) : -len(history.SUFFIX)]
    )
    for key, gate in (
        ("currentCI", history.RECOVERY_CI),
        ("currentSecurity", history.RECOVERY_SECURITY),
    ):
        assert record[key]["runId"] == RECOVERY
        assert record[key]["workflowPath"] == ".github/workflows/" + history.RECOVERY_FILE
        assert record[key]["gateName"] == gate
        assert record[key]["evidenceKind"] == "actual-trusted-main-reusable-validation"
        assert (
            record[key]["referencedWorkflows"]
            == recovery_api.runs[RECOVERY]["referenced_workflows"]
        )
    assert record["originalPostMergeVerified"] is False
    assert record["originalRouteArtifactRecertified"] is False
    recovery_api.runs[ISSUER].update(status="completed", conclusion="success")
    assert reconcile(recovery_api)
    assert len(recovery_api.posts) == 1


@pytest.mark.parametrize("event", ["schedule", "workflow_run", "workflow_dispatch"])
def test_bound_recovery_sources_execute_actual_validation(recovery_api: Api, event: str) -> None:
    recovery_api.runs[RECOVERY]["event"] = event
    assert reconcile(recovery_api)


@pytest.mark.parametrize(
    "field,value",
    [
        ("head_sha", HEAD),
        ("head_branch", "feature"),
        ("repository", {"full_name": "other/repo"}),
        ("head_repository", {"full_name": "other/repo"}),
        ("path", ".github/workflows/unreviewed.yml"),
        ("name", "forged"),
        ("workflow_id", 999),
        ("run_attempt", 2),
        ("run_attempt", True),
        ("event", "pull_request"),
        ("status", "in_progress"),
        ("conclusion", "failure"),
    ],
)
def test_recovery_identity_drift_never_authorizes_current_state(
    recovery_api: Api, field: str, value: Any
) -> None:
    recovery_api.runs[RECOVERY][field] = value
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(recovery_api)
    assert recovery_api.posts == []


@pytest.mark.parametrize(
    "name,step",
    [(name, step) for name, steps in history.RECOVERY_STEPS.items() for step in steps],
)
@pytest.mark.parametrize("conclusion", ["failure", "skipped", "cancelled"])
def test_each_recovery_gate_and_scanner_must_actually_run_successfully(
    recovery_api: Api, name: str, step: str, conclusion: str
) -> None:
    target = next(item for item in recovery_api.jobs[RECOVERY] if item["name"] == name)
    next(item for item in target["steps"] if item["name"] == step)["conclusion"] = conclusion
    with pytest.raises(history.HistoricalEvidenceError, match="actual gate/scanner"):
        reconcile(recovery_api)
    assert recovery_api.posts == []


@pytest.mark.parametrize(
    "change",
    [
        "missing_job",
        "duplicate_job",
        "missing_step",
        "duplicate_step",
        "wrong_sha",
        "skipped_job",
    ],
)
def test_recovery_job_inventory_is_complete_unambiguous_and_subject_bound(
    recovery_api: Api, change: str
) -> None:
    jobs = recovery_api.jobs[RECOVERY]
    target = next(item for item in jobs if item["name"] == history.RECOVERY_SECURITY)
    if change == "missing_job":
        jobs.remove(target)
    elif change == "duplicate_job":
        jobs.append({**deepcopy(target), "id": 999999})
    elif change == "missing_step":
        target["steps"].pop()
    elif change == "duplicate_step":
        target["steps"].append(deepcopy(target["steps"][0]))
    elif change == "wrong_sha":
        target["head_sha"] = HEAD
    else:
        target["conclusion"] = "skipped"
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(recovery_api)
    assert recovery_api.posts == []


@pytest.mark.parametrize(
    "change", ["missing", "extra", "duplicate", "sha", "ref", "path", "malformed"]
)
def test_reusable_workflows_must_be_server_bound_to_exact_main(
    recovery_api: Api, change: str
) -> None:
    native = recovery_api.runs[RECOVERY]
    refs = native["referenced_workflows"]
    if change == "missing":
        refs.pop()
    elif change == "extra":
        refs.append(deepcopy(refs[0]))
    elif change == "duplicate":
        refs[1] = deepcopy(refs[0])
    elif change == "sha":
        refs[0]["sha"] = HEAD
    elif change == "ref":
        refs[0]["ref"] = "refs/heads/feature"
    elif change == "path":
        refs[0]["path"] = "other/repo/.github/workflows/reusable-ci.yml@" + MAIN
    else:
        native["referenced_workflows"] = None
    with pytest.raises(history.HistoricalEvidenceError, match="reviewed reusable"):
        reconcile(recovery_api)


@pytest.mark.parametrize("conclusion", ["failure", "timed_out", "cancelled", "skipped"])
def test_newer_failed_recovery_cannot_be_hidden_by_older_green(
    recovery_api: Api, conclusion: str
) -> None:
    add_recovery(recovery_api, RECOVERY + 1)
    recovery_api.runs[RECOVERY + 1]["conclusion"] = conclusion
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(recovery_api)
    assert recovery_api.posts == []


@pytest.mark.parametrize("run_id", [CI, SECURITY])
def test_recovery_success_cannot_override_standalone_failure(api: Api, run_id: int) -> None:
    add_recovery(api)
    api.runs[run_id]["conclusion"] = "failure"
    with pytest.raises(history.HistoricalEvidenceError, match="latest current-main"):
        reconcile(api)


def test_standalone_green_cannot_hide_newer_recovery_failure(api: Api) -> None:
    add_recovery(api)
    api.runs[RECOVERY]["conclusion"] = "failure"
    with pytest.raises(history.HistoricalEvidenceError, match="latest current-main recovery"):
        reconcile(api)


def test_ci_dispatch_controller_commit_is_not_candidate_test_subject(api: Api) -> None:
    api.runs[CI]["event"] = "workflow_dispatch"
    with pytest.raises(history.HistoricalEvidenceError, match="validation subject"):
        reconcile(api)


def test_many_noop_wakes_do_not_erase_real_validation_or_break_at_first_page(
    recovery_api: Api,
) -> None:
    for offset in range(1, 152):
        add_recovery(recovery_api, RECOVERY + offset, noop=True)
    assert reconcile(recovery_api)
    assert any("/903/runs?" in path and "page=2" in path for path in recovery_api.gets)


def test_noop_wake_cannot_hide_a_newer_executed_failure(recovery_api: Api) -> None:
    add_recovery(recovery_api, RECOVERY + 1)
    recovery_api.runs[RECOVERY + 1]["conclusion"] = "failure"
    add_recovery(recovery_api, RECOVERY + 2, noop=True)
    with pytest.raises(history.HistoricalEvidenceError, match="latest current-main recovery"):
        reconcile(recovery_api)


def test_noop_only_is_not_validation(api: Api) -> None:
    api.inventory[901] = api.inventory[902] = []
    add_recovery(api, noop=True)
    with pytest.raises(history.HistoricalEvidenceError, match="no current-main native"):
        reconcile(api)


def test_noop_with_hidden_validation_step_is_not_ignored(recovery_api: Api) -> None:
    add_recovery(recovery_api, RECOVERY + 1, noop=True)
    recovery_api.jobs[RECOVERY + 1][-1]["steps"] = [
        {"name": "test", "status": "completed", "conclusion": "failure"}
    ]
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(recovery_api)


def test_recovery_discovery_is_bounded_and_never_guesses_older_success(
    recovery_api: Api,
) -> None:
    for offset in range(1, 402):
        add_recovery(recovery_api, RECOVERY + offset, noop=True)
    with pytest.raises(history.HistoricalEvidenceError, match="bounded recovery discovery"):
        reconcile(recovery_api)
    assert not any("page=5" in path for path in recovery_api.gets)


def test_existing_record_stops_qualifying_when_recovery_regresses(
    recovery_api: Api,
) -> None:
    assert reconcile(recovery_api)
    recovery_api.runs[ISSUER].update(status="completed", conclusion="success")
    add_recovery(recovery_api, RECOVERY + 1)
    recovery_api.runs[RECOVERY + 1]["conclusion"] = "failure"
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(recovery_api)
    assert len(recovery_api.posts) == 1


@pytest.mark.parametrize("change", ["partial", "boolean_count", "duplicate", "drift", "overlap"])
def test_recovery_pagination_rejects_partial_ambiguous_or_changing_inventory(
    recovery_api: Api, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    for offset in range(1, 152):
        add_recovery(recovery_api, RECOVERY + offset, noop=True)
    original = recovery_api.get

    def get(endpoint: str) -> Any:
        result = original(endpoint)
        if "/903/runs?" not in endpoint:
            return result
        page = int(parse_qs(endpoint.split("?", 1)[1])["page"][0])
        if change == "partial" and page == 1:
            result["workflow_runs"].pop()
        elif change == "boolean_count":
            result["total_count"] = True
        elif change == "duplicate" and page == 1:
            result["workflow_runs"][1] = deepcopy(result["workflow_runs"][0])
        elif change == "drift" and page == 2:
            result["total_count"] += 1
            result["workflow_runs"].append(deepcopy(result["workflow_runs"][-1]))
        elif change == "overlap" and page == 2:
            result["workflow_runs"][0] = deepcopy(recovery_api.runs[RECOVERY + 151])
        return result

    monkeypatch.setattr(recovery_api, "get", get)
    with pytest.raises(history.HistoricalEvidenceError):
        reconcile(recovery_api)
    assert recovery_api.posts == []


def test_malformed_reusable_path_is_a_typed_evidence_refusal(recovery_api: Api) -> None:
    recovery_api.runs[RECOVERY]["referenced_workflows"][0]["path"] = {}
    with pytest.raises(history.HistoricalEvidenceError, match="reviewed reusable"):
        reconcile(recovery_api)


def test_reviewed_scheduled_trusted_scanner_is_a_native_analysis_publisher(api: Api) -> None:
    api.analyses[0]["analysis_key"] = ".github/workflows/trusted-pr-auto.yml:bot-codeql"
    assert reconcile(api)
    assert len(api.posts) == 1


@pytest.mark.parametrize("job", ["reporter", "bot-codeql:extra", "bot-codeql/other", "unknown"])
def test_trusted_workflow_does_not_authorize_an_arbitrary_analysis_job(api: Api, job: str) -> None:
    api.analyses[0]["analysis_key"] = ".github/workflows/trusted-pr-auto.yml:" + job
    with pytest.raises(history.HistoricalEvidenceError, match="source identity"):
        reconcile(api)
    assert api.posts == []
