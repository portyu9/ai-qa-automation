from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import scripts.verify_ci_contract as ci_contract

ROOT = Path(__file__).resolve().parents[2]


def _copy_contract_repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    workflow_dir = root / ".github" / "workflows"
    workflow_dir.parent.mkdir(parents=True)
    shutil.copytree(ROOT / ".github" / "workflows", workflow_dir)
    return root


def _accept_mutated_workflow_hash(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    monkeypatch.setattr(
        ci_contract._trusted_auto,
        "EXPECTED_TRUSTED_AUTO_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(text),
    )


def test_trusted_auto_contract_is_frozen_and_bounded() -> None:
    ci_contract._verify_frozen_base()
    result = ci_contract.verify_ci_contract(ROOT)
    auto = result["workflows"]["trusted_auto"]
    assert auto["trigger"] == (
        "workflow_run:completed:reviewed-ci-codeql-governance-owner-authorizer+"
        "schedule:5m:protected-owner-and-bot-reconciliation"
    )
    assert auto["wake_signal"] == (
        "reviewed-successful-workflow-run-is-neutral-protected-owner-and-bot-liveness;"
        "schedule-is-independent-protected-owner-or-bot-reconciliation"
    )
    assert auto["trusted_definition"] == (
        "default-branch-successful-workflow-run-or-scheduled-protected-owner-and-bot-reconciliation"
    )
    assert auto["controller_serialization"] == "trusted-main-sha-cancel-in-progress-false"
    assert auto["candidate_execution_guard"] == (
        "wake-never-selects-protected-owner-subject;"
        "exact-live-owner-comment-and-subject-are-independently-reconciled-before-validation;"
        "routine-and-governed-bot-lanes-retain-existing-provenance-guards"
    )
    assert auto["candidate_subject_binding"] == "job-level-exact-prospective-merge"
    assert auto["needs_skip_policy"] == "not-cancelled-plus-explicit-direct-needs-success"
    assert auto["validation_authority"] == (
        "secret-free;read-only-except-bot-codeql-security-events-write-before-reporter"
    )
    assert auto["codeql_status_anchor"] == "scheduled-idle-default-branch-same-analysis-key"
    assert auto["codeql_security_result_gate"] == "accepted-main-sarif-zero-findings"
    assert auto["status_writer"] == "dedicated-github-app"
    assert auto["terminal_revalidation"] == (
        "fresh-live-admission-plus-lane-specific-terminal-reproof;"
        "protected-owner-exact-comment-and-subject-revalidation-before-and-after-app-mint;"
        "wake-provenance-remains-liveness-only"
    )
    assert auto["maintenance_authority"] == (
        "autonomous-governed-bots;durable-exact-owner-authorization;"
        "reviewed-wakes-and-schedule-are-liveness-only;first-attempt-only;"
        "dedicated-app-terminal-writer"
    )
    assert auto["governed_bot_lanes"] == [
        "dependabot-actions",
        "dependency-promotion",
        "security-autoheal",
        "protected-security-remediation",
    ]
    assert {".github", "scripts"} <= set(auto["protected_paths"])
    assert "tests" not in auto["protected_paths"]


def test_ci_verifier_executes_under_python_safe_path() -> None:
    env = dict(os.environ)
    env["PYTHONSAFEPATH"] = "1"
    completed = subprocess.run(
        [sys.executable, "scripts/verify_ci_contract.py"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload == {
        "schema_version": 1,
        "result": "PASS",
        "verifier": "ci-contract",
    }


def test_trusted_auto_contract_rejects_per_wake_concurrency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = "  group: trusted-pr-auto-${{ github.sha }}\n"
    assert marker in text
    mutated = text.replace(
        marker,
        "  group: trusted-pr-auto-${{ github.run_id }}\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(ValueError, match="revision-serialization contract drifted"):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_issue_comment_trigger_reentry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = '  schedule:\n    - cron: "*/5 * * * *"\n'
    assert marker in text
    mutated = text.replace(
        marker,
        marker + "  issue_comment:\n    types: [created]\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(
        ValueError, match="reviewed workflow-run, owner comment and schedule triggers"
    ):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_candidate_ref_workflow_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = '  schedule:\n    - cron: "*/5 * * * *"\n'
    assert marker in text
    mutated = text.replace(marker, marker + "  workflow_dispatch:\n", 1)
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(
        ValueError, match="reviewed workflow-run, owner comment and schedule triggers"
    ):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_issue_comment_preflight_reentry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = "      github.event_name == 'schedule' ||\n"
    assert marker in text
    mutated = text.replace(
        marker,
        marker + "      github.event_name == 'issue_comment' ||\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(ValueError, match="preflight is missing reviewed fragment"):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_protected_owner_bot_authority_reentry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = " && needs.preflight.outputs.lane != 'owner-protected-maintenance'"
    assert marker in text
    mutated = text.replace(marker, "", 1)
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(ValueError, match="governed bot authority is missing reviewed fragment"):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_candidate_checkout_in_preflight(tmp_path: Path) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = "          ref: ${{ github.sha }}\n"
    assert marker in text
    path.write_text(
        text.replace(marker, "          ref: ${{ needs.preflight.outputs.merge_sha }}\n", 1),
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError, match="non-action structure differs from reviewed trust authority"
    ):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_native_write_permission(tmp_path: Path) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = "  contents: read\n"
    assert marker in text
    path.write_text(text.replace(marker, "  contents: write\n", 1), encoding="utf-8")

    with pytest.raises(
        ValueError, match="non-action structure differs from reviewed trust authority"
    ):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_bot_codeql_permission_expansion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    job = ci_contract._job_block(text, "bot-codeql")
    marker = "      contents: read\n"
    assert marker in job
    mutated_job = job.replace(marker, "      contents: write\n", 1)
    mutated = text.replace(job, mutated_job, 1)
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(ValueError, match="permissions differ from the reviewed minimum"):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_removed_protected_path(tmp_path: Path) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = "            requirements\n"
    assert marker in text
    path.write_text(text.replace(marker, "", 1), encoding="utf-8")

    with pytest.raises(
        ValueError, match="non-action structure differs from reviewed trust authority"
    ):
        ci_contract.verify_ci_contract(root)


@pytest.mark.parametrize(
    "job_id",
    (
        "subject-guard",
        "supply-chain",
        "quality",
        "deterministic-evals",
        "security",
        "browser-reference-sut",
        "bot-codeql",
        "required-gate",
        "trusted-status",
    ),
)
def test_trusted_auto_contract_rejects_removed_cancel_safe_skip_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    job_id: str,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    job = ci_contract._job_block(text, job_id)
    marker = "!cancelled() && "
    assert marker in job
    mutated_job = job.replace(marker, "", 1)
    mutated = text.replace(job, mutated_job, 1)
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(
        ValueError,
        match=rf"trusted automatic job {job_id} must override skipped dependency propagation",
    ):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_reporter_rerun_authority(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    job = ci_contract._job_block(text, "trusted-status")
    marker = "github.run_attempt == 1 && "
    assert marker in job
    mutated_job = job.replace(marker, "", 1)
    mutated = text.replace(job, mutated_job, 1)
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(
        ValueError,
        match="automatic trusted reporter is missing reviewed fragment",
    ):
        ci_contract.verify_ci_contract(root)


@pytest.mark.parametrize(
    "job_id",
    ("supply-chain", "quality", "deterministic-evals", "security", "browser-reference-sut"),
)
def test_trusted_auto_contract_rejects_missing_candidate_subject_binding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    job_id: str,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    binding = "    env:\n      CI_SUBJECT_SHA: ${{ needs.preflight.outputs.merge_sha }}\n"
    job = ci_contract._job_block(text, job_id)
    assert binding in job
    mutated_job = job.replace(binding, "", 1)
    mutated = text.replace(job, mutated_job, 1)
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(ValueError, match=rf"validation job {job_id} must bind CI_SUBJECT_SHA"):
        ci_contract.verify_ci_contract(root)


@pytest.mark.parametrize(
    ("job_id", "message"),
    (
        ("preflight", "preflight must retain trusted workflow identity"),
        ("trusted-status", "reporter must retain trusted workflow identity"),
    ),
)
def test_trusted_auto_contract_rejects_candidate_identity_in_trusted_jobs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    job_id: str,
    message: str,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    job = ci_contract._job_block(text, job_id)
    marker = "    runs-on: ubuntu-24.04\n"
    assert marker in job
    injected = (
        marker + "    env:\n" + "      CI_SUBJECT_SHA: ${{ github.event.workflow_run.head_sha }}\n"
    )
    mutated_job = job.replace(marker, injected, 1)
    mutated = text.replace(job, mutated_job, 1)
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(ValueError, match=message):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_removed_default_branch_codeql_anchor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = '            test "$GITHUB_REF" = "refs/heads/$DEFAULT_BRANCH"\n'
    assert marker in text
    mutated = text.replace(marker, '            test -n "$GITHUB_REF"\n', 1)
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(ValueError, match="trusted bot CodeQL is missing reviewed fragment"):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_reporter_secret_before_final_revalidation(
    tmp_path: Path,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = "      - name: Revalidate automatic trusted admission\n"
    assert marker in text
    injected = (
        "      - name: Illicit early secret consumer\n"
        "        env:\n"
        "          BAD: ${{ secrets.TRUSTED_GATE_APP_PRIVATE_KEY }}\n"
        '        run: test -n "$BAD"\n\n'
    )
    path.write_text(text.replace(marker, injected + marker, 1), encoding="utf-8")

    with pytest.raises(
        ValueError, match="non-action structure differs from reviewed trust authority"
    ):
        ci_contract.verify_ci_contract(root)


def test_protected_remediation_author_action_is_scoped_to_its_workflow(tmp_path: Path) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "manual-validation.yml"
    text = path.read_text(encoding="utf-8")
    marker = "      - name: Verify exact source revision\n"
    assert marker in text
    mint = (root / ".github" / "workflows" / "dependency-governance.yml").read_text(
        encoding="utf-8"
    )
    app_action_use = ci_contract._protected_author_action_use(mint)
    injected = f"      - name: Illicit protected author token mint\n{app_action_use}\n\n"
    path.write_text(text.replace(marker, injected + marker, 1), encoding="utf-8")

    with pytest.raises(ValueError, match="unreviewed GitHub Action identity"):
        ci_contract.verify_ci_contract(root)


def test_protected_remediation_workflow_uses_trusted_wakes_and_narrow_author_token() -> None:
    result = ci_contract.verify_ci_contract(ROOT)
    protected = result["workflows"]["protected_remediation"]

    assert protected == {
        "trigger": "workflow_run:Security Auto-Heal:completed+schedule:5m",
        "trusted_definition": "default-branch-exact-main-workflow-run-or-schedule",
        "native_token": "read+issues-write-terminal-certificate",
        "terminal_certificate_writer": "github-actions[bot]",
        "author_token": "distinct-app:contents-write+pull-requests-write",
        "owner_review": "isolated-portyu9-exact-head-approval-before-merge",
        "status_authority": "none",
        "candidate_workflow_execution": "forbidden",
        "mutation": "exact-route+one-file+branch-pr-only",
    }


def test_protected_remediation_contract_rejects_candidate_trigger(tmp_path: Path) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "protected-security-remediation.yml"
    text = path.read_text(encoding="utf-8")
    path.write_text(
        text.replace(
            "on:\n  workflow_run:\n",
            "on:\n  pull_request:\n  workflow_run:\n",
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="structure differs from reviewed authority"):
        ci_contract.verify_ci_contract(root)


def test_protected_remediation_contract_rejects_unbound_workflow_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "protected-security-remediation.yml"
    text = path.read_text(encoding="utf-8")
    marker = "       github.event.workflow_run.head_sha == github.sha)\n"
    assert marker in text
    mutated = text.replace(marker, "       github.event.workflow_run.head_sha != '')\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_PROTECTED_REMEDIATION_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="missing reviewed fragment"):
        ci_contract.verify_ci_contract(root)


def test_protected_remediation_contract_rejects_control_check_after_app_mint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "protected-security-remediation.yml"
    text = path.read_text(encoding="utf-8")
    job = ci_contract._job_block(text, "reconcile")
    control = ci_contract._step_block(
        job,
        "Verify current trusted protected-remediation control revision",
    )
    assert control in text
    without = text.replace(control, "", 1)
    assert without != text
    reconcile_job = ci_contract._job_block(without, "reconcile")
    reconcile = ci_contract._step_block(
        reconcile_job,
        "Reconcile protected security remediation",
    )
    assert reconcile in without
    mutated = without.replace(reconcile, control + "\n\n" + reconcile, 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_PROTECTED_REMEDIATION_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="steps are out of reviewed order"):
        ci_contract.verify_ci_contract(root)


def test_protected_remediation_contract_rejects_status_write_app_scope(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "protected-security-remediation.yml"
    text = path.read_text(encoding="utf-8")
    marker = "          permission-pull-requests: write\n"
    assert marker in text
    mutated = text.replace(marker, marker + "          permission-statuses: write\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_PROTECTED_REMEDIATION_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="forbidden permission"):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_removed_codeql_result_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = "      - name: Require zero trusted CodeQL findings\n"
    assert text.count(marker) == 1
    mutated = text.replace(marker, "      - name: Permit trusted CodeQL findings\n", 1)
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(ValueError, match="trusted bot CodeQL is missing reviewed fragment"):
        ci_contract.verify_ci_contract(root)


def test_trusted_auto_contract_rejects_candidate_owned_codeql_verifier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = (
        '          gh api "repos/${GITHUB_REPOSITORY}/contents/scripts/'
        'verify_codeql_sarif.py?ref=${trusted_control_sha}" > "$metadata"\n'
    )
    assert marker in text
    mutated = text.replace(
        marker,
        '          cp scripts/verify_codeql_sarif.py "$verifier"\n',
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    _accept_mutated_workflow_hash(monkeypatch, mutated)

    with pytest.raises(ValueError, match="trusted bot CodeQL is missing reviewed fragment"):
        ci_contract.verify_ci_contract(root)


_CODEQL_LANGUAGE_JOB = """  codeql:
    name: CodeQL
    steps:
      - name: Initialize
        uses: github/codeql-action/init@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v4.0.0
        with:
          matrix: '{"language":"python"}'
          languages: python
      - name: Analyze
        uses: github/codeql-action/analyze@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v4.0.0
        with:
          matrix: '{"language":"python"}'
          output: reports
"""


def test_codeql_metadata_matches_real_python_scanner_without_renaming_jobs() -> None:
    ci_contract._verify_codeql_language_metadata(_CODEQL_LANGUAGE_JOB)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('          matrix: \'{"language":"python"}\'\n', ""),
        ('{"language":"python"}', '{"language":"javascript"}'),
        ('{"language":"python"}', '{"language":["python","javascript"]}'),
        ('{"language":"python"}', "{}"),
        ('{"language":"python"}', "null"),
        ('{"language":"python"}', "${{ inputs.language }}"),
        ('{"language":"python"}', '{"language":"python","extra":"other"}'),
        ('{"language":"python"}', '{"language":"python","language":"javascript"}'),
        ("          languages: python", "          languages: javascript"),
        ("          languages: python", "          languages: ${{ inputs.language }}"),
        ("    steps:\n", "    strategy:\n      matrix:\n        language: [python]\n    steps:\n"),
        ("          languages: python", "          languages: python\n          languages: python"),
        (
            "      - name: Analyze",
            '      - name: Additional\n        with:\n          matrix: \'{"language":"python"}\'\n      - name: Analyze',
        ),
        ("github/codeql-action/analyze@", "github/codeql-action/other@"),
        ("        with:\n", "        inputs:\n"),
    ],
)
def test_codeql_language_metadata_rejects_semantic_drift(old: str, new: str) -> None:
    with pytest.raises(ValueError, match="exact Python language metadata"):
        ci_contract._verify_codeql_language_metadata(_CODEQL_LANGUAGE_JOB.replace(old, new))


def test_codeql_metadata_rejects_disagreement_between_init_and_analyze() -> None:
    altered = _CODEQL_LANGUAGE_JOB.replace('{"language":"python"}', '{"language":"javascript"}', 1)
    with pytest.raises(ValueError, match="exact Python language metadata"):
        ci_contract._verify_codeql_language_metadata(altered)


@pytest.mark.parametrize(
    ("workflow", "job_id"),
    [
        ("codeql.yml", "codeql"),
        ("codeql.yml", "qualified-codeql"),
        ("reusable-codeql.yml", "qualified-codeql"),
        ("trusted-pr-auto.yml", "bot-codeql"),
    ],
)
def test_all_codeql_publishers_reject_language_drift_after_hash_rebinding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    workflow: str,
    job_id: str,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / workflow
    text = path.read_text(encoding="utf-8")
    job = ci_contract._job_block(text, job_id)
    marker = '          matrix: \'{"language":"python"}\''
    assert job.count(marker) == 2
    mutated = text.replace(
        job, job.replace(marker, '          matrix: \'{"language":"javascript"}\'', 1), 1
    )
    path.write_text(mutated, encoding="utf-8")
    if workflow == "trusted-pr-auto.yml":
        _accept_mutated_workflow_hash(monkeypatch, mutated)
    elif workflow == "codeql.yml":
        monkeypatch.setattr(
            ci_contract,
            "EXPECTED_CODEQL_WORKFLOW_BLOB_SHA",
            ci_contract._workflow_structure_sha1(mutated),
        )
    with pytest.raises(ValueError, match="exact Python language metadata"):
        ci_contract.verify_ci_contract(root)


@pytest.mark.parametrize(
    ("workflow", "job_id"),
    [
        ("codeql.yml", "codeql"),
        ("codeql.yml", "qualified-codeql"),
        ("reusable-codeql.yml", "qualified-codeql"),
        ("trusted-pr-auto.yml", "bot-codeql"),
    ],
)
@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("github.workflow_sha", "github.sha"),
        ('test "$observed_sha" = "$expected_sha"', "true"),
        ("timeout=20", "timeout=2000"),
        ("range(3)", "range(300)"),
        ("--proto-redir '=https'", "--proto-redir '=all'"),
    ],
)
def test_codeql_acquisition_stays_frozen_after_workflow_hash_rebinding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    workflow: str,
    job_id: str,
    before: str,
    after: str,
) -> None:
    root = _copy_contract_repo(tmp_path)
    path = root / ".github" / "workflows" / workflow
    text = path.read_text(encoding="utf-8")
    job = ci_contract._job_block(text, job_id)
    assert before in job
    mutated = text.replace(job, job.replace(before, after, 1), 1)
    path.write_text(mutated, encoding="utf-8")
    if workflow == "trusted-pr-auto.yml":
        _accept_mutated_workflow_hash(monkeypatch, mutated)
    elif workflow == "codeql.yml":
        monkeypatch.setattr(
            ci_contract,
            "EXPECTED_CODEQL_WORKFLOW_BLOB_SHA",
            ci_contract._workflow_structure_sha1(mutated),
        )
    with pytest.raises(ValueError, match="action-linked CodeQL bundle acquisition"):
        ci_contract.verify_ci_contract(root)
