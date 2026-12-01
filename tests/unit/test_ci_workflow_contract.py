from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest

import scripts.verify_ci_contract as ci_contract
import scripts.verify_supply_chain as supply_chain

ROOT = Path(__file__).resolve().parents[2]


def _copy_workflows(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    github_dir = root / ".github"
    workflow_dir = github_dir / "workflows"
    github_dir.mkdir(parents=True)
    shutil.copytree(ROOT / ".github" / "workflows", workflow_dir)
    shutil.copytree(ROOT / ".github" / "rulesets", github_dir / "rulesets")
    return root


def test_trusted_auto_workflow_excludes_security_autoheal_reciprocal_wake() -> None:
    text = (ROOT / ".github" / "workflows" / "trusted-pr-auto.yml").read_text(encoding="utf-8")
    on_block = ci_contract._semantic_text(ci_contract._top_level_block(text, "on")).strip("\n")

    assert (
        '    workflows: ["ci", "CodeQL", "dependency-governance", "Protected Maintenance Owner Authorization — ƳƤ AI QA Automation Framework"]'
        in on_block
    )
    assert "Security Auto-Heal" not in on_block
    assert '    - cron: "*/5 * * * *"' in on_block


def test_trusted_auto_workflow_concurrency_is_event_payload_independent() -> None:
    text = (ROOT / ".github" / "workflows" / "trusted-pr-auto.yml").read_text(encoding="utf-8")
    start = text.index("concurrency:\n")
    end = text.index("\nenv:\n", start)
    concurrency = text[start:end]

    assert "  group: trusted-pr-auto-${{ github.sha }}\n" in concurrency
    assert "github.event." not in concurrency
    assert "github.run_id" not in concurrency


def test_trusted_auto_schedule_codeql_requires_exact_default_branch_control_anchor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "trusted-pr-auto.yml"
    text = path.read_text(encoding="utf-8")
    marker = "          SUBJECT_SHA: ${{ steps.codeql-subject.outputs.sha }}\n"
    assert marker in text
    mutated = text.replace(
        marker,
        "          SUBJECT_SHA: ${{ needs.preflight.outputs.trusted_sha }}\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract._trusted_auto,
        "EXPECTED_TRUSTED_AUTO_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="trusted bot CodeQL is missing reviewed fragment"):
        ci_contract.verify_ci_contract(root)


def test_repository_ci_contract_is_self_consistent() -> None:
    result = ci_contract.verify_ci_contract(ROOT)

    assert result["result"] == "PASS"
    assert result["schema_version"] == 1
    assert len(ci_contract.EXPECTED_WORKFLOW_NAMES) == ci_contract.MAX_WORKFLOW_ENTRIES
    automatic = result["workflows"]["automatic"]
    assert automatic["required_gate"] == "Required PR Gate"
    assert automatic["documentation_integrity"] == "required-via-supply-chain"
    assert automatic["mermaid_render"] == "required-via-supply-chain"
    assert automatic["build_provenance_subject"] == "CI_SUBJECT_SHA/isolated-git-view"
    assert automatic["archive_attribute_authority"] == "versioned-tree-only"
    assert automatic["sbom_lineage"] == "parent-digest-bound-and-bracketed"
    assert automatic["supply_chain_evidence"] == "pinned-upload-action"
    assert (
        automatic["subject"]
        == "event-sha-or-trusted-reusable-current-main-or-explicit-qualified-sha"
    )
    assert automatic["status_write_authority"] == "isolated-generated-maintenance-check-publication"
    assert automatic["protected_maintenance_authority"] == "centralized-app-gate-for-governed-bots"
    codeql = result["workflows"]["codeql"]
    assert codeql["security_result_gate"] == "zero-codeql-sarif-findings"
    trusted_auto = result["workflows"]["trusted_auto"]
    assert trusted_auto["maintenance_authority"] == (
        "autonomous-governed-bots;durable-exact-owner-authorization;"
        "reviewed-wakes-and-schedule-are-liveness-only;first-attempt-only;"
        "dedicated-app-terminal-writer"
    )
    assert trusted_auto["controller_serialization"] == "trusted-main-sha-cancel-in-progress-false"
    dependency_governance_pr = result["workflows"]["dependency_governance_pr"]
    assert dependency_governance_pr["triggers"] == ["pull_request"]
    assert dependency_governance_pr["authority"] == "development-evidence-only"
    assert dependency_governance_pr["permissions"] == "contents:read"
    assert dependency_governance_pr["secrets"] == "forbidden"  # pragma: allowlist secret
    assert dependency_governance_pr["mutation"] == "forbidden"
    dependency_governance = result["workflows"]["dependency_governance"]
    assert dependency_governance["reconciliation_concurrency"] == "single-global-mutex"
    assert dependency_governance["promotion_authority"] == (
        "independent-noncertifying-app:contents-write+pull-requests-write:new-subject-only"
    )
    assert dependency_governance["triggers"] == ["workflow_run", "schedule"]
    assert dependency_governance["post_merge_validation_recovery"] == (
        "owner-schedule-or-authenticated-ci-wake-canonical-reusable-ci+codeql"
    )
    assert dependency_governance["post_merge_dispatch_authority"] == "none"
    dependency_trusted_merge = result["workflows"]["dependency_trusted_merge"]
    assert dependency_trusted_merge["trigger"] == "workflow_run:trusted-pr-auto:completed"
    assert dependency_trusted_merge["trusted_code_source"] == "accepted-main-only"
    assert dependency_trusted_merge["resolver_authority"] == "separate-read-only-job"
    assert dependency_trusted_merge["owner_review_authority"] == (
        "isolated-portyu9-identity-after-exact-app-gate"
    )
    assert (
        dependency_trusted_merge["merge_authority"] == "separate-existing-exact-target-mergers-only"
    )
    assert dependency_trusted_merge["promotion_cleanup"] == (
        "isolated-exact-consumed-ref-delete-required-for-terminal-success"
    )
    assert dependency_trusted_merge["post_merge_validation"] == "same-run-reusable-ci-plus-codeql"
    assert dependency_trusted_merge["terminal_evidence"] == (
        "first-attempt-exact-github-actions-check-bound-to-pr-control-subject-run"
    )
    assert dependency_trusted_merge["branch_or_pr_creation_authority"] == "none"
    assert dependency_trusted_merge["trusted_status_authority"] == "none"
    assert dependency_trusted_merge["app_credential_authority"] == "none"
    assert dependency_trusted_merge["feedback_loop"] == (
        "forbidden-trusted-gate-does-not-listen-to-this-workflow"
    )
    assert dependency_governance["trusted_revision"] == (
        "exact-current-main-or-safe-noop-before-any-non-pr-mutation"
    )
    assert result["workflows"]["manual"]["credentialed_model"] == "manual-only"
    reusable_ci = result["workflows"]["reusable_ci"]
    assert reusable_ci["trigger"] == "workflow_call"
    assert reusable_ci["subject"] == "required-exact-current-main-sha"
    assert reusable_ci["checks_write"] == "none"
    assert reusable_ci["concurrency"] == "subject-plus-caller-run-no-cancel"
    reusable_codeql = result["workflows"]["reusable_codeql"]
    assert reusable_codeql["trigger"] == "workflow_call"
    assert reusable_codeql["subject"] == "required-exact-current-main-sha"
    assert reusable_codeql["security_events_write"] == "one-analysis-job-only"
    assert reusable_codeql["checks_write"] == "none"
    assert reusable_codeql["concurrency"] == "subject-plus-caller-run-no-cancel"
    post_merge_ci = result["workflows"]["post_merge_ci"]
    assert (
        post_merge_ci["trigger"]
        == "workflow_run:dependency-governance-or-security-autoheal-or-protected-security-remediation:completed"
    )
    assert (
        post_merge_ci["authority"]
        == "exact-governed-main-validation-plus-isolated-check-and-codeql-sarif-write"
    )
    assert post_merge_ci["canonical_codeql"] == "reusable-codeql.yml"
    assert post_merge_ci["security_events_write"] == "isolated-codeql-only"
    assert post_merge_ci["checks_write"] == "none"
    assert post_merge_ci["merge_authority"] == "none"
    assert post_merge_ci["trusted_status_authority"] == "none"
    security_autoheal_pr = result["workflows"]["security_autoheal_pr"]
    assert security_autoheal_pr["triggers"] == ["pull_request"]
    assert security_autoheal_pr["authority"] == "development-evidence-only"
    assert security_autoheal_pr["permissions"] == "contents:read"
    assert security_autoheal_pr["secrets"] == "forbidden"  # pragma: allowlist secret
    assert security_autoheal_pr["mutation"] == "forbidden"
    security_autoheal = result["workflows"]["security_autoheal"]
    assert security_autoheal["triggers"] == ["workflow_run", "schedule", "workflow_dispatch"]
    assert security_autoheal["trusted_code_source"] == "accepted-main-only"
    assert security_autoheal["trusted_revision"] == (
        "exact-current-main-or-safe-noop-before-mutation"
    )
    assert security_autoheal["candidate_workflow_execution"] == "forbidden"


def test_security_autoheal_privileged_controller_rejects_pull_request_trigger(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal.yml"
    text = path.read_text(encoding="utf-8")
    mutated = text.replace("on:\n", "on:\n  pull_request:\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="must remain accepted-main workflow_run/schedule/workflow_dispatch only",
    ):
        ci_contract.verify_ci_contract(root)


def test_security_autoheal_rejects_redundant_ordinary_ci_wake(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal.yml"
    text = path.read_text(encoding="utf-8")
    current = "      - CodeQL\n      - 'Trusted PR Auto Gate — ƳƤ AI QA Automation Framework'\n"
    assert current in text
    mutated = text.replace(
        current,
        "      - CodeQL\n"
        "      - 'CI — ƳƤ AI QA Automation Framework'\n"
        "      - 'Trusted PR Auto Gate — ƳƤ AI QA Automation Framework'\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="must remain accepted-main workflow_run/schedule/workflow_dispatch only",
    ):
        ci_contract.verify_ci_contract(root)


def test_security_autoheal_requires_main_branch_filtered_workflow_wake(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal.yml"
    text = path.read_text(encoding="utf-8")
    current = "    types: [completed]\n    branches:\n      - main\n"
    assert current in text
    mutated = text.replace(current, "    types: [completed]\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="must remain accepted-main workflow_run/schedule/workflow_dispatch only",
    ):
        ci_contract.verify_ci_contract(root)


def test_security_autoheal_privileged_controller_rejects_pr_branch_workflow_wake(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal.yml"
    text = path.read_text(encoding="utf-8")
    route_guard = (
        "      (github.event_name == 'workflow_run' &&\n"
        "       github.event.workflow_run.conclusion == 'success' &&\n"
        "       github.event.workflow_run.head_repository.full_name == github.repository &&\n"
        "       (github.event.workflow_run.head_branch == 'main' ||\n"
        "        github.event.workflow_run.name == "
        "'Trusted PR Auto Gate — ƳƤ AI QA Automation Framework'))\n"
    )
    reconcile_guard = (
        "      (github.event_name == 'workflow_run' &&\n"
        "       github.event.workflow_run.conclusion == 'success' &&\n"
        "       github.event.workflow_run.head_repository.full_name == github.repository &&\n"
        "       (github.event.workflow_run.head_branch == 'main' ||\n"
        "        github.event.workflow_run.name == "
        "'Trusted PR Auto Gate — ƳƤ AI QA Automation Framework')))\n"
    )
    assert text.count(route_guard) == 1
    assert text.count(reconcile_guard) == 1
    route_weakened = (
        "      (github.event_name == 'workflow_run' &&\n"
        "       github.event.workflow_run.head_repository.full_name == github.repository)\n"
    )
    reconcile_weakened = (
        "      (github.event_name == 'workflow_run' &&\n"
        "       github.event.workflow_run.head_repository.full_name == github.repository))\n"
    )
    mutated = text.replace(route_guard, route_weakened, 1)
    mutated = mutated.replace(reconcile_guard, reconcile_weakened, 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="must accept only successful same-repository main or Trusted PR Auto workflow wakes",
    ):
        ci_contract.verify_ci_contract(root)


def test_security_autoheal_requires_exact_current_main_control_revision(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal.yml"
    text = path.read_text(encoding="utf-8")
    exact_ref = "          ref: ${{ github.sha }}\n"
    assert text.count(exact_ref) == 4

    mutated = text.replace(
        exact_ref,
        "          ref: ${{ github.event.repository.default_branch }}\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="must pin every authority phase to the exact workflow control revision",
    ):
        ci_contract.verify_ci_contract(root)


def test_security_autoheal_route_persistence_requires_current_revision(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal.yml"
    text = path.read_text(encoding="utf-8")
    current = (
        "      - name: Persist exact-run route plan before mutation\n"
        "        if: steps.revision.outputs.current == 'true'\n"
    )
    assert current in text
    mutated = text.replace(
        current,
        "      - name: Persist exact-run route plan before mutation\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="route planning and persistence must require exact-current-main admission",
    ):
        ci_contract.verify_ci_contract(root)


def test_security_autoheal_revalidates_current_main_before_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal.yml"
    text = path.read_text(encoding="utf-8")
    command = '          if [ "$live_main" = "$GITHUB_SHA" ]; then\n'
    assert text.count(command) == 4
    mutation = ci_contract._step_block(
        ci_contract._job_block(text, "reconcile"),
        "Revalidate exact current-main security controller before mutation",
    )
    assert command in mutation
    mutated = text.replace(
        mutation, mutation.replace(command, '          if [ -n "$live_main" ]; then\n', 1), 1
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="mutation lacks immediate exact-current-main revalidation",
    ):
        ci_contract.verify_ci_contract(root)


def test_security_autoheal_pr_self_test_rejects_write_authority(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal-pr.yml"
    text = path.read_text(encoding="utf-8")
    mutated = text.replace(
        "permissions:\n  contents: read\n", "permissions:\n  contents: write\n", 1
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_PR_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="workflow permissions must be exactly contents: read"):
        ci_contract.verify_ci_contract(root)


def test_security_autoheal_pr_self_test_rejects_privileged_trigger(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal-pr.yml"
    text = path.read_text(encoding="utf-8")
    mutated = text.replace("on:\n", "on:\n  workflow_run:\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_PR_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="must remain exact pull_request-only development evidence",
    ):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_partitioned_dependency_governance_reconciliation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    current = "  group: dependency-governance-global-reconcile\n"
    partitioned = "  group: dependency-governance-${{ github.event.workflow_run.head_branch || github.ref_name || github.run_id }}\n"
    assert current in text
    mutated = text.replace(current, partitioned, 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="reconciliation concurrency contract drifted"):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_privileged_controller_rejects_pull_request_trigger(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    mutated = text.replace("on:\n", "on:\n  pull_request:\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="must remain accepted-main workflow_run/schedule only",
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_pr_self_test_rejects_write_authority(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance-pr.yml"
    text = path.read_text(encoding="utf-8")
    mutated = text.replace(
        "permissions:\n  contents: read\n", "permissions:\n  contents: write\n", 1
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_PR_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="workflow permissions must be exactly contents: read"):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_pr_self_test_rejects_privileged_trigger(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance-pr.yml"
    text = path.read_text(encoding="utf-8")
    mutated = text.replace("on:\n", "on:\n  workflow_run:\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_PR_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="must remain exact pull_request-only development evidence",
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_requires_control_sha_for_general_mutation_job(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    govern_start = text.index("  govern:\n")
    block = text[govern_start:]
    binding = "    env:\n      GOVERNANCE_CONTROL_SHA: ${{ github.sha }}\n"
    assert binding in block
    mutated_block = block.replace(binding, "", 1)
    mutated = text[:govern_start] + mutated_block
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="dependency governance schedule-owned mutation admission drifted",
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_requires_control_sha(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    merge_start = text.index("  merge:\n")
    block = text[merge_start:]
    binding = "    env:\n      GOVERNANCE_CONTROL_SHA: ${{ github.sha }}\n"
    assert binding in block
    mutated_block = block.replace(binding, "", 1)
    mutated = text[:merge_start] + mutated_block
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError, match="dependency trusted merger missing reviewed authority invariant"
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_mutation_requires_exact_current_main(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    assert "  workflow_dispatch:\n" not in text
    assert "          ref: ${{ github.sha }}\n" in text
    guard = (
        'live=g._live_main_sha(api, config); expected=os.environ["GITHUB_SHA"]; '
        'print("true" if live == expected else "false")'
    )
    assert guard in text

    mutated = text.replace(
        guard,
        'live=g._live_main_sha(api, config); print("true" if live else "false")',
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="dependency governance schedule-owned mutation admission drifted",
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_rejects_unguarded_author_token_mint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    govern_start = text.index("  govern:\n")
    mint_start = text.index("      - name: Mint independent promotion author token\n", govern_start)
    mint_end = text.index(
        "      - name: Bind promotion author token to reviewed bot identity\n",
        mint_start,
    )
    mint_block = text[mint_start:mint_end]
    guard = (
        "        if: steps.revision.outputs.current == 'true' && "
        "steps.post_merge_admission.outputs.mutation_ready == 'true'\n"
    )
    assert guard in mint_block
    mutated_block = mint_block.replace(guard, "", 1)
    mutated = text[:mint_start] + mutated_block + text[mint_end:]
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="dependency governance schedule-owned mutation admission drifted",
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_rejects_missing_post_merge_watchdog(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    start = text.index(
        "      - name: Admit exact dependency post-merge validation before mutation\n"
    )
    end = text.index("      - name: Attempt one bounded transient recovery\n", start)
    mutated = text[:start] + text[end:]
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="dependency governance schedule-owned mutation admission drifted",
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_rejects_mutation_without_post_merge_admission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    step_name = "      - name: Reconcile exact-subject Python dependency promotion\n"
    start = text.index(step_name)
    end = text.index("      - name: Reconcile Dependabot action merge authority\n", start)
    block = text[start:end]
    guard = (
        "        if: steps.revision.outputs.current == 'true' && "
        "steps.post_merge_admission.outputs.mutation_ready == 'true'\n"
    )
    assert guard in block
    mutated_block = block.replace(
        guard,
        "        if: steps.revision.outputs.current == 'true'\n",
        1,
    )
    mutated = text[:start] + mutated_block + text[end:]
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="dependency governance schedule-owned mutation admission drifted",
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_rejects_revision_guard_removed_from_govern_job(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    govern_start = text.index("  govern:\n")
    guard_start = text.index(
        "      - name: Verify exact current-main governance revision before mutation\n",
        govern_start,
    )
    guard_end = text.index("      - name: Capture Python 3.11 resolver\n", guard_start)
    mutated = text[:guard_start] + text[guard_end:]
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="dependency governance schedule-owned mutation admission drifted",
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_post_gate_handoff_is_one_way_and_acyclic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    governance_path = root / ".github" / "workflows" / "dependency-governance.yml"
    governance = governance_path.read_text(encoding="utf-8")
    merger_path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    merger = merger_path.read_text(encoding="utf-8")

    assert "  status:\n" not in governance
    assert "github.event_name == 'status'" not in governance
    assert "'Trusted PR Auto Gate — ƳƤ AI QA Automation Framework'" not in governance
    assert 'workflows: ["Trusted PR Auto Gate — ƳƤ AI QA Automation Framework"]' in merger
    assert "schedule:" not in merger
    assert "\n  status:\n" not in merger
    assert "issue_comment:" not in merger

    mutated = merger.replace(
        'workflows: ["Trusted PR Auto Gate — ƳƤ AI QA Automation Framework"]',
        'workflows: ["Spoofed Trusted Gate"]',
        1,
    )
    merger_path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="must remain Trusted PR Auto Gate workflow_run only",
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_rejects_redundant_ordinary_ci_wake(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    current = '    workflows: [CodeQL, "Trusted current-main CI wake"]\n'
    assert current in text
    mutated = text.replace(
        current,
        "    workflows: ['CI — ƳƤ AI QA Automation Framework', CodeQL]\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="must remain accepted-main workflow_run/schedule only"):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_requires_relevant_branch_filtered_workflow_wake(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    current = (
        "    types: [completed]\n"
        "    branches:\n"
        "      - main\n"
        "      - 'dependabot/github_actions/**'\n"
        "      - 'dependabot/pip/**'\n"
        "      - 'automation/dependency-promotion-*'\n"
    )
    assert current in text
    mutated = text.replace(current, "    types: [completed]\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="must remain accepted-main workflow_run/schedule only"):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_requires_pip_source_branch_wake(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    current = "      - 'dependabot/pip/**'\n"
    assert current in text
    mutated = text.replace(current, "", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="must remain accepted-main workflow_run/schedule only"):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_rejects_reciprocal_trusted_auto_workflow_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    current = '    workflows: [CodeQL, "Trusted current-main CI wake"]\n'
    assert current in text
    mutated = text.replace(
        current,
        "    workflows: [CodeQL, 'Trusted PR Auto Gate — ƳƤ AI QA Automation Framework']\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="must remain accepted-main workflow_run/schedule only"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_resolver_is_read_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    resolve_start = text.index("  resolve:\n")
    approve_start = text.index("\n  approve:\n", resolve_start)
    block = text[resolve_start:approve_start]
    assert "      contents: read\n" in block
    assert "      pull-requests: read\n" in block
    assert "      statuses: read\n" in block
    assert "contents: write" not in block
    mutated_block = block.replace("      contents: read\n", "      contents: write\n", 1)
    mutated = text[:resolve_start] + mutated_block + text[approve_start:]
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="resolver must remain job-level read-only"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_owner_approval_is_read_only_under_workflow_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    approve_start = text.index("  approve:\n")
    merge_start = text.index("\n  merge:\n", approve_start)
    block = text[approve_start:merge_start]
    assert "      contents: read\n" in block
    assert "      pull-requests: read\n" in block
    assert "      statuses: read\n" in block
    assert "contents: write" not in block
    assert "pull-requests: write" not in block
    assert "PORTYU9_BOT_REVIEW_TOKEN: ${{ secrets.PORTYU9_BOT_REVIEW_TOKEN }}" in block

    mutated_block = block.replace("      pull-requests: read\n", "      pull-requests: write\n", 1)
    mutated = text[:approve_start] + mutated_block + text[merge_start:]
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="owner approval job must remain workflow-token read-only"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_owner_secret_cannot_move_to_merger(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    approve_start = text.index("  approve:\n")
    merge_start = text.index("\n  merge:\n", approve_start)
    approve_block = text[approve_start:merge_start]
    secret_line = "          PORTYU9_BOT_REVIEW_TOKEN: ${{ secrets.PORTYU9_BOT_REVIEW_TOKEN }}\n"
    assert secret_line in approve_block
    mutated_approve = approve_block.replace(secret_line, "", 1)
    merge_block = text[merge_start:]
    env_marker = "    env:\n      GOVERNANCE_CONTROL_SHA: ${{ github.sha }}\n"
    assert env_marker in merge_block
    mutated_merge = merge_block.replace(
        env_marker,
        env_marker + "      PORTYU9_BOT_REVIEW_TOKEN: ${{ secrets.PORTYU9_BOT_REVIEW_TOKEN }}\n",
        1,
    )
    mutated = text[:approve_start] + mutated_approve + mutated_merge
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="escaped its isolated environment job"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_rejects_alternate_owner_secret_syntax(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    exact = "${{ secrets.PORTYU9_BOT_REVIEW_TOKEN }}"
    assert text.count(exact) == 1
    mutated = text.replace(exact, "${{ secrets['PORTYU9_BOT_REVIEW_TOKEN'] }}", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="owner-review secret inventory drifted"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_rejects_second_owner_secret(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    exact_line = "          PORTYU9_BOT_REVIEW_TOKEN: ${{ secrets.PORTYU9_BOT_REVIEW_TOKEN }}\n"
    assert text.count(exact_line) == 1
    mutated = text.replace(
        exact_line,
        exact_line + "          SECOND_OWNER_TOKEN: ${{ secrets.SECOND_OWNER_TOKEN }}\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="owner-review secret inventory drifted"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_requires_owner_approval_before_merger(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    merge_start = text.index("  merge:\n")
    block = text[merge_start:]
    current = "    needs: [resolve, approve]\n"
    assert current in block
    mutated = text[:merge_start] + block.replace(current, "    needs: resolve\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="merger missing reviewed authority invariant"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_write_authority_is_isolated_to_merger(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    merge_start = text.index("  merge:\n")
    block = text[merge_start:]
    marker = (
        "    permissions:\n"
        "      actions: read\n"
        "      contents: write\n"
        "      pull-requests: write\n"
        "      statuses: read\n"
    )
    assert marker in block
    mutated_block = block.replace(marker, marker + "      checks: write\n", 1)
    mutated = text[:merge_start] + mutated_block
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="permission ceiling drifted"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_exports_only_lane_and_pr_number(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    current = (
        "    outputs:\n"
        "      lane: ${{ steps.target.outputs.lane }}\n"
        "      pr_number: ${{ steps.target.outputs.pr_number }}\n"
    )
    assert current in text
    mutated = text.replace(
        current,
        current + "      head_sha: ${{ steps.target.outputs.head_sha }}\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="non-action structure differs"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_resolver_output_uses_inherited_fd_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    current = '            --trusted-run-attempt "${{ github.event.workflow_run.run_attempt }}" 3>> "$GITHUB_OUTPUT"\n'
    assert current in text
    mutated = text.replace(current, current.replace("3>>", ">>"), 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="must use only inherited fd 3"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_rejects_floating_main_checkout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    current = "          ref: ${{ github.sha }}\n"
    assert text.count(current) == 4
    mutated = text.replace(
        current,
        "          ref: ${{ github.event.repository.default_branch }}\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="resolver missing reviewed authority invariant"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_requires_closed_lane_and_nonempty_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    merge_start = text.index("  merge:\n")
    block = text[merge_start:]
    current = (
        "      needs.resolve.result == 'success' &&\n"
        "      needs.approve.result == 'success' &&\n"
        "      needs.resolve.outputs.pr_number != '' &&\n"
        "      (needs.resolve.outputs.lane == 'dependency-promotion' ||\n"
        "       needs.resolve.outputs.lane == 'dependabot-actions')\n"
    )
    assert current in block
    mutated_block = block.replace(
        current,
        "      needs.resolve.result == 'success' &&\n      needs.approve.result == 'success'\n",
        1,
    )
    mutated = text[:merge_start] + mutated_block
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="merger missing reviewed authority invariant"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_routes_only_exact_dependency_lanes() -> None:
    text = (ROOT / ".github" / "workflows" / "dependency-trusted-merge.yml").read_text(
        encoding="utf-8"
    )
    merge_start = text.index("  merge:\n")
    block = text[merge_start:]
    assert 'case "$TARGET_LANE" in' in block
    assert "            dependency-promotion|dependabot-actions) ;;\n" in block
    assert '--target-promotion-pr "${{ needs.resolve.outputs.pr_number }}"' in block
    assert '--target-dependabot-pr "${{ needs.resolve.outputs.pr_number }}"' in block
    assert "            *) exit 1 ;;\n" in block


def test_dependency_trusted_merge_cannot_gain_app_or_status_authority(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    current = "      statuses: read\n"
    assert current in text
    mutated = text.replace(current, "      statuses: write\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="forbidden authority token"):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_general_reconciler_rejects_status_reentry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    current = (
        "    if: >-\n"
        "      github.event_name == 'schedule' ||\n"
        "      (github.event_name == 'workflow_run' &&\n"
        "       github.event.workflow_run.head_repository.full_name == github.repository &&\n"
        "       (github.event.workflow_run.head_branch == 'main' ||\n"
        "        startsWith(github.event.workflow_run.head_branch, 'dependabot/') ||\n"
        "        startsWith(github.event.workflow_run.head_branch, "
        "'automation/dependency-promotion-')) &&\n"
        "       (github.event.workflow_run.name != 'Trusted current-main CI wake' ||\n"
        "        (github.event.workflow_run.event == 'schedule' &&\n"
        "         github.event.workflow_run.conclusion == 'success' &&\n"
        "         github.event.workflow_run.head_sha == github.sha)))\n"
    )
    assert current in text
    mutated = text.replace(
        current,
        current.replace(
            "      github.event_name == 'schedule' ||\n",
            "      github.event_name == 'schedule' || github.event_name == 'status' ||\n",
            1,
        ),
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="dependency post-merge state inspection drifted",
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_general_reconciler_rejects_fork_workflow_wake(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    current = (
        "    if: >-\n"
        "      github.event_name == 'schedule' ||\n"
        "      (github.event_name == 'workflow_run' &&\n"
        "       github.event.workflow_run.head_repository.full_name == github.repository &&\n"
        "       (github.event.workflow_run.head_branch == 'main' ||\n"
        "        startsWith(github.event.workflow_run.head_branch, 'dependabot/') ||\n"
        "        startsWith(github.event.workflow_run.head_branch, "
        "'automation/dependency-promotion-')) &&\n"
        "       (github.event.workflow_run.name != 'Trusted current-main CI wake' ||\n"
        "        (github.event.workflow_run.event == 'schedule' &&\n"
        "         github.event.workflow_run.conclusion == 'success' &&\n"
        "         github.event.workflow_run.head_sha == github.sha)))\n"
    )
    assert current in text
    weakened = (
        "    if: >-\n"
        "      github.event_name == 'schedule' ||\n"
        "      github.event_name == 'workflow_run'\n"
    )
    mutated = text.replace(current, weakened, 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="dependency post-merge state inspection drifted",
    ):
        ci_contract.verify_ci_contract(root)


def test_dependency_governance_rejects_status_authority_for_promotion_app(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    text = path.read_text(encoding="utf-8")
    marker = "          permission-pull-requests: write\n"
    assert marker in text
    mutated = text.replace(marker, marker + "          permission-statuses: write\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="forbidden authority token"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_requires_cross_lane_post_merge_barrier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    guard = (
        "        if: steps.post_merge_barrier.outputs.mutation_ready == 'true' && "
        "needs.resolve.outputs.lane == 'dependabot-actions'\n"
    )
    assert guard in text
    mutated = text.replace(
        guard,
        "        if: needs.resolve.outputs.lane == 'dependabot-actions'\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="lane-to-target mutation binding drifted"):
        ci_contract.verify_ci_contract(root)


def test_security_autoheal_requires_cross_lane_post_merge_barrier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal.yml"
    text = path.read_text(encoding="utf-8")
    guard = (
        "      - name: Reconcile exact-subject CodeQL remediations from persisted routes\n"
        "        if: steps.post_merge_barrier.outputs.mutation_ready == 'true'\n"
    )
    assert guard in text
    mutated = text.replace(
        guard,
        "      - name: Reconcile exact-subject CodeQL remediations from persisted routes\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="security autoheal mutation must require accepted-main dependency validation",
    ):
        ci_contract.verify_ci_contract(root)


def test_security_autoheal_repair_publisher_requires_protected_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal.yml"
    text = path.read_text(encoding="utf-8")
    current = (
        "    environment:\n      name: protected-remediation-author\n      deployment: false\n"
    )
    assert text.count(current) == 1
    mutated = text.replace(
        current,
        "    environment:\n      name: unreviewed-security-author\n      deployment: false\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="repair publisher credentials must remain isolated",
    ):
        ci_contract.verify_ci_contract(root)


def test_protected_owner_review_consumes_reconciled_author_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "protected-security-remediation.yml"
    text = path.read_text(encoding="utf-8")
    approve_start = text.index("  approve:\n")
    merge_start = text.index("\n  merge:\n", approve_start)
    approve_block = text[approve_start:merge_start]
    bridge = (
        "          PROTECTED_REMEDIATION_BOT_LOGIN: ${{ needs.reconcile.outputs.author_bot_login }}\n"
        "          PROTECTED_REMEDIATION_BOT_ID: ${{ needs.reconcile.outputs.author_bot_id }}\n"
    )
    assert bridge in approve_block
    assert "${{ vars.PROTECTED_REMEDIATION_BOT_LOGIN }}" not in approve_block
    assert "${{ vars.PROTECTED_REMEDIATION_BOT_ID }}" not in approve_block

    regressed = bridge.replace(
        "${{ needs.reconcile.outputs.author_bot_login }}",
        "${{ vars.PROTECTED_REMEDIATION_BOT_LOGIN }}",
    ).replace(
        "${{ needs.reconcile.outputs.author_bot_id }}",
        "${{ vars.PROTECTED_REMEDIATION_BOT_ID }}",
    )
    mutated = (
        text[:approve_start] + approve_block.replace(bridge, regressed, 1) + text[merge_start:]
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_PROTECTED_REMEDIATION_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    # The frozen consumer inventory is the first fail-closed guard; the approval-block
    # semantic check remains defense-in-depth after the inventory invariant.
    with pytest.raises(
        ValueError,
        match="protected remediation bot login consumer count drifted",
    ):
        ci_contract.verify_ci_contract(root)


def test_protected_terminal_certificate_comment_authority_is_narrow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "protected-security-remediation.yml"
    text = path.read_text(encoding="utf-8")
    reconcile_start = text.index("  reconcile:\n")
    approve_start = text.index("\n  approve:\n", reconcile_start)
    block = text[reconcile_start:approve_start]
    assert "      issues: write\n" in block
    assert "      pull-requests: write\n" in block
    assert "      contents: write\n" not in block
    assert "      checks: write\n" not in block
    assert "      statuses: write\n" not in block

    mutated_block = block.replace("      statuses: read\n", "      statuses: write\n", 1)
    mutated = text[:reconcile_start] + mutated_block + text[approve_start:]
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_PROTECTED_REMEDIATION_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="protected remediation reconcile permissions differ from reviewed authority",
    ):
        ci_contract.verify_ci_contract(root)


def test_protected_remediation_requires_cross_lane_post_merge_barrier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "protected-security-remediation.yml"
    text = path.read_text(encoding="utf-8")
    guard = (
        "      - name: Mint dedicated protected-remediation author token\n"
        "        if: steps.post_merge_barrier.outputs.mutation_ready == 'true'\n"
    )
    assert guard in text
    mutated = text.replace(
        guard,
        "      - name: Mint dedicated protected-remediation author token\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_PROTECTED_REMEDIATION_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(
        ValueError,
        match="protected remediation credential and mutation steps must require",
    ):
        ci_contract.verify_ci_contract(root)


def test_ci_action_authority_matches_supply_chain_verifier() -> None:
    # The supply-chain verifier independently reads the immutable action pins.
    # An accepted signed Dependabot revision may update SHA/version pairs without
    # changing either reviewer's action-identity allowlist.
    observed = supply_chain._verify_workflow(ROOT)
    ci_contract.verify_ci_contract(ROOT)
    assert observed == ci_contract.EXPECTED_ACTION_SHAS


def test_manual_model_credential_scope_is_narrow() -> None:
    text = (ROOT / ".github" / "workflows" / "manual-validation.yml").read_text(encoding="utf-8")
    model = ci_contract._semantic_text(ci_contract._job_block(text, "model-smoke"))

    assert "    if: ${{ inputs.run_model && github.ref == 'refs/heads/main' }}" in model
    assert "    environment: credentialed-validation" in model
    assert "Require main branch for credentialed validation" in model
    assert 'test "$GITHUB_REF" = "refs/heads/main"' in model
    assert "\n    env:\n      ANTHROPIC_API_KEY:" not in model
    assert model.count("${{ secrets.ANTHROPIC_API_KEY }}") == 2

    main_guard = model.index("Require main branch for credentialed validation")
    install = model.index("Install hash-locked project environment")
    first_secret = model.index("${{ secrets.ANTHROPIC_API_KEY }}")
    assert main_guard < install < first_secret


def test_ci_contract_rejects_pull_request_target_even_with_spoof_comment(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace(
        "  pull_request:\n",
        "  # pull_request:\n  pull_request_target:\n",
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="trigger set must be exactly"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_repository_dispatch_reintroduction(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "  merge_group:\n"
    assert marker in text
    path.write_text(
        text.replace(
            marker,
            marker + "  repository_dispatch:\n    types: [trusted-pr-validation]\n",
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="trigger set must be exactly"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_workflow_dispatch_in_ordinary_ci(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "  merge_group:\n"
    assert marker in text
    path.write_text(text.replace(marker, marker + "  workflow_dispatch:\n", 1), encoding="utf-8")

    with pytest.raises(ValueError, match="trigger set must be exactly"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_removing_reusable_ci_entrypoint(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    assert "  workflow_call:\n" in text
    path.write_text(text.replace("  workflow_call:\n", "", 1), encoding="utf-8")

    with pytest.raises(ValueError, match="trigger set must be exactly"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_trigger_expansion(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("on:\n", "on:\n  pull_request:\n", 1), encoding="utf-8")

    with pytest.raises(ValueError, match="must remain exact governed workflow_run only"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_repository_dispatch_reintroduction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "    types: [completed]\n"
    assert marker in text
    mutated = text.replace(
        marker,
        marker + "  repository_dispatch:\n    types: [governed-post-merge-validation]\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_POST_MERGE_CI_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="must remain exact governed workflow_run only"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_dependency_trusted_merge_wake_reintroduction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    current = "      - dependency-governance\n"
    assert current in text
    mutated = text.replace(
        current,
        "      - Dependency Trusted Merge — ƳƤ AI QA Automation Framework\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_POST_MERGE_CI_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="must remain exact governed workflow_run only"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_duplicate_protected_maintenance_wake(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # This merger already certifies its own exact merged SHA through reusable
    # CI, CodeQL and Protected Maintenance Post-Merge Required Gate. The generic
    # bridge used to subscribe to it and failed for legitimate workflow_run wakes.
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "      - Protected Security Remediation — ƳƤ AI QA Automation Framework\n"
    assert marker in text
    mutated = text.replace(
        marker,
        marker + "      - Protected Maintenance Trusted Merge — ƳƤ AI QA Automation Framework\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_POST_MERGE_CI_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="must not duplicate protected-maintenance"):
        ci_contract.verify_ci_contract(root)


def test_protected_maintenance_owns_independent_post_merge_validation(
    tmp_path: Path,
) -> None:
    root = _copy_workflows(tmp_path)
    bridge = (root / ".github" / "workflows" / "post-merge-ci.yml").read_text(encoding="utf-8")
    owner = (root / ".github" / "workflows" / "protected-maintenance-merge.yml").read_text(
        encoding="utf-8"
    )
    assert "Protected Maintenance Trusted Merge — ƳƤ AI QA Automation Framework" not in bridge
    assert "    uses: ./.github/workflows/reusable-ci.yml" in owner
    assert "    uses: ./.github/workflows/reusable-codeql.yml" in owner
    assert "    name: Protected Maintenance Post-Merge Required Gate" in owner
    assert 'test "$CI_RESULT" = "success"' in owner
    assert 'test "$CODEQL_RESULT" = "success"' in owner
    ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_rejects_unverified_post_merge_binding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    current = "              .commit.verification.verified == true and\n"
    assert current in text
    mutated = text.replace(
        current,
        "              .commit.verification.verified == false and\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="merger missing reviewed authority invariant"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_requires_complete_terminal_check_inventory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    current = """          jq -e '.total_count <= 100 and (.check_runs | length) == .total_count and all(.check_runs[]; .name == "Dependency Post-Merge Gate")' <<<"$existing" >/dev/null
"""
    assert "check_name=Dependency%20Post-Merge%20Gate&filter=all&per_page=100" in text
    assert current in text
    mutated = text.replace(current, "", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="same-run authority invariant missing"):
        ci_contract.verify_ci_contract(root)


def test_dependency_trusted_merge_rejects_terminal_check_identity_drift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-trusted-merge.yml"
    text = path.read_text(encoding="utf-8")
    current = 'external_id="aiqa-dependency-post-merge-v1:'
    assert current in text
    mutated = text.replace(current, 'external_id="unreviewed-dependency-post-merge-v1:', 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="same-run authority invariant missing"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_cross_lane_security_merge_binding(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    security_binding = (
        "merge_source_re='^Merge pull request #[1-9][0-9]* from "
        "portyu9/automation/codeql-autoheal-'"
    )
    assert security_binding in text
    path.write_text(
        text.replace(
            security_binding,
            "merge_source_re='^Merge pull request #[1-9][0-9]* from "
            "portyu9/automation/dependency-promotion-'",
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="exact governed-merge binding drifted"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_missing_unrelated_stale_wake_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    current = (
        "          unrelated_main_merge_re="
        "'^Merge pull request #[1-9][0-9]* from [A-Za-z0-9_.-]+/'\n"
    )
    assert current in text
    mutated = text.replace(
        current,
        "          unrelated_main_merge_re="
        "'^Merge pull request #[1-9][0-9]* from portyu9/automation/codeql-autoheal-'\n",
        1,
    )
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_POST_MERGE_CI_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="exact governed-merge binding drifted"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_protected_remediation_author_drift(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    exact_author = "merge_author_login='portyu9-security-remediator[bot]'"
    assert exact_author in text
    path.write_text(
        text.replace(
            exact_author,
            "merge_author_login='github-actions[bot]'",
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="exact governed-merge binding drifted"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_missing_main_advance_guard(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    guard = "      github.event.workflow_run.head_sha != github.sha\n"
    assert guard in text
    path.write_text(text.replace(guard, "", 1), encoding="utf-8")

    with pytest.raises(ValueError, match="exact governed-merge binding drifted"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_security_retry_without_failed_owner_review(
    tmp_path: Path,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = 'job("Approve exact gated security repair as portyu9").conclusion == "failure"'
    assert marker in text
    path.write_text(
        text.replace(marker, marker.replace('"failure"', '"success"'), 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="exact governed-merge binding drifted"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_security_retry_that_reexecutes_reconcile(
    tmp_path: Path,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = 'job("reconcile-codeql-autoheal").started_at == $reconcile_started'
    assert marker in text
    path.write_text(
        text.replace(
            marker, 'job("reconcile-codeql-autoheal").started_at != $reconcile_started', 1
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="exact governed-merge binding drifted"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_missing_control_parent_binding(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = ".parents[0].sha == $control"
    assert marker in text
    path.write_text(text.replace(marker, ".parents[0].sha != $control", 1), encoding="utf-8")

    with pytest.raises(ValueError, match="exact governed-merge binding drifted"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_write_authority(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("  contents: read", "  contents: write", 1), encoding="utf-8")

    with pytest.raises(ValueError, match="workflow permissions must be exactly contents: read"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_check_write_outside_reusable_calls(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "    permissions:\n      actions: read\n      contents: read\n    outputs:"
    assert marker in text
    path.write_text(
        text.replace(
            marker,
            "    permissions:\n      actions: read\n      checks: write\n      contents: read\n    outputs:",
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="must not publish checks"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_alternate_validation_workflow(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "    uses: ./.github/workflows/reusable-ci.yml"
    assert marker in text
    path.write_text(
        text.replace(marker, "    uses: ./.github/workflows/trusted-pr-auto.yml", 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="must call canonical reusable CI"):
        ci_contract.verify_ci_contract(root)


def test_codeql_contract_rejects_removing_reusable_entrypoint(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "codeql.yml"
    text = path.read_text(encoding="utf-8")
    assert "  workflow_call:\n" in text
    path.write_text(text.replace("  workflow_call:\n", "", 1), encoding="utf-8")

    with pytest.raises(ValueError, match="trigger/input set differs"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_codeql_sarif_authority_expansion(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "      security-events: write"
    assert text.count(marker) == 1
    path.write_text(
        text.replace(marker, marker + "\n      statuses: write", 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="forbidden authority token"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_alternate_codeql_workflow(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "    uses: ./.github/workflows/reusable-codeql.yml"
    assert marker in text
    path.write_text(
        text.replace(marker, "    uses: ./.github/workflows/trusted-pr-auto.yml", 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="must isolate CodeQL SARIF authority"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_client_payload_subject_reintroduction(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "  CI_SUBJECT_SHA: ${{ github.sha }}\n"
    replacement = (
        "  CI_SUBJECT_SHA: ${{ github.event_name == 'repository_dispatch' "
        "&& github.event.client_payload.expected_merge_sha || github.sha }}\n"
    )
    assert marker in text
    path.write_text(text.replace(marker, replacement, 1), encoding="utf-8")

    with pytest.raises(ValueError, match="environment/subject binding differs"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_write_permission(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace("  contents: read", "  contents: write", 1)
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="workflow permissions must be exactly contents: read"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_secret_in_validation_workflow(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = '  PIP_DISABLE_PIP_VERSION_CHECK: "1"\n'
    assert marker in text
    path.write_text(
        text.replace(marker, marker + "  BAD: ${{ secrets.ANTHROPIC_API_KEY }}\n", 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="forbidden authority token"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_legacy_app_credential_in_ordinary_ci(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = '  PIP_DISABLE_PIP_VERSION_CHECK: "1"\n'
    assert marker in text
    path.write_text(
        text.replace(
            marker,
            marker + "  LEGACY_KEY: ${{ secrets.TRUSTED_GATE_APP_PRIVATE_KEY }}\n",
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="forbidden authority token"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_legacy_trusted_status_job_reintroduction(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "  required-gate:\n"
    assert marker in text
    path.write_text(
        text.replace(
            marker,
            "  trusted-status:\n"
            "    name: Trusted PR Gate Reporter\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - name: Forbidden legacy reporter\n"
            "        run: true\n\n" + marker,
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="forbidden authority token"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_automatic_trigger_in_manual_workflow(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "manual-validation.yml"
    text = path.read_text(encoding="utf-8").replace(
        "on:\n  workflow_dispatch:\n",
        "on:\n  workflow_dispatch:\n  pull_request:\n",
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="trigger set must be exactly"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_unexpected_workflow(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    workflow_dir = root / ".github" / "workflows"
    (workflow_dir / "manual-validation.yml").unlink()
    rogue = workflow_dir / "rogue.yml"
    rogue.write_text("name: rogue\non: push\n", encoding="utf-8")

    with pytest.raises(ValueError, match="unexpected workflow set"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_symlinked_workflow(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    workflow_dir = root / ".github" / "workflows"
    external = tmp_path / "external.yml"
    shutil.copyfile(workflow_dir / "ci.yml", external)
    victim = workflow_dir / "ci.yml"
    victim.unlink()
    victim.symlink_to(external)

    with pytest.raises(ValueError, match="regular non-symlink file"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_workflow_directory_symlink(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    workflow_dir = root / ".github" / "workflows"
    real = root / ".github" / "workflows-real"
    workflow_dir.rename(real)
    workflow_dir.symlink_to(real, target_is_directory=True)

    with pytest.raises(ValueError, match="workflow directory is a symlink"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_enforces_directory_enumeration_bound(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    workflow_dir = root / ".github" / "workflows"
    for index in range(ci_contract.MAX_WORKFLOW_ENTRIES):
        (workflow_dir / f"junk-{index:02d}.txt").write_text("x", encoding="utf-8")

    with pytest.raises(ValueError, match="entry ingestion limit"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_unbound_validation_checkout(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "ref: ${{ env.CI_SUBJECT_SHA }}"
    assert text.count(marker) == ci_contract.EXPECTED_AUTOMATIC_SUBJECT_CHECKOUT_COUNT
    path.write_text(text.replace(marker, "ref: main", 1), encoding="utf-8")

    with pytest.raises(ValueError, match="every validation checkout must bind"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_mutable_head_for_reproducible_archive(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    original = (
        '/usr/bin/git -c core.attributesFile=/dev/null archive --format=tar "$CI_SUBJECT_SHA" '
        '| env -i PATH="$PATH" /usr/bin/tar -xf - -C "$build_a"'
    )
    replacement = (
        "/usr/bin/git -c core.attributesFile=/dev/null archive --format=tar HEAD "
        '| env -i PATH="$PATH" /usr/bin/tar -xf - -C "$build_a"'
    )
    text = path.read_text(encoding="utf-8")
    assert original in text
    path.write_text(text.replace(original, replacement, 1), encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed validation-subject-bound step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_reenabled_replace_objects_for_archive(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    archive_marker = " GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1"
    assert archive_marker in text
    path.write_text(
        text.replace(archive_marker, " GIT_ATTR_NOSYSTEM=1", 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="exact reviewed validation-subject-bound step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_removed_system_attribute_isolation(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    assert " GIT_ATTR_NOSYSTEM=1" in text
    path.write_text(text.replace(" GIT_ATTR_NOSYSTEM=1", "", 1), encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed validation-subject-bound step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_ambient_global_archive_attributes(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    assert " -c core.attributesFile=/dev/null archive" in text
    path.write_text(
        text.replace(" -c core.attributesFile=/dev/null archive", " archive", 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="exact reviewed validation-subject-bound step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_checkout_git_dir_for_archive(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    assert 'GIT_DIR="$git_view" GIT_OBJECT_DIRECTORY="$git_object_directory"' in text
    path.write_text(
        text.replace(
            'GIT_DIR="$git_view" GIT_OBJECT_DIRECTORY="$git_object_directory"',
            'GIT_DIR=.git GIT_OBJECT_DIRECTORY="$git_object_directory"',
            1,
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="exact reviewed validation-subject-bound step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_nonempty_git_template_authority(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    assert '--template="$git_template"' in text
    path.write_text(text.replace(' --template="$git_template"', "", 1), encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed validation-subject-bound step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_ambient_tar_options_for_archive_extraction(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    clean_tar = 'env -i PATH="$PATH" /usr/bin/tar -xf - -C "$build_a"'
    assert clean_tar in text
    path.write_text(
        text.replace(clean_tar, '/usr/bin/tar -xf - -C "$build_a"', 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="exact reviewed validation-subject-bound step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_mutable_head_for_build_manifest_subject(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    original = '--expected-source-sha "$CI_SUBJECT_SHA"'
    assert original in text
    path.write_text(
        text.replace(original, '--expected-source-sha "$(git rev-parse HEAD)"', 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="exact reviewed validation-subject-bound step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_removed_documentation_integrity_command(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace(
        f"          {ci_contract.DOCUMENTATION_INTEGRITY_COMMAND}\n",
        "          true\n",
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed fail-closed script step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_fail_open_documentation_step_condition(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace(
        f"      - name: {ci_contract.DOCUMENTATION_STEP_NAME}\n        run: |\n",
        f"      - name: {ci_contract.DOCUMENTATION_STEP_NAME}\n        if: ${{{{ false }}}}\n        run: |\n",
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed fail-closed script step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_short_circuited_documentation_command(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace(
        f"          {ci_contract.DOCUMENTATION_INTEGRITY_COMMAND}\n",
        f"          true || {ci_contract.DOCUMENTATION_INTEGRITY_COMMAND}\n",
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed fail-closed script step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_missing_documentation_integrity_evidence_upload(
    tmp_path: Path,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace(
        f"            {ci_contract.DOCUMENTATION_INTEGRITY_ARTIFACT}\n",
        "",
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed pinned action step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_removed_mermaid_render_command(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace(
        f"          {ci_contract.MERMAID_RENDER_COMMAND}\n",
        "          true\n",
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed fail-closed script step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_short_circuited_mermaid_command(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace(
        f"          {ci_contract.MERMAID_RENDER_COMMAND}\n",
        f"          true || {ci_contract.MERMAID_RENDER_COMMAND}\n",
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed fail-closed script step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_missing_mermaid_render_evidence_upload(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace(
        f"            {ci_contract.MERMAID_VALIDATION_ARTIFACT}\n",
        "",
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed pinned action step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_disabled_supply_chain_evidence_upload(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    marker = f"      - name: {ci_contract.SUPPLY_CHAIN_UPLOAD_STEP_NAME}\n        if: always()\n"
    replacement = (
        f"      - name: {ci_contract.SUPPLY_CHAIN_UPLOAD_STEP_NAME}\n        if: ${{{{ false }}}}\n"
    )
    text = path.read_text(encoding="utf-8").replace(marker, replacement, 1)
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed pinned action step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_noop_supply_chain_evidence_upload(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8")
    job = ci_contract._job_block(text, "supply-chain")
    upload = ci_contract._step_block(job, ci_contract.SUPPLY_CHAIN_UPLOAD_STEP_NAME)
    pins = list(ci_contract.ACTION_PIN_RE.finditer(ci_contract._semantic_text(upload)))
    assert len(pins) == 1
    assert pins[0].group("action") == "actions/upload-artifact"
    pin_line = (
        f"        uses: actions/upload-artifact@{pins[0].group('sha')} "
        f"# v{pins[0].group('version')}"
    )
    assert pin_line in upload
    altered = text.replace(pin_line, "        run: true", 1)
    assert altered != text
    path.write_text(altered, encoding="utf-8")

    # The accepted-main structure check rejects the injected run step before
    # the narrower reviewed-upload authority check can run.
    with pytest.raises(ValueError, match="non-action structure differs"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_fail_open_required_gate_dependency(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace("      - security\n", "", 1)
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="does not depend on security"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_fail_open_required_gate_result_check(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace(
        'test "${{ needs.security.result }}" = "success"',
        'test "${{ needs.security.result }}" != "success"',
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed fail-closed aggregate step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_short_circuited_required_gate_result_check(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace(
        'test "${{ needs.security.result }}" = "success"',
        'test "${{ needs.security.result }}" = "success" || true',
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match="exact reviewed fail-closed aggregate step"):
        ci_contract.verify_ci_contract(root)


def test_ci_contract_rejects_fail_open_required_gate_condition(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "ci.yml"
    text = path.read_text(encoding="utf-8").replace(
        "  required-gate:\n    name: Required PR Gate\n    if: ${{ always() }}\n",
        "  required-gate:\n    name: Required PR Gate\n    if: ${{ success() }}\n",
        1,
    )
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValueError, match=r"must execute with if: always\(\)"):
        ci_contract.verify_ci_contract(root)


def test_codeql_contract_rejects_removed_zero_findings_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "codeql.yml"
    text = path.read_text(encoding="utf-8")
    marker = '        run: python3 scripts/verify_codeql_sarif.py --directory "$SARIF_DIR"\n'
    assert text.count(marker) == 2
    mutated = text.replace(marker, '        run: echo "CodeQL analysis completed"\n', 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_CODEQL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="ordinary analysis invariant missing"):
        ci_contract.verify_ci_contract(root)


def test_codeql_contract_rejects_qualified_zero_findings_bypass(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "codeql.yml"
    text = path.read_text(encoding="utf-8")
    marker = "      - name: Require zero exact-subject CodeQL findings\n"
    assert text.count(marker) == 1
    mutated = text.replace(marker, "      - name: Permit exact-subject CodeQL findings\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_CODEQL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )

    with pytest.raises(ValueError, match="exact-subject analysis invariant missing"):
        ci_contract.verify_ci_contract(root)


def test_reusable_ci_rejects_check_publication_authority(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "reusable-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "permissions:\n  contents: read\n"
    assert marker in text
    path.write_text(
        text.replace(marker, "permissions:\n  checks: write\n  contents: read\n", 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="workflow permissions must be exactly contents: read"):
        ci_contract.verify_ci_contract(root)


def test_reusable_codeql_rejects_check_publication_authority(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "reusable-codeql.yml"
    text = path.read_text(encoding="utf-8")
    marker = "      security-events: write\n"
    assert text.count(marker) == 1
    path.write_text(
        text.replace(marker, marker + "      checks: write\n", 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="contains forbidden authority token"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_public_ci_as_reusable_validator(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "    uses: ./.github/workflows/reusable-ci.yml"
    assert marker in text
    path.write_text(
        text.replace(marker, "    uses: ./.github/workflows/ci.yml", 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="must call canonical reusable CI"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_ci_rejects_public_codeql_as_reusable_validator(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "post-merge-ci.yml"
    text = path.read_text(encoding="utf-8")
    marker = "    uses: ./.github/workflows/reusable-codeql.yml"
    assert marker in text
    path.write_text(
        text.replace(marker, "    uses: ./.github/workflows/codeql.yml", 1),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="must isolate CodeQL SARIF authority"):
        ci_contract.verify_ci_contract(root)


def test_post_merge_bridge_excludes_protected_maintenance_source() -> None:
    bridge = (ROOT / ".github" / "workflows" / "post-merge-ci.yml").read_text(encoding="utf-8")
    owner = (ROOT / ".github" / "workflows" / "protected-maintenance-merge.yml").read_text(
        encoding="utf-8"
    )
    assert "Protected Maintenance Trusted Merge — ƳƤ AI QA Automation Framework" not in bridge
    assert (
        "merge_source_re='^Merge pull request #[1-9][0-9]* from portyu9/[A-Za-z0-9]" not in bridge
    )
    assert "    name: Protected Maintenance Post-Merge Required Gate" in owner


def test_protected_owner_stale_main_cannot_reach_approval(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "protected-security-remediation.yml"
    text = path.read_text(encoding="utf-8")
    approval = (
        "      - name: Require accepted-main dependency validation before protected owner approval\n"
        "        if: steps.main_revision.outputs.current == 'true'\n"
    )
    assert approval in text
    assert "      needs.reconcile.outputs.mutation_ready == 'true' &&\n" in text
    assert "      mutation_ready: ${{ steps.post_merge_barrier.outputs.mutation_ready }}\n" in text
    assert (
        "        if: steps.main_revision.outputs.current == 'true' && "
        "steps.post_merge_barrier.outputs.mutation_ready == 'true'\n"
    ) in text
    mutated = text.replace(approval, approval.split("\n")[0] + "\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_PROTECTED_REMEDIATION_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="protected owner approval lacks accepted-main"):
        ci_contract.verify_ci_contract(root)


def test_protected_merge_stale_main_cannot_reach_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "protected-security-remediation.yml"
    text = path.read_text(encoding="utf-8")
    guard = (
        "      - name: Require accepted-main dependency validation before protected merge\n"
        "        if: steps.main_revision.outputs.current == 'true'\n"
    )
    assert guard in text
    assert text.count("id: main_revision") == 2
    assert text.count("current=false\\n") == 2
    assert text.count("current=true\\n") == 2
    mutated = text.replace(guard, guard.split("\n")[0] + "\n", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_PROTECTED_REMEDIATION_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="protected owner-approved merge lacks"):
        ci_contract.verify_ci_contract(root)


def test_protected_owner_review_requires_ready_reconcile_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "protected-security-remediation.yml"
    text = path.read_text(encoding="utf-8")
    guard = "      needs.reconcile.outputs.mutation_ready == 'true' &&\n"
    assert text.count(guard) == 1
    mutated = text.replace(guard, "", 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_PROTECTED_REMEDIATION_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match="owner-review phase is missing reviewed fragment"):
        ci_contract.verify_ci_contract(root)


def _current_protected_author_pin(workflows: Path) -> str:
    """Observe the current reviewed pin without freezing a historical version."""
    text = (workflows / "dependency-governance.yml").read_text(encoding="utf-8")
    pins = re.findall(
        r"actions/create-github-app-token@[0-9a-f]{40} # v3\.[0-9]+\.[0-9]+",
        text,
    )
    assert len(pins) == 1
    return pins[0]


def test_protected_author_app_minor_update_keeps_exact_workflow_contract(tmp_path: Path) -> None:
    """A synchronized immutable v3 pin change is not a control-plane mutation."""
    root = _copy_workflows(tmp_path)
    workflows = root / ".github" / "workflows"
    old = _current_protected_author_pin(workflows)
    upgraded = f"actions/create-github-app-token@{'f' * 40} # v3.99.0"
    paths = [
        workflows / name
        for name in (
            "dependency-governance.yml",
            "protected-security-remediation.yml",
            "security-autoheal.yml",
        )
    ]
    replacement_count = 0
    for path in paths:
        original = path.read_text(encoding="utf-8")
        replacement_count += original.count(old)
        assert old in original
        path.write_text(original.replace(old, upgraded), encoding="utf-8")
    assert replacement_count == 4
    assert ci_contract.verify_ci_contract(root)["result"] == "PASS"

    # No partial-rollout or inconsistent authority between protected workflows.
    first = paths[0]
    first.write_text(first.read_text(encoding="utf-8").replace(upgraded, old), encoding="utf-8")
    with pytest.raises(ValueError, match="inconsistent pin/version authority"):
        ci_contract.verify_ci_contract(root)


def test_protected_author_app_major_update_requires_reviewed_policy(tmp_path: Path) -> None:
    root = _copy_workflows(tmp_path)
    workflows = root / ".github" / "workflows"
    old = _current_protected_author_pin(workflows)
    unreviewed = f"actions/create-github-app-token@{'f' * 40} # v4.0.0"
    for name in (
        "dependency-governance.yml",
        "protected-security-remediation.yml",
        "security-autoheal.yml",
    ):
        path = workflows / name
        content = path.read_text(encoding="utf-8")
        assert old in content
        path.write_text(content.replace(old, unreviewed), encoding="utf-8")
    with pytest.raises(ValueError, match="major version differs from reviewed v3"):
        ci_contract.verify_ci_contract(root)


@pytest.mark.parametrize(
    ("job", "step_name"),
    [
        ("post-merge-state", "Verify exact current-main recovery revision"),
        ("post-merge-required", "Require owner-scheduled exact-main reusable validation"),
        ("govern", "Admit exact dependency post-merge validation before mutation"),
    ],
)
def test_dependency_schedule_native_gh_cli_authentication_cannot_be_removed(
    tmp_path: Path, job: str, step_name: str
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    original = path.read_text(encoding="utf-8")
    block = ci_contract._job_block(original, job)
    step = ci_contract._step_block(block, step_name)
    required = "          GH_TOKEN: ${{ github.token }}\n"
    assert required in step
    mutated = original.replace(step, step.replace(required, "", 1), 1)
    assert mutated != original
    path.write_text(mutated, encoding="utf-8")
    with pytest.raises(ValueError, match="dependency post-merge native GitHub CLI token missing"):
        ci_contract.verify_ci_contract(root)


@pytest.mark.parametrize(
    "forbidden",
    [
        '.event == "schedule"',
        ".run_attempt == 1",
        '.status == "completed" and .conclusion == "success"',
        '.head_branch == "main" and .head_sha == $sha',
        ".repository.full_name == $repo",
        ".head_repository.full_name == $repo",
        '.actor.login == "portyu9" and .actor.id == 35150859',
        '.triggering_actor.login == "portyu9" and .triggering_actor.id == 35150859',
        '.path == ".github/workflows/current-main-ci-wake.yml"',
    ],
)
def test_dependency_owner_scheduled_wake_rejects_missing_native_provenance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    forbidden: str,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    original = path.read_text(encoding="utf-8")
    assert original.count(forbidden) == 1
    modified = original.replace(forbidden, "true", 1)
    path.write_text(modified, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(modified),
    )
    with pytest.raises(ValueError, match="dependency owner-scheduled CI wake provenance drifted"):
        ci_contract.verify_ci_contract(root)


def test_dependency_owner_scheduled_wake_is_not_reciprocal_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    original = path.read_text(encoding="utf-8")
    source = 'workflows: [CodeQL, "Trusted current-main CI wake"]'
    assert source in original
    modified = original.replace(
        source,
        'workflows: [CodeQL, "Trusted PR Auto Gate — ƳƤ AI QA Automation Framework"]',
        1,
    )
    path.write_text(modified, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(modified),
    )
    with pytest.raises(ValueError, match="must remain accepted-main workflow_run/schedule only"):
        ci_contract.verify_ci_contract(root)


@pytest.mark.parametrize(
    ("job_name", "needle"),
    [
        (
            "post-merge-state",
            "owner_schedule_wake: ${{ steps.authenticated_wake.outputs.verified }}",
        ),
        ("post-merge-state", "id: authenticated_wake"),
        ("post-merge-state", "printf 'verified=true\\n'"),
        (
            "validate-post-merge-ci",
            "needs.post-merge-state.outputs.owner_schedule_wake == 'true'",
        ),
        (
            "validate-post-merge-codeql",
            "needs.post-merge-state.outputs.owner_schedule_wake == 'true'",
        ),
        (
            "post-merge-required",
            'test "$OWNER_SCHEDULE_WAKE" = "true"',
        ),
        (
            "post-merge-required",
            'test "$CI_RESULT" = "success"',
        ),
        (
            "post-merge-required",
            'test "$CODEQL_RESULT" = "success"',
        ),
        (
            "govern",
            'test "$SAME_RUN_CODEQL" = "success"',
        ),
        (
            "govern",
            'test "$SAME_RUN_CI" = "success"',
        ),
        (
            "govern",
            '[ "$OWNER_SCHEDULE_WAKE" = "true" ]',
        ),
    ],
)
def test_dependency_recovery_never_admits_a_skipped_or_forged_event_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    job_name: str,
    needle: str,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "dependency-governance.yml"
    original = path.read_text(encoding="utf-8")
    block = ci_contract._job_block(original, job_name)
    assert needle in block
    modified = original.replace(block, block.replace(needle, "false", 1), 1)
    path.write_text(modified, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(modified),
    )
    with pytest.raises(ValueError):
        ci_contract.verify_ci_contract(root)


def test_dependency_recovery_wake_graph_cannot_recreate_a_workflow_run_cycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    workflows = root / ".github" / "workflows"
    trusted = (workflows / "trusted-pr-auto.yml").read_text(encoding="utf-8")
    wake_path = workflows / "current-main-ci-wake.yml"
    wake = wake_path.read_text(encoding="utf-8")
    governance = (workflows / "dependency-governance.yml").read_text(encoding="utf-8")
    assert '"dependency-governance"' in trusted
    assert '"Trusted current-main CI wake"' in governance
    assert "      - Trusted PR Auto Gate — ƳƤ AI QA Automation Framework" not in wake
    assert "      - Ruleset Reconciler — ƳƤ AI QA Automation Framework" in wake
    mutated = wake.replace(
        "      - Ruleset Reconciler — ƳƤ AI QA Automation Framework",
        "      - Trusted PR Auto Gate — ƳƤ AI QA Automation Framework\n"
        "      - Ruleset Reconciler — ƳƤ AI QA Automation Framework",
        1,
    )
    wake_path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_CURRENT_MAIN_CI_WAKE_WORKFLOW_BLOB_SHA",
        ci_contract._git_blob_sha1(mutated),
    )
    with pytest.raises(ValueError, match="must not reenter the trusted-gate feedback loop"):
        ci_contract.verify_ci_contract(root)


def test_current_main_ci_wake_rejects_disguised_legacy_trusted_gate_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _copy_workflows(tmp_path)
    wake_path = root / ".github" / "workflows" / "current-main-ci-wake.yml"
    text = wake_path.read_text(encoding="utf-8")
    assert ".workflow_id == 372619559" in text
    tampered = text.replace(".workflow_id == 372619559", ".workflow_id == 346203190", 1)
    wake_path.write_text(tampered, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_CURRENT_MAIN_CI_WAKE_WORKFLOW_BLOB_SHA",
        ci_contract._git_blob_sha1(tampered),
    )
    with pytest.raises(ValueError, match="must not reenter the trusted-gate feedback loop"):
        ci_contract.verify_ci_contract(root)



@pytest.mark.parametrize(
    ("job", "barrier", "error"),
    [
        (
            "reconcile",
            "Require accepted-main dependency validation before security mutation",
            "mutation must block superseded main before barrier",
        ),
        (
            "approve",
            "Require accepted-main dependency validation before security owner approval",
            "owner approval must block superseded main before barrier",
        ),
        (
            "merge",
            "Require accepted-main dependency validation before security merge",
            "owner-approved merge must block superseded main before barrier",
        ),
    ],
)
def test_security_autoheal_superseded_main_cannot_reach_dependency_barrier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    job: str,
    barrier: str,
    error: str,
) -> None:
    root = _copy_workflows(tmp_path)
    path = root / ".github" / "workflows" / "security-autoheal.yml"
    text = path.read_text(encoding="utf-8")
    step = ci_contract._step_block(ci_contract._job_block(text, job), barrier)
    guard = "        if: steps.revision.outputs.current == 'true'\n"
    assert guard in step
    changed = step.replace(guard, "", 1)
    assert changed != step
    mutated = text.replace(step, changed, 1)
    path.write_text(mutated, encoding="utf-8")
    monkeypatch.setattr(
        ci_contract,
        "EXPECTED_SECURITY_AUTOHEAL_WORKFLOW_BLOB_SHA",
        ci_contract._workflow_structure_sha1(mutated),
    )
    with pytest.raises(ValueError, match=error):
        ci_contract.verify_ci_contract(root)
