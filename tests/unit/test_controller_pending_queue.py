"""Bound pending controller retention without weakening serialized authority."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

import scripts.verify_ci_contract as contract

ROOT = Path(__file__).resolve().parents[2]
GUARD = contract._trusted_auto
HASHES = {
    "trusted-pr-auto.yml": ("EXPECTED_TRUSTED_AUTO_WORKFLOW_BLOB_SHA", True),
    "security-autoheal.yml": ("EXPECTED_SECURITY_AUTOHEAL_WORKFLOW_BLOB_SHA", True),
    "protected-maintenance-merge.yml": (
        "EXPECTED_PROTECTED_MAINTENANCE_MERGE_WORKFLOW_BLOB_SHA",
        False,
    ),
    "dependency-trusted-merge.yml": ("EXPECTED_DEPENDENCY_TRUSTED_MERGE_WORKFLOW_BLOB_SHA", True),
    "protected-maintenance-authorizer.yml": (
        "EXPECTED_PROTECTED_MAINTENANCE_WORKFLOW_BLOB_SHA",
        False,
    ),
    "dependency-governance.yml": ("EXPECTED_DEPENDENCY_GOVERNANCE_WORKFLOW_BLOB_SHA", True),
    "protected-security-remediation.yml": (
        "EXPECTED_PROTECTED_REMEDIATION_WORKFLOW_BLOB_SHA",
        True,
    ),
    "current-main-ci-wake.yml": ("EXPECTED_CURRENT_MAIN_CI_WAKE_WORKFLOW_BLOB_SHA", False),
}


def source(workflow: str) -> str:
    return (
        "name: controller\n\nconcurrency:\n  group: "
        + GUARD.QUEUED_CONTROLLER_GROUPS[workflow]
        + "\n  cancel-in-progress: false\n  queue: max\n\njobs:\n  plan:\n    name: Plan\n"
    )


@pytest.mark.parametrize("workflow", GUARD.QUEUED_CONTROLLER_GROUPS)
def test_reviewed_serialized_controller_retains_pending(workflow: str) -> None:
    GUARD._verify_controller_pending_queue(source(workflow), workflow)
    GUARD._verify_controller_pending_queue(
        source(workflow).replace("  queue: max", "  # bounded queue\n  queue: max"), workflow
    )


@pytest.mark.parametrize("workflow", GUARD.QUEUED_CONTROLLER_GROUPS)
@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("  queue: max\n", ""),
        ("  queue: max", "  queue: single"),
        ("  queue: max", "  queue: ${{ inputs.queue }}"),
        ("  queue: max", "  queue: 100"),
        ("  queue: max", "  queue: max\n  queue: single"),
        ("  cancel-in-progress: false", "  cancel-in-progress: true"),
        ("  cancel-in-progress: false", "  cancel-in-progress: ${{ inputs.cancel }}"),
        ("  cancel-in-progress: false", "  cancel-in-progress: false\n  cancel-in-progress: true"),
        ("  group: ", "  group: ${{ github.run_id }}-"),
        ("concurrency:", "concurrency:\nconcurrency:"),
        ("concurrency:", "# concurrency:"),
        ("  queue: max", "  queue: max\n  extra: hidden"),
        ("  queue: max", "  <<: *hidden\n  queue: max"),
        ("  queue: max", "  'queue': max"),
    ],
)
def test_pending_queue_cannot_be_weakened(workflow: str, before: str, after: str) -> None:
    with pytest.raises(ValueError, match="pending-queue authority"):
        GUARD._verify_controller_pending_queue(source(workflow).replace(before, after), workflow)


def test_unknown_controller_does_not_gain_queue_authority() -> None:
    with pytest.raises(ValueError, match="unreviewed queued controller"):
        GUARD._verify_controller_pending_queue(source("trusted-pr-auto.yml"), "ci.yml")


def test_actual_controller_inventory_and_ordinary_cancellation_are_distinct() -> None:
    assert set(HASHES) == set(GUARD.QUEUED_CONTROLLER_GROUPS)
    for workflow in HASHES:
        GUARD._verify_controller_pending_queue(
            (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8"), workflow
        )
    for workflow in ("ci.yml", "security.yml"):
        text = (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
        block = contract._top_level_block(text, "concurrency")
        assert "cancel-in-progress: true" in block
        assert "queue: max" not in block
    contract.verify_ci_contract(ROOT)


@pytest.mark.parametrize("workflow", HASHES)
@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("  queue: max\n", ""),
        ("  queue: max", "  queue: single"),
        ("  queue: max", "  queue: ${{ inputs.queue }}"),
        ("  queue: max", "  queue: max\n  queue: single"),
        ("  queue: max", "  queue: max\n  extra: hidden"),
        ("  cancel-in-progress: false", "  cancel-in-progress: true"),
    ],
)
def test_pending_queue_survives_outer_workflow_hash_rebinding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    workflow: str,
    before: str,
    after: str,
) -> None:
    root = tmp_path / "repo"
    workflow_dir = root / ".github/workflows"
    workflow_dir.parent.mkdir(parents=True)
    shutil.copytree(ROOT / ".github/workflows", workflow_dir)
    path = workflow_dir / workflow
    text = path.read_text(encoding="utf-8")
    block = contract._top_level_block(text, "concurrency")
    assert before in block
    changed = text.replace(block, block.replace(before, after, 1), 1)
    path.write_text(changed, encoding="utf-8")
    constant, normalized = HASHES[workflow]
    digest = (
        contract._workflow_structure_sha1(changed)
        if normalized
        else contract._git_blob_sha1(changed)
    )
    owner = GUARD if workflow == "trusted-pr-auto.yml" else contract
    monkeypatch.setattr(owner, constant, digest)
    with pytest.raises(ValueError):
        contract.verify_ci_contract(root)
