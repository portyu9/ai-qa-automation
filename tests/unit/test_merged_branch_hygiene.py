from __future__ import annotations

import importlib.util
import io
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def test_cleanup_policy_and_real_ref_race() -> None:
    previous = sys.modules.get("merged_branch_hygiene")
    try:
        load_module("merged_branch_hygiene", ROOT / ".github/scripts/merged_branch_hygiene.py")
        checks = load_module(
            "hygiene_policy_selfcheck", ROOT / ".github/scripts/merged_branch_hygiene_selfcheck.py"
        )
        output = io.StringIO()
        result = unittest.TextTestRunner(stream=output).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(checks.PolicyTests)
        )
        assert result.wasSuccessful(), output.getvalue()
    finally:
        if previous is None:
            sys.modules.pop("merged_branch_hygiene", None)
        else:
            sys.modules["merged_branch_hygiene"] = previous


@pytest.mark.parametrize(
    "relative",
    [
        ".github/workflows/merged-branch-hygiene.yml",
        ".github/workflows/merged-branch-hygiene-pr.yml",
        ".github/scripts/merged_branch_hygiene.py",
        ".github/scripts/merged_branch_hygiene_selfcheck.py",
    ],
)
def test_cleanup_authority_rejects_changed_or_symlinked_bytes(
    tmp_path: Path, relative: str
) -> None:
    contract = load_module("hygiene_ci_contract", ROOT / "scripts/verify_ci_contract.py")
    for directory in (".github/scripts", ".github/workflows"):
        (tmp_path / directory).mkdir(parents=True)
    paths = [
        ".github/workflows/merged-branch-hygiene.yml",
        ".github/workflows/merged-branch-hygiene-pr.yml",
        ".github/scripts/merged_branch_hygiene.py",
        ".github/scripts/merged_branch_hygiene_selfcheck.py",
    ]
    for path in paths:
        shutil.copyfile(ROOT / path, tmp_path / path)
    report = contract._verify_merged_branch_hygiene(tmp_path, authority_root=tmp_path)
    assert report["merge_or_approval_authority"] is False
    subject = tmp_path / relative
    subject.write_text(subject.read_text() + "\n# unreviewed authority mutation\n")
    with pytest.raises(ValueError, match="unreviewed"):
        contract._verify_merged_branch_hygiene(tmp_path, authority_root=tmp_path)
    subject.unlink()
    subject.symlink_to(ROOT / relative)
    with pytest.raises(ValueError, match="symlink"):
        contract._verify_merged_branch_hygiene(tmp_path, authority_root=tmp_path)


def test_hygiene_schedule_is_reviewed_and_cannot_revert_silently(tmp_path: Path) -> None:
    contract = load_module("hygiene_schedule_contract", ROOT / "scripts/verify_ci_contract.py")
    workflows = tmp_path / ".github/workflows"
    workflows.mkdir(parents=True)
    workflow = workflows / "merged-branch-hygiene.yml"
    source = (ROOT / ".github/workflows" / workflow.name).read_text(encoding="utf-8")
    assert source.count("cron:") == 1
    assert "    - cron: '44 */6 * * *'" in source
    workflow.write_text(source.replace("44 */6 * * *", "43 */6 * * *"), encoding="utf-8")
    with pytest.raises(ValueError, match=r"merged-branch-hygiene\.yml: unreviewed"):
        contract._verify_merged_branch_hygiene(tmp_path)


def test_cleanup_transport_failure_is_not_a_green_policy_hold(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    controller = load_module(
        "hygiene_transport_controller", ROOT / ".github/scripts/merged_branch_hygiene.py"
    )
    calls = []

    def fail_push(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0 if args[1] == "init" else 1)

    monkeypatch.setattr(controller.subprocess, "run", fail_push)
    with pytest.raises(RuntimeError, match="leased deletion failed"):
        controller.delete_with_lease(
            controller.Api("fixture/qa", "fixture"),
            "dependabot/github_actions/test",
            "a" * 40,
        )
    assert len(calls) == 2
    assert "--force-with-lease=refs/heads/dependabot/github_actions/test:" + "a" * 40 in calls[-1]


def test_accepted_semantic_checks_keep_their_mutation_namespace() -> None:
    contract = load_module("hygiene_namespace_contract", ROOT / "scripts/verify_ci_contract.py")
    assert contract._verify_security_autoheal_workflow.__globals__ is vars(contract)
    assert contract._hygiene_accepted_verify.__globals__ is vars(contract)
    assert contract._trusted_auto._base.MAX_WORKFLOW_ENTRIES == 22
    assert contract.EXPECTED_WORKFLOW_COUNT == len(contract.EXPECTED_WORKFLOW_NAMES) == 22
