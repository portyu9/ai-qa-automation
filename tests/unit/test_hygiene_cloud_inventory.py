"""Explicit cleanup registration must retain the closed-world cloud firewall."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from scripts.verify_fork_cloud_authority import (
    EXPECTED_WORKFLOW_NAMES,
    MAX_WORKFLOW_ENTRIES,
    _verify_workflow_text,
    verify_repository,
)

ROOT = Path(__file__).resolve().parents[2]
HYGIENE = {"merged-branch-hygiene.yml", "merged-branch-hygiene-pr.yml"}


def test_hygiene_is_explicitly_registered_without_unbounding_the_inventory() -> None:
    assert HYGIENE <= EXPECTED_WORKFLOW_NAMES
    assert len(EXPECTED_WORKFLOW_NAMES) == MAX_WORKFLOW_ENTRIES
    report = verify_repository(ROOT)
    assert report["workflow_count"] == len(EXPECTED_WORKFLOW_NAMES)
    assert {entry["workflow"] for entry in report["workflows"]} == EXPECTED_WORKFLOW_NAMES


@pytest.mark.parametrize("name", sorted(HYGIENE))
@pytest.mark.parametrize(
    "injection",
    [
        "\npermissions:\n  id-token: write\n",
        "\n  AWS_ACCESS_KEY_ID: anything\n",
        "\n  SECRET: ${{ secrets.EXTERNAL_KEY }}\n",
        "\non:\n  pull_request_target:\n",
    ],
)
def test_hygiene_registration_never_exempts_cloud_or_secret_checks(
    name: str, injection: str
) -> None:
    text = (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
    assert _verify_workflow_text(name, text)["secrets"] == {}
    with pytest.raises(ValueError):
        _verify_workflow_text(name, text + injection)


@pytest.mark.parametrize("replace_known", [False, True])
def test_unreviewed_workflow_remains_rejected(tmp_path: Path, replace_known: bool) -> None:
    workflows = tmp_path / ".github" / "workflows"
    shutil.copytree(ROOT / ".github" / "workflows", workflows)
    if replace_known:
        (workflows / "merged-branch-hygiene-pr.yml").unlink()
    (workflows / "unreviewed.yml").write_text("name: unreviewed\non: push\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"bounded entry limit|reviewed cloud-authority contract"):
        verify_repository(tmp_path)
