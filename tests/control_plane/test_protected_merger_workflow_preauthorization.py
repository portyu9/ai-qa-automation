"""Pin-aware whole-blob regression: reject retired and non-action workflow bytes."""

from __future__ import annotations

import importlib
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
verifier = importlib.import_module("verify_ci_contract")

WORKFLOW_PATH = ROOT / ".github" / "workflows" / "protected-maintenance-merge.yml"
OLD_PIN = "uses: actions/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97 # v7.0.0"
PIN_RE = re.compile(
    r"^        uses: actions/setup-python@[0-9a-f]{40} # v[0-9]+(?:\.[0-9]+){2}$", re.MULTILINE
)


def _accepted_workflow() -> str:
    source = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert len(PIN_RE.findall(source)) == 2
    assert OLD_PIN not in source
    return source


def test_only_single_accepted_native_workflow_is_trusted() -> None:
    accepted = _accepted_workflow()
    verifier._require_reviewed_protected_terminal_merger(accepted)


def test_superseded_owner_version_is_rejected() -> None:
    accepted = _accepted_workflow()
    retired = accepted.replace(PIN_RE.search(accepted).group(0).strip(), OLD_PIN)
    assert retired != accepted
    with pytest.raises(ValueError, match="protected maintenance merger workflow differs"):
        verifier._require_reviewed_protected_terminal_merger(retired)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda text: text.replace("permissions:", "permissions: # unreviewed"),
        lambda text: text.replace("uses: actions/setup-python@", "uses: evil/setup-python@", 1),
        lambda text: text.replace("name:", "name: # unreviewed", 1),
        lambda text: text + "\n# unreviewed workflow mutation\n",
    ],
)
def test_unreviewed_workflow_bytes_fail_closed(mutation) -> None:
    accepted = _accepted_workflow()
    bad = mutation(accepted)
    assert bad != accepted
    with pytest.raises(ValueError, match="protected maintenance merger workflow differs"):
        verifier._require_reviewed_protected_terminal_merger(bad)



def test_cleanup_is_separate_and_strictly_after_both_post_merge_gates() -> None:
    workflow = _accepted_workflow()
    assert "  post-merge-cleanup:" in workflow
    fragment = workflow.split("  post-merge-cleanup:", 1)[1]
    assert "needs: [merge, post-merge-required]" in fragment
    assert "needs.post-merge-required.result == 'success'" in fragment
    assert "needs.merge.outputs.subject_sha != ''" in fragment
    assert 'ref: ${{ needs.merge.outputs.subject_sha }}' in fragment
    assert "persist-credentials: false" in fragment
    assert "test \"$(git rev-parse HEAD)\" = \"$SUBJECT_SHA\"" in fragment
    assert 'MERGED_SUBJECT_SHA: ${{ needs.merge.outputs.subject_sha }}' in fragment
    assert "python scripts/merged_owner_branch_reconciliation.py" in fragment
    assert "contents: write" in fragment
    assert "post-merge-required.result == 'success'" not in workflow.split(
        "  post-merge-ci:", 1
    )[0]


def test_unequal_action_pins_across_cleanup_and_merge_are_rejected() -> None:
    workflow = _accepted_workflow()
    pin = PIN_RE.findall(workflow)[0]
    mismatched = workflow.replace(pin, pin.replace("6d4fd22", "aaaaaaaa"), 1)
    assert mismatched != workflow
    with pytest.raises(ValueError, match="protected maintenance merger workflow differs"):
        verifier._require_reviewed_protected_terminal_merger(mismatched)
