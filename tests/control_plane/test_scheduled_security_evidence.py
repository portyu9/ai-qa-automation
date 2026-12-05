"""Native scanners run after independently verified main-branch scheduled sentinel."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
contract = importlib.import_module("verify_ci_contract")
SECURITY = ROOT / ".github" / "workflows" / "security.yml"


def test_native_security_keeps_scanners_and_fail_closed_terminal_gate() -> None:
    text = SECURITY.read_text(encoding="utf-8")
    assert "\n  schedule:\n" not in text
    assert "Authenticate genuine scheduled sentinel and current main for native security" in text
    assert "Ruleset Drift Sentinel — ƳƤ AI QA Automation Framework" in text
    result = contract._verify_security_evidence_workflow(text)
    assert result["triggers"] == ["pull_request", "push", "workflow_run", "workflow_dispatch"]
    assert result["terminal_check"] == "security-gate"


def test_incident_github_script_is_scoped_to_verified_security_workflow() -> None:
    base = contract._trusted_auto._base
    assert base.ADDITIONAL_ALLOWED_ACTION_WORKFLOWS["actions/github-script"] == frozenset(
        {"security.yml"}
    )
    assert "actions/github-script" not in base.ADDITIONAL_ALLOWED_ACTION_IDENTITIES
    security = SECURITY.read_text(encoding="utf-8")
    assert "actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3" in security
    assert contract._verify_security_evidence_workflow(security)["terminal_check"] == "security-gate"


def test_security_incident_is_live_sentinel_bound_and_issue_only() -> None:
    text = SECURITY.read_text(encoding="utf-8")
    # The native workflow retains its independent sentinel wake; incident
    # publication is strictly an issue side-effect, not security qualification.
    assert "\n  schedule:\n" not in text
    assert "    needs: [security-scan, security-gate]" in text
    assert "      issues: write" in text
    assert "      actions: read" in text
    assert "github.rest.actions.getWorkflowRun({" in text
    assert "main.data.object.sha !== context.sha" in text
    result = contract._verify_security_evidence_workflow(text)
    assert result["terminal_check"] == "security-gate"


@pytest.mark.parametrize(
    ("needle", "replacement"),
    [
        ("      issues: write", "      contents: write"),
        (
            "    needs: [security-scan, security-gate]",
            "    needs: [security-scan]",
        ),
        (
            "         github.event.workflow_run.run_attempt == 1 &&",
            "         github.event.workflow_run.run_attempt > 0 &&",
        ),
        (
            "         github.event.workflow_run.head_sha == github.sha &&",
            "         github.event.workflow_run.head_sha != github.sha &&",
        ),
        (
            "github.rest.actions.getWorkflowRun({",
            "github.rest.actions.getWorkflowJob({",
        ),
        (
            "run.path === '.github/workflows/ruleset-drift-sentinel.yml'",
            "run.path !== '.github/workflows/ruleset-drift-sentinel.yml'",
        ),
        (
            "run.run_attempt === 1",
            "run.run_attempt > 0",
        ),
        (
            "main.data.object.sha !== context.sha",
            "main.data.object.sha === context.sha",
        ),
        (
            "matching.length > 1",
            "matching.length > 999",
        ),
        (
            "process.env.GATE_RESULT !== 'success'",
            "process.env.GATE_RESULT === 'success'",
        ),
        (
            "      issues: write",
            "      issues: read",
        ),
    ],
)
def test_security_incident_privileged_gate_mutations_fail_closed(
    needle: str, replacement: str
) -> None:
    text = SECURITY.read_text(encoding="utf-8")
    assert text.count(needle) == 1, needle
    with pytest.raises(ValueError):
        contract._verify_security_evidence_workflow(
            text.replace(needle, replacement, 1)
        )


@pytest.mark.parametrize(
    ("needle", "replacement"),
    [
        ("  workflow_dispatch:", '  schedule:\n    - cron: "*/5 * * * *"\n  workflow_dispatch:'),
        ("    name: security-gate", "    name: Fake Gate"),
        ("bandit -c pyproject.toml -q -r src", "true"),
        ('test "$SECURITY_SCAN" = "success"', "true"),
    ],
)
def test_security_guard_mutation_fails_closed(needle: str, replacement: str) -> None:
    text = SECURITY.read_text(encoding="utf-8")
    assert needle in text
    with pytest.raises(ValueError):
        contract._verify_security_evidence_workflow(text.replace(needle, replacement, 1))


@pytest.mark.parametrize(
    ("needle", "replacement"),
    [
        (".run_attempt == 1 and", ".run_attempt >= 1 and"),
        ("        if: github.event_name == 'workflow_run'", "        if: always()"),
        (".head_sha == $sha and", ".head_sha != $sha and"),
        (
            '.path == ".github/workflows/ruleset-drift-sentinel.yml" and',
            '.path != ".github/workflows/ruleset-drift-sentinel.yml" and',
        ),
        (
            "      (github.event.workflow_run.event == 'schedule' &&",
            "      (github.event.workflow_run.event != 'schedule' &&",
        ),
    ],
)
def test_scheduled_security_provenance_mutations_are_rejected(
    needle: str, replacement: str
) -> None:
    text = SECURITY.read_text(encoding="utf-8")
    assert text.count(needle) == 1
    with pytest.raises(ValueError):
        contract._verify_security_evidence_workflow(text.replace(needle, replacement, 1))
