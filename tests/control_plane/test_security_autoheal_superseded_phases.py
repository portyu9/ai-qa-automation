"""Exercise every stale-main shell guard with real Bash and stubbed GitHub reads."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "security-autoheal.yml"
SHA = "a" * 40
NEW_MAIN = "b" * 40
PHASES = (
    ("reconcile", "Revalidate exact current-main security controller before mutation"),
    ("approve", "Revalidate exact current-main owner-review controller"),
    ("merge", "Revalidate exact current-main security merge controller"),
)
BARRIERS = {
    "reconcile": "Require accepted-main dependency validation before security mutation",
    "approve": "Require accepted-main dependency validation before security owner approval",
    "merge": "Require accepted-main dependency validation before security merge",
}


def _steps(job: str) -> list[dict]:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return workflow["jobs"][job]["steps"]


def _run_revision(
    job: str,
    step_name: str,
    tmp_path: Path,
    *,
    live_sha: str = SHA,
    checked_out: str = SHA,
    ref: str = "refs/heads/main",
    api_exit: str = "0",
) -> tuple[subprocess.CompletedProcess[str], str]:
    revision = next(step for step in _steps(job) if step.get("name") == step_name)
    assert revision["id"] == "revision"
    output_file = tmp_path / "output"
    env = {
        **os.environ,
        "GITHUB_REPOSITORY": "portyu9/ai-qa-automation",
        "GITHUB_REF": ref,
        "GITHUB_SHA": SHA,
        "GITHUB_OUTPUT": str(output_file),
        "TEST_GIT_SHA": checked_out,
        "TEST_LIVE_SHA": live_sha,
        "TEST_API_EXIT": api_exit,
    }
    stub = r"""
git() {
    test "$1" = "rev-parse" && test "$2" = "HEAD" || return 92
    printf '%s\n' "$TEST_GIT_SHA"
}
gh() {
    test "$1" = "api" || return 93
    test "$2" = "repos/portyu9/ai-qa-automation/branches/main" || return 94
    test "$3" = "--jq" && test "$4" = ".commit.sha" || return 95
    test "$TEST_API_EXIT" = "0" || return "$TEST_API_EXIT"
    printf '%s\n' "$TEST_LIVE_SHA"
}
"""
    result = subprocess.run(
        ["bash", "-c", stub + str(revision["run"])],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    output = output_file.read_text(encoding="utf-8") if output_file.exists() else ""
    return result, output


@pytest.mark.parametrize(("job", "step_name"), PHASES)
@pytest.mark.parametrize(
    ("live_sha", "expected"),
    [(SHA, "current=true\n"), (NEW_MAIN, "current=false\n")],
)
def test_current_and_superseded_main_are_explicit(
    tmp_path: Path, job: str, step_name: str, live_sha: str, expected: str
) -> None:
    result, output = _run_revision(job, step_name, tmp_path, live_sha=live_sha)
    assert result.returncode == 0, result.stderr
    assert output == expected
    if live_sha == NEW_MAIN:
        assert "superseded by accepted-main advance" in result.stdout
        barrier = next(s for s in _steps(job) if s.get("name") == BARRIERS[job])
        assert barrier["if"] == "steps.revision.outputs.current == 'true'"
    else:
        assert "superseded" not in result.stdout


@pytest.mark.parametrize(("job", "step_name"), PHASES)
@pytest.mark.parametrize(
    ("override", "value"),
    [
        ("live_sha", "not-a-valid-sha"),
        ("checked_out", NEW_MAIN),
        ("ref", "refs/heads/untrusted"),
        ("api_exit", "27"),
    ],
)
def test_bad_source_or_api_error_remains_fatal(
    tmp_path: Path, job: str, step_name: str, override: str, value: str
) -> None:
    result, output = _run_revision(job, step_name, tmp_path, **{override: value})
    assert result.returncode != 0
    assert output == ""
