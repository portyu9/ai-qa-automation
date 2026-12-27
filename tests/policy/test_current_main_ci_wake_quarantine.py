"""Execute the actual current-main planner with bounded fake read-only API data."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / ".github/workflows/current-main-ci-wake.yml"
SHA = "a" * 40
REPO = "portyu9/ai-qa-automation"
NOW = int(datetime(2026, 12, 19, 0, tzinfo=UTC).timestamp())
CI_PREFIX = "Validate exact accepted-main CI / "
CODEQL_PREFIX = "Validate exact accepted-main CodeQL / "


def stamp(seconds_ago: int) -> str:
    return datetime.fromtimestamp(NOW - seconds_ago, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_record(run_id: int, age: int, conclusion: str = "failure") -> dict:
    return {
        "id": run_id,
        "name": "Trusted current-main CI wake",
        "path": ".github/workflows/current-main-ci-wake.yml",
        "head_sha": SHA,
        "head_branch": "main",
        "repository": {"full_name": REPO},
        "run_attempt": 1,
        "status": "completed",
        "conclusion": conclusion,
        "event": "schedule",
        "created_at": stamp(age),
    }


def jobs(*entries: tuple[str, str]) -> dict:
    rows = [
        {"id": index + 1, "name": name, "status": "completed", "conclusion": conclusion}
        for index, (name, conclusion) in enumerate(entries)
    ]
    return {"total_count": len(rows), "jobs": rows}


def planning_failure() -> dict:
    return jobs(
        ("Identify missing exact-main CI", "failure"),
        ("Validate exact accepted-main CI", "skipped"),
        ("Validate exact accepted-main CodeQL", "skipped"),
        ("Exact Current-Main Recovery Gate", "skipped"),
    )


def planner_source() -> str:
    text = SOURCE.read_text(encoding="utf-8")
    begin = text.index("        run: |\n") + len("        run: |\n")
    end = text.index("\n  validate-ci:", begin)
    lines = text[begin:end].splitlines()
    assert all(not line.strip() or line.startswith("          ") for line in lines)
    return "\n".join(line[10:] if line.strip() else "" for line in lines) + "\n"


def execute(
    tmp_path: Path,
    recovery: list[dict],
    inventories: dict[int, dict],
    *,
    native: list[dict] | None = None,
) -> tuple[subprocess.CompletedProcess, str]:
    assert shutil.which("bash") and shutil.which("jq"), "trusted CI needs bash and jq"
    output = tmp_path / "outputs"
    output.write_text("", encoding="utf-8")
    config = tmp_path / "responses.json"
    responses = {
        f"repos/{REPO}/branches/main": {"commit": {"sha": SHA}},
        f"repos/{REPO}/actions/workflows/ci.yml/runs?head_sha={SHA}&per_page=100": {
            "total_count": len(native or []),
            "workflow_runs": native or [],
        },
        f"repos/{REPO}/actions/workflows/current-main-ci-wake.yml/runs?head_sha={SHA}&per_page=100": {
            "total_count": len(recovery),
            "workflow_runs": recovery,
        },
    }
    responses.update(
        {
            f"repos/{REPO}/actions/runs/{run_id}/jobs?per_page=100": inventory
            for run_id, inventory in inventories.items()
        }
    )
    config.write_text(json.dumps(responses), encoding="utf-8")
    binary = tmp_path / "bin"
    binary.mkdir()
    gh = binary / "gh"
    gh.write_text(
        "#!" + sys.executable + " -S\n"
        "import json, os, sys\n"
        "assert sys.argv[1:7] == ['api', '--hostname', 'github.com', '--method', 'GET', '--include']\n"
        "assert len(sys.argv) == 8, 'only one reviewed GET route is permitted'\n"
        "data = json.load(open(os.environ['FAKE_GH_RESPONSES']))\n"
        "assert sys.argv[7] in data, 'unexpected API route: ' + sys.argv[7]\n"
        "print('HTTP/2.0 200 OK\\r\\nContent-Type: application/json\\r\\n\\r\\n', end='')\n"
        "print(json.dumps(data[sys.argv[7]]))\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    clock = binary / "date"
    clock.write_text("#!/bin/sh\nprintf '%s\\n' '" + str(NOW) + "'\n", encoding="utf-8")
    clock.chmod(0o755)
    environment = {
        **os.environ,
        "PATH": str(binary) + os.pathsep + os.environ.get("PATH", ""),
        "FAKE_GH_RESPONSES": str(config),
        "GITHUB_EVENT_NAME": "schedule",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_WORKFLOW_REF": REPO + "/.github/workflows/current-main-ci-wake.yml@refs/heads/main",
        "GITHUB_OUTPUT": str(output),
        "EXPECTED_SHA": SHA,
        "GH_TOKEN": "fixture-no-network",
        "WAKE_RUN_ID": "",
    }
    result = subprocess.run(
        ["bash", "-euo", "pipefail"],
        input=planner_source(),
        env=environment,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    return result, output.read_text(encoding="utf-8")


def test_planning_failures_do_not_renew_validation_quarantine(tmp_path: Path) -> None:
    records = [run_record(11, 60), run_record(12, 1800), run_record(13, 14399)]
    result, output = execute(tmp_path, records, {r["id"]: planning_failure() for r in records})
    assert result.returncode == 0, result.stdout + result.stderr
    assert "run_validation=true" in output and "subject_sha=" + SHA in output


def test_old_real_failure_expires_despite_new_planning_refusals(tmp_path: Path) -> None:
    records = [run_record(11, 60), run_record(12, 14401)]
    result, output = execute(tmp_path, records, {11: planning_failure()})
    assert result.returncode == 0, result.stdout + result.stderr
    assert "run_validation=true" in output


@pytest.mark.parametrize("prefix", [CI_PREFIX, CODEQL_PREFIX])
@pytest.mark.parametrize("conclusion", ["failure", "timed_out", "cancelled", "action_required"])
def test_actual_validation_failure_is_not_overwritten(
    tmp_path: Path, prefix: str, conclusion: str
) -> None:
    result, output = execute(
        tmp_path,
        [run_record(11, 60), run_record(12, 14399)],
        {11: planning_failure(), 12: jobs((prefix + "real validation", conclusion))},
    )
    assert result.returncode != 0
    assert "executed exact-main validation failed" in result.stdout
    assert "run_validation=true" not in output


@pytest.mark.parametrize("conclusion", ["success", "neutral", "skipped"])
def test_nonfailure_validation_does_not_create_quarantine(tmp_path: Path, conclusion: str) -> None:
    result, output = execute(
        tmp_path, [run_record(11, 60)], {11: jobs((CI_PREFIX + "quality", conclusion))}
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "run_validation=true" in output


@pytest.mark.parametrize(
    "inventory",
    [
        {"total_count": 1, "jobs": []},
        {"total_count": 101, "jobs": []},
        {
            "total_count": 1,
            "jobs": [{"name": None, "status": "completed", "conclusion": "failure"}],
        },
        {"total_count": 1, "jobs": [{"name": CI_PREFIX + "quality", "status": "completed"}]},
    ],
)
def test_incomplete_or_malformed_job_evidence_fails_closed(tmp_path: Path, inventory: dict) -> None:
    result, output = execute(tmp_path, [run_record(11, 60)], {11: inventory})
    assert result.returncode != 0
    assert "run_validation=true" not in output


def test_successful_noop_does_not_hide_real_failed_validation(tmp_path: Path) -> None:
    result, output = execute(
        tmp_path,
        [run_record(11, 60, "success"), run_record(12, 300)],
        {11: planning_failure(), 12: jobs((CI_PREFIX + "quality", "failure"))},
    )
    assert result.returncode != 0 and "run_validation=true" not in output


def test_fresh_exact_full_validation_gate_suppresses_duplicate_work(tmp_path: Path) -> None:
    result, output = execute(
        tmp_path,
        [run_record(11, 60, "success")],
        {11: jobs(("Exact Current-Main Recovery Gate", "success"))},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "run_validation=false" in output and "run_validation=true" not in output


def test_native_ci_failure_keeps_its_existing_quarantine(tmp_path: Path) -> None:
    record = {
        **run_record(11, 60),
        "name": "ci",
        "path": ".github/workflows/ci.yml",
        "event": "push",
    }
    result, output = execute(tmp_path, [], {}, native=[record])
    assert result.returncode != 0
    assert "Recent real CI failure" in result.stdout and "run_validation=true" not in output


def test_wrong_repository_recovery_inventory_is_not_admitted(tmp_path: Path) -> None:
    record = {**run_record(11, 60), "repository": {"full_name": "attacker/fork"}}
    result, output = execute(tmp_path, [record], {11: planning_failure()})
    assert result.returncode != 0 and "run_validation=true" not in output
