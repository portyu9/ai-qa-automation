"""Execute the actual wake shell: transport retries cannot confer policy success."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/current-main-ci-wake.yml"
REPO = "fixture/qa"
SHA = "a" * 40
PREFIX = f"repos/{REPO}/"
MAIN = PREFIX + "branches/main"
CI = PREFIX + f"actions/workflows/ci.yml/runs?head_sha={SHA}&per_page=100"
RECOVERY = PREFIX + f"actions/workflows/current-main-ci-wake.yml/runs?head_sha={SHA}&per_page=100"
NOW = 1798333200


def shell_source() -> str:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return workflow["jobs"]["plan"]["steps"][0]["run"]


def success(body: object) -> dict:
    return {
        "status": 0,
        "out": "HTTP/2.0 200 OK\r\nContent-Type: application/json\r\n\r\n"
        + json.dumps(body)
        + "\n",
    }


def failure(code: int) -> dict:
    return {
        "status": 1,
        "out": f"HTTP/2.0 {code} Failed\r\n\r\nUNTRUSTED-PARTIAL-BODY",
        "err": "request rejected",
    }


def execute(
    tmp_path: Path,
    responses: dict,
    *,
    helper_args: list[str] | None = None,
    extra_env: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], list, list, str]:
    """Mock only transport/time; run the workflow's actual helper and jq policy."""
    commands = tmp_path / "bin"
    commands.mkdir()
    config = tmp_path / "responses.json"
    config.write_text(json.dumps(responses), encoding="utf-8")
    (commands / "gh").write_text(
        f"#!{sys.executable} -S\n"
        + textwrap.dedent("""\
        import json, os, sys
        from pathlib import Path
        root = Path(os.environ["MOCK_ROOT"])
        args = sys.argv[1:]
        assert args[:6] == ["api", "--hostname", "github.com", "--method", "GET", "--include"], args
        assert len(args) == 7, args
        path = root / "calls.jsonl"
        calls = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        count = sum(row == args for row in calls)
        with path.open("a") as stream:
            stream.write(json.dumps(args) + "\\n")
        config = json.loads((root / "responses.json").read_text())
        sequence = config[args[-1]]
        row = sequence[min(count, len(sequence) - 1)]
        sys.stdout.write(row.get("out", ""))
        sys.stderr.write(row.get("err", ""))
        raise SystemExit(row["status"])
        """),
        encoding="utf-8",
    )
    (commands / "timeout").write_text(
        "#!/bin/sh\n"
        'test "$1" = "--signal=TERM" && test "$2" = "--kill-after=2s" '
        '&& test "$3" = "20s" || exit 99\n'
        'shift 3\nexec "$@"\n',
        encoding="utf-8",
    )
    (commands / "sleep").write_text(
        '#!/bin/sh\nprintf "%s\\n" "$1" >> "$MOCK_ROOT/sleeps"\n', encoding="utf-8"
    )
    (commands / "date").write_text(f'#!/bin/sh\nprintf "%s\\n" {NOW}\n', encoding="utf-8")
    for path in commands.iterdir():
        path.chmod(0o700)
    output = tmp_path / "outputs"
    env = dict(os.environ)
    env.update(
        {
            "PATH": str(commands) + os.pathsep + env["PATH"],
            "MOCK_ROOT": str(tmp_path),
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_EVENT_NAME": "schedule",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": (
                f"{REPO}/.github/workflows/current-main-ci-wake.yml@refs/heads/main"
            ),
            "EXPECTED_SHA": SHA,
            "GITHUB_OUTPUT": str(output),
        }
    )
    env.update(extra_env or {})
    source = shell_source()
    if helper_args is not None:
        source = source.split('case "$GITHUB_EVENT_NAME"', 1)[0] + '\ngh_read "$@"\n'
    result = subprocess.run(
        ["bash", "-c", source, "wake-test", *(helper_args or [])],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    calls = tmp_path / "calls.jsonl"
    sleeps = tmp_path / "sleeps"
    return (
        result,
        [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else [],
        sleeps.read_text().splitlines() if sleeps.exists() else [],
        output.read_text() if output.exists() else "",
    )


@pytest.mark.parametrize("code", [500, 502, 503, 504])
def test_known_server_failure_retries_identical_get_without_leaking_partial_output(
    tmp_path: Path, code: int
) -> None:
    result, calls, sleeps, _ = execute(
        tmp_path,
        {MAIN: [failure(code), success({"ok": True})]},
        helper_args=[MAIN],
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"ok": True}
    assert len(calls) == 2 and calls[0] == calls[1]
    assert sleeps == ["2"]
    assert "UNTRUSTED" not in result.stdout + result.stderr


@pytest.mark.parametrize("code", [301, 400, 401, 403, 404, 409, 422, 429, 501, 505])
def test_permanent_http_errors_never_retry_or_publish_output(tmp_path: Path, code: int) -> None:
    result, calls, sleeps, _ = execute(
        tmp_path,
        {MAIN: [failure(code), success({})]},
        helper_args=[MAIN],
    )
    assert result.returncode != 0
    assert len(calls) == 1 and not sleeps and not result.stdout


@pytest.mark.parametrize(
    "message",
    [
        "dial tcp 192.0.2.1:443: i/o timeout",
        "connection timed out",
        "read tcp 192.0.2.1:443: connection reset by peer",
        "unexpected EOF",
        "net/http: TLS handshake timeout",
        "context deadline exceeded (Client.Timeout exceeded while awaiting headers)",
    ],
)
def test_known_transport_failures_retry_without_policy_replay(tmp_path: Path, message: str) -> None:
    error = {"status": 1, "err": f'Get "https://api.github.com/{MAIN}": {message}\n'}
    result, calls, sleeps, _ = execute(
        tmp_path,
        {MAIN: [error, success({})]},
        helper_args=[MAIN],
    )
    assert result.returncode == 0, result.stderr
    assert len(calls) == 2 and sleeps == ["2"]


@pytest.mark.parametrize("status", [124, 137])
def test_deadline_has_bounded_retry(tmp_path: Path, status: int) -> None:
    result, calls, sleeps, _ = execute(
        tmp_path,
        {MAIN: [{"status": status}, success({})]},
        helper_args=[MAIN],
    )
    assert result.returncode == 0 and len(calls) == 2 and sleeps == ["2"]


@pytest.mark.parametrize(
    "error",
    [
        "certificate signed by unknown authority",
        "no such host",
        "permission denied",
        "bad credentials",
        "unknown flag",
        'Get "https://evil.invalid/": i/o timeout',
    ],
)
def test_unknown_or_noncanonical_failure_is_terminal(tmp_path: Path, error: str) -> None:
    result, calls, sleeps, _ = execute(
        tmp_path,
        {MAIN: [{"status": 1, "err": error}]},
        helper_args=[MAIN],
    )
    assert result.returncode != 0 and len(calls) == 1 and not sleeps and not result.stdout


def test_retry_exhaustion_has_three_calls_and_no_success_output(tmp_path: Path) -> None:
    result, calls, sleeps, _ = execute(tmp_path, {MAIN: [failure(503)]}, helper_args=[MAIN])
    assert result.returncode != 0 and len(calls) == 3 and sleeps == ["2", "4"]
    assert not result.stdout


@pytest.mark.parametrize(
    "args",
    [
        ["https://api.github.com/" + MAIN],
        ["repos/other/qa/branches/main"],
        [PREFIX + "issues"],
        [MAIN, "--method", "POST"],
        [PREFIX + "actions/runs/1/rerun"],
        [MAIN + "?x=1"],
        [PREFIX + "actions/runs/1/../2"],
        [PREFIX + "actions/runs/0"],
    ],
)
def test_helper_has_no_mutation_foreign_host_or_unreviewed_route(
    tmp_path: Path, args: list[str]
) -> None:
    result, calls, sleeps, _ = execute(tmp_path, {}, helper_args=args)
    assert result.returncode != 0 and not calls and not sleeps and not result.stdout


@pytest.mark.parametrize(
    "response",
    [
        '{"message": "HTTP/2.0 200 OK"}',
        "HTTP/2.0 500 Failed\r\n\r\n{}",
        "HTTP/2.0 200 OK\r\nContent-Type: application/json\r\n{}",
        "HTTP/2.0 201 Created\r\n\r\n{}",
    ],
)
def test_zero_exit_without_complete_200_headers_is_not_success(
    tmp_path: Path, response: str
) -> None:
    result, calls, sleeps, _ = execute(
        tmp_path,
        {MAIN: [{"status": 0, "out": response}]},
        helper_args=[MAIN],
    )
    assert result.returncode != 0 and len(calls) == 1 and not sleeps and not result.stdout


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_success_emits_only_body_for_either_header_line_ending(
    tmp_path: Path, newline: str
) -> None:
    response = newline.join(["HTTP/1.1 200 OK", "X-RateLimit-Remaining: 10", "", '{"ok":true}'])
    result, calls, sleeps, _ = execute(
        tmp_path,
        {MAIN: [{"status": 0, "out": response}]},
        helper_args=[MAIN],
    )
    assert result.returncode == 0 and len(calls) == 1 and not sleeps
    assert json.loads(result.stdout) == {"ok": True}
    assert "RateLimit" not in result.stdout


def plan_responses() -> dict:
    return {
        MAIN: [success({"commit": {"sha": SHA}})],
        CI: [success({"total_count": 0, "workflow_runs": []})],
        RECOVERY: [success({"total_count": 0, "workflow_runs": []})],
    }


def test_whole_planner_recovers_transport_then_requires_all_real_policy_checks(
    tmp_path: Path,
) -> None:
    responses = plan_responses()
    responses[MAIN].insert(0, failure(502))
    result, calls, sleeps, output = execute(tmp_path, responses)
    assert result.returncode == 0, result.stderr
    assert len(calls) == 4 and sleeps == ["2"]
    assert output == f"subject_sha={SHA}\nrun_validation=true\n"


def run_row() -> dict:
    return {
        "id": 1,
        "name": "ci",
        "path": ".github/workflows/ci.yml",
        "head_sha": SHA,
        "head_branch": "main",
        "repository": {"full_name": REPO},
        "event": "push",
        "status": "completed",
        "conclusion": "failure",
        "run_attempt": 1,
        "created_at": "2026-12-27T00:59:00Z",
    }


@pytest.mark.parametrize(
    "mode", ["auth", "exhausted", "malformed-json", "foreign-subject", "real-ci-failure"]
)
def test_planner_does_not_turn_failure_into_validation_authority(tmp_path: Path, mode: str) -> None:
    responses = plan_responses()
    if mode == "auth":
        responses[MAIN] = [failure(403)]
    elif mode == "exhausted":
        responses[MAIN] = [failure(503)]
    elif mode == "malformed-json":
        responses[MAIN] = [{"status": 0, "out": "HTTP/2.0 200 OK\r\n\r\nnot-json"}]
    else:
        row = run_row()
        if mode == "foreign-subject":
            row["head_sha"] = "b" * 40
        responses[CI] = [success({"total_count": 1, "workflow_runs": [row]})]
    result, _, sleeps, output = execute(tmp_path, responses)
    assert result.returncode != 0 and output == ""
    assert sleeps == (["2", "4"] if mode == "exhausted" else [])


@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "timed_out"])
def test_recovered_job_read_preserves_real_validation_failure_quarantine(
    tmp_path: Path, conclusion: str
) -> None:
    responses = plan_responses()
    row = run_row()
    row.update(
        {
            "name": "Trusted current-main CI wake",
            "path": ".github/workflows/current-main-ci-wake.yml",
            "conclusion": conclusion,
            "event": "schedule",
        }
    )
    responses[RECOVERY] = [success({"total_count": 1, "workflow_runs": [row]})]
    responses[PREFIX + "actions/runs/1/jobs?per_page=100"] = [
        failure(503),
        success(
            {
                "total_count": 1,
                "jobs": [
                    {
                        "name": "Validate exact accepted-main CI / Quality",
                        "status": "completed",
                        "conclusion": conclusion,
                    }
                ],
            }
        ),
    ]
    result, calls, sleeps, output = execute(tmp_path, responses)
    assert result.returncode != 0 and len(calls) == 5 and sleeps == ["2"]
    assert output == "" and "four-hour replay quarantine" in result.stdout


def test_stale_main_remains_a_safe_noop_not_validation_success(tmp_path: Path) -> None:
    responses = plan_responses()
    responses[MAIN] = [success({"commit": {"sha": "b" * 40}})]
    result, calls, sleeps, output = execute(tmp_path, responses)
    assert result.returncode == 0 and len(calls) == 1 and not sleeps
    assert output == "run_validation=false\n"
