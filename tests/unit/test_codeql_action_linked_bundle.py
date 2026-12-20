"""Execute the actual inline resolver; no network, credentials or scanner downloads."""

from __future__ import annotations

import base64
import hashlib
import json
import textwrap
import types
import urllib.error
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
SHA = "a" * 40
NEXT = "b" * 40
CONTROL = "c" * 40
REPO = "portyu9/ai-qa-automation"
PATH = ".github/workflows/codeql.yml"


def inline_sources(text: str) -> list[str]:
    marker = "          /usr/bin/python3 -I - <<'PY_LINKED_CODEQL' > \"$metadata\"\n"
    return [
        textwrap.dedent(chunk.split("          PY_LINKED_CODEQL\n", 1)[0])
        for chunk in text.split(marker)[1:]
    ]


def load_resolver() -> types.ModuleType:
    sources = inline_sources((WORKFLOWS / "reusable-codeql.yml").read_text())
    assert len(sources) == 1
    module = types.ModuleType("inline_codeql_resolver")
    exec(compile(sources[0], "<reviewed-inline-codeql>", "exec"), module.__dict__)
    return module


def blob(path: str, text: str) -> dict:
    raw = text.encode()
    return {
        "type": "file",
        "path": path,
        "encoding": "base64",
        "size": len(raw),
        "content": base64.b64encode(raw).decode(),
        "sha": hashlib.sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest(),
    }


def workflow(pin: str = SHA, job: str = "codeql") -> str:
    return (
        "name: CodeQL\n\njobs:\n  " + job + ":\n    steps:\n"
        "      - name: Initialize\n        uses: github/codeql-action/init@" + pin + " # v4.39.7\n"
        "      - name: Analyze\n        uses: github/codeql-action/analyze@" + pin + " # v4.39.7\n"
    )


def release(version: str) -> dict:
    tag = "codeql-bundle-v" + version
    return {
        "tag_name": tag,
        "draft": False,
        "prerelease": False,
        "assets": [
            {
                "name": "codeql-bundle-linux64.tar.zst",
                "state": "uploaded",
                "size": 123,
                "digest": "sha256:" + "d" * 64,
                "browser_download_url": f"https://github.com/github/codeql-action/releases/download/{tag}/codeql-bundle-linux64.tar.zst",
            }
        ],
    }


@pytest.fixture
def case(monkeypatch: pytest.MonkeyPatch):
    module = load_resolver()
    env = {
        "GITHUB_REPOSITORY": REPO,
        "CODEQL_WORKFLOW_SHA": CONTROL,
        "CODEQL_DEFINITION_PATH": PATH,
        "CODEQL_JOB_ID": "codeql",
        "GITHUB_WORKFLOW_REF": REPO + "/" + PATH + "@refs/heads/main",
    }
    rows = {
        f"/repos/{REPO}/contents/{PATH}?ref={CONTROL}": blob(PATH, workflow()),
        f"/repos/github/codeql-action/contents/src/defaults.json?ref={SHA}": blob(
            "src/defaults.json",
            json.dumps({"cliVersion": "2.27.7", "bundleVersion": "codeql-bundle-v2.27.7"}),
        ),
        "/repos/github/codeql-action/releases/tags/codeql-bundle-v2.27.7": release("2.27.7"),
    }
    calls = []

    def get(endpoint):
        calls.append(endpoint)
        return deepcopy(rows[endpoint])

    monkeypatch.setattr(module, "get_json", get)
    return module, env, rows, calls


def test_all_four_analyzers_use_identical_resolver_and_local_verified_archive():
    sources = []
    for filename, count in [
        ("codeql.yml", 2),
        ("reusable-codeql.yml", 1),
        ("trusted-pr-auto.yml", 1),
    ]:
        text = (WORKFLOWS / filename).read_text()
        current = inline_sources(text)
        assert len(current) == count
        sources.extend(current)
        assert text.count("CODEQL_WORKFLOW_SHA: ${{ github.workflow_sha }}") == count
        assert text.count("CODEQL_JOB_ID: ${{ github.job }}") == count
        assert text.count("CODEQL_DEFINITION_PATH: .github/workflows/" + filename) == count
        assert text.count('test "$observed_sha" = "$expected_sha"') == count
        assert text.count('test "$(stat -c \'%s\' "$archive.part")" = "$expected_size"') == count
        assert "Acquire verified CodeQL 2.27.0 bundle" not in text
        assert "CODEQL_ACTION_SUPPRESS" not in text
    assert len(set(sources)) == 1


def test_exact_action_selects_patched_runtime(case):
    module, env, _, calls = case
    record = module.resolve(env)
    assert record["actionSha"] == SHA
    assert record["cliVersion"] == "2.27.7"
    assert record["workflowSha"] == CONTROL
    assert len(calls) == 3
    assert not any("latest" in endpoint for endpoint in calls)


def test_future_action_update_propagates_runtime_without_changing_resolver(case):
    module, env, rows, calls = case
    rows[f"/repos/{REPO}/contents/{PATH}?ref={CONTROL}"] = blob(PATH, workflow(NEXT))
    rows[f"/repos/github/codeql-action/contents/src/defaults.json?ref={NEXT}"] = blob(
        "src/defaults.json",
        json.dumps({"cliVersion": "2.28.1", "bundleVersion": "codeql-bundle-v2.28.1"}),
    )
    rows["/repos/github/codeql-action/releases/tags/codeql-bundle-v2.28.1"] = release("2.28.1")
    assert module.resolve(env)["cliVersion"] == "2.28.1"
    assert not any(SHA in endpoint for endpoint in calls)


@pytest.mark.parametrize(
    "path,job",
    [(PATH, "qualified-codeql"), (".github/workflows/trusted-pr-auto.yml", "bot-codeql")],
)
def test_each_direct_analysis_lane_is_control_revision_bound(case, path, job):
    module, env, rows, _ = case
    env.update(
        CODEQL_DEFINITION_PATH=path,
        CODEQL_JOB_ID=job,
        GITHUB_WORKFLOW_REF=REPO + "/" + path + "@refs/heads/main",
    )
    rows[f"/repos/{REPO}/contents/{path}?ref={CONTROL}"] = blob(path, workflow(job=job))
    assert module.resolve(env)["jobId"] == job


def test_reusable_uses_same_commit_local_caller_not_checkout(case):
    module, env, rows, calls = case
    path = ".github/workflows/reusable-codeql.yml"
    caller = ".github/workflows/protected-maintenance-merge.yml"
    env.update(
        CODEQL_DEFINITION_PATH=path,
        CODEQL_JOB_ID="qualified-codeql",
        GITHUB_WORKFLOW_REF=REPO + "/" + caller + "@refs/heads/main",
    )
    rows[f"/repos/{REPO}/contents/{path}?ref={CONTROL}"] = blob(
        path, workflow(job="qualified-codeql")
    )
    rows[f"/repos/{REPO}/contents/{caller}?ref={CONTROL}"] = blob(
        caller,
        "name: caller\n\njobs:\n  analyze:\n    uses: ./.github/workflows/reusable-codeql.yml\n",
    )
    assert module.resolve(env)["workflowSha"] == CONTROL
    assert len(calls) == 4


@pytest.mark.parametrize(
    "field,value",
    [
        ("CODEQL_WORKFLOW_SHA", "main"),
        ("CODEQL_WORKFLOW_SHA", "A" * 40),
        ("CODEQL_DEFINITION_PATH", "../codeql.yml"),
        ("CODEQL_JOB_ID", "reporter"),
        ("GITHUB_REPOSITORY", "../repo"),
        ("GITHUB_REPOSITORY", "owner/repo?x=1"),
        ("GITHUB_WORKFLOW_REF", "foreign/repo/" + PATH + "@refs/heads/main"),
        ("GITHUB_WORKFLOW_REF", REPO + "/" + PATH + "@main"),
        ("GITHUB_WORKFLOW_REF", REPO + "/.github/workflows/other.yml@refs/heads/main"),
    ],
)
def test_invalid_execution_identity_is_rejected(case, field, value):
    module, env, _, _ = case
    env[field] = value
    with pytest.raises(ValueError):
        module.resolve(env)


@pytest.mark.parametrize(
    "field,value",
    [
        ("type", "symlink"),
        ("path", "other.yml"),
        ("encoding", "utf-8"),
        ("size", True),
        ("size", 0),
        ("size", 1048577),
        ("content", "not-base64!"),
        ("sha", "e" * 40),
        ("target", "other.yml"),
        ("submodule_git_url", "other"),
    ],
)
def test_source_blob_identity_is_fail_closed(case, field, value):
    module, env, rows, _ = case
    rows[f"/repos/{REPO}/contents/{PATH}?ref={CONTROL}"][field] = value
    with pytest.raises((ValueError, TypeError)):
        module.resolve(env)


@pytest.mark.parametrize(
    "change",
    [
        "mismatch",
        "mutable",
        "duplicate_init",
        "missing_analyze",
        "wrong_job",
        "duplicate_jobs",
        "duplicate_subject",
    ],
)
def test_pin_pair_is_canonical_and_unambiguous(case, change):
    module, env, rows, _ = case
    source = workflow()
    if change == "mismatch":
        source = source.replace("analyze@" + SHA, "analyze@" + NEXT)
    elif change == "mutable":
        source = source.replace(SHA, "v4")
    elif change == "duplicate_init":
        source += "        uses: github/codeql-action/init@" + SHA + " # v4.39.7\n"
    elif change == "missing_analyze":
        source = source.replace("codeql-action/analyze@", "codeql-action/other@")
    elif change == "wrong_job":
        source = workflow(job="other")
    elif change == "duplicate_jobs":
        source += "\njobs:\n"
    else:
        source += workflow().split("\njobs:\n")[1]
    rows[f"/repos/{REPO}/contents/{PATH}?ref={CONTROL}"] = blob(PATH, source)
    with pytest.raises(ValueError):
        module.resolve(env)


@pytest.mark.parametrize(
    "defaults",
    [
        {"cliVersion": "2.27.0", "bundleVersion": "codeql-bundle-v2.27.0"},
        {"cliVersion": "2.27.7", "bundleVersion": "codeql-bundle-v2.28.0"},
        {"cliVersion": "2.27.7-rc1", "bundleVersion": "codeql-bundle-v2.27.7-rc1"},
        {"cliVersion": "02.27.7", "bundleVersion": "codeql-bundle-v02.27.7"},
        {"cliVersion": "2.27.7\nforged", "bundleVersion": "codeql-bundle-v2.27.7\nforged"},
        {"cliVersion": True, "bundleVersion": True},
        {},
        [],
    ],
)
def test_defaults_do_not_authorize_old_malformed_or_unstable_runtime(case, defaults):
    module, env, rows, _ = case
    rows[f"/repos/github/codeql-action/contents/src/defaults.json?ref={SHA}"] = blob(
        "src/defaults.json", json.dumps(defaults)
    )
    with pytest.raises(ValueError):
        module.resolve(env)


@pytest.mark.parametrize(
    "field,value",
    [
        ("tag_name", "other"),
        ("draft", True),
        ("prerelease", True),
        ("draft", 0),
        ("assets", None),
        ("assets", []),
    ],
)
def test_release_identity_must_be_exact_and_stable(case, field, value):
    module, env, rows, _ = case
    rows["/repos/github/codeql-action/releases/tags/codeql-bundle-v2.27.7"][field] = value
    with pytest.raises(ValueError):
        module.resolve(env)


@pytest.mark.parametrize(
    "field,value",
    [
        ("digest", None),
        ("digest", "sha256:" + "A" * 64),
        ("digest", "sha1:" + "d" * 40),
        ("size", True),
        ("size", 0),
        ("size", 1073741825),
        ("state", "new"),
        ("browser_download_url", "https://evil.example/bundle"),
        (
            "browser_download_url",
            "http://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.7/codeql-bundle-linux64.tar.zst",
        ),
    ],
)
def test_asset_digest_size_state_and_origin_are_mandatory(case, field, value):
    module, env, rows, _ = case
    rows["/repos/github/codeql-action/releases/tags/codeql-bundle-v2.27.7"]["assets"][0][field] = (
        value
    )
    with pytest.raises(ValueError):
        module.resolve(env)


def test_duplicate_assets_are_not_arbitrarily_selected(case):
    module, env, rows, _ = case
    assets = rows["/repos/github/codeql-action/releases/tags/codeql-bundle-v2.27.7"]["assets"]
    assets.append(deepcopy(assets[0]))
    with pytest.raises(ValueError):
        module.resolve(env)


@pytest.mark.parametrize("value", ['{"x":1,"x":2}', "x" * 1048577, "not-json"])
def test_json_parse_rejects_ambiguous_and_oversized_records(value):
    with pytest.raises(ValueError):
        load_resolver().parse_json(value)


def test_metadata_redirect_is_never_followed():
    with pytest.raises(ValueError, match="redirects"):
        load_resolver().NoRedirect().redirect_request(
            None, None, 302, "redirect", {}, "https://evil.example"
        )


@pytest.mark.parametrize("status", [401, 403, 404, 422])
def test_permanent_http_errors_do_not_retry(monkeypatch, status):
    module = load_resolver()
    calls = []

    class Opener:
        def open(self, request, timeout):
            calls.append(request.full_url)
            raise urllib.error.HTTPError(request.full_url, status, "error", {}, None)

    monkeypatch.setenv("GITHUB_TOKEN", "unit-test-token")
    monkeypatch.setattr(module.urllib.request, "build_opener", lambda handler: Opener())
    with pytest.raises(urllib.error.HTTPError):
        module.get_json("/repos/owner/repo")
    assert len(calls) == 1


@pytest.mark.parametrize("status", [429, 500, 502, 503, 504])
def test_transient_reads_have_independent_bounded_retries(monkeypatch, status):
    module = load_resolver()
    calls = []
    delays = []

    class Opener:
        def open(self, request, timeout):
            calls.append((request.full_url, timeout))
            raise urllib.error.HTTPError(request.full_url, status, "error", {}, None)

    monkeypatch.setenv("GITHUB_TOKEN", "unit-test-token")
    monkeypatch.setattr(module.urllib.request, "build_opener", lambda handler: Opener())
    monkeypatch.setattr(module.time, "sleep", delays.append)
    with pytest.raises(urllib.error.HTTPError):
        module.get_json("/repos/owner/repo")
    assert len(calls) == 3
    assert delays == [1, 2]
    assert all(
        url == "https://api.github.com/repos/owner/repo" and timeout == 20 for url, timeout in calls
    )
