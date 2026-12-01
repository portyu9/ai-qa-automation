"""Adversarial fixtures for main-owned merged PR branch reconciliation."""

from __future__ import annotations

import importlib
import sys
from copy import deepcopy
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
cleanup = importlib.import_module("merged_owner_branch_reconciliation")

MAIN = "a" * 40
HEAD = "b" * 40
MERGE = "c" * 40
NAME = "fix/owner-scheduled-dependency-governance-wake-20261201"
REPO = "portyu9/ai-qa-automation"


class Stub:
    def __init__(self) -> None:
        self.pr = {
            "number": 482,
            "state": "closed",
            "merged_at": "2026-12-01T01:26:58Z",
            "merge_commit_sha": MERGE,
            "user": {"login": "portyu9", "id": 35150859, "type": "User"},
            "head": {
                "ref": NAME,
                "sha": HEAD,
                "repo": {"full_name": REPO},
            },
            "base": {"ref": "main", "repo": {"full_name": REPO}},
        }
        self.branch = {
            "name": NAME,
            "protected": False,
            "commit": {"sha": HEAD},
        }
        # Open signed Dependabot branches must never be inspected for deletion.
        self.open_prs: list[dict] = [
            {
                "head": {
                    "ref": "dependabot/pip/httpx-gte-0.28-and-lt-0.30",
                    "repo": {"full_name": REPO},
                }
            }
        ]
        self.compare = {
            "status": "behind",
            "ahead_by": 0,
            "behind_by": 1,
            "base_commit": {"sha": MAIN},
            "merge_base_commit": {"sha": HEAD},
        }
        self.related = [self.pr]
        self.calls: list[str] = []
        self.latest_branch: dict | None = None
        self.delete_404 = False

    def list_all(self, path: str, *, max_pages: int = 3) -> list[dict]:
        self.calls.append(path)
        if path == f"/repos/{REPO}/branches":
            return [
                deepcopy(self.branch),
                {"name": "main", "protected": True, "commit": {"sha": MAIN}},
                {
                    "name": "dependabot/pip/httpx-gte-0.28-and-lt-0.30",
                    "protected": False,
                    "commit": {"sha": "d" * 40},
                },
            ]
        if path == f"/repos/{REPO}/pulls?state=open&base=main":
            return deepcopy(self.open_prs)
        raise AssertionError(f"unexpected list: {path}")

    def get(self, path: str) -> object:
        self.calls.append(path)
        if path == f"/repos/{REPO}/commits/{HEAD}/pulls?per_page=100":
            return deepcopy(self.related)
        if path == f"/repos/{REPO}/compare/{MAIN}...{HEAD}":
            return deepcopy(self.compare)
        if path == f"/repos/{REPO}/compare/{MAIN}...{MERGE}":
            value = deepcopy(self.compare)
            value["merge_base_commit"]["sha"] = MERGE
            return value
        if path == f"/repos/{REPO}/pulls/482":
            return deepcopy(self.pr)
        if path == f"/repos/{REPO}/branches/{NAME}":
            if self.delete_404:
                raise RuntimeError(
                    f"GitHub API GET failed with HTTP 404: /repos/{REPO}/branches/{NAME}"
                )
            return deepcopy(self.latest_branch or self.branch)
        raise AssertionError(f"unexpected GET: {path}")


def run(candidate: Stub, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    monkeypatch.setattr(cleanup, "_current_main", lambda _: MAIN)
    removed: list[str] = []
    result = cleanup.reconcile_integrated_owner_branches(
        candidate,
        "fixture-not-a-real-token",
        MAIN,
        delete_ref=lambda token, branch: removed.append(branch),
    )
    assert result["deleted"] == len(removed)
    return removed


def test_exact_merged_owner_branch_is_pruned_and_open_bot_is_preserved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stub = Stub()
    assert run(stub, monkeypatch) == [NAME]
    assert f"/repos/{REPO}/pulls/482" in stub.calls
    assert f"/repos/{REPO}/commits/{'d' * 40}/pulls?per_page=100" not in stub.calls
    assert stub.calls.count(f"/repos/{REPO}/pulls?state=open&base=main") == 2


@pytest.mark.parametrize(
    "mutator",
    [
        lambda s: s.pr.update(state="open"),
        lambda s: s.pr.update(merged_at=None),
        lambda s: s.pr.update(merge_commit_sha="invalid"),
        lambda s: s.pr.update(user={"login": "attacker", "id": 35150859}),
        lambda s: s.pr.update(user={"login": "portyu9", "id": 0}),
        lambda s: s.pr.update(head={**s.pr["head"], "sha": "0" * 40}),
        lambda s: s.pr.update(head={**s.pr["head"], "repo": {"full_name": "fork/other"}}),
        lambda s: s.pr.update(base={**s.pr["base"], "ref": "release"}),
        lambda s: s.related.append(deepcopy(s.pr)),
        lambda s: s.related.clear(),
        lambda s: s.open_prs.append({"head": {"ref": NAME, "repo": {"full_name": REPO}}}),
        lambda s: s.branch.update(protected=True),
        lambda s: s.compare.update(ahead_by=1, status="diverged"),
        lambda s: s.compare["merge_base_commit"].update(sha="0" * 40),
    ],
)
def test_unmerged_modified_ambiguous_active_or_untrusted_branch_is_preserved(
    monkeypatch: pytest.MonkeyPatch, mutator: object
) -> None:
    stub = Stub()
    mutator(stub)
    assert run(stub, monkeypatch) == []


def test_main_must_be_exact_and_token_must_exist(monkeypatch: pytest.MonkeyPatch) -> None:
    stub = Stub()
    monkeypatch.setattr(cleanup, "_current_main", lambda _: "d" * 40)
    with pytest.raises(ValueError, match="exact unchanged trusted main"):
        cleanup.reconcile_integrated_owner_branches(
            stub,
            "fixture-token",
            MAIN,
            delete_ref=lambda _token, _name: pytest.fail("must not mutate"),
        )
    monkeypatch.setattr(cleanup, "_current_main", lambda _: MAIN)
    with pytest.raises(ValueError, match="exact unchanged trusted main"):
        cleanup.reconcile_integrated_owner_branches(
            stub,
            "",
            MAIN,
            delete_ref=lambda _token, _name: pytest.fail("must not mutate"),
        )


def test_branch_name_fail_closed() -> None:
    for bad in (
        "main",
        "generated",
        "activity-metrics",
        "../unsafe",
        "fix/../main",
        "fix//unsafe",
        "fix/.",
        "fix space",
        "",
        "fix/trailing/",
    ):
        assert not cleanup.safe_branch(bad)
    assert cleanup.safe_branch(NAME)
    assert cleanup.eligible_closed_owner_pr(Stub().pr, name=NAME, sha=HEAD)
    assert cleanup.fully_integrated(Stub().compare, main_sha=MAIN, subject_sha=HEAD)


def test_delete_authorization_errors_are_not_swallowed(monkeypatch: pytest.MonkeyPatch) -> None:
    stub = Stub()
    monkeypatch.setattr(cleanup, "_current_main", lambda _: MAIN)

    def denied(_token: str, _branch: str) -> None:
        raise PermissionError("ref ruleset denied delete")

    with pytest.raises(PermissionError, match="denied"):
        cleanup.reconcile_integrated_owner_branches(stub, "fixture-token", MAIN, delete_ref=denied)


def test_concurrent_branch_head_or_protection_change_preserves_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for latest in (
        {"name": NAME, "protected": False, "commit": {"sha": "d" * 40}},
        {"name": NAME, "protected": True, "commit": {"sha": HEAD}},
    ):
        stub = Stub()
        stub.latest_branch = latest
        assert run(stub, monkeypatch) == []


def test_native_git_branch_auto_delete_404_is_safe_but_other_errors_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stub = Stub()
    stub.delete_404 = True
    assert run(stub, monkeypatch) == []

    original_get = stub.get

    def denied(path: str) -> object:
        if path == f"/repos/{REPO}/branches/{NAME}":
            raise RuntimeError(
                f"GitHub API GET failed with HTTP 403: /repos/{REPO}/branches/{NAME}"
            )
        return original_get(path)

    stub.get = denied
    with pytest.raises(RuntimeError, match="HTTP 403"):
        run(stub, monkeypatch)


def test_main_movement_before_final_delete_preserves_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stub = Stub()
    calls = 0

    def changing_main(_api: object) -> str:
        nonlocal calls
        calls += 1
        return MAIN if calls == 1 else "d" * 40

    monkeypatch.setattr(cleanup, "_current_main", changing_main)
    removed: list[str] = []
    outcome = cleanup.reconcile_integrated_owner_branches(
        stub,
        "fixture-token",
        MAIN,
        delete_ref=lambda _token, name: removed.append(name),
    )
    assert outcome["deleted"] == 0
    assert removed == []


def test_live_api_accepts_compare_triple_dot_but_rejects_traversal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise the real API URL guard, not only the cleanup stub."""
    from auto_trusted_preflight import GitHubAPI

    seen: list[str] = []

    class Response:
        def __init__(self) -> None:
            self.headers: dict[str, str] = {}

        def __enter__(self) -> Response:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self, size: int) -> bytes:
            return b'{"status":"behind"}'

    def fake_open(request: object, *, timeout: int) -> Response:
        seen.append(str(request.full_url))
        return Response()

    monkeypatch.setattr("urllib.request.urlopen", fake_open)
    api = GitHubAPI(api_url="https://api.github.com", token="test-token", repository=REPO)
    compare = f"/repos/{REPO}/compare/{MAIN}...{HEAD}"
    assert api.get(compare) == {"status": "behind"}
    assert seen == [f"https://api.github.com{compare}"]

    for unsafe in (
        f"/repos/{REPO}/../secrets",
        f"/repos/{REPO}/%2e%2e/secrets",
        f"/repos/{REPO}/%252e%252e/secrets",
        f"/repos/{REPO}/%25252e%25252e/secrets",
        "//untrusted.example/path",
        f"/repos/{REPO}/\\\\unsafe",
    ):
        with pytest.raises(ValueError, match="absolute fixed-repository path"):
            api.get(unsafe)
    assert len(seen) == 1
