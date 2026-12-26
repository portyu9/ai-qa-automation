#!/usr/bin/env python3
"""Fail-closed cleanup regressions, including a real Git ref-race simulation."""

from __future__ import annotations

import copy
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

import merged_branch_hygiene as h

REPO = "fixture/qa"
HEAD, MAIN, MERGE = "a" * 40, "b" * 40, "c" * 40
NAME = "dependabot/github_actions/routine-actions-test"
NOW = datetime(2026, 12, 26, tzinfo=UTC)


def fixture():
    branch = {"name": NAME, "commit": {"sha": HEAD}, "protected": False}
    pr = {
        "number": 7,
        "state": "closed",
        "merged": True,
        "merged_at": "2026-12-24T12:00:00Z",
        "merge_commit_sha": MERGE,
        "user": {"login": "dependabot[bot]", "id": 49699333},
        "head": {"ref": NAME, "sha": HEAD, "repo": {"full_name": REPO}},
        "base": {"ref": "main", "repo": {"full_name": REPO}},
    }
    return pr, branch


class FakeApi:
    repository = REPO
    token = "fixture-token-not-used"

    def __init__(self):
        self.pr, self.branch = fixture()
        self.open = []
        self.live = MAIN
        self.diverged = False
        self.native_cleanup = True
        self.refresh_hook = lambda: None

    def rows(self, path):
        if path == "/branches":
            return [copy.deepcopy(self.branch)]
        if path == "/pulls?state=open":
            return copy.deepcopy(self.open)
        return [{"number": 7}]

    def get(self, path):
        if not path:
            return {
                "full_name": REPO,
                "archived": False,
                "default_branch": "main",
                "delete_branch_on_merge": self.native_cleanup,
            }
        if path == "/branches/main":
            return {"commit": {"sha": self.live}}
        if path.startswith("/branches/"):
            self.refresh_hook()
            return copy.deepcopy(self.branch)
        if path == "/pulls/7":
            return copy.deepcopy(self.pr)
        if path.startswith("/compare/"):
            return {
                "status": "diverged" if self.diverged else "ahead",
                "merge_base_commit": {"sha": path.split("/")[-1].split("...")[0]},
            }
        raise AssertionError(path)


class PolicyTests(unittest.TestCase):
    def test_eligible_merged_branch(self):
        pr, branch = fixture()
        self.assertEqual(h.candidate(pr, branch, REPO, "main", NOW, set()), (NAME, HEAD, 7))

    def test_negative_identity_and_state_matrix(self):
        mutations = [
            lambda p, b: p.update(state="open"),
            lambda p, b: p.update(merged=False),
            lambda p, b: p.update(merged="true"),
            lambda p, b: p.update(merged_at=None),
            lambda p, b: p.update(merged_at="bad timestamp"),
            lambda p, b: p.update(merged_at="2026-12-24T12:00:00"),
            lambda p, b: p.update(merged_at="2026-12-25T23:59:00Z"),
            lambda p, b: p.update(merged_at="2027-01-01T00:00:00Z"),
            lambda p, b: p.update(number=True),
            lambda p, b: p.update(merge_commit_sha="bad"),
            lambda p, b: p["user"].update(id=1),
            lambda p, b: p["user"].update(login="other[bot]"),
            lambda p, b: p["head"]["repo"].update(full_name="fork/qa"),
            lambda p, b: p["base"]["repo"].update(full_name="fork/qa"),
            lambda p, b: p["base"].update(ref="release"),
            lambda p, b: p["head"].update(sha="d" * 40),
            lambda p, b: p["head"].update(ref=NAME + "-reused"),
            lambda p, b: b.update(protected=True),
            lambda p, b: b.update(protected=None),
            lambda p, b: b.update(name="main"),
            lambda p, b: b.update(name="generated"),
            lambda p, b: b["commit"].update(sha="malformed"),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(case=index):
                pr, branch = fixture()
                mutate(pr, branch)
                with self.assertRaises(h.Blocked):
                    h.candidate(pr, branch, REPO, "main", NOW, set())

    def test_live_pr_head_and_base_are_preserved(self):
        for side in ("head", "base"):
            pr, branch = fixture()
            open_pr = copy.deepcopy(pr)
            open_pr["state"] = "open"
            open_pr[side]["ref"] = NAME
            refs = h.open_references([open_pr], REPO)
            with self.assertRaises(h.Blocked):
                h.candidate(pr, branch, REPO, "main", NOW, refs)

    def test_incomplete_open_inventory_is_not_empty_inventory(self):
        with self.assertRaises(h.Blocked):
            h.open_references([{"state": "open"}], REPO)

    def test_unsafe_ref_matrix(self):
        for name in (
            "main",
            "generated",
            "dependabot/a..b",
            "dependabot/a//b",
            "dependabot/.hidden",
            "dependabot/a.lock",
            "dependabot/a/",
            "dependabot/a@{1}",
            "dependabot/a;echo",
            "dependabot/a\nb",
        ):
            with self.subTest(name=name), self.assertRaises(h.Blocked):
                h.safe_branch(name)

    def test_pagination_never_treats_truncated_inventory_as_complete(self):
        api = h.Api(REPO, "fixture")
        api.get = lambda path: [{}] * 100
        with self.assertRaisesRegex(h.Blocked, "pagination"):
            api.rows("/branches")

    def test_pagination_collects_later_pages(self):
        api = h.Api(REPO, "fixture")
        api.get = lambda path: [{}] * 100 if path.endswith("page=1") else [{"last": True}]
        self.assertEqual(len(api.rows("/branches")), 101)

    def test_dry_run_has_no_mutation(self):
        calls = []
        receipts = h.reconcile(
            FakeApi(), MAIN, apply=False, now=NOW, deleter=lambda *args: calls.append(args)
        )
        self.assertEqual(calls, [])
        self.assertEqual(receipts[0]["decision"], "eligible-dry-run")

    def test_eligible_apply_has_exact_lease_subject(self):
        calls = []
        receipts = h.reconcile(
            FakeApi(),
            MAIN,
            apply=True,
            now=NOW,
            deleter=lambda api, name, head: calls.append((name, head)),
        )
        self.assertEqual(calls, [(NAME, HEAD)])
        self.assertEqual(receipts[0]["decision"], "deleted-with-exact-head-lease")

    def test_stale_control_and_disabled_native_cleanup_fail_closed(self):
        for setting in ("live", "native_cleanup"):
            api = FakeApi()
            setattr(api, setting, "d" * 40 if setting == "live" else False)
            with self.assertRaises(h.Blocked):
                h.reconcile(api, MAIN, apply=True, now=NOW)

    def test_divergent_history_preserved(self):
        api = FakeApi()
        api.diverged = True
        receipts = h.reconcile(
            api, MAIN, apply=True, now=NOW, deleter=lambda *args: self.fail("must not delete")
        )
        self.assertEqual(receipts[0]["decision"], "preserve")

    def test_branch_advance_during_recheck_preserved(self):
        api = FakeApi()
        api.refresh_hook = lambda: api.branch["commit"].update(sha="d" * 40)
        receipts = h.reconcile(
            api, MAIN, apply=True, now=NOW, deleter=lambda *args: self.fail("must not delete")
        )
        self.assertEqual(receipts[0]["decision"], "preserve")

    def test_new_open_consumer_during_recheck_preserved(self):
        api = FakeApi()

        def refresh():
            open_pr = copy.deepcopy(api.pr)
            open_pr["state"] = "open"
            api.open.append(open_pr)

        api.refresh_hook = refresh
        receipts = h.reconcile(
            api, MAIN, apply=True, now=NOW, deleter=lambda *args: self.fail("must not delete")
        )
        self.assertEqual(receipts[0]["decision"], "preserve")

    def test_main_advance_during_recheck_preserved(self):
        api = FakeApi()
        api.refresh_hook = lambda: setattr(api, "live", "d" * 40)
        receipts = h.reconcile(
            api, MAIN, apply=True, now=NOW, deleter=lambda *args: self.fail("must not delete")
        )
        self.assertEqual(receipts[0]["decision"], "preserve")

    def test_lease_rejection_is_preservation_not_success(self):
        def reject(*args):
            raise h.Blocked("lease rejected")

        receipts = h.reconcile(FakeApi(), MAIN, apply=True, now=NOW, deleter=reject)
        self.assertEqual(receipts[0]["decision"], "preserve")

    def test_api_failure_is_not_reported_as_empty_success(self):
        api = FakeApi()
        api.rows = lambda path: (_ for _ in ()).throw(RuntimeError("API unavailable"))
        with self.assertRaises(RuntimeError):
            h.reconcile(api, MAIN, apply=True, now=NOW)

    def test_command_uses_explicit_lease_not_force(self):
        command = h.lease_command(REPO, NAME, HEAD)
        self.assertIn(f"--force-with-lease=refs/heads/{NAME}:{HEAD}", command)
        self.assertNotIn("--force", command)
        self.assertEqual(command[-1], f":refs/heads/{NAME}")

    def test_real_git_lease_rejects_ref_advanced_after_inspection(self):
        with tempfile.TemporaryDirectory() as root:
            origin, client = Path(root) / "origin.git", Path(root) / "client.git"
            for path in (origin, client):
                subprocess.run(["git", "init", "--bare", "--quiet", str(path)], check=True)

            def git(*args, data=None):
                return subprocess.run(
                    ["git", "-C", str(origin), *args],
                    input=data,
                    text=True,
                    capture_output=True,
                    check=True,
                ).stdout.strip()

            git("config", "user.email", "fixture@example.invalid")
            git("config", "user.name", "Fixture")
            tree = git("mktree", data="")
            old = git("commit-tree", tree, "-m", "first")
            new = git("commit-tree", tree, "-p", old, "-m", "second")
            git("update-ref", f"refs/heads/{NAME}", new)
            command = h.lease_command(REPO, NAME, old)
            command[-2] = str(origin)
            rejected = subprocess.run(command, cwd=client, capture_output=True)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(git("rev-parse", f"refs/heads/{NAME}"), new)
            command[command.index(f"--force-with-lease=refs/heads/{NAME}:{old}")] = (
                f"--force-with-lease=refs/heads/{NAME}:{new}"
            )
            accepted = subprocess.run(command, cwd=client, capture_output=True)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertEqual(git("for-each-ref", f"refs/heads/{NAME}"), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
