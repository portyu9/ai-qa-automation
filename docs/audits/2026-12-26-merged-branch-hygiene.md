# Merged Dependabot branch hygiene: lineage and safety receipt

## Pre-branch lineage and salvage preflight

Observed 2026-12-26, before creating `fix/merged-dependabot-branch-hygiene`.

- Accepted main: `7ab0e73432d424dec91defa92ee1afe4781bf5df`.
- Accepted tree: `54c6bf04adab874ed4cc3deeb734cbcecde59e2d`.
- Open PR inventory: empty (unfiltered repository open-PR collection).
- Complete branch inventory: `main` and
  `dependabot/github_actions/routine-actions-4c611ed624` only.
- Remaining branch head: `88b7daf289f909a8a52ca33de422fab7150c321a`.
  Comparison against accepted main: behind by 3, ahead by 0, no changed files;
  merge base equals that exact head. Classification: **already accepted**.
- No other similarly named, superseded, or divergent historical branch exists in
  the observed branch inventory. No unique code, tests, or contracts require salvage.
- Existing merge controller blob:
  `.github/scripts/dependency_governance.py` =
  `c7101d80315e76f088e39aa6e4772f708b252671` (**must preserve**, unchanged).
- Existing candidate self-test workflow blob:
  `.github/workflows/dependency-governance-pr.yml` =
  `7c2e9bd1da429e1b1694b3031d328201b811b9b1` (**must preserve**, unchanged).

## Incident and evidence

PR #520 is closed AND merged, both at `2026-12-22T16:09:38Z`.
Its merge commit is `f2356406da78d705a175861c8f0b626f89d795e0`.
Its source branch remains at its merged head even though repository setting
`delete_branch_on_merge` is true and the branch is not protected. The sole active
ruleset targets only the default branch. The specific internal GitHub reason for
not deleting this ref is not established by the API evidence.

The existing Actions merge controller verifies the actual merge and records
post-merge evidence, but does not reconcile residual merged branch refs. Thus
native cleanup is a one-shot dependency without a repository-owned retry path.
This change addresses that observed durability gap, not a nonexistent PR-close bug.

## Cleanup contract

The new controller is standalone and adds no approval or merge authority. It:

1. Runs only from the exact accepted default-branch revision in a scheduled or
   manually dispatched trusted workflow. Candidate self-tests are separate,
   read-only, credential-free, and cannot invoke the privileged workflow.
2. Requires native automatic deletion to remain enabled, a canonical Dependabot
   author, a same-repository PR merged into the default branch at least 24 hours
   ago, and an unprotected branch still pointing to the exact merged PR head.
3. Enumerates all open PR head/base references with bounded complete pagination.
   Incomplete inventories and API failures do not become empty-success evidence.
4. Proves that both the merged head and the recorded merge commit are ancestors
   of the accepted default-branch commit. Divergent, squash-only/unproven, reused,
   protected, owner-authored, generated, default and still-consumed refs are preserved.
5. Refreshes PR, branch, consumers and accepted main before deletion. Uses
   `git push --force-with-lease=<exact-ref>:<expected-head> ... :<exact-ref>`
   from a clean bare repository, never an unconditional REST ref DELETE.
   Concurrent ref advancement is rejected by Git, as tested with a real local remote.
6. Bounds deletions per run, emits JSON decisions and a workflow summary, and
   leaves merge policies, security gates, review identities and rulesets unchanged.

Open-PR inventory and deletion cannot be one atomic GitHub transaction. The
controller refreshes consumers immediately before the leased operation; the lease
atomically protects ref content, not creation of a new PR referencing the same ref.
No unique commit is eligible for deletion. Native deletion can also race safely
with this controller; a missing ref/API error fails closed and a later wake retries.

## Verification

Local command: `python .github/scripts/merged_branch_hygiene_selfcheck.py`.
18 test methods passed, including negative matrices for identity, timestamps,
unsafe refs, malformed/incomplete inventory, native setting drift, main/ref races,
open consumers, divergent history, API failure and transport rejection. A real Git
remote fixture verifies stale leases refuse deletion and exact leases succeed.
Compile checks also passed. Remote CI and the first accepted-main cleanup execution
must be checked separately; local results are not claimed as deployment evidence.

## Scope of the wider audit

The profile evidence ledger dated 2026-12-26 reports 27 passing current-subject
signals across 13 QA repositories. This is workflow evidence, not proof that all
Dependabot, CodeQL and secret-scanning alert inventories are empty. The connector's
alert API coverage is insufficient for that stronger claim.

At the initial cross-repository open-PR snapshot, Java REST Assured #125 was the
only open in-scope PR. Its CI, extended, security and docs runs passed, but semantic
policy held its executable Maven-wrapper changes as unsupported. This cleanup
change does not weaken that control-plane boundary or silently merge that PR.
