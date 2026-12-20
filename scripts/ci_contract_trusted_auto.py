from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

_BASE_PATH = Path(__file__).with_name("ci_contract_base.py")
_BASE_SPEC = importlib.util.spec_from_file_location("aiqa_ci_contract_base", _BASE_PATH)
if _BASE_SPEC is None or _BASE_SPEC.loader is None:
    raise RuntimeError("unable to load frozen CI contract base verifier")
_base = importlib.util.module_from_spec(_BASE_SPEC)
sys.modules[_BASE_SPEC.name] = _base
_BASE_SPEC.loader.exec_module(_base)

# Preserve the complete hardened verifier helper API because the top-level contract and
# adversarial tests import private helpers directly. This extension owns only the automatic
# trusted workflow contract; ordinary CI authority is verified by verify_ci_contract.py.
for _export_name in dir(_base):
    if not _export_name.startswith("__"):
        globals()[_export_name] = getattr(_base, _export_name)
del _export_name

EXPECTED_WORKFLOW_NAMES = {
    "ci.yml",
    "manual-validation.yml",
    "protected-security-remediation.yml",
    "trusted-pr-auto.yml",
}
EXPECTED_TRUSTED_AUTO_WORKFLOW_BLOB_SHA = (
    "d1c62e1c83bdef471b41a06b02bd3aa7b6c10f2f"  # pragma: allowlist secret
)
EXPECTED_BASE_VERIFIER_BLOB_SHA = (
    "36da67f140afb923872f2a006522b8024d8723af"  # pragma: allowlist secret
)
TRUSTED_AUTO_WORKFLOW_NAME = "Trusted PR Auto Gate — ƳƤ AI QA Automation Framework"
TRUSTED_AUTO_SOURCE_WORKFLOWS = (
    "ci",
    "CodeQL",
    "dependency-governance",
    "Protected Maintenance Owner Authorization — ƳƤ AI QA Automation Framework",
)
TRUSTED_AUTO_PROTECTED_PATHS = (
    ".github",
    "scripts",
    ".claude",
    ".dockerignore",
    ".gitattributes",
    ".mcp.json",
    ".pre-commit-config.yaml",
    "CLAUDE.md",
    "Dockerfile",
    "evals",
    "examples",
    "pyproject.toml",
    "requirements",
    "src/ai_qa_automation/__init__.py",
    "src/ai_qa_automation/io_safety.py",
    "src/ai_qa_automation/tools/__init__.py",
    "src/ai_qa_automation/tools/execution_env.py",
)

_base.EXPECTED_WORKFLOW_NAMES = EXPECTED_WORKFLOW_NAMES


def _job_permissions(job: str) -> dict[str, str]:
    semantic = _base._semantic_text(job)
    lines = semantic.splitlines()
    starts = [index for index, line in enumerate(lines) if line == "    permissions:"]
    if len(starts) != 1:
        raise ValueError("trusted automatic job must contain exactly one permissions block")
    values: dict[str, str] = {}
    for line in lines[starts[0] + 1 :]:
        if line.startswith("    ") and not line.startswith("      "):
            break
        if not line.strip():
            continue
        if not line.startswith("      ") or ":" not in line.strip():
            raise ValueError("trusted automatic job permissions block is malformed")
        key, value = line.strip().split(":", 1)
        if key in values:
            raise ValueError("trusted automatic job permissions contain duplicate keys")
        values[key] = value.strip()
    if not values:
        raise ValueError("trusted automatic job permissions block must not be empty")
    return values


def _verify_codeql_language_metadata(job: str) -> None:
    """Bind native analysis language metadata to the actual scanner configuration."""
    lines = [line for line in job.splitlines() if not line.lstrip().startswith("#")]
    metadata = '          matrix: \'{"language":"python"}\''
    valid = (
        "    strategy:" not in lines
        and lines.count("          languages: python") == 1
        and [line for line in lines if line.strip().startswith("matrix:")] == [metadata, metadata]
    )
    for action in ("init", "analyze"):
        steps = [
            step
            for step in "\n".join(lines).split("\n      - name:")
            if f"        uses: github/codeql-action/{action}@" in step
        ]
        valid = (
            valid
            and len(steps) == 1
            and steps[0].splitlines().count(metadata) == 1
            and steps[0].splitlines().count("        with:") == 1
        )
    if not valid:
        raise ValueError("CodeQL must publish exact Python language metadata with stable job names")


def _verify_action_linked_codeql_bundle(job: str, workflow_path: str) -> None:
    """Freeze the complete acquisition boundary, not just reassuring substrings."""
    name = "Acquire verified action-linked CodeQL bundle"
    matches = [step for step in job.split("\n      - name: ") if step.startswith(name + "\n")]
    if len(matches) != 1:
        raise ValueError("action-linked CodeQL bundle acquisition must appear exactly once")
    step = "      - name: " + matches[0].rstrip("\n") + "\n"
    path_line = f"          CODEQL_DEFINITION_PATH: {workflow_path}\n"
    if step.count(path_line) != 1:
        raise ValueError("action-linked CodeQL bundle acquisition workflow identity drifted")
    canonical = step.replace(path_line, "          CODEQL_DEFINITION_PATH: <WORKFLOW_PATH>\n")
    expected = "4ec341aba78f65151b82f5644550ad0b1c7b2f56"  # pragma: allowlist secret
    if _base._git_blob_sha1(canonical) != expected:
        raise ValueError("action-linked CodeQL bundle acquisition differs from reviewed authority")


QUEUED_CONTROLLER_GROUPS = {
    "trusted-pr-auto.yml": "trusted-pr-auto-${{ github.sha }}",
    "security-autoheal.yml": "security-autoheal-reconcile",
    "protected-maintenance-merge.yml": "protected-maintenance-trusted-merger",
    "dependency-trusted-merge.yml": "dependency-trusted-merge-global-reconcile",
    "protected-maintenance-authorizer.yml": "protected-maintenance-owner-authorizer",
    "dependency-governance.yml": "dependency-governance-global-reconcile",
    "protected-security-remediation.yml": "protected-security-remediation-reconcile",
    "current-main-ci-wake.yml": "trusted-current-main-ci-wake",
}


def _verify_controller_pending_queue(text: str, workflow: str) -> None:
    """Keep one executing authority lane while retaining bounded pending wakes."""
    if workflow not in QUEUED_CONTROLLER_GROUPS:
        raise ValueError("unreviewed queued controller")
    lines = [
        line.rstrip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    starts = [index for index, line in enumerate(lines) if line == "concurrency:"]
    observed = []
    if len(starts) == 1:
        observed.append(lines[starts[0]])
        for line in lines[starts[0] + 1 :]:
            if not line.startswith(" "):
                break
            observed.append(line)
    expected = [
        "concurrency:",
        "  group: " + QUEUED_CONTROLLER_GROUPS[workflow],
        "  cancel-in-progress: false",
        "  queue: max",
    ]
    if observed != expected:
        raise ValueError("trusted controller pending-queue authority drifted: " + workflow)


def _verify_frozen_base() -> None:
    path = Path(_base.__file__)
    if path.is_symlink() or not path.is_file():
        raise ValueError("CI contract base verifier must be a regular non-symlink file")
    text = path.read_text(encoding="utf-8")
    if _base._git_blob_sha1(text) != EXPECTED_BASE_VERIFIER_BLOB_SHA:
        raise ValueError("CI contract base verifier differs from the frozen hardened definition")


def _verify_trusted_auto_workflow(text: str) -> dict[str, Any]:
    semantic = _base._semantic_text(text)
    if _base._workflow_structure_sha1(text) != EXPECTED_TRUSTED_AUTO_WORKFLOW_BLOB_SHA:
        raise ValueError(
            "trusted-pr-auto.yml non-action structure differs from reviewed trust authority"
        )

    on_block = _base._semantic_text(_base._top_level_block(text, "on")).strip("\n")
    expected_on = "\n".join(
        (
            "on:",
            "  workflow_run:",
            '    workflows: ["ci", "CodeQL", "dependency-governance", "Protected Maintenance Owner Authorization — ƳƤ AI QA Automation Framework"]',
            "    types: [completed]",
            "  issue_comment:",
            "    types: [created]",
            "  schedule:",
            '    - cron: "*/5 * * * *"',
        )
    )
    if on_block != expected_on:
        raise ValueError(
            "trusted-pr-auto.yml must expose only reviewed workflow-run, owner comment and schedule triggers"
        )

    concurrency = _base._semantic_text(_base._top_level_block(text, "concurrency"))
    required_concurrency = (
        "concurrency:",
        "  group: trusted-pr-auto-${{ github.sha }}",
        "  cancel-in-progress: false",
    )
    for fragment in required_concurrency:
        if fragment not in concurrency:
            raise ValueError("trusted automatic revision-serialization contract drifted")
    if "github.event." in concurrency or "github.run_id" in concurrency:
        raise ValueError("trusted automatic concurrency must not fork by individual wake identity")

    _verify_controller_pending_queue(text, "trusted-pr-auto.yml")

    bot_codeql = _base._semantic_text(_base._job_block(text, "bot-codeql"))
    semantic_without_bot_codeql = semantic.replace(bot_codeql, "")
    permissions = _base._permissions(_base._top_level_block(text, "permissions"))
    if permissions != {"actions": "read", "contents": "read", "pull-requests": "read"}:
        raise ValueError("trusted-pr-auto.yml top-level token must be exactly read-only")
    if _base.WRITE_PERMISSION_RE.search(semantic_without_bot_codeql):
        raise ValueError(
            "trusted-pr-auto.yml native GitHub token may write only security-events "
            "inside the reviewed bot CodeQL job"
        )
    for forbidden in (
        "pull_request_target:",
        "repository_dispatch:",
        "continue-on-error: true",
        "ubuntu-latest",
        "playwright install",
        "sudo ",
        "apt-get ",
        "apt install ",
        "${{ secrets.GITHUB_TOKEN }}",
    ):
        if forbidden in semantic:
            raise ValueError(f"trusted-pr-auto.yml contains forbidden authority token: {forbidden}")
    if _base.CACHE_CONFIGURATION_RE.search(semantic):
        raise ValueError("trusted-pr-auto.yml dependency caching is forbidden")
    if '"3.13.15"' in semantic or "dev-py313.lock" in semantic or "py313" in semantic:
        raise ValueError("trusted-pr-auto.yml contains stale Python 3.13 CI authority")

    preflight = _base._semantic_text(_base._job_block(text, "preflight"))
    required_preflight = (
        "    name: Automatic Trusted Admission",
        "    if: >-\n"
        "      github.event_name == 'schedule' ||\n"
        "      (github.event_name == 'workflow_run' &&\n"
        "       github.event.workflow_run.conclusion == 'success') ||\n"
        "      (github.event_name == 'issue_comment' &&\n"
        "       github.event.action == 'created' &&\n"
        "       github.event.sender.id == 35150859 &&\n"
        "       github.event.comment.user.id == 35150859 &&\n"
        "       github.event.issue.pull_request &&\n"
        "       startsWith(github.event.comment.body, '/trusted-maintenance authorization=protected-control-plane-maintenance '))",
        "      actions: read",
        "      checks: read",
        "      contents: read",
        "      pull-requests: read",
        "      statuses: read",
        "      lane: ${{ steps.admission.outputs.lane }}",
        "      head_ref: ${{ steps.admission.outputs.head_ref }}",
        "          ref: ${{ github.sha }}",
        "          persist-credentials: false",
        '        run: test "$(git rev-parse HEAD)" = "$GITHUB_SHA"',
        "          GITHUB_TOKEN: ${{ github.token }}",
        "          PROTECTED_REMEDIATION_BOT_LOGIN: ${{ vars.PROTECTED_REMEDIATION_BOT_LOGIN }}",
        "          PROTECTED_REMEDIATION_BOT_ID: ${{ vars.PROTECTED_REMEDIATION_BOT_ID }}",
        "          python scripts/auto_trusted_preflight.py \\",
        '            --event "$GITHUB_EVENT_PATH" \\',
        '            --event-name "$GITHUB_EVENT_NAME" \\',
        '            --github-output "$GITHUB_OUTPUT"',
        "            owner-routine)",
        "            owner-protected-maintenance)",
        '              [[ "$GITHUB_EVENT_NAME" = "workflow_run" || "$GITHUB_EVENT_NAME" = "schedule" || "$GITHUB_EVENT_NAME" = "issue_comment" ]]',
        '              test "$ELIGIBLE" = "true"',
        '              test "$PROTECTED_CHANGES_JSON" != "[]"',
        "            dependabot-actions|dependency-promotion|security-autoheal|protected-security-remediation)",
        "            none)",
    )
    for fragment in required_preflight:
        if fragment not in preflight:
            raise ValueError(
                f"trusted automatic preflight is missing reviewed fragment: {fragment}"
            )
    if "needs.preflight.outputs.merge_sha" in preflight:
        raise ValueError("trusted automatic preflight must not checkout or execute candidate bytes")
    if "CI_SUBJECT_SHA" in preflight or "github.event.workflow_run.head_sha" in preflight:
        raise ValueError("trusted automatic preflight must retain trusted workflow identity")

    bot_authority = _base._semantic_text(_base._job_block(text, "bot-authority"))
    required_bot = (
        "    name: Governed Bot Provenance + Authority",
        "    needs: preflight",
        "needs.preflight.outputs.lane != 'owner-routine'",
        "needs.preflight.outputs.lane != 'owner-protected-maintenance'",
        "      actions: read",
        "      checks: read",
        "      contents: read",
        "      pull-requests: read",
        "      security-events: read",
        "          ref: ${{ needs.preflight.outputs.trusted_sha }}",
        "          persist-credentials: false",
        '          python-version: "3.11.16"',
        '          python-version: "3.14.7"',
        "PROMOTION_PYTHON311",
        "PROMOTION_PYTHON314",
        "          PROTECTED_REMEDIATION_BOT_LOGIN: ${{ vars.PROTECTED_REMEDIATION_BOT_LOGIN }}",
        "          PROTECTED_REMEDIATION_BOT_ID: ${{ vars.PROTECTED_REMEDIATION_BOT_ID }}",
        "scripts/auto_trusted_bot_admission.py",
        "--mode full",
        '--lane "$LANE"',
        '--expected-head-sha "$EXPECTED_HEAD_SHA"',
        '--expected-base-sha "$EXPECTED_BASE_SHA"',
        '--expected-merge-sha "$EXPECTED_MERGE_SHA"',
    )
    for fragment in required_bot:
        if fragment not in bot_authority:
            raise ValueError(f"governed bot authority is missing reviewed fragment: {fragment}")
    if "${{ secrets." in bot_authority or "write" in _job_permissions(bot_authority).values():
        raise ValueError("governed bot authority must remain secret-free and read-only")

    if "needs.bot-authority.result" in bot_authority:
        raise ValueError("governed bot authority must not self-reference its own result")

    cancellation_safe_jobs = (
        "subject-guard",
        "supply-chain",
        "quality",
        "deterministic-evals",
        "security",
        "browser-reference-sut",
        "bot-codeql",
        "required-gate",
        "trusted-status",
    )
    for job_id in cancellation_safe_jobs:
        job = _base._semantic_text(_base._job_block(text, job_id))
        if "    if: ${{ !cancelled()" not in job:
            raise ValueError(
                f"trusted automatic job {job_id} must override skipped dependency propagation "
                "without running after cancellation"
            )

    subject_guard = _base._semantic_text(_base._job_block(text, "subject-guard"))
    required_guard = (
        "    name: Exact Subject + Protected Authority Guard",
        "    needs: [preflight, bot-authority]",
        "!cancelled()",
        "needs.preflight.result == 'success'",
        "needs.preflight.outputs.lane == 'owner-routine' || needs.preflight.outputs.lane == 'owner-protected-maintenance' || needs.bot-authority.result == 'success'",
        "          ref: ${{ needs.preflight.outputs.merge_sha }}",
        "          persist-credentials: false",
        "          ADMISSION_LANE: ${{ needs.preflight.outputs.lane }}",
        "          BOT_AUTHORITY_RESULT: ${{ needs.bot-authority.result }}",
        '          test "$EXPECTED_BASE_SHA" = "$EXPECTED_TRUSTED_SHA"',
        '          test "$(git rev-parse HEAD)" = "$EXPECTED_MERGE_SHA"',
        '          read -r merge_sha base_sha head_sha extra_parent < <("${git_clean_env[@]}" /usr/bin/git rev-list --parents -n 1 "$EXPECTED_MERGE_SHA")',
        "            owner-routine)",
        "            owner-protected-maintenance)",
        '              [[ "$GITHUB_EVENT_NAME" = "workflow_run" || "$GITHUB_EVENT_NAME" = "schedule" || "$GITHUB_EVENT_NAME" = "issue_comment" ]]',
        '              test "$BOT_AUTHORITY_RESULT" = "skipped"',
        '              test "$PROTECTED_CHANGES_JSON" != "[]"',
        "            dependabot-actions|dependency-promotion|security-autoheal|protected-security-remediation)",
        '              test "$BOT_AUTHORITY_RESULT" = "success"',
        '            "${git_clean_env[@]}" /usr/bin/git diff --quiet "$EXPECTED_HEAD_SHA" "$EXPECTED_MERGE_SHA" --',
    )
    for fragment in required_guard:
        if fragment not in subject_guard:
            raise ValueError(
                f"trusted automatic subject guard is missing reviewed fragment: {fragment}"
            )
    for protected_path in TRUSTED_AUTO_PROTECTED_PATHS:
        if f"            {protected_path}\n" not in subject_guard:
            raise ValueError(f"trusted automatic subject guard does not protect {protected_path}")

    candidate_checkout = "ref: ${{ needs.preflight.outputs.merge_sha }}"
    trusted_checkout = "ref: ${{ needs.preflight.outputs.trusted_sha }}"
    if semantic.count(candidate_checkout) != 6:
        raise ValueError("trusted automatic validation must have exactly six candidate checkouts")
    if semantic.count("ref: ${{ github.sha }}") != 1:
        raise ValueError("trusted automatic preflight must have exactly one event-trusted checkout")
    if semantic.count(trusted_checkout) != 2:
        raise ValueError(
            "trusted automatic bot policy and reporter must have exactly two trusted-base checkouts"
        )
    codeql_subject_checkout = "ref: ${{ steps.codeql-subject.outputs.sha }}"
    if semantic.count(codeql_subject_checkout) != 1:
        raise ValueError(
            "trusted automatic bot CodeQL must have exactly one exact-subject checkout"
        )
    if semantic.count("persist-credentials: false") != 10:
        raise ValueError("every trusted automatic checkout must disable persisted credentials")

    candidate_subject_binding = (
        "    env:\n      CI_SUBJECT_SHA: ${{ needs.preflight.outputs.merge_sha }}\n"
    )
    validation_jobs = (
        "supply-chain",
        "quality",
        "deterministic-evals",
        "security",
        "browser-reference-sut",
    )
    expected_validation_conditions = {
        "supply-chain": (
            "    if: ${{ !cancelled() && needs.preflight.result == 'success' && "
            "needs.preflight.outputs.eligible == 'true' && "
            "needs.subject-guard.result == 'success' }}"
        ),
        "quality": (
            "    if: ${{ !cancelled() && needs.preflight.result == 'success' && "
            "needs.preflight.outputs.eligible == 'true' && "
            "needs.subject-guard.result == 'success' && "
            "needs.supply-chain.result == 'success' }}"
        ),
        "deterministic-evals": (
            "    if: ${{ !cancelled() && needs.preflight.result == 'success' && "
            "needs.preflight.outputs.eligible == 'true' && "
            "needs.subject-guard.result == 'success' && "
            "needs.supply-chain.result == 'success' }}"
        ),
        "security": (
            "    if: ${{ !cancelled() && needs.preflight.result == 'success' && "
            "needs.preflight.outputs.eligible == 'true' && "
            "needs.subject-guard.result == 'success' && "
            "needs.supply-chain.result == 'success' }}"
        ),
        "browser-reference-sut": (
            "    if: ${{ !cancelled() && needs.preflight.result == 'success' && "
            "needs.preflight.outputs.eligible == 'true' && "
            "needs.subject-guard.result == 'success' && "
            "needs.supply-chain.result == 'success' }}"
        ),
    }
    for job_id in validation_jobs:
        job = _base._semantic_text(_base._job_block(text, job_id))
        if expected_validation_conditions[job_id] not in job:
            raise ValueError(
                f"trusted automatic validation job {job_id} must be cancellation-safe and "
                "explicitly direct-needs-bound"
            )
        if candidate_checkout not in job:
            raise ValueError(
                f"trusted automatic validation job {job_id} is not merge-subject-bound"
            )
        if candidate_subject_binding not in job:
            raise ValueError(
                f"trusted automatic validation job {job_id} must bind CI_SUBJECT_SHA "
                "to the exact prospective merge"
            )
        if "${{ secrets." in job:
            raise ValueError(f"trusted automatic validation job {job_id} must be secret-free")
        if "persist-credentials: false" not in job:
            raise ValueError(f"trusted automatic validation job {job_id} must disable credentials")

    quality_lanes = _base._verify_quality_lane_contract(text, name="trusted-pr-auto.yml")

    _verify_codeql_language_metadata(bot_codeql)
    _verify_action_linked_codeql_bundle(bot_codeql, ".github/workflows/trusted-pr-auto.yml")
    bot_codeql_permissions = _job_permissions(bot_codeql)
    if bot_codeql_permissions != {
        "actions": "read",
        "contents": "read",
        "security-events": "write",
    }:
        raise ValueError("trusted bot CodeQL permissions differ from the reviewed minimum")
    required_bot_codeql = (
        "    name: Trusted Bot CodeQL",
        "    needs: [preflight, subject-guard]",
        "    if: ${{ !cancelled() && needs.preflight.result == 'success' && ((needs.preflight.outputs.eligible == 'true' && needs.preflight.outputs.lane != 'owner-routine' && needs.subject-guard.result == 'success') || (github.event_name == 'schedule' && needs.preflight.outputs.eligible == 'false' && needs.preflight.outputs.lane == 'none')) }}",
        "      - name: Resolve exact CodeQL analysis subject",
        "        id: codeql-subject",
        "          ELIGIBLE: ${{ needs.preflight.outputs.eligible }}",
        "          LANE: ${{ needs.preflight.outputs.lane }}",
        "          BOT_HEAD_REF: ${{ needs.preflight.outputs.head_ref }}",
        "          BOT_HEAD_SHA: ${{ needs.preflight.outputs.head_sha }}",
        "          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}",
        '          if test "$ELIGIBLE" = "true"; then',
        "              owner-protected-maintenance)",
        '                [[ "$GITHUB_EVENT_NAME" = "workflow_run" || "$GITHUB_EVENT_NAME" = "schedule" || "$GITHUB_EVENT_NAME" = "issue_comment" ]]',
        '                mode="protected-owner-maintenance"',
        "              dependabot-actions|dependency-promotion|security-autoheal|protected-security-remediation)",
        '                mode="governed-bot"',
        '            test "$GITHUB_EVENT_NAME" = "schedule"',
        '            test "$LANE" = "none"',
        '            test "$GITHUB_REF" = "refs/heads/$DEFAULT_BRANCH"',
        '            mode="default-branch-anchor"',
        '          [[ "$subject_sha" =~ ^[0-9a-f]{40}$ ]]',
        '          printf \'ref=%s\\nsha=%s\\nmode=%s\\n\' "$subject_ref" "$subject_sha" "$mode" >> "$GITHUB_OUTPUT"',
        "      - name: Materialize accepted-main CodeQL result verifier",
        "          ELIGIBLE: ${{ needs.preflight.outputs.eligible }}",
        "          LANE: ${{ needs.preflight.outputs.lane }}",
        "          ADMISSION_TRUSTED_SHA: ${{ needs.preflight.outputs.trusted_sha }}",
        "          SUBJECT_SHA: ${{ steps.codeql-subject.outputs.sha }}",
        '          if test "$ELIGIBLE" = "true"; then',
        '            test "$LANE" != "none"',
        '            trusted_control_sha="$ADMISSION_TRUSTED_SHA"',
        '            test "$GITHUB_EVENT_NAME" = "schedule"',
        '            test "$LANE" = "none"',
        '            test -z "$ADMISSION_TRUSTED_SHA"',
        '            trusted_control_sha="$SUBJECT_SHA"',
        '          [[ "$trusted_control_sha" =~ ^[0-9a-f]{40}$ ]]',
        '          test "$trusted_control_sha" = "$GITHUB_SHA"',
        '          gh api "repos/${GITHUB_REPOSITORY}/contents/scripts/verify_codeql_sarif.py?ref=${trusted_control_sha}" > "$metadata"',
        '              or payload.get("path") != "scripts/verify_codeql_sarif.py"',
        "trusted CodeQL SARIF verifier identity drifted",
        codeql_subject_checkout,
        "          persist-credentials: false",
        "          EXPECTED_SUBJECT_SHA: ${{ steps.codeql-subject.outputs.sha }}",
        '        run: test "$(git rev-parse HEAD)" = "$EXPECTED_SUBJECT_SHA"',
        "      - name: Acquire verified action-linked CodeQL bundle",
        "        id: codeql-tools",
        're.fullmatch(r"sha256:[0-9a-f]{64}", digest)',
        'test "$observed_sha" = "$expected_sha"',
        "      - name: Initialize governed bot CodeQL",
        "          tools: ${{ steps.codeql-tools.outputs.path }}",
        "          languages: python",
        "          queries: security-extended",
        "      - name: Analyze exact CodeQL subject",
        "        id: trusted-codeql-analyze",
        '        env:\n          PYTHONSAFEPATH: ""',
        "          ref: ${{ steps.codeql-subject.outputs.ref }}",
        "          sha: ${{ steps.codeql-subject.outputs.sha }}",
        "          output: ${{ runner.temp }}/trusted-codeql-sarif",
        "      - name: Require zero trusted CodeQL findings",
        "          SARIF_DIR: ${{ steps.trusted-codeql-analyze.outputs.sarif-output }}",
        '        run: /usr/bin/python3 "$RUNNER_TEMP/verify-codeql-sarif.py" --directory "$SARIF_DIR"',
    )
    for fragment in required_bot_codeql:
        if fragment not in bot_codeql:
            raise ValueError(f"trusted bot CodeQL is missing reviewed fragment: {fragment}")
    if bot_codeql.count("      - name: Acquire verified action-linked CodeQL bundle") != 1:
        raise ValueError("trusted bot CodeQL must acquire exactly one verified local bundle")
    if bot_codeql.count("          tools: ${{ steps.codeql-tools.outputs.path }}") != 1:
        raise ValueError("trusted bot CodeQL must use exactly one verified local bundle path")
    if bot_codeql.count("      - name: Materialize accepted-main CodeQL result verifier") != 1:
        raise ValueError(
            "trusted bot CodeQL must materialize exactly one accepted-main SARIF verifier"
        )
    if bot_codeql.count("      - name: Require zero trusted CodeQL findings") != 1:
        raise ValueError("trusted bot CodeQL must enforce exactly one zero-findings SARIF gate")
    if semantic.count('          PYTHONSAFEPATH: ""') != 1:
        raise ValueError(
            "trusted bot CodeQL must disable Python safe-path only for extractor analysis"
        )
    if "${{ secrets." in bot_codeql:
        raise ValueError("trusted bot CodeQL must remain secret-free")

    required_gate = _base._semantic_text(_base._job_block(text, "required-gate"))
    required_gate_condition = (
        "    if: ${{ !cancelled() && needs.preflight.result == 'success' && "
        "needs.preflight.outputs.eligible == 'true' }}"
    )
    if required_gate_condition not in required_gate:
        raise ValueError("automatic trusted aggregate cancellation/eligibility guard drifted")
    for dependency in (
        "subject-guard",
        "quality",
        "deterministic-evals",
        "supply-chain",
        "security",
        "browser-reference-sut",
    ):
        if (
            f'          test "${{{{ needs.{dependency}.result }}}}" = "success"'
            not in required_gate
        ):
            raise ValueError(f"automatic trusted aggregate does not require {dependency}")
    for fragment in (
        '          if test "${{ needs.preflight.outputs.lane }}" = "owner-routine"; then',
        '            test "${{ needs.bot-codeql.result }}" = "skipped"',
        '            test "${{ needs.bot-codeql.result }}" = "success"',
    ):
        if fragment not in required_gate:
            raise ValueError("automatic trusted aggregate bot CodeQL policy drifted")

    reporter = _base._semantic_text(_base._job_block(text, "trusted-status"))
    required_reporter = (
        "    name: Automatic Trusted PR Gate Reporter",
        "    if: ${{ !cancelled() && github.run_attempt == 1 && needs.preflight.result == 'success' && needs.preflight.outputs.eligible == 'true' }}",
        "    environment:\n      name: trusted-pr-gate\n      deployment: false",
        "      actions: read",
        "      checks: read",
        "      contents: read",
        "      pull-requests: read",
        "      security-events: read",
        "      statuses: read",
        trusted_checkout,
        "      - name: Revalidate automatic trusted admission",
        "          GITHUB_TOKEN: ${{ github.token }}",
        "          PROTECTED_REMEDIATION_BOT_LOGIN: ${{ vars.PROTECTED_REMEDIATION_BOT_LOGIN }}",
        "          PROTECTED_REMEDIATION_BOT_ID: ${{ vars.PROTECTED_REMEDIATION_BOT_ID }}",
        "          python scripts/auto_trusted_preflight.py \\",
        "      - name: Require exact final admission identity",
        "          EXPECTED_LANE: ${{ needs.preflight.outputs.lane }}",
        "          EXPECTED_PR_NUMBER: ${{ needs.preflight.outputs.pr_number }}",
        "          EXPECTED_HEAD_SHA: ${{ needs.preflight.outputs.head_sha }}",
        "          EXPECTED_BASE_SHA: ${{ needs.preflight.outputs.base_sha }}",
        "          EXPECTED_MERGE_SHA: ${{ needs.preflight.outputs.merge_sha }}",
        "          EXPECTED_TRUSTED_SHA: ${{ needs.preflight.outputs.trusted_sha }}",
        '            --expected-lane "$EXPECTED_LANE" \\',
        '            --expected-pr-number "$EXPECTED_PR_NUMBER" \\',
        '            --expected-head-sha "$EXPECTED_HEAD_SHA" \\',
        '            --expected-base-sha "$EXPECTED_BASE_SHA" \\',
        '            --expected-merge-sha "$EXPECTED_MERGE_SHA" \\',
        '            --expected-trusted-sha "$EXPECTED_TRUSTED_SHA"',
        '          test "$FINAL_ELIGIBLE" = "true"',
        '          test "$FINAL_LANE" = "$EXPECTED_LANE"',
        "            owner-protected-maintenance)",
        '              [[ "$GITHUB_EVENT_NAME" = "workflow_run" || "$GITHUB_EVENT_NAME" = "schedule" || "$GITHUB_EVENT_NAME" = "issue_comment" ]]',
        '              test "$FINAL_PROTECTED_CHANGES" != "[]"',
        "            dependabot-actions|dependency-promotion|security-autoheal|protected-security-remediation) ;;",
        '          test "$FINAL_MERGE_SHA" = "$EXPECTED_MERGE_SHA"',
        '          test "$FINAL_TRUSTED_SHA" = "$GITHUB_SHA"',
        "      - name: Reprove governed bot authority immediately before App publication",
        "scripts/auto_trusted_bot_admission.py",
        "needs.preflight.outputs.lane != 'owner-protected-maintenance'",
        "--mode terminal",
        "      - name: Mint dedicated Trusted PR Gate token",
        "          TRUSTED_GATE_APP_CLIENT_ID: ${{ vars.TRUSTED_GATE_APP_CLIENT_ID }}",
        "          TRUSTED_GATE_APP_PRIVATE_KEY: ${{ secrets.TRUSTED_GATE_APP_PRIVATE_KEY }}",
        '"permissions":{"contents":"read","pull_requests":"read","statuses":"write"}',
        "      - name: Publish automatic exact-subject trusted status",
        "          GITHUB_TOKEN: ${{ steps.trusted-app.outputs.token }}",
        "          python scripts/auto_trusted_report.py \\",
        '            --expected-lane "${{ needs.preflight.outputs.lane }}" \\',
    )
    for fragment in required_reporter:
        if fragment not in reporter:
            raise ValueError(f"automatic trusted reporter is missing reviewed fragment: {fragment}")
    if "CI_SUBJECT_SHA:" in reporter:
        raise ValueError("trusted automatic reporter must retain trusted workflow identity")
    if semantic.count("${{ secrets.TRUSTED_GATE_APP_PRIVATE_KEY }}") != 1:
        raise ValueError("automatic trusted App private key must have exactly one consumer")
    if semantic.count("${{ steps.trusted-app.outputs.token }}") != 1:
        raise ValueError("dedicated App token must have exactly one terminal publication consumer")
    if semantic.count("${{ vars.TRUSTED_GATE_APP_CLIENT_ID }}") != 1:
        raise ValueError("automatic trusted App client ID must have exactly one consumer")
    if semantic.count("${{ vars.PROTECTED_REMEDIATION_BOT_LOGIN }}") != 4:
        raise ValueError("protected remediation bot login must have exactly four trusted consumers")
    if semantic.count("${{ vars.PROTECTED_REMEDIATION_BOT_ID }}") != 4:
        raise ValueError("protected remediation bot id must have exactly four trusted consumers")
    if "${{ secrets." in semantic.replace(reporter, ""):
        raise ValueError("automatic trusted environment secrets must be isolated to reporter")

    revalidate_position = reporter.index("      - name: Revalidate automatic trusted admission")
    final_identity_position = reporter.index("      - name: Require exact final admission identity")
    terminal_bot_position = reporter.index(
        "      - name: Reprove governed bot authority immediately before App publication"
    )
    mint_position = reporter.index("      - name: Mint dedicated Trusted PR Gate token")
    publish_position = reporter.index(
        "      - name: Publish automatic exact-subject trusted status"
    )
    if not (
        revalidate_position
        < final_identity_position
        < terminal_bot_position
        < mint_position
        < publish_position
    ):
        raise ValueError("automatic trusted reporter authority steps are out of reviewed order")

    return {
        "trigger": (
            "workflow_run:completed:reviewed-ci-codeql-governance-owner-authorizer+"
            "schedule:5m:protected-owner-and-bot-reconciliation"
        ),
        "wake_signal": (
            "reviewed-successful-workflow-run-is-neutral-protected-owner-and-bot-liveness;"
            "schedule-is-independent-protected-owner-or-bot-reconciliation"
        ),
        "trusted_definition": (
            "default-branch-successful-workflow-run-or-scheduled-protected-owner-and-bot-reconciliation"
        ),
        "controller_serialization": "trusted-main-sha-cancel-in-progress-false",
        "candidate_execution_guard": (
            "wake-never-selects-protected-owner-subject;"
            "exact-live-owner-comment-and-subject-are-independently-reconciled-before-validation;"
            "routine-and-governed-bot-lanes-retain-existing-provenance-guards"
        ),
        "governed_bot_lanes": [
            "dependabot-actions",
            "dependency-promotion",
            "security-autoheal",
            "protected-security-remediation",
        ],
        "protected_paths": list(TRUSTED_AUTO_PROTECTED_PATHS),
        "validation_subject": "live-prospective-merge-sha",
        "candidate_subject_binding": "job-level-exact-prospective-merge",
        "needs_skip_policy": "not-cancelled-plus-explicit-direct-needs-success",
        "validation_authority": (
            "secret-free;read-only-except-bot-codeql-security-events-write-before-reporter"
        ),
        "codeql_status_anchor": "scheduled-idle-default-branch-same-analysis-key",
        "codeql_security_result_gate": "accepted-main-sarif-zero-findings",
        "quality_lanes": quality_lanes,
        "terminal_revalidation": (
            "fresh-live-admission-plus-lane-specific-terminal-reproof;"
            "protected-owner-exact-comment-and-subject-revalidation-before-and-after-app-mint;"
            "wake-provenance-remains-liveness-only"
        ),
        "status_writer": "dedicated-github-app",
        "maintenance_authority": (
            "autonomous-governed-bots;durable-exact-owner-authorization;"
            "reviewed-wakes-and-schedule-are-liveness-only;first-attempt-only;"
            "dedicated-app-terminal-writer"
        ),
        "workflow_definition": "action-pin-normalized-reviewed-git-blob",
    }
