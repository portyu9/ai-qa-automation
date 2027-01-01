#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import http.client
import json
import os
import re
import stat
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from security_alert_routing import (
    RoutingPolicyError,
)
from security_alert_routing import (
    canonical_record as canonical_routing_record,
)
from security_alert_routing import (
    read_json_evidence as read_routing_json_evidence,
)
from security_alert_routing import (
    route_alert as route_security_alert,
)
from security_historical_reconciliation import (
    HistoricalEvidenceError,
    binding_only_failure,
)
from security_historical_reconciliation import (
    reconcile_current_state as reconcile_historical_current_state,
)
from security_owner_review import (
    SECURITY_AUTOHEAL_LANE,
    OwnerReviewError,
    OwnerReviewPolicyBlock,
    publish_exact_owner_approval,
    require_exact_owner_approval,
)
from trusted_qualification import (
    TrustedQualificationError,
)
from trusted_qualification import (
    require_success as require_trusted_qualification_success,
)
from trusted_status import (
    EXPECTED_GATE_WORKFLOW_NAME,
    EXPECTED_GATE_WORKFLOW_PATH,
    TARGET_URL_RE,
    TRUSTED_STATUS_BOT_ID,
    TRUSTED_STATUS_BOT_LOGIN,
    TRUSTED_STATUS_CONTEXT,
    TRUSTED_STATUS_DESCRIPTION,
    TrustedStatusError,
    require_automatic_trusted_gate,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = ROOT / ".github" / "security-autoheal.json"
API_ROOT = "https://api.github.com"
API_VERSION = "2026-03-10"
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
POST_MERGE_BRIDGE_WORKFLOW = "post-merge-ci.yml"
POST_MERGE_BRIDGE_PATH = ".github/workflows/post-merge-ci.yml"
POST_MERGE_BRIDGE_NAME = "Post-Merge CI — ƳƤ AI QA Automation Framework"
POST_MERGE_REQUIRED_JOB_NAME = "Post-Merge Required Gate"
POST_MERGE_BRIDGE_EVENT = "workflow_run"
POST_MERGE_BRIDGE_MAX_PAGES = 2
POST_MERGE_BRIDGE_PAGE_SIZE = 100
POST_MERGE_BRIDGE_MAX_JOBS = 100
TRUSTED_PR_GATE_WORKFLOW_ID = 346203190
MAIN_CODEQL_WORKFLOW_ID = 359681647
MAIN_CODEQL_PATH = ".github/workflows/codeql.yml"
MAIN_CODEQL_NAME = "CodeQL"
MAIN_CODEQL_EVENTS = {"push", "workflow_dispatch", "schedule"}
MAIN_CODEQL_MAX_RUNS = 100
TRANSIENT_GET_ATTEMPTS = 3
TRANSIENT_GET_DELAY_SECONDS = 1
GITHUB_ACTIONS_LOGIN = "github-actions[bot]"
GITHUB_ACTIONS_USER_ID = 41898282
GITHUB_ACTIONS_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
GITHUB_ACTIONS_APP_ID = 15368
GITHUB_ACTIONS_APP_SLUG = "github-actions"
AUTOHEAL_AUTHOR_TOKEN_ENV = "SECURITY_AUTOHEAL_AUTHOR_TOKEN"
AUTOHEAL_AUTHOR_LOGIN = "portyu9-security-remediator[bot]"
AUTOHEAL_AUTHOR_USER_ID = 333833782
AUTOHEAL_AUTHOR_LOGIN_ENV = "PROTECTED_REMEDIATION_BOT_LOGIN"
AUTOHEAL_AUTHOR_ID_ENV = "PROTECTED_REMEDIATION_BOT_ID"
AUTOFIX_INTENT_CHECK_PREFIX = "Security Auto-Heal Autofix Intent"
GITHUB_WEB_FLOW_LOGIN = "web-flow"
GITHUB_WEB_FLOW_USER_ID = 19864447
GITHUB_COMMITTER_NAME = "GitHub"
GITHUB_COMMITTER_EMAIL = "noreply@github.com"
SECURITY_AUTOHEAL_WORKFLOW_ID = 359898109
SECURITY_AUTOHEAL_WORKFLOW_NAME = "Security Auto-Heal"
SECURITY_AUTOHEAL_WORKFLOW_PATH = ".github/workflows/security-autoheal.yml"
SECURITY_AUTOHEAL_RECONCILE_EVENTS = {"workflow_run", "schedule", "workflow_dispatch"}
SECURITY_QUALIFICATION_WAKE_CHECK = "Security Auto-Heal Qualification Wake"
SECURITY_QUALIFICATION_WAKE_PREFIX = "aiqa-security-autoheal-qualification-wake"
SECURITY_QUALIFICATION_WAKE_RE = re.compile(
    rf"^{SECURITY_QUALIFICATION_WAKE_PREFIX}:(?P<head>[0-9a-f]{{40}}):"
    r"(?P<base>[0-9a-f]{40}):trusted-gate:"
    r"(?P<run>[1-9][0-9]*):(?P<attempt>[1-9][0-9]*)$"
)
ROUTE_PLAN_SCHEMA_VERSION = 1
ROUTE_PLAN_MAX_BYTES = 2 * 1024 * 1024
ROUTE_PLAN_ARTIFACT_PREFIX = "security-autoheal-route-plan"
ROUTE_PLAN_JOB_NAME = "plan-codeql-autoheal-routes"
RECONCILE_JOB_NAME = "reconcile-codeql-autoheal"
ROUTE_AUTHORITY_MAX_JOBS = 16
ROUTE_PLAN_FILENAME = "route-plan.json"
ROUTE_ARTIFACT_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
MARKER_PREFIX = "<!-- aiqa-codeql-autoheal:"
MARKER_SUFFIX = " -->"
BRANCH_PREFIX = "automation/codeql-autoheal-"
STAGING_BASE_PREFIX = "automation/security-autoheal-base-"
AUTOHEAL_BRANCH_RE = re.compile(
    r"^automation/codeql-autoheal-[1-9][0-9]*-(?:[0-9a-f]{12}|[0-9a-f]{64}-a[1-9][0-9]*)$"
)
STAGING_BASE_RE = re.compile(
    r"^automation/security-autoheal-base-[1-9][0-9]*-[0-9a-f]{64}-a[1-9][0-9]*$"
)
AUTOHEAL_COMMIT_MESSAGE_RE = re.compile(r"^security: auto-heal CodeQL alert #[1-9][0-9]*$")
ROUTE_RECORD_TRAILER_PREFIX = "Route-Record-Digest: "
ROUTE_PLAN_TRAILER_PREFIX = "Route-Plan-Digest: "
ROUTE_ARTIFACT_TRAILER_PREFIX = "Route-Artifact-Digest: "
SHA = re.compile(r"^[0-9a-f]{40}$")
SAFE_RULES = {
    "py/reflective-xss",
    "py/incomplete-url-substring-sanitization",
    "py/clear-text-logging-sensitive-data",
    "py/overly-permissive-file",
}
SAFE_VERIFIER_LABELS = {
    "scripts/auto_trusted_report.py": "trusted-pr-gate",
    "scripts/ci_contract_base.py": "ci-contract-base",
    "scripts/verify_ci_contract.py": "ci-contract",
    "scripts/verify_docs.py": "documentation-integrity",
    "scripts/verify_fork_cloud_authority.py": "fork-cloud-authority",
}
MODEL_AUTOFIX_STRATEGY = "github-codeql-autofix-v1"
OVERLY_PERMISSIVE_TEST_STRATEGY = "deterministic-overly-permissive-test-file-v1"
CLEAR_TEXT_LOG_STRATEGY = "deterministic-clear-text-log-v1"
REFERENCE_SUT_REFLECTIVE_XSS_STRATEGY = "deterministic-reference-sut-reflective-xss-v1"
STALE_SUPERSESSION_REASON = "main-advanced"
STALE_SUPERSESSION_COMMENT_PREFIX = "<!-- aiqa-codeql-autoheal-supersession:"
STALE_SUPERSESSION_COMMENT_SUFFIX = " -->"
TERMINAL_CLOSURE_COMMENT_PREFIX = "<!-- aiqa-codeql-autoheal-terminal:"
TERMINAL_CLOSURE_COMMENT_SUFFIX = " -->"
TERMINAL_TRUSTED_GATE_EVENTS = {"schedule", "workflow_run"}
TERMINAL_AUTOHEAL_EVENTS = {"workflow_run", "schedule"}
# Terminal evidence can belong to an older merged repair beyond recent unrelated PRs.
# Exhaust the authoritative closed-PR pages, with an explicit fail-closed ceiling
# of 100,000 PRs rather than silently ignoring historical provenance.
CLOSED_REPAIR_HISTORY_MAX_PAGES = 1000
TERMINAL_REPAIR_HISTORY_PAGES = CLOSED_REPAIR_HISTORY_MAX_PAGES
TERMINAL_MERGE_EVENT_PAGES = 2
TERMINAL_MAIN_ADVANCE_LIMIT = 100
STALE_REPAIR_POLICY_REASON = "generated repair is stale relative to current main"
REPAIR_WAITING_LOG_STALE = "stale-main"
REPAIR_WAITING_LOG_BLOCKED = "policy-blocked"
AUTOFIX_PENDING_LOG_REASON = "provider-pending"
LEGACY_STALE_CLOSURE_CUTOFF = "2026-09-23T00:11:00Z"
LEGACY_STALE_SUPERSESSIONS = {
    207: {
        "base": "".join(("ba3d5966", "6bf19d97", "c69d681a", "0ed9d6f0", "7eef0b72")),
        "head": "".join(("58ce657d", "fe8bf21b", "c1937acc", "cbc57313", "e1f0c849")),
        "fingerprint": "".join(
            (
                "128d8316",
                "70569fcf",
                "39e14ad8",
                "9263c75c",
                "413f6d32",
                "42f1de90",
                "b9ad9b3f",
                "71a1f9cb",
            )
        ),
        "closedAt": "2026-09-22T23:36:05Z",
    },
    216: {
        "base": "".join(("b06657a6", "3018838d", "590b35ab", "b7648067", "f10c42d5")),
        "head": "".join(("e828bdee", "a0e75d4d", "aa81bfcb", "09b4dbb0", "3b487af5")),
        "fingerprint": "".join(
            (
                "d6bf8a89",
                "1cfe1985",
                "5b9d3482",
                "c8f7bb4c",
                "93eea0f6",
                "95da0917",
                "b9c0a668",
                "d31d2417",
            )
        ),
        "closedAt": "2026-09-23T00:10:26Z",
    },
}

DETERMINISTIC_LOG_REPAIRS = {
    "scripts/auto_trusted_report.py": (
        "    print(json.dumps(result, indent=2, sort_keys=True))",
        '    print(json.dumps({"result": result["result"], "reporter": "trusted-pr-gate"}, sort_keys=True))',
    ),
    "scripts/ci_contract_base.py": (
        "    print(json.dumps(verify_ci_contract(root), indent=2, sort_keys=True))",
        '    verify_ci_contract(root)\n    print(json.dumps({"schema_version": 1, "result": "PASS", "verifier": "ci-contract-base"}, sort_keys=True))',
    ),
    "scripts/verify_ci_contract.py": (
        "    print(json.dumps(verify_ci_contract(root), indent=2, sort_keys=True))",
        '    verify_ci_contract(root)\n    print(json.dumps({"schema_version": 1, "result": "PASS", "verifier": "ci-contract"}, sort_keys=True))',
    ),
    "scripts/verify_docs.py": (
        "    print(json.dumps(verify_documentation(root), indent=2, sort_keys=True))",
        '    verify_documentation(root)\n    print(json.dumps({"schema_version": 1, "result": "PASS", "verifier": "documentation-integrity"}, sort_keys=True))',
    ),
    "scripts/verify_fork_cloud_authority.py": (
        '    print(json.dumps(verify_repository(args.root), sort_keys=True, separators=(",", ":")))',
        '    verify_repository(args.root)\n    print(json.dumps({"schema_version": 1, "result": "PASS", "verifier": "fork-cloud-authority"}, separators=(",", ":"), sort_keys=True))',
    ),
}


class AutohealError(RuntimeError):
    """Operational/configuration failure that must fail the workflow."""


class SupersededRoutePlan(AutohealError):
    """Authenticated read-only route plan was superseded by a proven main advance."""


class TerminalEvidenceFailure(AutohealError):
    """Durable non-success terminal evidence that must never be relabeled as PASS."""


class PolicyBlock(RuntimeError):
    """Expected fail-closed decision for one alert or repair candidate."""


def _repair_waiting_log_reason(exc: PolicyBlock) -> str:
    """Return only a code-owned diagnostic category, never raw exception text."""

    if str(exc) == STALE_REPAIR_POLICY_REASON:
        return REPAIR_WAITING_LOG_STALE
    return REPAIR_WAITING_LOG_BLOCKED


class RetryLater(RuntimeError):
    """Expected non-failure state while GitHub is generating an autofix."""


def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def _path_matches(path: str, protected: str) -> bool:
    if protected.endswith("/"):
        return path.startswith(protected)
    return path == protected


def validate_config(config: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if config.get("schemaVersion") != 1:
        errors.append("schemaVersion must equal 1")
    if config.get("repository") != "portyu9/ai-qa-automation":
        errors.append("repository must equal portyu9/ai-qa-automation")
    if config.get("baseBranch") != "main":
        errors.append("baseBranch must equal main")
    if config.get("enabled") is not True:
        errors.append("enabled must be true")
    if config.get("automergeEnabled") is not True:
        errors.append("automergeEnabled must be true")
    if config.get("mergeMethod") != "merge":
        errors.append("mergeMethod must equal merge")
    severity = config.get("minimumSecuritySeverity")
    if not isinstance(severity, (int, float)) or isinstance(severity, bool) or severity < 7.0:
        errors.append("minimumSecuritySeverity must be numeric and at least 7.0")
    for key, upper in (
        ("maxChangedFiles", 10),
        ("maxOpenRepairs", 10),
        ("maxAttemptsPerAlert", 3),
    ):
        value = config.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or not (1 <= value <= upper):
            errors.append(f"{key} must be an integer from 1 to {upper}")
    checks = config.get("requiredChecks")
    if checks != ["Required PR Gate", "CodeQL"]:
        errors.append("requiredChecks must equal Required PR Gate and CodeQL")
    if config.get("trustedStatusContext") != "Trusted PR Gate":
        errors.append("trustedStatusContext must equal Trusted PR Gate")
    rules = config.get("allowedRules")
    if not isinstance(rules, list) or set(rules) != SAFE_RULES:
        errors.append("allowedRules must equal the code-owned four-rule allowlist")
    for key in ("modelAutofixPathPrefixes", "deterministicOnlyPaths", "neverModifyPaths"):
        values = config.get(key)
        if (
            not isinstance(values, list)
            or not values
            or not all(isinstance(value, str) and value for value in values)
        ):
            errors.append(f"{key} must be a non-empty string list")
    never = config.get("neverModifyPaths")
    if isinstance(never, list):
        for required in (
            ".github/",
            "scripts/auto_trusted_preflight.py",
            "scripts/trusted_pr_control.py",
        ):
            if required not in never:
                errors.append(f"neverModifyPaths must include {required}")
    deterministic = config.get("deterministicOnlyPaths")
    if isinstance(deterministic, list):
        for required in SAFE_VERIFIER_LABELS:
            if required not in deterministic:
                errors.append(f"deterministicOnlyPaths must include {required}")
    return _unique(errors)


def load_config(path: Path | None = None) -> dict[str, Any]:
    target = path or Path(os.environ.get("SECURITY_AUTOHEAL_CONFIG", DEFAULT_CONFIG))
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AutohealError(f"unable to read security auto-heal config: {exc}") from exc
    if not isinstance(payload, dict):
        raise AutohealError("security auto-heal config must be an object")
    errors = validate_config(payload)
    if errors:
        raise AutohealError("invalid security auto-heal config:\n- " + "\n- ".join(errors))
    return payload


def _validate_api_path(path: str) -> None:
    parsed = urllib.parse.urlsplit(path)
    decoded_path = urllib.parse.unquote(parsed.path)
    segments = decoded_path.split("/")
    if (
        not path.startswith("/")
        or parsed.scheme
        or parsed.netloc
        or parsed.fragment
        or "\\" in decoded_path
        or "\x00" in decoded_path
        or any(segment in {".", ".."} for segment in segments)
    ):
        raise AutohealError("GitHub API path must be absolute and repository-local")


class GitHubApi:
    def __init__(self, token: str, repository: str) -> None:
        if not token:
            raise AutohealError("GITHUB_TOKEN is required")
        if repository != "portyu9/ai-qa-automation":
            raise AutohealError("repository is not the code-owned auto-heal repository")
        self.token = token
        self.repository = repository
        self.root = f"{API_ROOT}/repos/{repository}"

    def request_status(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        token: str | None = None,
        max_bytes: int = MAX_RESPONSE_BYTES,
    ) -> tuple[int, Any]:
        _validate_api_path(path)
        data = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
        request = urllib.request.Request(
            f"{self.root}{path}",
            data=data,
            method=method,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token or self.token}",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": "aiqa-codeql-autoheal",
                **({"Content-Type": "application/json"} if data is not None else {}),
            },
        )
        attempts = TRANSIENT_GET_ATTEMPTS if method == "GET" else 1
        for attempt in range(attempts):
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    status = int(response.status)
                    raw = response.read(max_bytes + 1)
                break
            except urllib.error.HTTPError as exc:
                detail = exc.read(4096).decode("utf-8", errors="replace")
                if method == "GET" and exc.code in {502, 503, 504} and attempt + 1 < attempts:
                    time.sleep(TRANSIENT_GET_DELAY_SECONDS)
                    continue
                raise AutohealError(
                    f"GitHub API {method} {path} failed HTTP {exc.code}: {detail[:1000]}"
                ) from exc
            except urllib.error.URLError as exc:
                if method == "GET" and attempt + 1 < attempts:
                    time.sleep(TRANSIENT_GET_DELAY_SECONDS)
                    continue
                raise AutohealError(f"GitHub API {method} {path} transport failure: {exc}") from exc
            except http.client.RemoteDisconnected:
                # getresponse() can fail before urllib wraps the disconnect.
                # Retry only a bodyless read, within the existing attempt budget.
                if method != "GET" or data is not None or attempt + 1 >= attempts:
                    raise
                time.sleep(TRANSIENT_GET_DELAY_SECONDS)
        if len(raw) > max_bytes:
            raise AutohealError(f"GitHub API {method} {path} exceeded bounded response size")
        if not raw:
            return status, None
        try:
            return status, json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AutohealError(f"GitHub API {method} {path} returned malformed JSON") from exc

    def request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        token: str | None = None,
    ) -> Any:
        return self.request_status(method, path, payload, token=token)[1]

    def get(self, path: str) -> Any:
        return self.request("GET", path)

    def post(
        self,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        token: str | None = None,
    ) -> Any:
        return self.request("POST", path, payload, token=token)

    def patch(self, path: str, payload: dict[str, Any]) -> Any:
        return self.request("PATCH", path, payload)

    def put(self, path: str, payload: dict[str, Any]) -> Any:
        return self.request("PUT", path, payload)

    def delete(self, path: str) -> Any:
        return self.request("DELETE", path)

    def list_all(
        self,
        path: str,
        *,
        max_pages: int = 10,
        max_items: int | None = None,
    ) -> list[dict[str, Any]]:
        if max_items is not None and (
            not isinstance(max_items, int) or isinstance(max_items, bool) or max_items < 1
        ):
            raise AutohealError("pagination max_items must be a positive integer")
        if not isinstance(max_pages, int) or isinstance(max_pages, bool) or max_pages < 1:
            raise AutohealError("pagination max_pages must be a positive integer")
        page_size = 100
        if max_items is not None:
            page_size = min(100, (max_items + max_pages - 1) // max_pages)
        rows: list[dict[str, Any]] = []
        separator = "&" if "?" in path else "?"
        for page in range(1, max_pages + 1):
            payload = self.get(f"{path}{separator}per_page={page_size}&page={page}")
            if isinstance(payload, dict):
                items = None
                for collection_key in ("check_runs", "workflow_runs"):
                    if collection_key in payload:
                        items = payload[collection_key]
                        break
            else:
                items = payload
            if not isinstance(items, list):
                raise AutohealError(f"unexpected paginated response for {path}")
            if any(not isinstance(item, dict) for item in items):
                raise AutohealError(f"paginated response for {path} contains a non-object item")
            rows.extend(items)
            if max_items is not None and len(rows) >= max_items:
                return rows[:max_items]
            if len(items) < page_size:
                return rows
        raise AutohealError(f"pagination limit reached for {path}")


def _require_sha(value: Any, label: str) -> str:
    if not isinstance(value, str) or SHA.fullmatch(value) is None:
        raise PolicyBlock(f"{label} is not a canonical 40-character SHA")
    return value


def _current_main(api: GitHubApi, config: dict[str, Any]) -> str:
    branch = api.get(f"/branches/{urllib.parse.quote(config['baseBranch'], safe='')}")
    return _require_sha(((branch or {}).get("commit") or {}).get("sha"), "live main SHA")


def _actions_check_details_url_is_canonical(
    details_url: Any,
    *,
    check_id: int,
    run_id: int,
    repository: str,
) -> bool:
    if not isinstance(details_url, str):
        return False
    run_url = f"https://github.com/{repository}/actions/runs/{run_id}"
    if details_url == run_url:
        return True
    if re.fullmatch(re.escape(run_url) + r"/job/[1-9][0-9]*", details_url) is not None:
        return True
    return details_url == f"https://github.com/{repository}/runs/{check_id}"


SECURITY_SEVERITY_FLOORS = {
    "critical": 9.0,
    "high": 7.0,
    "medium": 4.0,
    "low": 0.1,
}


def _security_severity(alert: dict[str, Any]) -> float:
    rule = alert.get("rule") or {}
    value = rule.get("security_severity")
    if value is not None:
        try:
            severity = float(value)
        except (TypeError, ValueError) as exc:
            raise PolicyBlock("CodeQL alert has malformed numeric security severity") from exc
        if severity < 0 or severity > 10:
            raise PolicyBlock("CodeQL security severity is outside 0..10")
        return severity

    level = rule.get("security_severity_level")
    if isinstance(level, str):
        severity = SECURITY_SEVERITY_FLOORS.get(level.lower())
        if severity is not None:
            return severity
    raise PolicyBlock("CodeQL alert lacks a supported security severity")


def _alert_location(alert: dict[str, Any]) -> tuple[str, int]:
    instance = alert.get("most_recent_instance") or {}
    location = instance.get("location") or {}
    path = location.get("path")
    line = location.get("start_line")
    if (
        not isinstance(path, str)
        or not path.endswith(".py")
        or path.startswith("/")
        or ".." in Path(path).parts
    ):
        raise PolicyBlock("CodeQL alert path is not a safe repository Python path")
    if not isinstance(line, int) or isinstance(line, bool) or line < 1:
        raise PolicyBlock("CodeQL alert start line is invalid")
    return path, line


def _alert_fingerprint(alert: dict[str, Any], main_sha: str) -> str:
    rule = alert.get("rule") or {}
    instance = alert.get("most_recent_instance") or {}
    message = (instance.get("message") or {}).get("text") or ""
    path, line = _alert_location(alert)
    material = "\0".join(
        (
            str(alert.get("number")),
            str(rule.get("id")),
            path,
            str(line),
            str(message),
            main_sha,
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def validate_alert(alert: dict[str, Any], main_sha: str, config: dict[str, Any]) -> dict[str, Any]:
    number = alert.get("number")
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise PolicyBlock("CodeQL alert number is invalid")
    if alert.get("state") != "open":
        raise PolicyBlock("CodeQL alert is not open")
    if (alert.get("tool") or {}).get("name") != "CodeQL":
        raise PolicyBlock("security auto-heal accepts only CodeQL alerts")
    rule_id = (alert.get("rule") or {}).get("id")
    if rule_id not in set(config["allowedRules"]):
        raise PolicyBlock(f"CodeQL rule is outside the code-owned allowlist: {rule_id}")
    severity = _security_severity(alert)
    if severity < float(config["minimumSecuritySeverity"]):
        raise PolicyBlock("CodeQL alert is below the automatic remediation severity floor")
    instance = alert.get("most_recent_instance") or {}
    if instance.get("ref") != "refs/heads/main":
        raise PolicyBlock("latest CodeQL alert instance is not bound to main")
    if _require_sha(instance.get("commit_sha"), "alert instance SHA") != main_sha:
        raise PolicyBlock("latest CodeQL alert instance is stale relative to current main")
    path, line = _alert_location(alert)
    if any(_path_matches(path, blocked) for blocked in config["neverModifyPaths"]):
        raise PolicyBlock(f"alert targets a never-modify control-plane path: {path}")
    return {
        "number": number,
        "rule": rule_id,
        "severity": severity,
        "path": path,
        "line": line,
        "baseSha": main_sha,
        "fingerprint": _alert_fingerprint(alert, main_sha),
    }


def _marker(metadata: dict[str, Any]) -> str:
    return (
        MARKER_PREFIX + json.dumps(metadata, separators=(",", ":"), sort_keys=True) + MARKER_SUFFIX
    )


def _parse_marker(body: Any) -> dict[str, Any] | None:
    if not isinstance(body, str):
        return None
    for line in body.splitlines():
        if line.startswith(MARKER_PREFIX) and line.endswith(MARKER_SUFFIX):
            raw = line[len(MARKER_PREFIX) : -len(MARKER_SUFFIX)]
            try:
                value = json.loads(raw)
            except json.JSONDecodeError:
                return None
            return value if isinstance(value, dict) else None
    return None


def _with_stale_supersession_marker(
    body: Any,
    metadata: dict[str, Any],
    main_sha: str,
) -> str:
    base_sha = _require_sha(metadata.get("base"), "stale repair marker base SHA")
    main_sha = _require_sha(main_sha, "stale repair superseding main SHA")
    if base_sha == main_sha:
        raise PolicyBlock("stale repair supersession main must differ from marker base")
    if (
        metadata.get("supersessionReason") is not None
        or metadata.get("supersededByMain") is not None
    ):
        raise PolicyBlock("stale repair marker already carries supersession metadata")
    canonical = _marker(metadata)
    if not isinstance(body, str) or body.count(canonical) != 1:
        raise PolicyBlock("stale repair body marker is not canonical and unique")
    updated = dict(metadata)
    updated["supersessionReason"] = STALE_SUPERSESSION_REASON
    updated["supersededByMain"] = main_sha
    return body.replace(canonical, _marker(updated), 1)


def _stale_supersession_certificate(
    metadata: dict[str, Any],
    number: int,
    main_sha: str,
    *,
    workflow_run_id: int,
    workflow_run_attempt: int,
) -> dict[str, Any]:
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise PolicyBlock("stale repair PR number is invalid")
    for value, label in (
        (workflow_run_id, "stale repair workflow run id"),
        (workflow_run_attempt, "stale repair workflow run attempt"),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise PolicyBlock(f"{label} is invalid")
    alert = metadata.get("alert")
    if not isinstance(alert, int) or isinstance(alert, bool) or alert < 1:
        raise PolicyBlock("stale repair marker alert number is invalid")
    fingerprint = metadata.get("fingerprint")
    if not isinstance(fingerprint, str) or re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None:
        raise PolicyBlock("stale repair marker fingerprint is invalid")
    strategy = _marker_strategy(metadata)
    if not isinstance(strategy, str) or not strategy:
        raise PolicyBlock("stale repair marker strategy is invalid")
    base_sha = _require_sha(metadata.get("base"), "stale repair marker base SHA")
    head_sha = _require_sha(metadata.get("head"), "stale repair marker head SHA")
    main_sha = _require_sha(main_sha, "stale repair superseding main SHA")
    if main_sha == base_sha:
        raise PolicyBlock("stale repair supersession main must differ from marker base")
    return {
        "version": 1,
        "pr": number,
        "alert": alert,
        "base": base_sha,
        "head": head_sha,
        "fingerprint": fingerprint,
        "strategy": strategy,
        "supersessionReason": STALE_SUPERSESSION_REASON,
        "supersededByMain": main_sha,
        "workflowId": SECURITY_AUTOHEAL_WORKFLOW_ID,
        "workflowRunId": workflow_run_id,
        "workflowRunAttempt": workflow_run_attempt,
    }


def _stale_supersession_comment(certificate: dict[str, Any]) -> str:
    return (
        STALE_SUPERSESSION_COMMENT_PREFIX
        + json.dumps(certificate, separators=(",", ":"), sort_keys=True)
        + STALE_SUPERSESSION_COMMENT_SUFFIX
    )


def _parse_stale_supersession_comment(body: Any) -> dict[str, Any] | None:
    if (
        not isinstance(body, str)
        or not body.startswith(STALE_SUPERSESSION_COMMENT_PREFIX)
        or not body.endswith(STALE_SUPERSESSION_COMMENT_SUFFIX)
    ):
        return None
    raw = body[len(STALE_SUPERSESSION_COMMENT_PREFIX) : -len(STALE_SUPERSESSION_COMMENT_SUFFIX)]
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def _certificate_superseding_main(
    certificate: dict[str, Any],
    metadata: dict[str, Any],
    number: int,
) -> str | None:
    try:
        expected_base = _require_sha(metadata.get("base"), "certificate marker base SHA")
        expected_head = _require_sha(metadata.get("head"), "certificate marker head SHA")
        certificate_base = _require_sha(certificate.get("base"), "certificate base SHA")
        certificate_head = _require_sha(certificate.get("head"), "certificate head SHA")
        superseding_main = _require_sha(
            certificate.get("supersededByMain"),
            "certificate superseding main SHA",
        )
    except PolicyBlock:
        return None
    if (
        certificate.get("version") != 1
        or certificate.get("pr") != number
        or certificate.get("alert") != metadata.get("alert")
        or certificate.get("fingerprint") != metadata.get("fingerprint")
        or certificate.get("strategy") != _marker_strategy(metadata)
        or certificate.get("supersessionReason") != STALE_SUPERSESSION_REASON
        or certificate.get("workflowId") != SECURITY_AUTOHEAL_WORKFLOW_ID
        or not isinstance(certificate.get("workflowRunId"), int)
        or isinstance(certificate.get("workflowRunId"), bool)
        or certificate.get("workflowRunId") < 1
        or not isinstance(certificate.get("workflowRunAttempt"), int)
        or isinstance(certificate.get("workflowRunAttempt"), bool)
        or certificate.get("workflowRunAttempt") < 1
        or certificate_base != expected_base
        or certificate_head != expected_head
        or superseding_main == expected_base
    ):
        return None
    return superseding_main


def _current_positive_int_env(name: str) -> int:
    raw = os.environ.get(name)
    if not isinstance(raw, str) or not raw.isascii() or not raw.isdigit():
        raise PolicyBlock(f"{name} is required as a positive integer")
    value = int(raw)
    if value < 1:
        raise PolicyBlock(f"{name} is required as a positive integer")
    return value


def _autoheal_workflow_run_matches(
    api: GitHubApi,
    certificate: dict[str, Any],
) -> bool:
    run_id = certificate.get("workflowRunId")
    run_attempt = certificate.get("workflowRunAttempt")
    if (
        not isinstance(run_id, int)
        or isinstance(run_id, bool)
        or run_id < 1
        or not isinstance(run_attempt, int)
        or isinstance(run_attempt, bool)
        or run_attempt < 1
    ):
        return False
    run = api.get(f"/actions/runs/{run_id}")
    if not isinstance(run, dict):
        return False
    try:
        superseding_main = _require_sha(
            certificate.get("supersededByMain"),
            "stale repair certificate superseding main SHA",
        )
        run_head_sha = _require_sha(
            run.get("head_sha"),
            "stale repair workflow run head SHA",
        )
    except PolicyBlock:
        return False
    if (
        run.get("id") != run_id
        or run.get("workflow_id") != SECURITY_AUTOHEAL_WORKFLOW_ID
        or run.get("path") != SECURITY_AUTOHEAL_WORKFLOW_PATH
        or run.get("run_attempt") != run_attempt
        or run.get("event") not in SECURITY_AUTOHEAL_RECONCILE_EVENTS
        or run.get("head_branch") != "main"
        or run_head_sha != superseding_main
    ):
        return False
    if run.get("status") == "completed":
        return run.get("conclusion") == "success"
    try:
        current_run_id = _current_positive_int_env("GITHUB_RUN_ID")
        current_attempt = _current_positive_int_env("GITHUB_RUN_ATTEMPT")
    except PolicyBlock:
        return False
    return (
        run.get("status") in {"queued", "in_progress"}
        and run_id == current_run_id
        and run_attempt == current_attempt
    )


def _exact_unedited_autoheal_certificate(
    row: dict[str, Any],
    metadata: dict[str, Any],
    number: int,
) -> tuple[dict[str, Any], str] | None:
    certificate = _parse_stale_supersession_comment(row.get("body"))
    if certificate is None:
        return None
    actor = row.get("user") or {}
    if actor.get("login") != GITHUB_ACTIONS_LOGIN or actor.get("id") != GITHUB_ACTIONS_USER_ID:
        return None
    superseding_main = _certificate_superseding_main(certificate, metadata, number)
    if superseding_main is None:
        raise PolicyBlock("GitHub Actions stale-supersession certificate is malformed or drifted")
    created_at = row.get("created_at")
    if (
        not isinstance(created_at, str)
        or row.get("updated_at") != created_at
        or not _github_timestamp_at_or_before(created_at, created_at)
    ):
        raise PolicyBlock("GitHub Actions stale-supersession certificate is edited or malformed")
    return certificate, superseding_main


def _ensure_stale_supersession_certificate(
    api: GitHubApi,
    number: int,
    metadata: dict[str, Any],
    main_sha: str,
) -> dict[str, Any]:
    main_sha = _require_sha(main_sha, "stale repair superseding main SHA")
    comments = api.list_all(f"/issues/{number}/comments", max_pages=2)
    matching: list[tuple[dict[str, Any], str]] = []
    invalid_matching = 0
    for row in comments:
        parsed = _exact_unedited_autoheal_certificate(row, metadata, number)
        if parsed is None or parsed[1] != main_sha:
            continue
        if _autoheal_workflow_run_matches(api, parsed[0]):
            matching.append(parsed)
        else:
            invalid_matching += 1
    if invalid_matching:
        raise PolicyBlock(
            "stale repair has current-main supersession certificate without exact workflow authority"
        )
    if len(matching) > 1:
        raise PolicyBlock(
            "stale repair has ambiguous GitHub Actions supersession certificates for current main"
        )
    if matching:
        return matching[0][0]

    certificate = _stale_supersession_certificate(
        metadata,
        number,
        main_sha,
        workflow_run_id=_current_positive_int_env("GITHUB_RUN_ID"),
        workflow_run_attempt=_current_positive_int_env("GITHUB_RUN_ATTEMPT"),
    )
    body = _stale_supersession_comment(certificate)
    created = api.post(f"/issues/{number}/comments", {"body": body})
    if not isinstance(created, dict) or created.get("body") != body:
        raise AutohealError("GitHub did not acknowledge exact stale-supersession certificate")
    parsed = _exact_unedited_autoheal_certificate(created, metadata, number)
    if (
        parsed is None
        or parsed[0] != certificate
        or not _autoheal_workflow_run_matches(api, certificate)
    ):
        raise AutohealError("GitHub returned invalid stale-supersession certificate authority")
    return certificate


def _branch_name(subject: dict[str, Any], attempt: int | None = None) -> str:
    legacy = f"{BRANCH_PREFIX}{subject['number']}-{subject['fingerprint'][:12]}"
    if attempt is None:
        return legacy
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        raise AutohealError("auto-heal attempt must be a positive integer")
    fingerprint = subject.get("fingerprint")
    if not isinstance(fingerprint, str) or re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None:
        raise AutohealError("auto-heal subject fingerprint is not canonical SHA-256")
    return f"{BRANCH_PREFIX}{subject['number']}-{fingerprint}-a{attempt}"


def _staging_base_name(subject: dict[str, Any], attempt: int) -> str:
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        raise AutohealError("auto-heal staging attempt must be a positive integer")
    number = subject.get("number")
    fingerprint = subject.get("fingerprint")
    if (
        not isinstance(number, int)
        or isinstance(number, bool)
        or number < 1
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None
    ):
        raise AutohealError("auto-heal staging subject identity is malformed")
    return f"{STAGING_BASE_PREFIX}{number}-{fingerprint}-a{attempt}"


def _require_repair_branch_binding(
    branch: str,
    metadata: dict[str, Any],
    subject: dict[str, Any],
) -> None:
    attempt = metadata.get("attempt")
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        raise PolicyBlock("generated repair marker attempt is invalid for branch binding")
    allowed = {
        _branch_name(subject),
        _branch_name(subject, attempt),
    }
    if branch not in allowed:
        raise PolicyBlock(
            "generated repair branch does not match the exact alert fingerprint and attempt"
        )


def _recoverable_model_autofix_branches(
    alerts: list[dict[str, Any]],
    main_sha: str,
    config: dict[str, Any],
) -> set[str]:
    branches: set[str] = set()
    max_attempts = int(config["maxAttemptsPerAlert"])
    for alert in alerts:
        try:
            provisional = route_security_alert(
                alert,
                main_sha=main_sha,
                config=config,
                autofix_eligibility="unknown",
            )
            subject = _subject_from_route(provisional)
        except (RoutingPolicyError, PolicyBlock):
            continue
        if (
            provisional.get("strategy") != MODEL_AUTOFIX_STRATEGY
            or provisional.get("decision") != "blocked-external-evidence"
        ):
            continue
        if provisional.get("protected") is True:
            continue
        if not _model_path_allowed(subject["path"], config):
            continue
        branches.update(_branch_name(subject, attempt) for attempt in range(1, max_attempts + 1))
    return branches


def _is_deterministic_only(path: str, config: dict[str, Any]) -> bool:
    return any(_path_matches(path, value) for value in config["deterministicOnlyPaths"])


def _model_path_allowed(path: str, config: dict[str, Any]) -> bool:
    return any(path.startswith(prefix) for prefix in config["modelAutofixPathPrefixes"])


def _deterministic_strategy(rule: Any, path: Any) -> str | None:
    if rule == "py/overly-permissive-file" and isinstance(path, str) and path.startswith("tests/"):
        return OVERLY_PERMISSIVE_TEST_STRATEGY
    if rule == "py/clear-text-logging-sensitive-data" and path in DETERMINISTIC_LOG_REPAIRS:
        return CLEAR_TEXT_LOG_STRATEGY
    if rule == "py/reflective-xss" and path == "examples/reference_sut/app.py":
        return REFERENCE_SUT_REFLECTIVE_XSS_STRATEGY
    return None


def _repair_strategy(subject: dict[str, Any]) -> str:
    return (
        _deterministic_strategy(subject.get("rule"), subject.get("path")) or MODEL_AUTOFIX_STRATEGY
    )


def _marker_strategy(metadata: dict[str, Any]) -> str | None:
    explicit = metadata.get("strategy")
    if explicit is not None:
        return explicit if isinstance(explicit, str) and explicit else None
    generator = metadata.get("generator")
    if generator == "github-codeql-autofix":
        return MODEL_AUTOFIX_STRATEGY
    if generator == "deterministic":
        return _deterministic_strategy(metadata.get("rule"), metadata.get("path"))
    return None


def _require_strategy_binding(metadata: dict[str, Any], subject: dict[str, Any]) -> str:
    expected = _repair_strategy(subject)
    observed = _marker_strategy(metadata)
    if observed != expected:
        raise PolicyBlock("generated repair strategy drifted from the code-owned live strategy")
    expected_generator = (
        "github-codeql-autofix" if expected == MODEL_AUTOFIX_STRATEGY else "deterministic"
    )
    if metadata.get("generator") != expected_generator:
        raise PolicyBlock("generated repair generator does not match the code-owned strategy")
    return expected


def _deterministic_repair(subject: dict[str, Any]) -> str | None:
    path = ROOT / subject["path"]
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyBlock(f"alert source cannot be read safely: {exc}") from exc
    lines = text.splitlines(keepends=True)
    center = min(max(int(subject["line"]) - 1, 0), max(len(lines) - 1, 0))
    window = range(max(0, center - 5), min(len(lines), center + 6))

    if subject["rule"] == "py/overly-permissive-file" and subject["path"].startswith("tests/"):
        candidates = [index for index in window if "0o777" in lines[index]]
        if len(candidates) != 1:
            return None
        index = candidates[0]
        lines[index] = lines[index].replace("0o777", "0o600", 1)
        return "".join(lines)

    if (
        subject["rule"] == "py/clear-text-logging-sensitive-data"
        and subject["path"] in DETERMINISTIC_LOG_REPAIRS
    ):
        old, new = DETERMINISTIC_LOG_REPAIRS[subject["path"]]
        if text.count(old) != 1:
            return None
        return text.replace(old, new, 1)

    if (
        subject["rule"] == "py/reflective-xss"
        and subject["path"] == "examples/reference_sut/app.py"
    ):
        json_import = "import json\n"
        validation = """    allowed_modes = {
        "pass",
        "app-defect",
        "outdated-locator",
        "api-failure",
        "timing",
        "invalid-data",
        "prompt-injection",
    }
    if mode not in allowed_modes:
        raise HTTPException(status_code=400, detail="Invalid mode")
    safe_mode = mode
"""
        literal_binding = """    if mode == "pass":
        safe_mode: Mode = "pass"
        mode_js = '"pass"'
    elif mode == "app-defect":
        safe_mode = "app-defect"
        mode_js = '"app-defect"'
    elif mode == "outdated-locator":
        safe_mode = "outdated-locator"
        mode_js = '"outdated-locator"'
    elif mode == "api-failure":
        safe_mode = "api-failure"
        mode_js = '"api-failure"'
    elif mode == "timing":
        safe_mode = "timing"
        mode_js = '"timing"'
    elif mode == "invalid-data":
        safe_mode = "invalid-data"
        mode_js = '"invalid-data"'
    elif mode == "prompt-injection":
        safe_mode = "prompt-injection"
        mode_js = '"prompt-injection"'
    else:
        raise HTTPException(status_code=400, detail="Invalid mode")
"""
        mode_dump = "    mode_js = json.dumps(safe_mode)\n"
        if (
            text.count(json_import) != 1
            or text.count(validation) != 1
            or text.count(mode_dump) != 1
        ):
            return None
        return (
            text.replace(json_import, "", 1)
            .replace(validation, literal_binding, 1)
            .replace(mode_dump, "", 1)
        )

    return None


def _deterministic_repair_effect(subject: dict[str, Any]) -> tuple[str, str, str, str] | None:
    """Bind one deterministic repair to its exact base, path, strategy, and resulting bytes."""

    strategy = _repair_strategy(subject)
    if strategy == MODEL_AUTOFIX_STRATEGY:
        return None
    base_sha = _require_sha(subject.get("baseSha"), "deterministic repair effect base SHA")
    path = subject.get("path")
    if not isinstance(path, str) or not path:
        raise PolicyBlock("deterministic repair effect path is malformed")
    repaired = _deterministic_repair(subject)
    if repaired is None:
        return None
    return (
        base_sha,
        path,
        strategy,
        hashlib.sha256(repaired.encode("utf-8")).hexdigest(),
    )


def _record_active_deterministic_effect(
    metadata: dict[str, Any],
    effects: set[tuple[str, str, str, str]],
) -> None:
    if metadata.get("generator") != "deterministic":
        return
    try:
        active_record = _require_marker_route_record(metadata)
        active_subject = _subject_from_route(active_record)
        effect = _deterministic_repair_effect(active_subject)
    except PolicyBlock as exc:
        raise AutohealError(
            "validated deterministic repair lost its canonical code-owned repair effect"
        ) from exc
    if effect is None:
        raise AutohealError(
            "validated deterministic repair no longer has a reproducible code-owned repair effect"
        )
    effects.add(effect)


def _git_commit(api: GitHubApi, sha: str) -> dict[str, Any]:
    payload = api.get(f"/git/commits/{sha}")
    if not isinstance(payload, dict):
        raise AutohealError("GitHub returned invalid commit metadata")
    return payload


def _branch_head(api: GitHubApi, branch: str) -> str | None:
    encoded = urllib.parse.quote(branch, safe="")
    try:
        existing = api.get(f"/git/ref/heads/{encoded}")
    except AutohealError as exc:
        if "HTTP 404" in str(exc):
            return None
        raise
    return _require_sha(((existing or {}).get("object") or {}).get("sha"), "existing branch SHA")


def _create_branch(api: GitHubApi, branch: str, base_sha: str) -> None:
    encoded = urllib.parse.quote(branch, safe="")
    observed = _branch_head(api, branch)
    if observed is not None:
        if observed == base_sha:
            return
        api.delete(f"/git/refs/heads/{encoded}")
    created = api.post("/git/refs", {"ref": f"refs/heads/{branch}", "sha": base_sha})
    if not isinstance(created, dict) or created.get("ref") != f"refs/heads/{branch}":
        raise AutohealError("GitHub did not acknowledge auto-heal branch creation")


def _commit_deterministic_repair(
    api: GitHubApi,
    branch: str,
    base_sha: str,
    path: str,
    content: str,
    alert_number: int,
    route_record_digest: str,
    route_plan_digest: str,
    route_artifact_digest: str,
) -> str:
    base_commit = _git_commit(api, base_sha)
    tree = base_commit.get("tree") or {}
    base_tree = _require_sha(tree.get("sha"), "base tree SHA")
    created_tree = api.post(
        "/git/trees",
        {
            "base_tree": base_tree,
            "tree": [{"path": path, "mode": "100644", "type": "blob", "content": content}],
        },
    )
    tree_sha = _require_sha((created_tree or {}).get("sha"), "generated repair tree SHA")
    commit = api.post(
        "/git/commits",
        {
            "message": _route_bound_commit_message(
                alert_number,
                route_record_digest,
                route_plan_digest,
                route_artifact_digest,
            ),
            "tree": tree_sha,
            "parents": [base_sha],
        },
    )
    head_sha = _require_sha((commit or {}).get("sha"), "generated repair commit SHA")
    encoded = urllib.parse.quote(branch, safe="")
    updated = api.patch(f"/git/refs/heads/{encoded}", {"sha": head_sha, "force": False})
    if (
        _require_sha(((updated or {}).get("object") or {}).get("sha"), "updated repair ref SHA")
        != head_sha
    ):
        raise AutohealError("generated repair branch did not advance to the exact repair commit")
    return head_sha


def _ensure_copilot_autofix(api: GitHubApi, alert_number: int) -> None:
    path = f"/code-scanning/alerts/{alert_number}/autofix"
    status, payload = api.request_status("POST", path)
    state = (payload or {}).get("status") if isinstance(payload, dict) else None
    if status == 200 and state == "success":
        return
    if status not in {200, 202}:
        raise PolicyBlock(f"GitHub CodeQL Autofix is unavailable: status={status} state={state}")
    if status == 200 and state not in {"pending", "in_progress", "queued"}:
        raise PolicyBlock(f"GitHub CodeQL Autofix is unavailable: status={status} state={state}")

    for _ in range(10):
        time.sleep(3)
        poll_status, poll_payload = api.request_status("GET", path)
        poll_state = (poll_payload or {}).get("status") if isinstance(poll_payload, dict) else None
        if poll_status == 200 and poll_state == "success":
            return
        if poll_status == 404 or (
            poll_status == 200 and poll_state in {"pending", "in_progress", "queued"}
        ):
            continue
        raise PolicyBlock(
            f"GitHub CodeQL Autofix status is unavailable: status={poll_status} state={poll_state}"
        )
    raise RetryLater("GitHub CodeQL Autofix is still generating a proposal")


def _require_exact_copilot_autofix_commit(
    api: GitHubApi,
    alert_number: int,
    head_sha: str,
    base_sha: str,
    route_record_digest: str,
    route_plan_digest: str,
    route_artifact_digest: str,
) -> str:
    head_sha = _require_sha(head_sha, "Copilot Autofix commit SHA")
    commit = _git_commit(api, head_sha)
    parents = commit.get("parents")
    if not isinstance(parents, list) or len(parents) != 1:
        raise PolicyBlock("Copilot Autofix commit must have exactly one parent")
    if _require_sha((parents[0] or {}).get("sha"), "Copilot Autofix parent SHA") != base_sha:
        raise PolicyBlock("Copilot Autofix commit is not parented to exact current main")
    repository_commit = api.get(f"/commits/{head_sha}")
    if not _owned_generated_repair_commit(repository_commit, head_sha):
        raise PolicyBlock("Copilot Autofix commit lacks exact GitHub Actions ownership")
    author = (repository_commit or {}).get("author") or {}
    committer = (repository_commit or {}).get("committer") or {}
    commit = (repository_commit or {}).get("commit") or {}
    git_author = commit.get("author") or {}
    git_committer = commit.get("committer") or {}
    verification = commit.get("verification") or {}
    if (
        author.get("type") != "Bot"
        or committer.get("login") != GITHUB_WEB_FLOW_LOGIN
        or committer.get("id") != GITHUB_WEB_FLOW_USER_ID
        or committer.get("type") != "User"
        or git_author.get("name") != GITHUB_ACTIONS_LOGIN
        or git_author.get("email") != GITHUB_ACTIONS_EMAIL
        or git_committer.get("name") != GITHUB_COMMITTER_NAME
        or git_committer.get("email") != GITHUB_COMMITTER_EMAIL
        or verification.get("verified") is not True
        or verification.get("reason") != "valid"
    ):
        raise PolicyBlock("Copilot Autofix commit lacks exact GitHub-signed provider provenance")
    message = str(commit.get("message") or "")
    if message.splitlines()[0] != f"security: auto-heal CodeQL alert #{alert_number}":
        raise PolicyBlock("Copilot Autofix commit is bound to a different alert")
    if _generated_commit_route_digest(repository_commit) != route_record_digest:
        raise PolicyBlock("Copilot Autofix commit route digest drifted from persisted authority")
    if _generated_commit_plan_digest(repository_commit) != route_plan_digest:
        raise PolicyBlock("Copilot Autofix commit plan digest drifted from persisted authority")
    if _generated_commit_artifact_digest(repository_commit) != route_artifact_digest:
        raise PolicyBlock("Copilot Autofix commit artifact digest drifted from persisted authority")
    return head_sha


def _commit_copilot_autofix(
    api: GitHubApi,
    alert_number: int,
    branch: str,
    base_sha: str,
    route_record_digest: str,
    route_plan_digest: str,
    route_artifact_digest: str,
) -> str:
    existing_head = _branch_head(api, branch)
    if existing_head is None:
        _create_branch(api, branch, base_sha)
    elif existing_head == base_sha:
        raise PolicyBlock(
            "existing Copilot Autofix attempt branch has ambiguous provider-submission state"
        )
    else:
        recovered = _require_exact_copilot_autofix_commit(
            api,
            alert_number,
            existing_head,
            base_sha,
            route_record_digest,
            route_plan_digest,
            route_artifact_digest,
        )
        print(
            json.dumps(
                {
                    "alert": alert_number,
                    "branch": branch,
                    "decision": "autofix-commit-recovered",
                    "headSha": recovered,
                },
                sort_keys=True,
            )
        )
        return recovered

    payload = api.post(
        f"/code-scanning/alerts/{alert_number}/autofix/commits",
        {
            "target_ref": f"refs/heads/{branch}",
            "message": _route_bound_commit_message(
                alert_number,
                route_record_digest,
                route_plan_digest,
                route_artifact_digest,
            ),
        },
    )
    head_sha = _require_sha((payload or {}).get("sha"), "Copilot Autofix commit SHA")
    observed_head = _branch_head(api, branch)
    if observed_head != head_sha:
        raise AutohealError("Copilot Autofix branch did not advance to the returned commit")
    return _require_exact_copilot_autofix_commit(
        api,
        alert_number,
        head_sha,
        base_sha,
        route_record_digest,
        route_plan_digest,
        route_artifact_digest,
    )


def _changed_files(api: GitHubApi, base_sha: str, head_sha: str) -> list[dict[str, Any]]:
    payload = api.get(f"/compare/{base_sha}...{head_sha}")
    if not isinstance(payload, dict):
        raise PolicyBlock("repair candidate comparison is malformed")
    files = payload.get("files")
    if not isinstance(files, list) or not files or any(not isinstance(row, dict) for row in files):
        raise PolicyBlock("repair candidate changed-file evidence is malformed or empty")
    return files


def _validate_candidate_diff(
    files: list[dict[str, Any]],
    subject: dict[str, Any],
    config: dict[str, Any],
    *,
    deterministic: bool,
) -> None:
    if len(files) > config["maxChangedFiles"]:
        raise PolicyBlock("repair candidate exceeds the automatic changed-file limit")
    paths: set[str] = set()
    for row in files:
        path = row.get("filename")
        if not isinstance(path, str) or not path:
            raise PolicyBlock("repair candidate contains an invalid changed path")
        if path in paths:
            raise PolicyBlock(f"repair candidate changed-file evidence is ambiguous: {path}")
        status = row.get("status")
        previous = row.get("previous_filename")
        if previous is not None:
            raise PolicyBlock("repair candidate rename provenance is outside automatic authority")
        if deterministic:
            if status != "modified":
                raise PolicyBlock("deterministic repair must be an ordinary file modification")
        elif status not in {"modified", "added"}:
            raise PolicyBlock("model-generated repair may only modify or add files")
        paths.add(path)
        if any(_path_matches(path, blocked) for blocked in config["neverModifyPaths"]):
            raise PolicyBlock(f"repair candidate touched never-modify control plane: {path}")
        if deterministic:
            if path != subject["path"]:
                raise PolicyBlock("deterministic repair may modify only the alert source file")
        elif not _model_path_allowed(path, config):
            raise PolicyBlock(f"model-generated repair touched non-model path: {path}")
    if subject["path"] not in paths:
        raise PolicyBlock("repair candidate does not modify the alert source file")


def _autoheal_author_identity() -> tuple[str, int]:
    login = os.environ.get(AUTOHEAL_AUTHOR_LOGIN_ENV, "")
    raw_id = os.environ.get(AUTOHEAL_AUTHOR_ID_ENV, "")
    if bool(login) != bool(raw_id):
        raise AutohealError(
            "independent security repair publisher App identity is partially configured"
        )
    if (login or raw_id) and (
        login != AUTOHEAL_AUTHOR_LOGIN
        or not raw_id.isdigit()
        or int(raw_id) != AUTOHEAL_AUTHOR_USER_ID
    ):
        raise AutohealError(
            "independent security repair publisher App identity drifted from trusted policy"
        )
    return AUTOHEAL_AUTHOR_LOGIN, AUTOHEAL_AUTHOR_USER_ID


def _autoheal_pr_actor_matches(user: Any) -> bool:
    if not isinstance(user, dict):
        return False
    login, user_id = _autoheal_author_identity()
    return user.get("login") == login and user.get("id") == user_id


def _legacy_autoheal_pr_actor_matches(user: Any) -> bool:
    return isinstance(user, dict) and (
        user.get("login") == GITHUB_ACTIONS_LOGIN and user.get("id") == GITHUB_ACTIONS_USER_ID
    )


def _delete_exact_generated_branch(api: GitHubApi, branch: str, head_sha: str) -> None:
    encoded = urllib.parse.quote(branch, safe="")
    ref = api.get(f"/git/ref/heads/{encoded}")
    observed = _require_sha(
        ((ref or {}).get("object") or {}).get("sha"),
        "generated repair branch SHA before cleanup",
    )
    if observed != head_sha:
        raise PolicyBlock("generated repair branch changed before exact cleanup")
    api.delete(f"/git/refs/heads/{encoded}")


def _require_staging_ref_unclaimed(api: GitHubApi, branch: str) -> None:
    rows = api.list_all("/pulls?state=open&sort=created&direction=asc", max_pages=4)
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    for row in rows:
        if row.get("state") != "open":
            continue
        for role in ("head", "base"):
            subject = row.get(role) or {}
            if subject.get("ref") == branch and (
                (subject.get("repo") or {}).get("full_name") == repository
            ):
                raise PolicyBlock(
                    f"security auto-heal staging ref became claimed as PR {role} before cleanup"
                )


def _delete_exact_staging_base(api: GitHubApi, branch: str, base_sha: str) -> None:
    if STAGING_BASE_RE.fullmatch(branch) is None:
        raise PolicyBlock("security auto-heal staging ref is outside reviewed authority")
    encoded = urllib.parse.quote(branch, safe="")

    def require_exact_staging_ref(*, phase: str) -> None:
        ref = api.get(f"/git/ref/heads/{encoded}")
        obj = (ref or {}).get("object") or {}
        if (ref or {}).get("ref") != f"refs/heads/{branch}" or obj.get("type") != "commit":
            raise PolicyBlock(f"security auto-heal staging ref identity changed {phase}")
        observed = _require_sha(
            obj.get("sha"),
            f"security auto-heal staging ref SHA {phase}",
        )
        if observed != base_sha:
            raise PolicyBlock(f"security auto-heal staging ref changed {phase}")

    require_exact_staging_ref(phase="before exact cleanup")
    _require_staging_ref_unclaimed(api, branch)
    require_exact_staging_ref(phase="at terminal cleanup boundary")
    api.delete(f"/git/refs/heads/{encoded}")
    if _branch_head(api, branch) is not None:
        raise AutohealError("security auto-heal staging ref still exists after deletion")


def _ensure_staging_base_ref(
    api: GitHubApi,
    subject: dict[str, Any],
    attempt: int,
) -> str:
    branch = _staging_base_name(subject, attempt)
    base_sha = _require_sha(subject.get("baseSha"), "security auto-heal staging base SHA")
    observed = _branch_head(api, branch)
    if observed is None:
        created = api.post("/git/refs", {"ref": f"refs/heads/{branch}", "sha": base_sha})
        if (
            not isinstance(created, dict)
            or created.get("ref") != f"refs/heads/{branch}"
            or _require_sha(
                ((created.get("object") or {}).get("sha")),
                "created security auto-heal staging ref SHA",
            )
            != base_sha
        ):
            raise AutohealError("GitHub did not acknowledge exact security auto-heal staging ref")
    elif observed != base_sha:
        raise PolicyBlock("security auto-heal staging ref exists at an unexpected SHA")
    return branch


def _validate_repair_publication_identity(
    pr: dict[str, Any],
    *,
    number: int,
    branch: str,
    head_sha: str,
    base_ref: str,
    base_sha: str,
    repository: str,
    expected_title: str | None = None,
    expected_body: str | None = None,
) -> None:
    if (
        pr.get("number") != number
        or pr.get("state") != "open"
        or pr.get("draft") is not False
        or not _autoheal_pr_actor_matches(pr.get("user") or {})
    ):
        raise PolicyBlock("security repair PR publication lifecycle or author identity drifted")
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    if (
        (head.get("repo") or {}).get("full_name") != repository
        or (base.get("repo") or {}).get("full_name") != repository
        or head.get("ref") != branch
        or _require_sha(head.get("sha"), "security repair publication head SHA") != head_sha
        or base.get("ref") != base_ref
        or _require_sha(base.get("sha"), "security repair publication base SHA") != base_sha
    ):
        raise PolicyBlock("security repair PR publication identity drifted from the exact subject")
    if expected_title is not None and pr.get("title") != expected_title:
        raise PolicyBlock("security repair PR title drifted during publication")
    if expected_body is not None and pr.get("body") != expected_body:
        raise PolicyBlock("security repair PR body drifted during publication")


def _retarget_staged_repair_pr(
    api: GitHubApi,
    author_api: GitHubApi,
    pr: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    metadata = _parse_marker(pr.get("body"))
    if metadata is None or metadata.get("version") != 1:
        raise PolicyBlock("staged security repair lacks the exact auto-heal marker")
    number = pr.get("number")
    attempt = metadata.get("attempt")
    alert_number = metadata.get("alert")
    fingerprint = metadata.get("fingerprint")
    if (
        not isinstance(number, int)
        or isinstance(number, bool)
        or number < 1
        or not isinstance(attempt, int)
        or isinstance(attempt, bool)
        or attempt < 1
        or not isinstance(alert_number, int)
        or isinstance(alert_number, bool)
        or alert_number < 1
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None
    ):
        raise PolicyBlock("staged security repair marker identity is malformed")
    subject = {
        "number": alert_number,
        "fingerprint": fingerprint,
        "baseSha": metadata.get("base"),
    }
    branch = str((pr.get("head") or {}).get("ref") or "")
    head_sha = _require_sha(metadata.get("head"), "staged security repair marker head SHA")
    base_sha = _require_sha(metadata.get("base"), "staged security repair marker base SHA")
    staging_base = _staging_base_name(subject, attempt)
    if AUTOHEAL_BRANCH_RE.fullmatch(branch) is None:
        raise PolicyBlock("staged security repair head is outside reviewed authority")
    _require_repair_branch_binding(branch, metadata, subject)
    _validate_repair_publication_identity(
        pr,
        number=number,
        branch=branch,
        head_sha=head_sha,
        base_ref=staging_base,
        base_sha=base_sha,
        repository=config["repository"],
        expected_title=f"security: auto-heal CodeQL alert #{alert_number}",
        expected_body=pr.get("body") if isinstance(pr.get("body"), str) else None,
    )
    if _current_main(api, config) != base_sha:
        raise PolicyBlock(STALE_REPAIR_POLICY_REASON)
    if _branch_head(api, staging_base) != base_sha:
        raise PolicyBlock("security auto-heal staging ref drifted before retarget")

    expected_title = f"security: auto-heal CodeQL alert #{alert_number}"
    expected_body = pr.get("body") if isinstance(pr.get("body"), str) else None
    try:
        retargeted = author_api.patch(f"/pulls/{number}", {"base": config["baseBranch"]})
    except AutohealError as exc:
        converged = api.get(f"/pulls/{number}")
        try:
            if not isinstance(converged, dict):
                raise PolicyBlock("security repair retarget recovery returned malformed PR data")
            _validate_repair_publication_identity(
                converged,
                number=number,
                branch=branch,
                head_sha=head_sha,
                base_ref=config["baseBranch"],
                base_sha=base_sha,
                repository=config["repository"],
                expected_title=expected_title,
                expected_body=expected_body,
            )
        except (AutohealError, PolicyBlock):
            raise AutohealError(
                "security repair retarget failed ambiguously; retaining exact staging and "
                "generated refs for recovery"
            ) from exc
        retargeted = converged

    if not isinstance(retargeted, dict):
        retargeted = api.get(f"/pulls/{number}")
    if not isinstance(retargeted, dict):
        raise AutohealError(
            "security repair retarget response is malformed; retaining exact staging and "
            "generated refs for recovery"
        )
    _validate_repair_publication_identity(
        retargeted,
        number=number,
        branch=branch,
        head_sha=head_sha,
        base_ref=config["baseBranch"],
        base_sha=base_sha,
        repository=config["repository"],
        expected_title=expected_title,
        expected_body=expected_body,
    )
    if _current_main(api, config) != base_sha:
        raise PolicyBlock(STALE_REPAIR_POLICY_REASON)
    _delete_exact_staging_base(api, staging_base, base_sha)
    return retargeted


def _validate_route_evidence_fields(route_evidence: dict[str, Any]) -> None:
    expected = {
        "routePlanDigest",
        "routePlanRunId",
        "routePlanRunAttempt",
        "routeArtifactId",
        "routeArtifactName",
        "routeArtifactDigest",
    }
    if set(route_evidence) != expected:
        raise PolicyBlock("repair route artifact evidence keys are outside the reviewed schema")
    run_id = route_evidence.get("routePlanRunId")
    run_attempt = route_evidence.get("routePlanRunAttempt")
    artifact_id = route_evidence.get("routeArtifactId")
    if (
        not isinstance(route_evidence.get("routePlanDigest"), str)
        or re.fullmatch(r"[0-9a-f]{64}", str(route_evidence["routePlanDigest"])) is None
        or not isinstance(run_id, int)
        or isinstance(run_id, bool)
        or run_id < 1
        or not isinstance(run_attempt, int)
        or isinstance(run_attempt, bool)
        or run_attempt < 1
        or not isinstance(artifact_id, int)
        or isinstance(artifact_id, bool)
        or artifact_id < 1
        or route_evidence.get("routeArtifactName")
        != f"{ROUTE_PLAN_ARTIFACT_PREFIX}-{run_id}-{run_attempt}"
        or not isinstance(route_evidence.get("routeArtifactDigest"), str)
        or ROUTE_ARTIFACT_DIGEST_RE.fullmatch(str(route_evidence["routeArtifactDigest"])) is None
    ):
        raise PolicyBlock("repair route artifact evidence is malformed")


def _require_marker_route_record(metadata: dict[str, Any]) -> dict[str, Any]:
    route_record = metadata.get("routeRecord")
    if not isinstance(route_record, dict):
        raise PolicyBlock("generated repair marker lacks the canonical persisted route record")
    try:
        canonical_routing_record(route_record)
    except RoutingPolicyError as exc:
        raise PolicyBlock(f"generated repair marker route record is invalid: {exc}") from exc

    expected = {
        "alert": route_record.get("alertNumber"),
        "rule": route_record.get("rule"),
        "severity": route_record.get("securitySeverity"),
        "path": route_record.get("path"),
        "base": route_record.get("baseSha"),
        "fingerprint": route_record.get("fingerprint"),
        "strategy": route_record.get("strategy"),
        "routeDecision": route_record.get("decision"),
        "routeAuthority": route_record.get("authority"),
        "routeRecordDigest": route_record.get("recordDigest"),
        "routingPolicyVersion": route_record.get("routingPolicyVersion"),
        "routeAutofixEligibility": route_record.get("autofixEligibility"),
    }
    observed = {key: metadata.get(key) for key in expected}
    attempt = metadata.get("attempt")
    prior = route_record.get("strategyAttemptCount")
    if observed != expected:
        raise PolicyBlock("generated repair marker fields drifted from its canonical route record")
    if (
        not isinstance(attempt, int)
        or isinstance(attempt, bool)
        or not isinstance(prior, int)
        or isinstance(prior, bool)
        or attempt != prior + 1
    ):
        raise PolicyBlock("generated repair marker attempt drifted from its canonical route record")
    return route_record


def _create_pull_request(
    api: GitHubApi,
    author_api: GitHubApi,
    branch: str,
    head_sha: str,
    subject: dict[str, Any],
    attempt: int,
    *,
    deterministic: bool,
    strategy: str,
    route_record: dict[str, Any],
    route_evidence: dict[str, Any],
) -> int:
    try:
        canonical_routing_record(route_record)
    except RoutingPolicyError as exc:
        raise PolicyBlock(f"repair route record is invalid: {exc}") from exc
    if route_record.get("strategy") != strategy:
        raise PolicyBlock("repair route record strategy drifted before PR creation")
    expected_decision = (
        "ordinary-deterministic-autoheal" if deterministic else "ordinary-bounded-autofix"
    )
    if route_record.get("decision") != expected_decision:
        raise PolicyBlock("repair route record does not authorize this mutation lane")
    _validate_route_evidence_fields(route_evidence)
    metadata = {
        "version": 1,
        "alert": subject["number"],
        "rule": subject["rule"],
        "severity": subject["severity"],
        "path": subject["path"],
        "base": subject["baseSha"],
        "head": head_sha,
        "fingerprint": subject["fingerprint"],
        "attempt": attempt,
        "generator": "deterministic" if deterministic else "github-codeql-autofix",
        "strategy": strategy,
    }
    metadata.update(
        {
            "routeDecision": route_record["decision"],
            "routeAuthority": route_record["authority"],
            "routeRecordDigest": route_record["recordDigest"],
            "routingPolicyVersion": route_record["routingPolicyVersion"],
            "routeAutofixEligibility": route_record["autofixEligibility"],
            "routeRecord": dict(route_record),
            **route_evidence,
        }
    )
    body = "\n".join(
        (
            _marker(metadata),
            "Automated remediation for an exact-main CodeQL alert.",
            "",
            "This pull request is machine-generated and must pass exact-subject CI, CodeQL,",
            "candidate-alert regression checks, and the App-owned Trusted PR Gate before merge.",
        )
    )
    title = f"security: auto-heal CodeQL alert #{subject['number']}"
    live_main = _require_sha(
        ((api.get("/branches/main") or {}).get("commit") or {}).get("sha"),
        "pre-publication current main SHA",
    )
    if live_main != subject["baseSha"]:
        raise PolicyBlock("main advanced before route-authorized repair PR publication")

    staging_base = _ensure_staging_base_ref(api, subject, attempt)
    refreshed_main = _require_sha(
        ((api.get("/branches/main") or {}).get("commit") or {}).get("sha"),
        "staged-publication current main SHA",
    )
    if refreshed_main != live_main:
        raise PolicyBlock("main advanced before staged security repair PR publication")
    try:
        pr = author_api.post(
            "/pulls",
            {
                "title": title,
                "head": branch,
                "base": staging_base,
                "body": body,
                "draft": False,
            },
        )
    except AutohealError as exc:
        raise AutohealError(
            "security repair PR creation failed ambiguously after independent App submission; "
            "retaining exact staging and generated refs for recovery"
        ) from exc
    number = (pr or {}).get("number")
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise AutohealError(
            "GitHub security repair PR creation response is ambiguous; retaining exact staging "
            "and generated refs for recovery"
        )
    if not isinstance(pr, dict):
        raise AutohealError("GitHub security repair PR creation response is malformed")
    _validate_repair_publication_identity(
        pr,
        number=number,
        branch=branch,
        head_sha=head_sha,
        base_ref=staging_base,
        base_sha=live_main,
        repository=os.environ.get("GITHUB_REPOSITORY", ""),
        expected_title=title,
        expected_body=body,
    )

    # The App-authored PR is intentionally created against a non-main exact staging ref. GitHub
    # does not schedule the protected main PR workflows for that creation event. Retarget only
    # after the PR identity is fully observed; accepted-main trusted scheduling can then qualify
    # the governed subject without a zero-job native open run against main.
    retarget_config = {
        "repository": os.environ.get("GITHUB_REPOSITORY", ""),
        "baseBranch": "main",
    }
    _retarget_staged_repair_pr(api, author_api, pr, retarget_config)
    return number


def _latest_checks(api: GitHubApi, head_sha: str) -> dict[str, dict[str, Any]]:
    rows = api.list_all(f"/commits/{head_sha}/check-runs?filter=latest", max_pages=4)
    latest: dict[str, dict[str, Any]] = {}
    for row in rows:
        name = row.get("name")
        if not isinstance(name, str) or not name:
            continue
        stamp = row.get("completed_at") or row.get("started_at") or ""
        prior = latest.get(name)
        prior_stamp = (prior or {}).get("completed_at") or (prior or {}).get("started_at") or ""
        if prior is None or stamp >= prior_stamp:
            latest[name] = row
    return latest


def _require_green_checks(api: GitHubApi, head_sha: str, config: dict[str, Any]) -> None:
    try:
        require_trusted_qualification_success(
            api,
            head_sha,
            _current_main(api, config),
            required=tuple(config["requiredChecks"]),
        )
    except TrustedQualificationError as exc:
        raise PolicyBlock("automatic Trusted PR Gate is not yet admissible") from exc


def _repository_text(api: GitHubApi, path: str, ref: str) -> str:
    encoded_path = "/".join(urllib.parse.quote(part, safe="") for part in path.split("/"))
    payload = api.get(f"/contents/{encoded_path}?ref={urllib.parse.quote(ref, safe='')}")
    if not isinstance(payload, dict) or payload.get("type") != "file":
        raise PolicyBlock(f"repair content is not one regular repository file: {path}")
    content = payload.get("content")
    if not isinstance(content, str) or payload.get("encoding") != "base64":
        raise PolicyBlock(f"repair content encoding is invalid: {path}")
    try:
        raw = base64.b64decode("".join(content.split()), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise PolicyBlock(f"repair content base64 is invalid: {path}") from exc
    if len(raw) > 2 * 1024 * 1024:
        raise PolicyBlock(f"repair content exceeds bounded ingestion limit: {path}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyBlock(f"repair content is not canonical UTF-8: {path}") from exc


def _alert_shape(alert: dict[str, Any]) -> tuple[str, str, str]:
    rule_id = str((alert.get("rule") or {}).get("id") or "")
    instance = alert.get("most_recent_instance") or {}
    location = instance.get("location") or {}
    message = instance.get("message") or {}
    return rule_id, str(location.get("path") or ""), str(message.get("text") or "")


def _branch_alerts(api: GitHubApi, ref: str) -> list[dict[str, Any]]:
    query = urllib.parse.urlencode(
        {"state": "open", "ref": ref, "tool_name": "CodeQL"},
        quote_via=urllib.parse.quote,
    )
    return api.list_all(f"/code-scanning/alerts?{query}", max_pages=10)


def _verify_codeql_remediation(
    api: GitHubApi, metadata: dict[str, Any], config: dict[str, Any]
) -> None:
    branch = str(metadata["branch"])
    alert_number = int(metadata["alert"])
    instances_query = urllib.parse.urlencode(
        {"ref": f"refs/heads/{branch}"}, quote_via=urllib.parse.quote
    )
    instances = api.list_all(
        f"/code-scanning/alerts/{alert_number}/instances?{instances_query}", max_pages=4
    )
    if instances:
        raise PolicyBlock("original CodeQL alert still has an instance on the repair branch")

    baseline = _branch_alerts(api, "refs/heads/main")
    candidate = _branch_alerts(api, f"refs/heads/{branch}")
    baseline_shapes = {_alert_shape(alert) for alert in baseline}
    threshold = float(metadata["severity"])
    for alert in candidate:
        if _security_severity(alert) < threshold:
            continue
        if _alert_shape(alert) not in baseline_shapes:
            raise PolicyBlock(
                "repair branch introduced a new CodeQL alert at equal/higher security severity"
            )


def _require_successful_route_authoring_jobs(
    api: GitHubApi,
    run_id: int,
    run_attempt: int,
) -> None:
    payload = api.get(
        f"/actions/runs/{run_id}/jobs?filter=latest&per_page={ROUTE_AUTHORITY_MAX_JOBS}"
    )
    if not isinstance(payload, dict):
        raise PolicyBlock("generated repair route authoring jobs response is malformed")
    total_count = payload.get("total_count")
    jobs = payload.get("jobs")
    if (
        not isinstance(total_count, int)
        or isinstance(total_count, bool)
        or total_count < 0
        or total_count > ROUTE_AUTHORITY_MAX_JOBS
        or not isinstance(jobs, list)
        or any(not isinstance(job, dict) for job in jobs)
        or total_count != len(jobs)
    ):
        raise PolicyBlock("generated repair route authoring jobs exceed the bounded evidence set")

    for required_name in (ROUTE_PLAN_JOB_NAME, RECONCILE_JOB_NAME):
        matches = [job for job in jobs if job.get("name") == required_name]
        if len(matches) != 1:
            raise PolicyBlock(
                f"generated repair route authoring stage is missing or ambiguous: {required_name}"
            )
        job = matches[0]
        job_id = job.get("id")
        if (
            not isinstance(job_id, int)
            or isinstance(job_id, bool)
            or job_id < 1
            or job.get("run_id") != run_id
            or job.get("run_attempt") != run_attempt
            or job.get("status") != "completed"
            or job.get("conclusion") != "success"
        ):
            raise PolicyBlock(
                f"generated repair route authoring stage lacks exact success: {required_name}"
            )


def _require_marker_route_artifact(
    api: GitHubApi,
    metadata: dict[str, Any],
    base_sha: str,
) -> None:
    required = {
        "routePlanDigest",
        "routePlanRunId",
        "routePlanRunAttempt",
        "routeArtifactId",
        "routeArtifactName",
        "routeArtifactDigest",
    }
    present = {key for key in required if metadata.get(key) is not None}
    if not present:
        return
    if present != required:
        raise PolicyBlock("generated repair marker has incomplete route artifact provenance")
    plan_digest = metadata.get("routePlanDigest")
    run_id = metadata.get("routePlanRunId")
    run_attempt = metadata.get("routePlanRunAttempt")
    artifact_id = metadata.get("routeArtifactId")
    artifact_name = metadata.get("routeArtifactName")
    artifact_digest = metadata.get("routeArtifactDigest")
    if (
        not isinstance(plan_digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", plan_digest) is None
        or not isinstance(run_id, int)
        or isinstance(run_id, bool)
        or run_id < 1
        or not isinstance(run_attempt, int)
        or isinstance(run_attempt, bool)
        or run_attempt < 1
        or not isinstance(artifact_id, int)
        or isinstance(artifact_id, bool)
        or artifact_id < 1
        or not isinstance(artifact_name, str)
        or artifact_name != f"{ROUTE_PLAN_ARTIFACT_PREFIX}-{run_id}-{run_attempt}"
        or not isinstance(artifact_digest, str)
        or ROUTE_ARTIFACT_DIGEST_RE.fullmatch(artifact_digest) is None
    ):
        raise PolicyBlock("generated repair marker route artifact provenance is malformed")
    artifact = api.get(f"/actions/artifacts/{artifact_id}")
    workflow_run = (artifact or {}).get("workflow_run") or {}
    if (
        not isinstance(artifact, dict)
        or artifact.get("id") != artifact_id
        or artifact.get("name") != artifact_name
        or artifact.get("expired") is not False
        or artifact.get("digest") != artifact_digest
        or workflow_run.get("id") != run_id
        or workflow_run.get("head_sha") != base_sha
        or workflow_run.get("head_branch") != "main"
    ):
        raise PolicyBlock("generated repair route artifact drifted from its marker")
    run = api.get(f"/actions/runs/{run_id}")
    if (
        not isinstance(run, dict)
        or run.get("id") != run_id
        or run.get("workflow_id") != SECURITY_AUTOHEAL_WORKFLOW_ID
        or run.get("path") != SECURITY_AUTOHEAL_WORKFLOW_PATH
        or run.get("run_attempt") != run_attempt
        or run.get("event") not in SECURITY_AUTOHEAL_RECONCILE_EVENTS
        or run.get("head_branch") != "main"
        or run.get("head_sha") != base_sha
        or run.get("status") not in {"in_progress", "completed"}
        or (
            run.get("status") == "completed"
            and (not isinstance(run.get("conclusion"), str) or not str(run.get("conclusion")))
        )
    ):
        raise PolicyBlock("generated repair route plan lacks exact controller-run identity")
    _require_successful_route_authoring_jobs(api, run_id, run_attempt)


def _rebind_repair_alert(
    api: GitHubApi,
    metadata: dict[str, Any],
    live: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    alert_number = metadata.get("alert")
    if not isinstance(alert_number, int) or isinstance(alert_number, bool) or alert_number < 1:
        raise PolicyBlock("generated repair marker alert number is invalid")
    matches = [
        alert
        for alert in _branch_alerts(api, "refs/heads/main")
        if alert.get("number") == alert_number
    ]
    if len(matches) != 1:
        raise PolicyBlock("generated repair no longer maps to exactly one open main CodeQL alert")
    attempt = metadata.get("attempt")
    if (
        not isinstance(attempt, int)
        or isinstance(attempt, bool)
        or attempt < 1
        or attempt > int(config["maxAttemptsPerAlert"])
    ):
        raise PolicyBlock("generated repair marker attempt is outside reviewed bounds")
    generator = metadata.get("generator")
    if generator not in {"deterministic", "github-codeql-autofix"}:
        raise PolicyBlock("generated repair marker generator is outside reviewed authority")
    persisted_route_record = _require_marker_route_record(metadata)

    route_digest = metadata.get("routeRecordDigest")
    if route_digest is None:
        raise PolicyBlock("generated repair marker lacks persisted route provenance")
    strategy = metadata.get("strategy")
    eligibility = metadata.get("routeAutofixEligibility")
    if (
        not isinstance(route_digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", route_digest) is None
        or not isinstance(strategy, str)
        or not strategy
        or eligibility not in {"available", "unavailable", "unknown"}
    ):
        raise PolicyBlock("generated repair marker routing provenance is malformed")
    try:
        route_record = route_security_alert(
            matches[0],
            main_sha=live["baseSha"],
            config=config,
            attempts_by_strategy={strategy: attempt - 1},
            autofix_eligibility=eligibility,
        )
        canonical_routing_record(route_record)
    except RoutingPolicyError as exc:
        raise PolicyBlock(f"generated repair route cannot be revalidated: {exc}") from exc
    expected_decision = (
        "ordinary-deterministic-autoheal"
        if generator == "deterministic"
        else "ordinary-bounded-autofix"
    )
    if (
        route_record != persisted_route_record
        or route_record.get("recordDigest") != route_digest
        or route_record.get("decision") != expected_decision
        or metadata.get("routeDecision") != expected_decision
        or metadata.get("routeAuthority") != route_record.get("authority")
        or metadata.get("routingPolicyVersion") != route_record.get("routingPolicyVersion")
        or route_record.get("strategy") != strategy
    ):
        raise PolicyBlock("generated repair marker drifted from deterministic routing truth")
    _require_marker_route_artifact(api, metadata, live["baseSha"])
    subject = _subject_from_route(route_record)

    expected = {
        "alert": subject["number"],
        "rule": subject["rule"],
        "severity": subject["severity"],
        "path": subject["path"],
        "base": subject["baseSha"],
        "fingerprint": subject["fingerprint"],
    }
    observed = {key: metadata.get(key) for key in expected}
    if observed != expected:
        raise PolicyBlock("generated repair marker drifted from the exact live CodeQL alert")
    _require_strategy_binding(metadata, subject)
    return subject


def assess_trusted_admission(
    api: GitHubApi,
    pr: dict[str, Any],
    config: dict[str, Any],
    *,
    require_checks: bool = True,
    verify_codeql: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    metadata, live = _validate_generated_pr(api, pr, config)
    commit = api.get(f"/commits/{live['headSha']}")
    if not _owned_generated_repair_commit(commit, live["headSha"]):
        raise PolicyBlock("generated repair head lacks exact GitHub Actions ownership")
    subject = _rebind_repair_alert(api, metadata, live, config)
    route_digest = metadata.get("routeRecordDigest")
    plan_digest = metadata.get("routePlanDigest")
    if (
        not isinstance(route_digest, str)
        or not isinstance(plan_digest, str)
        or _generated_commit_route_digest(commit) != route_digest
        or _generated_commit_plan_digest(commit) != plan_digest
        or _generated_commit_artifact_digest(commit) != metadata.get("routeArtifactDigest")
    ):
        raise PolicyBlock("generated repair commit is not immutably bound to its route evidence")
    _require_repair_branch_binding(live["branch"], metadata, subject)
    if metadata.get("generator") == "deterministic":
        expected_content = _deterministic_repair(subject)
        if expected_content is None:
            raise PolicyBlock("deterministic repair no longer matches a code-owned recipe")
        observed_content = _repository_text(api, subject["path"], live["headSha"])
        if observed_content != expected_content:
            raise PolicyBlock("deterministic repair bytes differ from the code-owned recipe")
    elif _is_deterministic_only(subject["path"], config):
        raise PolicyBlock("protected verifier repair must remain deterministic")
    if require_checks:
        _require_green_checks(api, live["headSha"], config)
    if verify_codeql:
        _verify_codeql_remediation(api, metadata, config)
    return metadata, live


def _require_repair_lifecycle(
    pr: dict[str, Any],
    metadata: dict[str, Any],
    *,
    base_sha: str,
    main_sha: str,
) -> None:
    if pr.get("state") != "open" or pr.get("draft") is not False:
        raise PolicyBlock("generated repair PR is not open and non-draft")
    if base_sha != main_sha or metadata.get("base") != main_sha:
        raise PolicyBlock(STALE_REPAIR_POLICY_REASON)
    if pr.get("mergeable") is not True:
        raise PolicyBlock("generated repair PR is not definitively mergeable")


def _validate_generated_pr(
    api: GitHubApi, pr: dict[str, Any], config: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    metadata = _parse_marker(pr.get("body"))
    if metadata is None or metadata.get("version") != 1:
        raise PolicyBlock("generated repair PR lacks the exact auto-heal marker")
    if not _autoheal_pr_actor_matches(pr.get("user") or {}):
        raise PolicyBlock("generated repair PR author is not the exact independent publisher App")
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    if (head.get("repo") or {}).get("full_name") != config["repository"]:
        raise PolicyBlock("generated repair head is not repository-owned")
    if (base.get("repo") or {}).get("full_name") != config["repository"] or base.get(
        "ref"
    ) != "main":
        raise PolicyBlock("generated repair no longer targets repository main")
    branch = head.get("ref")
    if not isinstance(branch, str) or AUTOHEAL_BRANCH_RE.fullmatch(branch) is None:
        raise PolicyBlock("generated repair branch name is outside the code-owned namespace")
    main_sha = _current_main(api, config)
    base_sha = _require_sha(base.get("sha"), "repair PR base SHA")
    _require_repair_lifecycle(
        pr,
        metadata,
        base_sha=base_sha,
        main_sha=main_sha,
    )
    head_sha = _require_sha(head.get("sha"), "repair PR head SHA")
    if metadata.get("head") != head_sha:
        raise PolicyBlock("generated repair head changed after qualification dispatch")
    if metadata.get("branch") not in {None, branch}:
        raise PolicyBlock("generated repair marker branch does not match live branch")
    metadata["branch"] = branch
    files = _changed_files(api, main_sha, head_sha)
    deterministic = metadata.get("generator") == "deterministic"
    subject = {
        "path": metadata.get("path"),
        "number": metadata.get("alert"),
    }
    _validate_candidate_diff(files, subject, config, deterministic=deterministic)
    return metadata, {"headSha": head_sha, "baseSha": base_sha, "branch": branch}


def _close_stale_repair(
    api: GitHubApi,
    number: int,
    branch: str,
    head_sha: str,
    main_sha: str,
    *,
    allow_legacy_cleanup: bool = False,
) -> None:
    if AUTOHEAL_BRANCH_RE.fullmatch(branch) is None:
        raise PolicyBlock("stale repair branch is outside reviewed authority")
    fresh = api.get(f"/pulls/{number}")
    fresh_head = (fresh or {}).get("head") or {}
    fresh_base = (fresh or {}).get("base") or {}
    metadata = _parse_marker((fresh or {}).get("body"))
    actor = (fresh or {}).get("user") or {}
    actor_matches = _autoheal_pr_actor_matches(actor) or (
        allow_legacy_cleanup and _legacy_autoheal_pr_actor_matches(actor)
    )
    if (
        (fresh or {}).get("state") != "open"
        or (fresh or {}).get("draft") is not False
        or not actor_matches
        or fresh_head.get("ref") != branch
        or _require_sha(fresh_head.get("sha"), "stale repair live head SHA") != head_sha
        or metadata is None
        or metadata.get("version") != 1
        or metadata.get("head") != head_sha
    ):
        raise PolicyBlock("stale repair changed before exact cleanup")

    staging_base: str | None = None
    base_ref = fresh_base.get("ref")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    if _autoheal_pr_actor_matches(actor):
        alert_number = metadata.get("alert")
        fingerprint = metadata.get("fingerprint")
        attempt = metadata.get("attempt")
        if (
            not isinstance(alert_number, int)
            or isinstance(alert_number, bool)
            or alert_number < 1
            or not isinstance(fingerprint, str)
            or re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None
            or not isinstance(attempt, int)
            or isinstance(attempt, bool)
            or attempt < 1
        ):
            raise PolicyBlock("stale repair marker identity is malformed for cleanup")
        subject = {"number": alert_number, "fingerprint": fingerprint}
        expected_staging_base = _staging_base_name(subject, attempt)
        marker_base_sha = _require_sha(metadata.get("base"), "stale repair marker base SHA")
        if isinstance(base_ref, str) and STAGING_BASE_RE.fullmatch(base_ref) is not None:
            if (
                base_ref != expected_staging_base
                or ((fresh_base.get("repo") or {}).get("full_name")) != repository
                or _require_sha(fresh_base.get("sha"), "stale staged repair base SHA")
                != marker_base_sha
            ):
                raise PolicyBlock("stale staged repair base identity drifted before cleanup")
            staging_base = expected_staging_base
        elif base_ref == "main":
            if ((fresh_base.get("repo") or {}).get("full_name")) != repository:
                raise PolicyBlock("stale repair main base repository drifted before cleanup")
            if _require_sha(fresh_base.get("sha"), "stale repair live main base SHA") != main_sha:
                raise PolicyBlock("stale repair main base SHA drifted before cleanup")
            retained_staging_sha = _branch_head(api, expected_staging_base)
            if retained_staging_sha is not None:
                if retained_staging_sha != marker_base_sha:
                    raise PolicyBlock(
                        "retained security auto-heal staging ref changed before stale cleanup"
                    )
                staging_base = expected_staging_base
        else:
            raise PolicyBlock("stale repair base moved outside reviewed cleanup authority")
    elif base_ref != "main":
        raise PolicyBlock("legacy stale repair base moved outside reviewed cleanup authority")

    commit = api.get(f"/commits/{head_sha}")
    if not _owned_generated_repair_commit(commit, head_sha):
        raise PolicyBlock("stale repair head lacks exact GitHub Actions ownership")
    _ensure_stale_supersession_certificate(api, number, metadata, main_sha)
    closed_body = _with_stale_supersession_marker(fresh.get("body"), metadata, main_sha)
    closed = api.patch(f"/pulls/{number}", {"state": "closed", "body": closed_body})
    closed_metadata = _parse_marker((closed or {}).get("body"))
    if (
        not isinstance(closed, dict)
        or closed.get("state") != "closed"
        or closed_metadata is None
        or closed_metadata.get("supersessionReason") != STALE_SUPERSESSION_REASON
        or closed_metadata.get("supersededByMain") != main_sha
    ):
        raise AutohealError("GitHub did not acknowledge exact stale repair supersession")
    if staging_base is not None:
        _delete_exact_staging_base(
            api,
            staging_base,
            _require_sha(metadata.get("base"), "stale staged repair marker base SHA"),
        )
    _delete_exact_generated_branch(api, branch, head_sha)


def _post_merge_bridge_runs(
    api: GitHubApi,
    subject_sha: str,
) -> list[dict[str, Any]]:
    encoded_sha = urllib.parse.quote(
        _require_sha(subject_sha, "post-merge bridge subject SHA"), safe=""
    )
    encoded_workflow = urllib.parse.quote(POST_MERGE_BRIDGE_WORKFLOW, safe="")
    base_path = (
        f"/actions/workflows/{encoded_workflow}/runs"
        f"?head_sha={encoded_sha}&event={POST_MERGE_BRIDGE_EVENT}"
    )
    rows: list[dict[str, Any]] = []
    for page in range(1, POST_MERGE_BRIDGE_MAX_PAGES + 1):
        payload = api.get(f"{base_path}&per_page={POST_MERGE_BRIDGE_PAGE_SIZE}&page={page}")
        batch = payload.get("workflow_runs") if isinstance(payload, dict) else None
        if not isinstance(batch, list) or any(not isinstance(row, dict) for row in batch):
            raise AutohealError("post-merge bridge run listing returned malformed data")
        rows.extend(batch)
        if len(batch) < POST_MERGE_BRIDGE_PAGE_SIZE:
            break
    return rows


def _post_merge_bridge_required_job(
    api: GitHubApi,
    run_id: int,
) -> dict[str, Any] | None:
    if not isinstance(run_id, int) or isinstance(run_id, bool) or run_id < 1:
        raise AutohealError("post-merge bridge run has invalid run id")
    payload = api.get(
        f"/actions/runs/{run_id}/jobs?filter=latest&per_page={POST_MERGE_BRIDGE_MAX_JOBS}"
    )
    if not isinstance(payload, dict):
        raise AutohealError("post-merge bridge jobs response is malformed")
    total_count = payload.get("total_count")
    jobs = payload.get("jobs")
    if (
        not isinstance(total_count, int)
        or isinstance(total_count, bool)
        or total_count < 0
        or not isinstance(jobs, list)
        or any(not isinstance(job, dict) for job in jobs)
        or total_count != len(jobs)
        or total_count > POST_MERGE_BRIDGE_MAX_JOBS
    ):
        raise AutohealError("post-merge bridge jobs exceed or violate the bounded evidence set")
    matches = [job for job in jobs if job.get("name") == POST_MERGE_REQUIRED_JOB_NAME]
    if len(matches) > 1:
        raise AutohealError("post-merge bridge has ambiguous required-gate jobs")
    return matches[0] if matches else None


def _post_merge_bridge_candidates(
    api: GitHubApi,
    rows: list[dict[str, Any]],
    subject_sha: str,
) -> list[dict[str, Any]]:
    subject_sha = _require_sha(subject_sha, "post-merge bridge subject SHA")
    candidates: list[dict[str, Any]] = []
    for row in rows:
        if row.get("path") != POST_MERGE_BRIDGE_PATH or row.get("name") != POST_MERGE_BRIDGE_NAME:
            raise AutohealError("post-merge bridge run has mismatched workflow identity")
        workflow_id = row.get("workflow_id")
        run_id = row.get("id")
        attempt = row.get("run_attempt")
        if (
            not isinstance(workflow_id, int)
            or isinstance(workflow_id, bool)
            or workflow_id < 1
            or not isinstance(run_id, int)
            or isinstance(run_id, bool)
            or run_id < 1
        ):
            raise AutohealError("post-merge bridge run has invalid workflow or run id")
        if attempt != 1:
            raise AutohealError("post-merge bridge run_attempt must equal 1")
        if (
            row.get("head_branch") != "main"
            or row.get("head_sha") != subject_sha
            or row.get("event") != POST_MERGE_BRIDGE_EVENT
        ):
            raise AutohealError("post-merge bridge run is not exact-main workflow_run evidence")
        status = row.get("status")
        if status not in {"queued", "in_progress", "completed"}:
            raise AutohealError(f"post-merge bridge run has invalid status: {status}")

        required = _post_merge_bridge_required_job(api, run_id)
        if required is None:
            if status in {"queued", "in_progress"}:
                candidates.append({"run": row, "requiredJob": None})
                continue
            raise AutohealError("completed post-merge bridge run is missing its required-gate job")

        job_id = required.get("id")
        job_status = required.get("status")
        job_conclusion = required.get("conclusion")
        if not isinstance(job_id, int) or isinstance(job_id, bool) or job_id < 1:
            raise AutohealError("post-merge bridge required-gate job has invalid id")
        if job_status not in {"queued", "in_progress", "completed"}:
            raise AutohealError(
                f"post-merge bridge required-gate job has invalid status: {job_status}"
            )
        run_conclusion = row.get("conclusion")
        if status == "completed" and run_conclusion == "skipped":
            if job_status != "completed" or job_conclusion != "skipped":
                raise AutohealError(
                    "skipped post-merge bridge run has non-skipped required-gate job"
                )
            continue
        if status == "completed" and run_conclusion != "success":
            raise TerminalEvidenceFailure(
                f"post-merge bridge run completed non-successfully: {run_conclusion}"
            )
        if job_conclusion == "skipped":
            continue
        if job_status == "completed" and job_conclusion != "success":
            raise TerminalEvidenceFailure(
                f"post-merge bridge required-gate job completed non-successfully: {job_conclusion}"
            )
        candidates.append({"run": row, "requiredJob": required})
    return candidates


def _select_post_merge_bridge(
    api: GitHubApi,
    subject_sha: str,
) -> dict[str, Any] | None:
    candidates = _post_merge_bridge_candidates(
        api,
        _post_merge_bridge_runs(api, subject_sha),
        subject_sha,
    )
    if len(candidates) > 1:
        run_ids = sorted(int(candidate["run"]["id"]) for candidate in candidates)
        raise AutohealError(
            f"ambiguous post-merge bridge evidence for {subject_sha}: run ids {run_ids}"
        )
    return candidates[0] if candidates else None


def _main_codeql_candidates(rows: list[dict[str, Any]], subject_sha: str) -> list[dict[str, Any]]:
    subject_sha = _require_sha(subject_sha, "current-main CodeQL subject SHA")
    candidates: list[dict[str, Any]] = []
    for row in rows:
        claims_codeql_identity = (
            row.get("workflow_id") == MAIN_CODEQL_WORKFLOW_ID
            or row.get("name") == MAIN_CODEQL_NAME
            or row.get("path") == MAIN_CODEQL_PATH
        )
        if not claims_codeql_identity:
            continue
        if (
            row.get("workflow_id") != MAIN_CODEQL_WORKFLOW_ID
            or row.get("name") != MAIN_CODEQL_NAME
            or row.get("path") != MAIN_CODEQL_PATH
        ):
            raise AutohealError("exact-main CodeQL run has mismatched workflow identity")
        if (
            row.get("head_branch") != "main"
            or row.get("head_sha") != subject_sha
            or row.get("event") not in MAIN_CODEQL_EVENTS
        ):
            continue
        attempt = row.get("run_attempt")
        if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
            raise AutohealError("exact-main CodeQL run has invalid run_attempt")
        run_id = row.get("id")
        if not isinstance(run_id, int) or isinstance(run_id, bool) or run_id < 1:
            raise AutohealError("exact-main CodeQL run has invalid run id")
        status = row.get("status")
        if status not in {"queued", "in_progress", "completed"}:
            raise AutohealError(f"exact-main CodeQL run has invalid status: {status}")
        if status == "completed" and row.get("conclusion") != "success":
            continue
        candidates.append(row)
    return candidates


def _select_main_codeql_run(rows: list[dict[str, Any]], subject_sha: str) -> dict[str, Any] | None:
    candidates = _main_codeql_candidates(rows, subject_sha)
    if not candidates:
        return None
    return max(candidates, key=lambda row: (int(row["id"]), int(row["run_attempt"])))


def _main_codeql_runs(api: GitHubApi, subject_sha: str) -> list[dict[str, Any]]:
    encoded_sha = urllib.parse.quote(
        _require_sha(subject_sha, "current-main CodeQL subject SHA"), safe=""
    )
    return api.list_all(
        f"/actions/workflows/{MAIN_CODEQL_WORKFLOW_ID}/runs?head_sha={encoded_sha}",
        max_pages=1,
        max_items=MAIN_CODEQL_MAX_RUNS,
    )


def _observe_current_main_codeql(
    api: GitHubApi,
    subject_sha: str,
    config: dict[str, Any],
) -> dict[str, Any]:
    """Observe exact-main CodeQL liveness without creating or replaying workflow runs."""

    subject_sha = _require_sha(subject_sha, "current-main CodeQL subject SHA")
    if _current_main(api, config) != subject_sha:
        raise AutohealError("current main changed before CodeQL liveness observation")

    rows = _main_codeql_runs(api, subject_sha)
    existing = _select_main_codeql_run(rows, subject_sha)
    if _current_main(api, config) != subject_sha:
        raise AutohealError("current main changed during CodeQL liveness observation")
    if existing is None:
        return {"codeqlObserved": False}
    return {
        "codeqlObserved": True,
        "codeqlRunId": int(existing["id"]),
        "codeqlRunAttempt": int(existing["run_attempt"]),
        "codeqlEvent": str(existing["event"]),
        "codeqlStatus": str(existing["status"]),
    }


def _terminal_closure_comment(certificate: dict[str, Any]) -> str:
    return (
        TERMINAL_CLOSURE_COMMENT_PREFIX
        + json.dumps(certificate, separators=(",", ":"), sort_keys=True)
        + TERMINAL_CLOSURE_COMMENT_SUFFIX
    )


def _parse_terminal_closure_comment(body: Any) -> dict[str, Any] | None:
    if (
        not isinstance(body, str)
        or not body.startswith(TERMINAL_CLOSURE_COMMENT_PREFIX)
        or not body.endswith(TERMINAL_CLOSURE_COMMENT_SUFFIX)
    ):
        return None
    raw = body[len(TERMINAL_CLOSURE_COMMENT_PREFIX) : -len(TERMINAL_CLOSURE_COMMENT_SUFFIX)]
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def _terminal_trusted_gate_evidence(
    api: GitHubApi,
    number: int,
    metadata: dict[str, Any],
) -> dict[str, Any]:
    base_sha = _require_sha(metadata.get("base"), "terminal trusted gate base SHA")
    head_sha = _require_sha(metadata.get("head"), "terminal trusted gate head SHA")
    rows = api.list_all(f"/commits/{head_sha}/statuses", max_pages=4)
    matches: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict) or row.get("context") != TRUSTED_STATUS_CONTEXT:
            continue
        creator = row.get("creator") or {}
        if (
            creator.get("login") != TRUSTED_STATUS_BOT_LOGIN
            or creator.get("id") != TRUSTED_STATUS_BOT_ID
            or creator.get("type") != "Bot"
        ):
            continue
        status_id = row.get("id")
        if not isinstance(status_id, int) or isinstance(status_id, bool) or status_id < 1:
            raise AutohealError("terminal Trusted PR Gate status has invalid id")
        matches.append(row)
    if not matches:
        raise AutohealError("terminal Trusted PR Gate status is missing")
    latest = max(matches, key=lambda row: int(row["id"]))
    if latest.get("state") != "success" or latest.get("description") != TRUSTED_STATUS_DESCRIPTION:
        raise AutohealError("terminal Trusted PR Gate status is not an exact reviewed success")
    target_url = latest.get("target_url")
    if not isinstance(target_url, str):
        raise AutohealError("terminal Trusted PR Gate target URL is missing")
    match = TARGET_URL_RE.fullmatch(target_url)
    if match is None:
        raise AutohealError("terminal Trusted PR Gate target URL is not exact-subject-bound")
    if (
        int(match.group("pr")) != number
        or match.group("base") != base_sha
        or match.group("head") != head_sha
    ):
        raise AutohealError("terminal Trusted PR Gate status is bound to a stale subject")
    prospective_merge_sha = _require_sha(
        match.group("merge"), "terminal trusted gate prospective merge SHA"
    )
    prospective = api.get(f"/git/commits/{prospective_merge_sha}")
    parents = (prospective or {}).get("parents")
    if (
        not isinstance(prospective, dict)
        or prospective.get("sha") != prospective_merge_sha
        or not isinstance(parents, list)
        or len(parents) != 2
    ):
        raise AutohealError("terminal trusted gate prospective merge is malformed")
    observed_parents = [
        _require_sha((parent or {}).get("sha"), "terminal trusted gate merge parent SHA")
        for parent in parents
    ]
    if observed_parents != [base_sha, head_sha]:
        raise AutohealError("terminal trusted gate prospective merge parents drifted")
    prospective_tree = _require_sha(
        ((prospective or {}).get("tree") or {}).get("sha"),
        "terminal trusted gate prospective tree SHA",
    )
    head_commit = api.get(f"/git/commits/{head_sha}")
    head_tree = _require_sha(
        ((head_commit or {}).get("tree") or {}).get("sha"),
        "terminal trusted gate head tree SHA",
    )
    if prospective_tree != head_tree:
        raise AutohealError("terminal trusted gate prospective tree differs from repair head tree")

    run_id = int(match.group("run_id"))
    run = api.get(f"/actions/runs/{run_id}")
    repository = (run or {}).get("repository") if isinstance(run, dict) else None
    head_repository = (run or {}).get("head_repository") if isinstance(run, dict) else None
    if (
        not isinstance(run, dict)
        or run.get("id") != run_id
        or run.get("workflow_id") != TRUSTED_PR_GATE_WORKFLOW_ID
        or run.get("name") != EXPECTED_GATE_WORKFLOW_NAME
        or run.get("path") != EXPECTED_GATE_WORKFLOW_PATH
        or run.get("event") not in TERMINAL_TRUSTED_GATE_EVENTS
        or run.get("run_attempt") != 1
        or run.get("head_branch") != "main"
        or run.get("head_sha") != base_sha
        or run.get("status") != "completed"
        or run.get("conclusion") != "success"
        or not isinstance(repository, dict)
        or repository.get("full_name") != "portyu9/ai-qa-automation"
        or not isinstance(head_repository, dict)
        or head_repository.get("full_name") != "portyu9/ai-qa-automation"
    ):
        raise AutohealError("terminal Trusted PR Gate target run is not exact-main evidence")
    if run.get("event") == "workflow_run":
        wake_stage = _security_qualification_wake_stage(
            api,
            {"headSha": head_sha, "baseSha": base_sha},
            load_config(),
        )
        if wake_stage != "trusted-gate":
            raise AutohealError(
                "workflow-run Trusted PR Gate lacks successful Security Auto-Heal wake evidence"
            )
    return {
        "trustedStatusId": int(latest["id"]),
        "trustedGateWorkflowId": TRUSTED_PR_GATE_WORKFLOW_ID,
        "trustedGateRunId": run_id,
        "trustedGateRunAttempt": 1,
        "trustedGateEvent": str(run["event"]),
        "trustedProspectiveMergeSha": prospective_merge_sha,
    }


def _require_scheduled_security_trusted_gate(
    api: GitHubApi,
    number: int,
    metadata: dict[str, Any],
    live: dict[str, Any],
) -> dict[str, Any]:
    status = require_automatic_trusted_gate(
        api,
        number,
        live["headSha"],
        live["baseSha"],
        allowed_events=TERMINAL_TRUSTED_GATE_EVENTS,
    )
    try:
        _terminal_trusted_gate_evidence(api, number, metadata)
    except (AutohealError, PolicyBlock) as exc:
        raise TrustedStatusError(
            "automatic Trusted PR Gate is not trusted-main security evidence"
        ) from exc
    return status


def _terminal_closure_certificate(
    metadata: dict[str, Any],
    number: int,
    merge_evidence: dict[str, Any],
    post_merge_bridge: dict[str, Any],
    trusted_gate: dict[str, Any],
    *,
    observed_main_sha: str,
    workflow_run_id: int,
    workflow_run_attempt: int,
) -> dict[str, Any]:
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise PolicyBlock("terminal repair PR number is invalid")
    alert = metadata.get("alert")
    if not isinstance(alert, int) or isinstance(alert, bool) or alert < 1:
        raise PolicyBlock("terminal repair alert number is invalid")
    fingerprint = metadata.get("fingerprint")
    if not isinstance(fingerprint, str) or re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None:
        raise PolicyBlock("terminal repair fingerprint is invalid")
    rule = metadata.get("rule")
    path = metadata.get("path")
    strategy = _marker_strategy(metadata)
    if not isinstance(rule, str) or not rule:
        raise PolicyBlock("terminal repair rule is invalid")
    if not isinstance(path, str) or not path:
        raise PolicyBlock("terminal repair path is invalid")
    if not isinstance(strategy, str) or not strategy:
        raise PolicyBlock("terminal repair strategy is invalid")
    route_record = _require_marker_route_record(metadata)
    route_record_digest = route_record.get("recordDigest")
    if (
        not isinstance(route_record_digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", route_record_digest) is None
    ):
        raise PolicyBlock("terminal repair route record digest is invalid")
    route_evidence = {
        key: metadata.get(key)
        for key in (
            "routePlanDigest",
            "routePlanRunId",
            "routePlanRunAttempt",
            "routeArtifactId",
            "routeArtifactName",
            "routeArtifactDigest",
        )
    }
    _validate_route_evidence_fields(route_evidence)
    base_sha = _require_sha(metadata.get("base"), "terminal repair base SHA")
    head_sha = _require_sha(metadata.get("head"), "terminal repair head SHA")
    merge_sha = _require_sha(merge_evidence.get("mergeSha"), "terminal repair merge SHA")
    observed_main_sha = _require_sha(observed_main_sha, "terminal observed main SHA")
    source_tree = _require_sha(
        merge_evidence.get("sourceTreeSha"), "terminal repair source tree SHA"
    )
    bridge_run = post_merge_bridge.get("run")
    bridge_job = post_merge_bridge.get("requiredJob")
    if not isinstance(bridge_run, dict) or not isinstance(bridge_job, dict):
        raise PolicyBlock("terminal post-merge bridge evidence is incomplete")
    for value, label in (
        (workflow_run_id, "terminal workflow run id"),
        (workflow_run_attempt, "terminal workflow run attempt"),
        (bridge_run.get("workflow_id"), "terminal post-merge workflow id"),
        (bridge_run.get("id"), "terminal post-merge run id"),
        (bridge_run.get("run_attempt"), "terminal post-merge run attempt"),
        (bridge_job.get("id"), "terminal post-merge required-gate job id"),
        (trusted_gate.get("trustedStatusId"), "terminal trusted status id"),
        (trusted_gate.get("trustedGateWorkflowId"), "terminal trusted gate workflow id"),
        (trusted_gate.get("trustedGateRunId"), "terminal trusted gate run id"),
        (trusted_gate.get("trustedGateRunAttempt"), "terminal trusted gate run attempt"),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise PolicyBlock(f"{label} is invalid")
    return {
        "version": 4,
        "outcome": "resolved",
        "pr": number,
        "alert": alert,
        "rule": rule,
        "path": path,
        "base": base_sha,
        "head": head_sha,
        "mergeSha": merge_sha,
        "observedMainSha": observed_main_sha,
        "sourceTreeSha": source_tree,
        "fingerprint": fingerprint,
        "strategy": strategy,
        "routeDecision": route_record["decision"],
        "routeAuthority": route_record["authority"],
        "routeRecordDigest": route_record_digest,
        "routingPolicyVersion": route_record["routingPolicyVersion"],
        "routeAutofixEligibility": route_record["autofixEligibility"],
        "routeRecord": route_record,
        **route_evidence,
        "alertState": "fixed",
        "postMergeWorkflowId": int(bridge_run["workflow_id"]),
        "postMergeWorkflowPath": POST_MERGE_BRIDGE_PATH,
        "postMergeWorkflowName": POST_MERGE_BRIDGE_NAME,
        "postMergeRunId": int(bridge_run["id"]),
        "postMergeRunAttempt": int(bridge_run["run_attempt"]),
        "postMergeEvent": str(bridge_run["event"]),
        "postMergeRequiredJobId": int(bridge_job["id"]),
        "postMergeRequiredJobName": POST_MERGE_REQUIRED_JOB_NAME,
        "trustedStatusId": int(trusted_gate["trustedStatusId"]),
        "trustedGateWorkflowId": int(trusted_gate["trustedGateWorkflowId"]),
        "trustedGateRunId": int(trusted_gate["trustedGateRunId"]),
        "trustedGateRunAttempt": int(trusted_gate["trustedGateRunAttempt"]),
        "trustedGateEvent": str(trusted_gate["trustedGateEvent"]),
        "trustedProspectiveMergeSha": _require_sha(
            trusted_gate.get("trustedProspectiveMergeSha"),
            "terminal trusted prospective merge SHA",
        ),
        "workflowId": SECURITY_AUTOHEAL_WORKFLOW_ID,
        "workflowRunId": workflow_run_id,
        "workflowRunAttempt": workflow_run_attempt,
    }


def _terminal_certificate_static_matches(
    certificate: dict[str, Any],
    metadata: dict[str, Any],
    number: int,
    merge_evidence: dict[str, Any],
) -> bool:
    try:
        marker_route_record = _require_marker_route_record(metadata)
        certificate_route_record = certificate.get("routeRecord")
        if not isinstance(certificate_route_record, dict):
            return False
        canonical_routing_record(certificate_route_record)
        expected_base = _require_sha(metadata.get("base"), "terminal marker base SHA")
        expected_head = _require_sha(metadata.get("head"), "terminal marker head SHA")
        expected_merge = _require_sha(merge_evidence.get("mergeSha"), "terminal expected merge SHA")
        expected_tree = _require_sha(
            merge_evidence.get("sourceTreeSha"), "terminal expected source tree SHA"
        )
        observed_base = _require_sha(certificate.get("base"), "terminal certificate base SHA")
        observed_head = _require_sha(certificate.get("head"), "terminal certificate head SHA")
        observed_merge = _require_sha(certificate.get("mergeSha"), "terminal certificate merge SHA")
        observed_tree = _require_sha(
            certificate.get("sourceTreeSha"), "terminal certificate source tree SHA"
        )
        version = certificate.get("version")
        if version == 4:
            _require_sha(
                certificate.get("observedMainSha"),
                "terminal certificate observed main SHA",
            )
        elif version == 3:
            if "observedMainSha" in certificate:
                return False
        else:
            return False
    except (PolicyBlock, RoutingPolicyError):
        return False
    route_record_digest = certificate.get("routeRecordDigest")
    route_plan_digest = certificate.get("routePlanDigest")
    route_artifact_digest = certificate.get("routeArtifactDigest")
    expected_route_artifact_name = (
        f"{ROUTE_PLAN_ARTIFACT_PREFIX}-{certificate.get('routePlanRunId')}-"
        f"{certificate.get('routePlanRunAttempt')}"
    )
    route_record_digest_valid = (
        isinstance(route_record_digest, str)
        and re.fullmatch(r"[0-9a-f]{64}", route_record_digest) is not None
    )
    route_plan_digest_valid = (
        isinstance(route_plan_digest, str)
        and re.fullmatch(r"[0-9a-f]{64}", route_plan_digest) is not None
    )
    route_artifact_digest_valid = (
        isinstance(route_artifact_digest, str)
        and ROUTE_ARTIFACT_DIGEST_RE.fullmatch(route_artifact_digest) is not None
    )
    positive_int_fields = (
        "routePlanRunId",
        "routePlanRunAttempt",
        "routeArtifactId",
        "postMergeWorkflowId",
        "postMergeRunId",
        "postMergeRequiredJobId",
        "trustedStatusId",
        "trustedGateRunId",
        "workflowRunId",
    )
    return (
        certificate.get("outcome") == "resolved"
        and certificate.get("pr") == number
        and certificate.get("alert") == metadata.get("alert")
        and certificate.get("rule") == metadata.get("rule")
        and certificate.get("path") == metadata.get("path")
        and certificate.get("fingerprint") == metadata.get("fingerprint")
        and certificate.get("strategy") == _marker_strategy(metadata)
        and certificate_route_record == marker_route_record
        and certificate.get("routeDecision") == marker_route_record.get("decision")
        and certificate.get("routeAuthority") == marker_route_record.get("authority")
        and certificate.get("routeRecordDigest") == marker_route_record.get("recordDigest")
        and certificate.get("routingPolicyVersion")
        == marker_route_record.get("routingPolicyVersion")
        and certificate.get("routeAutofixEligibility")
        == marker_route_record.get("autofixEligibility")
        and certificate.get("routePlanDigest") == metadata.get("routePlanDigest")
        and certificate.get("routePlanRunId") == metadata.get("routePlanRunId")
        and certificate.get("routePlanRunAttempt") == metadata.get("routePlanRunAttempt")
        and certificate.get("routeArtifactId") == metadata.get("routeArtifactId")
        and certificate.get("routeArtifactName") == metadata.get("routeArtifactName")
        and certificate.get("routeArtifactDigest") == metadata.get("routeArtifactDigest")
        and route_record_digest_valid
        and route_plan_digest_valid
        and route_artifact_digest_valid
        and certificate.get("routeArtifactName") == expected_route_artifact_name
        and certificate.get("alertState") == "fixed"
        and observed_base == expected_base
        and observed_head == expected_head
        and observed_merge == expected_merge
        and observed_tree == expected_tree
        and certificate.get("postMergeWorkflowPath") == POST_MERGE_BRIDGE_PATH
        and certificate.get("postMergeWorkflowName") == POST_MERGE_BRIDGE_NAME
        and certificate.get("postMergeEvent") == POST_MERGE_BRIDGE_EVENT
        and certificate.get("postMergeRequiredJobName") == POST_MERGE_REQUIRED_JOB_NAME
        and certificate.get("postMergeRunAttempt") == 1
        and certificate.get("trustedGateWorkflowId") == TRUSTED_PR_GATE_WORKFLOW_ID
        and certificate.get("trustedGateEvent") in TERMINAL_TRUSTED_GATE_EVENTS
        and certificate.get("trustedGateRunAttempt") == 1
        and certificate.get("workflowRunAttempt") == 1
        and isinstance(certificate.get("trustedProspectiveMergeSha"), str)
        and SHA.fullmatch(str(certificate.get("trustedProspectiveMergeSha"))) is not None
        and certificate.get("workflowId") == SECURITY_AUTOHEAL_WORKFLOW_ID
        and all(
            isinstance(certificate.get(field), int)
            and not isinstance(certificate.get(field), bool)
            and int(certificate[field]) > 0
            for field in positive_int_fields
        )
    )


def _terminal_post_merge_bridge_matches(
    api: GitHubApi,
    certificate: dict[str, Any],
) -> bool:
    run_id = certificate.get("postMergeRunId")
    workflow_id = certificate.get("postMergeWorkflowId")
    required_job_id = certificate.get("postMergeRequiredJobId")
    if any(
        not isinstance(value, int) or isinstance(value, bool) or value < 1
        for value in (run_id, workflow_id, required_job_id)
    ):
        return False
    try:
        merge_sha = _require_sha(certificate.get("mergeSha"), "terminal certificate merge SHA")
    except PolicyBlock:
        return False
    run = api.get(f"/actions/runs/{run_id}")
    if (
        not isinstance(run, dict)
        or run.get("id") != run_id
        or run.get("workflow_id") != workflow_id
        or run.get("path") != POST_MERGE_BRIDGE_PATH
        or run.get("name") != POST_MERGE_BRIDGE_NAME
        or run.get("run_attempt") != 1
        or run.get("event") != POST_MERGE_BRIDGE_EVENT
        or run.get("head_branch") != "main"
        or run.get("head_sha") != merge_sha
        or run.get("status") != "completed"
        or run.get("conclusion") != "success"
    ):
        return False
    try:
        required = _post_merge_bridge_required_job(api, run_id)
    except AutohealError:
        return False
    return (
        isinstance(required, dict)
        and required.get("id") == required_job_id
        and required.get("name") == POST_MERGE_REQUIRED_JOB_NAME
        and required.get("status") == "completed"
        and required.get("conclusion") == "success"
    )


def _terminal_autoheal_workflow_run_matches(
    api: GitHubApi,
    certificate: dict[str, Any],
) -> bool:
    run_id = certificate.get("workflowRunId")
    run_attempt = certificate.get("workflowRunAttempt")
    if not isinstance(run_id, int) or isinstance(run_id, bool) or run_id < 1 or run_attempt != 1:
        return False
    try:
        merge_sha = _require_sha(
            certificate.get("mergeSha"),
            "terminal certificate merge SHA",
        )
        version = certificate.get("version")
        if version == 4:
            expected_run_sha = _require_sha(
                certificate.get("observedMainSha"),
                "terminal certificate observed main SHA",
            )
        elif version == 3:
            expected_run_sha = merge_sha
        else:
            return False
    except PolicyBlock:
        return False
    run = api.get(f"/actions/runs/{run_id}")
    if not isinstance(run, dict):
        return False
    if (
        run.get("id") != run_id
        or run.get("workflow_id") != SECURITY_AUTOHEAL_WORKFLOW_ID
        or run.get("path") != SECURITY_AUTOHEAL_WORKFLOW_PATH
        or run.get("run_attempt") != 1
        or run.get("event") not in TERMINAL_AUTOHEAL_EVENTS
        or run.get("head_branch") != "main"
        or run.get("head_sha") != expected_run_sha
    ):
        return False
    if run.get("status") == "completed":
        return run.get("conclusion") == "success"
    try:
        current_run_id = _current_positive_int_env("GITHUB_RUN_ID")
        current_attempt = _current_positive_int_env("GITHUB_RUN_ATTEMPT")
    except PolicyBlock:
        return False
    return (
        run.get("status") in {"queued", "in_progress"}
        and run_id == current_run_id
        and current_attempt == 1
    )


def _terminal_certificate_evidence_matches(
    api: GitHubApi,
    certificate: dict[str, Any],
    metadata: dict[str, Any],
    number: int,
) -> bool:
    trusted_gate = _terminal_trusted_gate_evidence(api, number, metadata)
    if (
        trusted_gate["trustedStatusId"] != certificate.get("trustedStatusId")
        or trusted_gate["trustedGateWorkflowId"] != certificate.get("trustedGateWorkflowId")
        or trusted_gate["trustedGateRunId"] != certificate.get("trustedGateRunId")
        or trusted_gate["trustedGateRunAttempt"] != certificate.get("trustedGateRunAttempt")
        or trusted_gate["trustedGateEvent"] != certificate.get("trustedGateEvent")
        or trusted_gate["trustedProspectiveMergeSha"]
        != certificate.get("trustedProspectiveMergeSha")
    ):
        return False
    return _terminal_post_merge_bridge_matches(
        api, certificate
    ) and _terminal_autoheal_workflow_run_matches(api, certificate)


def _exact_unedited_terminal_certificate(
    row: dict[str, Any],
    metadata: dict[str, Any],
    number: int,
    merge_evidence: dict[str, Any],
) -> dict[str, Any] | None:
    body = row.get("body")
    certificate = _parse_terminal_closure_comment(body)
    if certificate is None:
        return None
    actor = row.get("user") or {}
    if actor.get("login") != GITHUB_ACTIONS_LOGIN or actor.get("id") != GITHUB_ACTIONS_USER_ID:
        return None
    if not _terminal_certificate_static_matches(certificate, metadata, number, merge_evidence):
        raise PolicyBlock("GitHub Actions terminal closure certificate is malformed or drifted")
    created_at = row.get("created_at")
    if (
        not isinstance(created_at, str)
        or row.get("updated_at") != created_at
        or not _github_timestamp_at_or_before(created_at, created_at)
    ):
        raise PolicyBlock("GitHub Actions terminal closure certificate is edited or malformed")
    return certificate


def _ensure_terminal_closure_certificate(
    api: GitHubApi,
    number: int,
    metadata: dict[str, Any],
    merge_evidence: dict[str, Any],
    post_merge_bridge: dict[str, Any],
    trusted_gate: dict[str, Any],
    *,
    observed_main_sha: str,
) -> tuple[dict[str, Any], bool]:
    comments = api.list_all(f"/issues/{number}/comments", max_pages=2)
    matching: list[dict[str, Any]] = []
    for row in comments:
        actor = row.get("user") or {}
        body = row.get("body")
        if (
            actor.get("login") == GITHUB_ACTIONS_LOGIN
            and actor.get("id") == GITHUB_ACTIONS_USER_ID
            and isinstance(body, str)
            and body.startswith(TERMINAL_CLOSURE_COMMENT_PREFIX)
        ):
            parsed = _exact_unedited_terminal_certificate(row, metadata, number, merge_evidence)
            if parsed is None:
                raise PolicyBlock("GitHub Actions terminal closure certificate is malformed")
            matching.append(parsed)
    if len(matching) > 1:
        raise PolicyBlock("repair has ambiguous GitHub Actions terminal closure certificates")
    if matching:
        certificate = matching[0]
        if certificate.get("version") == 4:
            _require_terminal_ancestor_of_main(
                api,
                _require_sha(
                    certificate.get("observedMainSha"),
                    "terminal certificate observed main SHA",
                ),
                observed_main_sha,
                label="terminal certificate observed main",
            )
        if not _terminal_certificate_evidence_matches(api, certificate, metadata, number):
            raise PolicyBlock(
                "terminal closure certificate no longer has exact successful workflow evidence"
            )
        return certificate, False

    certificate = _terminal_closure_certificate(
        metadata,
        number,
        merge_evidence,
        post_merge_bridge,
        trusted_gate,
        observed_main_sha=observed_main_sha,
        workflow_run_id=_current_positive_int_env("GITHUB_RUN_ID"),
        workflow_run_attempt=_current_positive_int_env("GITHUB_RUN_ATTEMPT"),
    )
    if not _terminal_certificate_evidence_matches(api, certificate, metadata, number):
        raise PolicyBlock("terminal closure evidence is not exact autonomous workflow evidence")
    body = _terminal_closure_comment(certificate)
    created = api.post(f"/issues/{number}/comments", {"body": body})
    if not isinstance(created, dict) or created.get("body") != body:
        raise AutohealError("GitHub did not acknowledge exact terminal closure certificate")
    parsed = _exact_unedited_terminal_certificate(created, metadata, number, merge_evidence)
    if parsed != certificate or not _terminal_certificate_evidence_matches(
        api, certificate, metadata, number
    ):
        raise AutohealError("GitHub returned invalid terminal closure certificate authority")
    return certificate, True


def _terminal_history_alert_matches(
    api: GitHubApi,
    metadata: dict[str, Any],
    cache: dict[int, dict[str, Any]],
) -> bool:
    route_record = metadata.get("routeRecord")
    if not isinstance(route_record, dict):
        return False
    alert_number = route_record.get("alertNumber")
    if (
        not isinstance(alert_number, int)
        or isinstance(alert_number, bool)
        or alert_number < 1
        or metadata.get("alert") != alert_number
    ):
        return False
    alert = cache.get(alert_number)
    if alert is None:
        payload = api.get(f"/code-scanning/alerts/{alert_number}")
        if not isinstance(payload, dict):
            raise AutohealError("historical terminal CodeQL alert lookup returned malformed data")
        alert = payload
        cache[alert_number] = alert
    instance = alert.get("most_recent_instance")
    location = instance.get("location") if isinstance(instance, dict) else None
    if not isinstance(instance, dict) or not isinstance(location, dict):
        raise AutohealError("historical terminal CodeQL instance is malformed")
    state = alert.get("state")
    if state not in {"open", "fixed"}:
        raise AutohealError(f"historical terminal CodeQL alert has unsupported state: {state}")
    try:
        instance_sha = _require_sha(
            instance.get("commit_sha"),
            "historical terminal alert instance SHA",
        )
        route_instance_sha = _require_sha(
            route_record.get("alertInstanceSha"),
            "historical terminal route instance SHA",
        )
    except PolicyBlock as exc:
        raise AutohealError(str(exc)) from exc
    return (
        (alert.get("tool") or {}).get("name") == "CodeQL"
        and (alert.get("rule") or {}).get("id") == route_record.get("rule")
        and location.get("path") == route_record.get("path")
        and instance_sha == route_instance_sha
        and instance.get("ref") == route_record.get("alertRef") == "refs/heads/main"
    )


def _historical_terminal_bridge_failed(
    api: GitHubApi,
    merge_sha: str,
    number: int,
) -> bool:
    rows = _post_merge_bridge_runs(api, merge_sha)
    try:
        _post_merge_bridge_candidates(api, rows, merge_sha)
    except TerminalEvidenceFailure as exc:
        print(
            json.dumps(
                {
                    "decision": "terminal-closure-blocked",
                    "pr": number,
                    "mergeSha": merge_sha,
                    "reason": "exact-repair-post-merge-validation-failed",
                    "evidence": str(exc),
                },
                sort_keys=True,
            )
        )
        return True
    return False


def _terminal_merge_sha_from_issue_event(
    api: GitHubApi,
    pr: dict[str, Any],
    *,
    base_sha: str,
    head_sha: str,
) -> str | None:
    """Resolve one server-owned merged event and bind it to the governed topology."""

    number = pr.get("number")
    merged_at = pr.get("merged_at")
    merged_by = pr.get("merged_by") or {}
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise AutohealError("terminal repair merge-event PR number is invalid")
    if not isinstance(merged_at, str) or not merged_at:
        raise AutohealError("terminal repair merge-event timestamp is missing")
    if (
        merged_by.get("login") != GITHUB_ACTIONS_LOGIN
        or merged_by.get("id") != GITHUB_ACTIONS_USER_ID
    ):
        raise AutohealError("terminal repair merge-event actor is not canonical GitHub Actions")

    events = api.list_all(
        f"/issues/{number}/events",
        max_pages=TERMINAL_MERGE_EVENT_PAGES,
    )
    merged_events = [row for row in events if row.get("event") == "merged"]
    if not merged_events:
        return None
    if len(merged_events) != 1:
        raise AutohealError("terminal repair has ambiguous immutable merged events")

    event = merged_events[0]
    event_id = event.get("id")
    actor = event.get("actor") or {}
    if not isinstance(event_id, int) or isinstance(event_id, bool) or event_id < 1:
        raise AutohealError("terminal repair merged event id is invalid")
    if event.get("created_at") != merged_at:
        raise AutohealError("terminal repair merged event timestamp drifted from PR state")
    if (
        actor.get("login") != GITHUB_ACTIONS_LOGIN
        or actor.get("id") != GITHUB_ACTIONS_USER_ID
        or actor.get("type") != "Bot"
    ):
        raise AutohealError("terminal repair merged event actor drifted from PR state")
    try:
        candidate_sha = _require_sha(
            event.get("commit_id"),
            "terminal repair merged event commit SHA",
        )
    except PolicyBlock as exc:
        raise AutohealError(str(exc)) from exc

    merge_commit = api.get(f"/git/commits/{candidate_sha}")
    parents = merge_commit.get("parents") if isinstance(merge_commit, dict) else None
    if not isinstance(parents, list):
        raise AutohealError("terminal repair merged event commit has malformed parents")
    observed_parents: list[str] = []
    for parent in parents:
        if not isinstance(parent, dict):
            raise AutohealError("terminal repair merged event commit parent is malformed")
        try:
            observed_parents.append(
                _require_sha(parent.get("sha"), "terminal repair merged event parent SHA")
            )
        except PolicyBlock as exc:
            raise AutohealError(str(exc)) from exc
    if observed_parents != [base_sha, head_sha]:
        raise AutohealError(
            "terminal repair merged event commit parents drifted from the governed subject"
        )
    return candidate_sha


def _terminal_merge_sha_from_live_or_graph(
    api: GitHubApi,
    pr: dict[str, Any],
    main_sha: str,
) -> str:
    """Resolve merge identity from live state, immutable event, or bounded main graph."""

    main_sha = _require_sha(main_sha, "terminal merge recovery main SHA")
    base = pr.get("base") or {}
    head = pr.get("head") or {}
    base_sha = _require_sha(base.get("sha"), "terminal merge recovery base SHA")
    head_sha = _require_sha(head.get("sha"), "terminal merge recovery head SHA")

    advertised = pr.get("merge_commit_sha")
    if isinstance(advertised, str) and SHA.fullmatch(advertised) is not None:
        return advertised

    event_merge_sha = _terminal_merge_sha_from_issue_event(
        api,
        pr,
        base_sha=base_sha,
        head_sha=head_sha,
    )
    if event_merge_sha is not None:
        return event_merge_sha

    rows = api.list_all(
        f"/commits?sha={urllib.parse.quote(main_sha, safe='')}",
        max_pages=2,
        max_items=TERMINAL_MAIN_ADVANCE_LIMIT + 1,
    )
    matches: list[str] = []
    for row in rows:
        parents = row.get("parents")
        if not isinstance(parents, list):
            raise AutohealError("terminal main-history commit has malformed parents")
        observed_parents: list[str] = []
        for parent in parents:
            if not isinstance(parent, dict):
                raise AutohealError("terminal main-history commit parent is malformed")
            try:
                observed_parents.append(
                    _require_sha(parent.get("sha"), "terminal main-history parent SHA")
                )
            except PolicyBlock as exc:
                raise AutohealError(str(exc)) from exc
        if observed_parents != [base_sha, head_sha]:
            continue
        try:
            candidate_sha = _require_sha(
                row.get("sha"),
                "terminal main-history merge SHA",
            )
        except PolicyBlock as exc:
            raise AutohealError(str(exc)) from exc
        matches.append(candidate_sha)

    if len(matches) > 1:
        raise AutohealError(
            "terminal repair merge topology maps to multiple commits in bounded main history"
        )
    if not matches:
        raise TerminalEvidenceFailure(
            "terminal repair merge identity is unavailable from immutable event or bounded main history"
        )
    return matches[0]


def _reconcile_historical_binding_failure(
    api: GitHubApi,
    pr: dict[str, Any],
    main_sha: str,
    merge_sha: str,
) -> bool:
    """Reconcile retained current state without certifying missing historical tests."""
    try:
        binding = binding_only_failure(api, _post_merge_bridge_runs(api, merge_sha), merge_sha)
        if binding is None:
            return False
        config = load_config()
        number, metadata, _merge_evidence = _verify_merged_repair_subject(
            api, pr, main_sha, config, merge_sha=merge_sha
        )
        trusted_gate = _terminal_trusted_gate_evidence(api, number, metadata)

        def require_current_and_fixed() -> None:
            if _current_main(api, config) != main_sha:
                raise HistoricalEvidenceError("main advanced during historical reconciliation")
            if not _terminal_alert_is_fixed(api, metadata):
                raise HistoricalEvidenceError("historical repair alert is not fixed")

        def require_ancestor(ancestor: str, subject: str) -> None:
            _require_terminal_ancestor_of_main(
                api, ancestor, subject, label="historical current-state disposition"
            )

        return reconcile_historical_current_state(
            api,
            number=number,
            metadata=metadata,
            merge_sha=merge_sha,
            main_sha=main_sha,
            binding=binding,
            trusted_gate=trusted_gate,
            require_ancestor=require_ancestor,
            require_current_and_fixed=require_current_and_fixed,
        )
    except HistoricalEvidenceError as exc:
        print(
            json.dumps(
                {
                    "decision": "historical-current-state-evidence-unavailable",
                    "pr": pr.get("number"),
                    "mergeSha": merge_sha,
                    "evidence": str(exc),
                },
                sort_keys=True,
            )
        )
        return False


def _current_main_merged_repair(
    api: GitHubApi,
    main_sha: str,
) -> tuple[dict[str, Any], str] | None:
    main_sha = _require_sha(main_sha, "terminal closure main SHA")
    rows = api.list_all(
        "/pulls?state=closed&sort=updated&direction=desc",
        max_pages=TERMINAL_REPAIR_HISTORY_PAGES,
    )
    alert_cache: dict[int, dict[str, Any]] = {}
    proven_matches: list[tuple[dict[str, Any], str]] = []
    blocked_matches: list[tuple[int, str]] = []
    current_main_parents: list[str] | None = None

    for summary in rows:
        head = summary.get("head") or {}
        metadata = _parse_marker(summary.get("body"))
        number = summary.get("number")
        if (
            summary.get("state") != "closed"
            or summary.get("merged_at") is None
            or not _autoheal_pr_actor_matches(summary.get("user") or {})
            or not isinstance(head.get("ref"), str)
            or AUTOHEAL_BRANCH_RE.fullmatch(str(head.get("ref"))) is None
            or metadata is None
            or metadata.get("version") != 1
            or not isinstance(number, int)
            or isinstance(number, bool)
            or number < 1
        ):
            continue

        summary_merge = summary.get("merge_commit_sha")
        summary_merge_is_canonical = (
            isinstance(summary_merge, str) and SHA.fullmatch(summary_merge) is not None
        )
        if (
            summary_merge_is_canonical
            and summary_merge != main_sha
            and not _terminal_history_alert_matches(api, metadata, alert_cache)
        ):
            continue

        live = api.get(f"/pulls/{number}")
        if not isinstance(live, dict):
            raise AutohealError("historical merged auto-heal PR lookup returned malformed data")
        live_head = live.get("head") or {}
        live_base = live.get("base") or {}
        live_metadata = _parse_marker(live.get("body"))
        if (
            live.get("number") != number
            or live.get("state") != "closed"
            or live.get("merged_at") is None
            or not _autoheal_pr_actor_matches(live.get("user") or {})
            or not isinstance(live_head.get("ref"), str)
            or AUTOHEAL_BRANCH_RE.fullmatch(str(live_head.get("ref"))) is None
            or live_metadata is None
            or live_metadata.get("version") != 1
        ):
            raise AutohealError(
                f"historical merged auto-heal PR {number} identity drifted during canonical lookup"
            )

        advertised = live.get("merge_commit_sha")
        if isinstance(advertised, str) and SHA.fullmatch(advertised) is not None:
            merge_sha = advertised
            if merge_sha != main_sha and not _terminal_history_alert_matches(
                api, live_metadata, alert_cache
            ):
                continue
            proven_matches.append((live, merge_sha))
            continue

        base_sha = _require_sha(live_base.get("sha"), "terminal current-main probe base SHA")
        head_sha = _require_sha(live_head.get("sha"), "terminal current-main probe head SHA")
        if current_main_parents is None:
            current_commit = api.get(f"/git/commits/{main_sha}")
            parents = current_commit.get("parents") if isinstance(current_commit, dict) else None
            if not isinstance(parents, list):
                raise AutohealError("terminal current-main commit has malformed parents")
            current_main_parents = []
            for parent in parents:
                if not isinstance(parent, dict):
                    raise AutohealError("terminal current-main commit parent is malformed")
                try:
                    current_main_parents.append(
                        _require_sha(parent.get("sha"), "terminal current-main parent SHA")
                    )
                except PolicyBlock as exc:
                    raise AutohealError(str(exc)) from exc
        if current_main_parents == [base_sha, head_sha]:
            proven_matches.append((live, main_sha))
            continue

        if not _terminal_history_alert_matches(api, live_metadata, alert_cache):
            continue
        try:
            merge_sha = _terminal_merge_sha_from_live_or_graph(api, live, main_sha)
        except TerminalEvidenceFailure as exc:
            blocked_matches.append((number, str(exc)))
            continue
        proven_matches.append((live, merge_sha))

    total_matches = len(proven_matches) + len(blocked_matches)
    if total_matches > 1:
        numbers = sorted(
            [int(pr["number"]) for pr, _merge_sha in proven_matches]
            + [number for number, _reason in blocked_matches]
        )
        raise AutohealError(
            f"live CodeQL alert instance maps to multiple merged auto-heal repairs: {numbers}"
        )
    if blocked_matches:
        number, evidence = blocked_matches[0]
        print(
            json.dumps(
                {
                    "decision": "terminal-closure-blocked",
                    "pr": number,
                    "reason": "terminal-merge-evidence-unavailable",
                    "evidence": evidence,
                },
                sort_keys=True,
            )
        )
        return None
    if not proven_matches:
        return None

    live, merge_sha = proven_matches[0]
    number = int(live["number"])
    if merge_sha != main_sha:
        if _reconcile_historical_binding_failure(api, live, main_sha, merge_sha):
            return None
        if _historical_terminal_bridge_failed(api, merge_sha, number):
            return None
    return live, merge_sha


def _terminal_merge_evidence(
    api: GitHubApi,
    *,
    merge_sha: str,
    base_sha: str,
    head_sha: str,
) -> dict[str, Any]:
    merge_sha = _require_sha(merge_sha, "terminal repair merge SHA")
    base_sha = _require_sha(base_sha, "terminal repair base SHA")
    head_sha = _require_sha(head_sha, "terminal repair head SHA")
    merge_commit = api.get(f"/git/commits/{merge_sha}")
    head_commit = api.get(f"/git/commits/{head_sha}")
    parents = (merge_commit or {}).get("parents") if isinstance(merge_commit, dict) else None
    if not isinstance(merge_commit, dict) or not isinstance(head_commit, dict):
        raise AutohealError("terminal repair merge topology lookup returned malformed data")
    if not isinstance(parents, list) or [((parent or {}).get("sha")) for parent in parents] != [
        base_sha,
        head_sha,
    ]:
        raise AutohealError("terminal repair merge parents drifted from the governed subject")
    merge_tree = _require_sha(
        ((merge_commit.get("tree") or {}).get("sha")),
        "terminal repair merge tree SHA",
    )
    head_tree = _require_sha(
        ((head_commit.get("tree") or {}).get("sha")),
        "terminal repair head tree SHA",
    )
    if merge_tree != head_tree:
        raise AutohealError("terminal repair merge tree differs from the validated repair head")
    return {
        "mergeSha": merge_sha,
        "sourceTreeSha": merge_tree,
        "postMergeBinding": "exact-merge-parents-validated-source-tree-validation-pending",
    }


def _require_terminal_ancestor_of_main(
    api: GitHubApi,
    ancestor_sha: str,
    current_main: str,
    *,
    label: str,
) -> None:
    ancestor_sha = _require_sha(ancestor_sha, f"{label} SHA")
    current_main = _require_sha(current_main, "terminal current main SHA")
    if ancestor_sha == current_main:
        return
    comparison = api.get(f"/compare/{ancestor_sha}...{current_main}?per_page=1&page=1")
    base_commit = comparison.get("base_commit") if isinstance(comparison, dict) else None
    merge_base = comparison.get("merge_base_commit") if isinstance(comparison, dict) else None
    ahead_by = comparison.get("ahead_by") if isinstance(comparison, dict) else None
    behind_by = comparison.get("behind_by") if isinstance(comparison, dict) else None
    total_commits = comparison.get("total_commits") if isinstance(comparison, dict) else None
    if (
        not isinstance(comparison, dict)
        or comparison.get("status") != "ahead"
        or not isinstance(ahead_by, int)
        or isinstance(ahead_by, bool)
        or ahead_by < 1
        or not isinstance(behind_by, int)
        or isinstance(behind_by, bool)
        or behind_by != 0
        or not isinstance(total_commits, int)
        or isinstance(total_commits, bool)
        or total_commits != ahead_by
        or not isinstance(base_commit, dict)
        or not isinstance(merge_base, dict)
        or _require_sha(base_commit.get("sha"), f"{label} ancestry base SHA") != ancestor_sha
        or _require_sha(merge_base.get("sha"), f"{label} ancestry merge-base SHA") != ancestor_sha
    ):
        raise AutohealError(f"{label} is not an exact ancestor of current main")


def _verify_merged_repair_subject(
    api: GitHubApi,
    pr: dict[str, Any],
    main_sha: str,
    config: dict[str, Any],
    *,
    merge_sha: str,
) -> tuple[int, dict[str, Any], dict[str, Any]]:
    number = pr.get("number")
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise PolicyBlock("merged repair PR number is invalid")
    metadata = _parse_marker(pr.get("body"))
    if metadata is None or metadata.get("version") != 1:
        raise PolicyBlock("merged repair lacks the exact auto-heal marker")
    if pr.get("state") != "closed" or pr.get("merged_at") is None or pr.get("draft") is not False:
        raise PolicyBlock("terminal repair is not a merged non-draft pull request")
    author = pr.get("user") or {}
    merged_by = pr.get("merged_by") or {}
    if (
        not _autoheal_pr_actor_matches(author)
        or merged_by.get("login") != GITHUB_ACTIONS_LOGIN
        or merged_by.get("id") != GITHUB_ACTIONS_USER_ID
    ):
        raise PolicyBlock(
            "terminal repair was not authored by the independent App and merged by canonical GitHub Actions"
        )
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    if (
        (head.get("repo") or {}).get("full_name") != config["repository"]
        or (base.get("repo") or {}).get("full_name") != config["repository"]
        or base.get("ref") != "main"
    ):
        raise PolicyBlock("terminal repair repository/base identity drifted")
    branch = head.get("ref")
    if not isinstance(branch, str) or AUTOHEAL_BRANCH_RE.fullmatch(branch) is None:
        raise PolicyBlock("terminal repair branch is outside the code-owned namespace")
    base_sha = _require_sha(base.get("sha"), "terminal repair live base SHA")
    head_sha = _require_sha(head.get("sha"), "terminal repair live head SHA")
    merge_sha = _require_sha(merge_sha, "terminal repair discovered merge SHA")
    if (
        metadata.get("base") != base_sha
        or metadata.get("head") != head_sha
        or metadata.get("supersessionReason") is not None
        or metadata.get("supersededByMain") is not None
    ):
        raise PolicyBlock("terminal repair marker drifted from the merged subject")
    commit = api.get(f"/commits/{head_sha}")
    if not _owned_generated_repair_commit(commit, head_sha):
        raise PolicyBlock("terminal repair head lacks exact GitHub Actions ownership")
    route_record = _require_marker_route_record(metadata)
    route_record_digest = route_record.get("recordDigest")
    route_plan_digest = metadata.get("routePlanDigest")
    if (
        not isinstance(route_record_digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", route_record_digest) is None
        or not isinstance(route_plan_digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", route_plan_digest) is None
        or _generated_commit_route_digest(commit) != route_record_digest
        or _generated_commit_plan_digest(commit) != route_plan_digest
        or _generated_commit_artifact_digest(commit) != metadata.get("routeArtifactDigest")
    ):
        raise PolicyBlock(
            "terminal repair commit is not immutably bound to its persisted route evidence"
        )
    merge_evidence = _terminal_merge_evidence(
        api,
        merge_sha=merge_sha,
        base_sha=base_sha,
        head_sha=head_sha,
    )
    _require_terminal_ancestor_of_main(
        api,
        merge_sha,
        main_sha,
        label="terminal repair merge",
    )
    return number, metadata, merge_evidence


def _terminal_alert_is_fixed(
    api: GitHubApi,
    metadata: dict[str, Any],
) -> bool:
    alert_number = metadata.get("alert")
    if not isinstance(alert_number, int) or isinstance(alert_number, bool) or alert_number < 1:
        raise PolicyBlock("terminal repair alert number is invalid")
    alert = api.get(f"/code-scanning/alerts/{alert_number}")
    if not isinstance(alert, dict):
        raise AutohealError("terminal CodeQL alert lookup returned malformed data")
    if (alert.get("tool") or {}).get("name") != "CodeQL" or (alert.get("rule") or {}).get(
        "id"
    ) != metadata.get("rule"):
        raise AutohealError("terminal alert identity drifted from repair provenance")
    observed_path = ((alert.get("most_recent_instance") or {}).get("location") or {}).get("path")
    if observed_path != metadata.get("path"):
        raise AutohealError("terminal alert path is missing or drifted from repair provenance")
    state = alert.get("state")
    if state == "fixed":
        return True
    if state == "open":
        return False
    raise AutohealError(f"terminal CodeQL alert has non-fixed terminal state: {state}")


def _reconcile_terminal_closure(
    api: GitHubApi,
    main_sha: str,
    config: dict[str, Any],
) -> bool:
    candidate = _current_main_merged_repair(api, main_sha)
    if candidate is None:
        return False
    merged, discovered_merge_sha = candidate
    number, metadata, merge_evidence = _verify_merged_repair_subject(
        api,
        merged,
        main_sha,
        config,
        merge_sha=discovered_merge_sha,
    )
    terminal_comments = api.list_all(f"/issues/{number}/comments", max_pages=2)
    existing_terminal_certificates: list[dict[str, Any]] = []
    for row in terminal_comments:
        actor = row.get("user") or {}
        body = row.get("body")
        if (
            actor.get("login") == GITHUB_ACTIONS_LOGIN
            and actor.get("id") == GITHUB_ACTIONS_USER_ID
            and isinstance(body, str)
            and body.startswith(TERMINAL_CLOSURE_COMMENT_PREFIX)
        ):
            parsed = _exact_unedited_terminal_certificate(
                row,
                metadata,
                number,
                merge_evidence,
            )
            if parsed is None:
                raise PolicyBlock("GitHub Actions terminal closure certificate is malformed")
            existing_terminal_certificates.append(parsed)
    if len(existing_terminal_certificates) > 1:
        raise PolicyBlock("repair has ambiguous GitHub Actions terminal closure certificates")
    if existing_terminal_certificates:
        certificate = existing_terminal_certificates[0]
        if certificate.get("version") == 4:
            _require_terminal_ancestor_of_main(
                api,
                _require_sha(
                    certificate.get("observedMainSha"),
                    "terminal certificate observed main SHA",
                ),
                main_sha,
                label="terminal certificate observed main",
            )
        if not _terminal_certificate_evidence_matches(api, certificate, metadata, number):
            raise PolicyBlock(
                "terminal closure certificate no longer has exact successful workflow evidence"
            )
        if _current_main(api, config) != main_sha:
            raise AutohealError(
                "current main changed before terminal closure certificate revalidation"
            )
        if not _terminal_alert_is_fixed(api, metadata):
            raise PolicyBlock(
                "terminal closure certificate no longer has exact fixed alert evidence"
            )
        print(
            json.dumps(
                {
                    "decision": "repair-verified",
                    "terminalCertificate": "durable-unedited-github-actions-comment",
                },
                sort_keys=True,
            )
        )
        return False

    _require_marker_route_artifact(
        api,
        metadata,
        _require_sha(metadata.get("base"), "terminal repair base SHA"),
    )
    trusted_gate = _terminal_trusted_gate_evidence(api, number, metadata)

    merge_sha = _require_sha(
        merge_evidence.get("mergeSha"),
        "terminal repair merge SHA",
    )
    post_merge_bridge = _select_post_merge_bridge(api, merge_sha)
    if post_merge_bridge is None:
        print(
            json.dumps(
                {
                    "pr": number,
                    "decision": "terminal-closure-waiting",
                    "reason": "repair-merge post-merge validation bridge has not registered",
                    "mergeSha": merge_sha,
                },
                sort_keys=True,
            )
        )
        return True
    bridge_run = post_merge_bridge["run"]
    bridge_job = post_merge_bridge.get("requiredJob")
    if (
        bridge_run.get("status") != "completed"
        or not isinstance(bridge_job, dict)
        or bridge_job.get("status") != "completed"
    ):
        print(
            json.dumps(
                {
                    "pr": number,
                    "decision": "terminal-closure-waiting",
                    "reason": "repair-merge post-merge validation bridge is not completed",
                    "postMergeRunId": int(bridge_run["id"]),
                    "postMergeRunAttempt": int(bridge_run["run_attempt"]),
                    "postMergeStatus": str(bridge_run["status"]),
                },
                sort_keys=True,
            )
        )
        return True

    if _current_main(api, config) != main_sha:
        raise AutohealError("current main changed before terminal closure certification")
    if not _terminal_alert_is_fixed(api, metadata):
        print(
            json.dumps(
                {
                    "decision": "terminal-closure-waiting",
                    "reason": "post-merge CodeQL validation succeeded but the alert is still open",
                },
                sort_keys=True,
            )
        )
        return True
    _, published = _ensure_terminal_closure_certificate(
        api,
        number,
        metadata,
        merge_evidence,
        post_merge_bridge,
        trusted_gate,
        observed_main_sha=main_sha,
    )
    if _current_main(api, config) != main_sha:
        raise AutohealError("current main changed after terminal closure certification")
    print(
        json.dumps(
            {
                "decision": "repair-verified",
                "terminalCertificate": "durable-unedited-github-actions-comment",
            },
            sort_keys=True,
        )
    )
    return published


def _ordinary_owner_review_provenance(metadata: dict[str, Any]) -> dict[str, Any]:
    return {
        "alertNumber": metadata.get("alert"),
        "routeRecordDigest": metadata.get("routeRecordDigest"),
        "routePlanDigest": metadata.get("routePlanDigest"),
        "routeArtifactDigest": metadata.get("routeArtifactDigest"),
    }


def _security_owner_review_subject(
    api: GitHubApi,
    pr_number: int,
    config: dict[str, Any],
) -> dict[str, Any]:
    fresh = api.get(f"/pulls/{pr_number}")
    metadata, live = assess_trusted_admission(api, fresh, config, require_checks=False)
    if _current_main(api, config) != live["baseSha"]:
        raise PolicyBlock("security owner-review subject is stale relative to current main")
    gate_status = _require_scheduled_security_trusted_gate(api, pr_number, metadata, live)
    if _current_main(api, config) != live["baseSha"]:
        raise PolicyBlock("main changed during security owner-review gate revalidation")
    return {
        "prNumber": pr_number,
        "headSha": live["headSha"],
        "baseSha": live["baseSha"],
        "gateStatus": gate_status,
        "provenance": _ordinary_owner_review_provenance(metadata),
    }


def _gate_ready_security_repair(
    api: GitHubApi,
    config: dict[str, Any],
) -> dict[str, Any] | None:
    matches: list[dict[str, Any]] = []
    for summary in _generated_repairs(_open_pulls(api)):
        number = summary.get("number")
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise AutohealError("generated security repair has malformed pull request identity")
        try:
            subject = _security_owner_review_subject(api, number, config)
        except TrustedStatusError:
            continue
        matches.append(subject)
    if len(matches) > 1:
        raise AutohealError("multiple gate-ready security repairs make owner approval ambiguous")
    return matches[0] if matches else None


def _append_owner_review_outputs(
    path: str | None, *, approved: bool, pr_number: int | None
) -> None:
    if path is None:
        return
    output = Path(path)
    if output.is_symlink():
        raise AutohealError("owner-review output path must not be a symlink")
    with output.open("a", encoding="utf-8") as handle:
        handle.write(f"approved={'true' if approved else 'false'}\n")
        handle.write(f"lane={SECURITY_AUTOHEAL_LANE}\n")
        handle.write(f"pr_number={pr_number if pr_number is not None else ''}\n")


def publish_security_owner_review(
    config: dict[str, Any],
    *,
    github_output: str | None,
) -> dict[str, Any]:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    if repository != config["repository"]:
        raise AutohealError("security owner-review repository identity drifted")
    api = GitHubApi(os.environ.get("GITHUB_TOKEN", ""), repository)
    candidate = _gate_ready_security_repair(api, config)
    if candidate is None:
        result = {"decision": "security-owner-approval-no-candidate"}
        _append_owner_review_outputs(github_output, approved=False, pr_number=None)
        print(json.dumps(result, sort_keys=True))
        return result

    pr_number = int(candidate["prNumber"])

    def resolver() -> dict[str, Any]:
        return _security_owner_review_subject(api, pr_number, config)

    try:
        result = publish_exact_owner_approval(
            lane=SECURITY_AUTOHEAL_LANE,
            resolver=resolver,
        )
    except OwnerReviewPolicyBlock as exc:
        raise PolicyBlock(str(exc)) from exc
    except OwnerReviewError as exc:
        raise AutohealError(str(exc)) from exc
    _append_owner_review_outputs(github_output, approved=True, pr_number=pr_number)
    return result


def merge_approved_security_repair(
    config: dict[str, Any],
    *,
    pr_number: int,
) -> dict[str, Any]:
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
        raise AutohealError("target security repair PR number is invalid")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    if repository != config["repository"]:
        raise AutohealError("security merge repository identity drifted")
    api = GitHubApi(os.environ.get("GITHUB_TOKEN", ""), repository)
    fresh = api.get(f"/pulls/{pr_number}")
    metadata, live = assess_trusted_admission(api, fresh, config, require_checks=False)
    evidence = _merge(api, pr_number, metadata, live, config)
    result = {"pr": pr_number, "decision": "repair-merged", **evidence}
    print(json.dumps(result, sort_keys=True))
    return result


def _verify_actual_merge_commit(
    api: GitHubApi,
    result: dict[str, Any],
    live: dict[str, Any],
    config: dict[str, Any],
) -> tuple[str, str]:
    merge_sha = _require_sha(result.get("sha"), "actual security auto-heal merge SHA")
    commit = api.get(f"/git/commits/{merge_sha}")
    parents = (commit or {}).get("parents")
    if not isinstance(parents, list) or len(parents) != 2:
        raise AutohealError("actual security auto-heal merge commit must have exactly two parents")
    observed = [
        _require_sha((parent or {}).get("sha"), "actual security auto-heal merge parent SHA")
        for parent in parents
    ]
    expected = [live["baseSha"], live["headSha"]]
    if observed != expected:
        raise AutohealError(
            f"actual security auto-heal merge parents changed: expected {expected}, got {observed}"
        )
    merge_tree = _require_sha(
        ((commit or {}).get("tree") or {}).get("sha"), "actual security auto-heal merge tree SHA"
    )
    head_commit = api.get(f"/git/commits/{live['headSha']}")
    head_tree = _require_sha(
        ((head_commit or {}).get("tree") or {}).get("sha"),
        "validated security auto-heal head tree SHA",
    )
    if merge_tree != head_tree:
        raise AutohealError(
            "actual security auto-heal merge tree differs from the validated repair head tree"
        )
    current_main = _current_main(api, config)
    if current_main != merge_sha:
        raise AutohealError(
            f"main advanced during guarded security merge: expected {merge_sha}, got {current_main}"
        )
    return merge_sha, merge_tree


def _finalize_post_merge_evidence(
    api: GitHubApi,
    result: dict[str, Any],
    live: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    merge_sha, merge_tree = _verify_actual_merge_commit(api, result, live, config)
    return {
        "mergeSha": merge_sha,
        "sourceTreeSha": merge_tree,
        "postMergeBinding": ("exact-current-main-parents-validated-source-tree-validation-pending"),
    }


def _merge(
    api: GitHubApi,
    pr_number: int,
    metadata: dict[str, Any],
    live: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    fresh = api.get(f"/pulls/{pr_number}")
    rebound_metadata, rebound_live = assess_trusted_admission(
        api, fresh, config, require_checks=False
    )
    if rebound_metadata != metadata or rebound_live != live:
        raise PolicyBlock("repair PR changed before guarded merge")
    gate_status = _require_scheduled_security_trusted_gate(
        api,
        pr_number,
        rebound_metadata,
        rebound_live,
    )
    if _current_main(api, config) != rebound_live["baseSha"]:
        raise PolicyBlock("main changed before exact security owner approval revalidation")
    try:
        require_exact_owner_approval(
            api,
            lane=SECURITY_AUTOHEAL_LANE,
            number=pr_number,
            head_sha=rebound_live["headSha"],
            base_sha=rebound_live["baseSha"],
            gate_status=gate_status,
            provenance=_ordinary_owner_review_provenance(rebound_metadata),
        )
    except OwnerReviewPolicyBlock as exc:
        raise PolicyBlock(str(exc)) from exc
    except OwnerReviewError as exc:
        raise AutohealError(str(exc)) from exc
    if _current_main(api, config) != rebound_live["baseSha"]:
        raise PolicyBlock("main changed after exact security owner approval revalidation")
    result = api.put(
        f"/pulls/{pr_number}/merge",
        {"sha": live["headSha"], "merge_method": config["mergeMethod"]},
    )
    if not isinstance(result, dict) or result.get("merged") is not True:
        message = result.get("message") if isinstance(result, dict) else result
        raise AutohealError(f"GitHub declined security auto-heal merge: {message}")
    return _finalize_post_merge_evidence(api, result, live, config)


def _open_pulls(api: GitHubApi) -> list[dict[str, Any]]:
    return api.list_all("/pulls?state=open&sort=created&direction=asc", max_pages=4)


def _route_bound_commit_message(
    alert_number: int,
    route_record_digest: str,
    route_plan_digest: str,
    route_artifact_digest: str,
) -> str:
    if (
        not isinstance(alert_number, int)
        or isinstance(alert_number, bool)
        or alert_number < 1
        or not isinstance(route_record_digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", route_record_digest) is None
        or not isinstance(route_plan_digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", route_plan_digest) is None
        or not isinstance(route_artifact_digest, str)
        or ROUTE_ARTIFACT_DIGEST_RE.fullmatch(route_artifact_digest) is None
    ):
        raise PolicyBlock("generated repair commit route binding is malformed")
    return (
        f"security: auto-heal CodeQL alert #{alert_number}\n\n"
        f"{ROUTE_RECORD_TRAILER_PREFIX}{route_record_digest}\n"
        f"{ROUTE_PLAN_TRAILER_PREFIX}{route_plan_digest}\n"
        f"{ROUTE_ARTIFACT_TRAILER_PREFIX}{route_artifact_digest}"
    )


def _generated_commit_route_digest(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    commit = payload.get("commit") or {}
    message = commit.get("message")
    if not isinstance(message, str):
        return None
    matches = [
        line.removeprefix(ROUTE_RECORD_TRAILER_PREFIX)
        for line in message.splitlines()
        if line.startswith(ROUTE_RECORD_TRAILER_PREFIX)
    ]
    if len(matches) != 1 or re.fullmatch(r"[0-9a-f]{64}", matches[0]) is None:
        return None
    return matches[0]


def _generated_commit_plan_digest(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    commit = payload.get("commit") or {}
    message = commit.get("message")
    if not isinstance(message, str):
        return None
    matches = [
        line.removeprefix(ROUTE_PLAN_TRAILER_PREFIX)
        for line in message.splitlines()
        if line.startswith(ROUTE_PLAN_TRAILER_PREFIX)
    ]
    if len(matches) != 1 or re.fullmatch(r"[0-9a-f]{64}", matches[0]) is None:
        return None
    return matches[0]


def _generated_commit_artifact_digest(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    commit = payload.get("commit") or {}
    message = commit.get("message")
    if not isinstance(message, str):
        return None
    matches = [
        line.removeprefix(ROUTE_ARTIFACT_TRAILER_PREFIX)
        for line in message.splitlines()
        if line.startswith(ROUTE_ARTIFACT_TRAILER_PREFIX)
    ]
    if len(matches) != 1 or ROUTE_ARTIFACT_DIGEST_RE.fullmatch(matches[0]) is None:
        return None
    return matches[0]


def _owned_generated_repair_commit(payload: Any, head_sha: str) -> bool:
    if not isinstance(payload, dict) or payload.get("sha") != head_sha:
        return False
    author = payload.get("author") or {}
    commit = payload.get("commit") or {}
    message = commit.get("message")
    if not isinstance(message, str) or not message:
        return False
    first_line = message.splitlines()[0]
    return (
        author.get("login") == GITHUB_ACTIONS_LOGIN
        and author.get("id") == GITHUB_ACTIONS_USER_ID
        and AUTOHEAL_COMMIT_MESSAGE_RE.fullmatch(first_line) is not None
    )


def _prune_orphan_repair_refs(
    api: GitHubApi,
    pulls: list[dict[str, Any]],
    *,
    preserve_branches: set[str] | None = None,
) -> int:
    preserved = preserve_branches or set()
    if any(AUTOHEAL_BRANCH_RE.fullmatch(branch) is None for branch in preserved):
        raise AutohealError("orphan-ref preservation contains an invalid auto-heal branch")
    open_heads = {
        str((row.get("head") or {}).get("ref"))
        for row in pulls
        if isinstance((row.get("head") or {}).get("ref"), str)
    }
    prefix = f"refs/heads/{BRANCH_PREFIX}"
    refs = api.list_all(f"/git/matching-refs/heads/{BRANCH_PREFIX}", max_pages=4)
    pruned = 0
    for row in refs:
        ref = row.get("ref")
        if not isinstance(ref, str) or not ref.startswith(prefix):
            raise AutohealError("GitHub returned a ref outside CodeQL auto-heal namespace")
        branch = ref.removeprefix("refs/heads/")
        if branch in open_heads or branch in preserved:
            continue
        obj = row.get("object") or {}
        if obj.get("type") != "commit":
            raise PolicyBlock("orphan CodeQL auto-heal ref does not point to a commit")
        head_sha = _require_sha(obj.get("sha"), "orphan CodeQL auto-heal SHA")
        commit = api.get(f"/commits/{head_sha}")
        if not _owned_generated_repair_commit(commit, head_sha):
            raise PolicyBlock("orphan CodeQL auto-heal ref lacks exact GitHub Actions ownership")
        encoded_branch = urllib.parse.quote(branch, safe="")
        api.delete(f"/git/refs/heads/{encoded_branch}")
        try:
            api.get(f"/git/ref/heads/{encoded_branch}")
        except AutohealError as exc:
            if "HTTP 404" not in str(exc):
                raise
        else:
            raise AutohealError("orphan CodeQL auto-heal ref still exists after deletion")
        pruned += 1
        print(
            json.dumps(
                {"branch": branch, "headSha": head_sha, "decision": "orphan-ref-pruned"},
                sort_keys=True,
            )
        )
    return pruned


def _prune_orphan_staging_refs(api: GitHubApi, pulls: list[dict[str, Any]]) -> int:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    open_staged_bases = {
        str((row.get("base") or {}).get("ref"))
        for row in pulls
        if row.get("state") == "open"
        and _autoheal_pr_actor_matches(row.get("user") or {})
        and isinstance((row.get("head") or {}).get("ref"), str)
        and AUTOHEAL_BRANCH_RE.fullmatch(str((row.get("head") or {}).get("ref"))) is not None
        and isinstance((row.get("base") or {}).get("ref"), str)
        and STAGING_BASE_RE.fullmatch(str((row.get("base") or {}).get("ref"))) is not None
        and ((row.get("head") or {}).get("repo") or {}).get("full_name") == repository
        and ((row.get("base") or {}).get("repo") or {}).get("full_name") == repository
        and str((row.get("head") or {}).get("ref")).removeprefix(BRANCH_PREFIX)
        == str((row.get("base") or {}).get("ref")).removeprefix(STAGING_BASE_PREFIX)
    }
    prefix = f"refs/heads/{STAGING_BASE_PREFIX}"
    refs = api.list_all(f"/git/matching-refs/heads/{STAGING_BASE_PREFIX}", max_pages=4)
    pruned = 0
    for row in refs:
        ref = row.get("ref")
        if not isinstance(ref, str) or not ref.startswith(prefix):
            raise AutohealError(
                "GitHub returned a ref outside security auto-heal staging namespace"
            )
        branch = ref.removeprefix("refs/heads/")
        if STAGING_BASE_RE.fullmatch(branch) is None:
            raise PolicyBlock("security auto-heal staging namespace contains malformed ref")
        if branch in open_staged_bases:
            continue
        obj = row.get("object") or {}
        if obj.get("type") != "commit":
            raise PolicyBlock("orphan security auto-heal staging ref does not point to a commit")
        base_sha = _require_sha(obj.get("sha"), "orphan security auto-heal staging SHA")
        suffix = branch.removeprefix(STAGING_BASE_PREFIX)
        generated_branch = f"{BRANCH_PREFIX}{suffix}"
        if AUTOHEAL_BRANCH_RE.fullmatch(generated_branch) is None:
            raise PolicyBlock("orphan security staging counterpart branch is malformed")
        generated_sha = _branch_head(api, generated_branch)
        if generated_sha is None:
            raise PolicyBlock(
                "orphan security staging ref lacks its exact generated repair counterpart"
            )
        commit = api.get(f"/commits/{generated_sha}")
        parents = (commit or {}).get("parents")
        if (
            not _owned_generated_repair_commit(commit, generated_sha)
            or not isinstance(parents, list)
            or len(parents) != 1
            or _require_sha(
                (parents[0] or {}).get("sha"),
                "orphan security staging counterpart parent SHA",
            )
            != base_sha
        ):
            raise PolicyBlock(
                "orphan security staging ref lacks exact generated counterpart provenance"
            )
        _delete_exact_staging_base(api, branch, base_sha)
        pruned += 1
        print(
            json.dumps(
                {
                    "branch": branch,
                    "baseSha": base_sha,
                    "decision": "orphan-staging-base-pruned",
                },
                sort_keys=True,
            )
        )
    return pruned


def _generated_repairs(pulls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    repairs: list[dict[str, Any]] = []
    for pr in pulls:
        branch = (pr.get("head") or {}).get("ref")
        if (
            not _autoheal_pr_actor_matches(pr.get("user") or {})
            or not isinstance(branch, str)
            or AUTOHEAL_BRANCH_RE.fullmatch(branch) is None
        ):
            continue
        if _parse_marker(pr.get("body")) is None:
            raise PolicyBlock(
                "independent-App auto-heal namespace PR has missing or malformed provenance marker"
            )
        repairs.append(pr)
    return repairs


def _legacy_generated_repairs(pulls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return exact pre-App repairs solely for bounded stale retirement, never merge admission."""

    repairs: list[dict[str, Any]] = []
    for pr in pulls:
        branch = (pr.get("head") or {}).get("ref")
        if (
            not _legacy_autoheal_pr_actor_matches(pr.get("user") or {})
            or not isinstance(branch, str)
            or AUTOHEAL_BRANCH_RE.fullmatch(branch) is None
        ):
            continue
        if _parse_marker(pr.get("body")) is None:
            raise PolicyBlock(
                "legacy GitHub-Actions auto-heal namespace PR has malformed provenance marker"
            )
        repairs.append(pr)
    return repairs


def _github_timestamp_at_or_before(value: Any, cutoff: Any) -> bool:
    if not isinstance(value, str) or not isinstance(cutoff, str):
        return False
    try:
        observed = time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        boundary = time.strptime(cutoff, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return False
    return observed <= boundary


def _closure_transitions(api: GitHubApi, number: int) -> list[dict[str, Any]]:
    events = api.list_all(f"/issues/{number}/events", max_pages=2)
    transitions = [
        event
        for event in events
        if isinstance(event, dict) and event.get("event") in {"closed", "reopened"}
    ]
    transitions.sort(
        key=lambda event: (
            str(event.get("created_at") or ""),
            int(event.get("id")) if isinstance(event.get("id"), int) else 0,
        )
    )
    return transitions


def _closed_by_autoheal_bot(api: GitHubApi, number: int) -> bool:
    transitions = _closure_transitions(api, number)
    if not transitions:
        return False
    final = transitions[-1]
    actor = final.get("actor") or {}
    return (
        final.get("event") == "closed"
        and actor.get("login") == GITHUB_ACTIONS_LOGIN
        and actor.get("id") == GITHUB_ACTIONS_USER_ID
    )


def _proven_stale_supersession(
    api: GitHubApi,
    pr: dict[str, Any],
    metadata: dict[str, Any],
    current_main_sha: str,
) -> bool:
    if pr.get("state") != "closed" or pr.get("merged_at") is not None:
        return False
    number = pr.get("number")
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        return False
    try:
        marker_base = _require_sha(metadata.get("base"), "closed repair marker base SHA")
        marker_head = _require_sha(metadata.get("head"), "closed repair marker head SHA")
        live_base = _require_sha((pr.get("base") or {}).get("sha"), "closed repair base SHA")
        live_head = _require_sha((pr.get("head") or {}).get("sha"), "closed repair head SHA")
        current_main_sha = _require_sha(current_main_sha, "attempt-accounting main SHA")
    except PolicyBlock:
        return False
    if metadata.get("version") != 1 or marker_head != live_head or marker_base == current_main_sha:
        return False

    transitions = _closure_transitions(api, number)
    if not transitions:
        return False
    final = transitions[-1]
    actor = final.get("actor") or {}
    if (
        final.get("event") != "closed"
        or actor.get("login") != GITHUB_ACTIONS_LOGIN
        or actor.get("id") != GITHUB_ACTIONS_USER_ID
    ):
        return False

    reason = metadata.get("supersessionReason")
    superseded_by = metadata.get("supersededByMain")
    if reason is not None or superseded_by is not None:
        if reason != STALE_SUPERSESSION_REASON:
            return False
        try:
            superseded_by_sha = _require_sha(
                superseded_by,
                "closed repair superseding main SHA",
            )
        except PolicyBlock:
            return False
        if superseded_by_sha == marker_base or live_base not in {marker_base, superseded_by_sha}:
            return False
        comments = api.list_all(f"/issues/{number}/comments", max_pages=2)
        certificates: list[tuple[dict[str, Any], str, str]] = []
        for row in comments:
            try:
                parsed = _exact_unedited_autoheal_certificate(row, metadata, number)
            except PolicyBlock:
                return False
            if parsed is None or parsed[1] != superseded_by_sha:
                continue
            created_at = row.get("created_at")
            if not isinstance(created_at, str):
                return False
            certificates.append((parsed[0], parsed[1], created_at))
        if len(certificates) != 1:
            return False
        certificate, certificate_main, certificate_created_at = certificates[0]
        if not _autoheal_workflow_run_matches(api, certificate):
            return False
        if certificate_main != superseded_by_sha:
            return False
        final_created_at = final.get("created_at")
        if not _github_timestamp_at_or_before(certificate_created_at, final_created_at):
            return False
        if len(transitions) > 1:
            previous_created_at = transitions[-2].get("created_at")
            if _github_timestamp_at_or_before(certificate_created_at, previous_created_at):
                return False
        return True

    if live_base != marker_base:
        return False
    legacy = LEGACY_STALE_SUPERSESSIONS.get(number)
    if legacy is None:
        return False
    closed_at = pr.get("closed_at")
    return (
        marker_base == legacy["base"]
        and marker_head == legacy["head"]
        and metadata.get("fingerprint") == legacy["fingerprint"]
        and closed_at == legacy["closedAt"]
        and _github_timestamp_at_or_before(
            closed_at,
            LEGACY_STALE_CLOSURE_CUTOFF,
        )
    )


def _attempt_count(
    api: GitHubApi,
    alert_number: int,
    strategy: str,
    current_main_sha: str,
) -> int:
    current_main_sha = _require_sha(current_main_sha, "attempt-accounting main SHA")
    rows = api.list_all(
        "/pulls?state=closed&sort=updated&direction=desc",
        max_pages=CLOSED_REPAIR_HISTORY_MAX_PAGES,
    )
    count = 0
    for pr in rows:
        actor = pr.get("user") or {}
        if not (_autoheal_pr_actor_matches(actor) or _legacy_autoheal_pr_actor_matches(actor)):
            continue
        branch = str((pr.get("head") or {}).get("ref") or "")
        if not branch.startswith(BRANCH_PREFIX):
            continue
        metadata = _parse_marker(pr.get("body"))
        if (
            metadata is not None
            and metadata.get("alert") == alert_number
            and _marker_strategy(metadata) == strategy
        ):
            if _proven_stale_supersession(api, pr, metadata, current_main_sha):
                continue
            count += 1
    return count


def _autofix_intent_identity(record: dict[str, Any]) -> tuple[str, str, int]:
    number = record.get("alertNumber")
    fingerprint = record.get("fingerprint")
    prior = record.get("strategyAttemptCount")
    base_sha = record.get("baseSha")
    digest = record.get("recordDigest")
    if (
        not isinstance(number, int)
        or isinstance(number, bool)
        or number < 1
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None
        or not isinstance(prior, int)
        or isinstance(prior, bool)
        or prior < 0
        or not isinstance(base_sha, str)
        or SHA.fullmatch(base_sha) is None
        or not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
    ):
        raise PolicyBlock("Autofix intent route identity is malformed")
    attempt = prior + 1
    name = f"{AUTOFIX_INTENT_CHECK_PREFIX} #{number} {fingerprint[:12]} a{attempt}"
    material = {
        "version": 1,
        "repository": "portyu9/ai-qa-automation",
        "alert": number,
        "fingerprint": fingerprint,
        "baseSha": base_sha,
        "routeRecordDigest": digest,
        "strategy": MODEL_AUTOFIX_STRATEGY,
        "attempt": attempt,
    }
    external_id = (
        "aiqa-autofix-intent:"
        + hashlib.sha256(
            json.dumps(material, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).hexdigest()
    )
    return name, external_id, attempt


def _exact_autofix_intent_check(
    row: Any,
    *,
    name: str,
    external_id: str,
    main_sha: str,
) -> bool:
    if not isinstance(row, dict):
        return False
    app = row.get("app") or {}
    return (
        row.get("name") == name
        and row.get("external_id") == external_id
        and row.get("head_sha") == main_sha
        and row.get("status") == "completed"
        and row.get("conclusion") == "neutral"
        and app.get("id") == GITHUB_ACTIONS_APP_ID
        and app.get("slug") == GITHUB_ACTIONS_APP_SLUG
    )


def _ensure_autofix_submission_intent(
    api: GitHubApi,
    record: dict[str, Any],
    config: dict[str, Any],
) -> bool:
    """Persist provider-submission intent. True means this run may submit exactly once."""
    name, external_id, attempt = _autofix_intent_identity(record)
    main_sha = _require_sha(record.get("baseSha"), "Autofix intent main SHA")
    if _current_main(api, config) != main_sha:
        raise PolicyBlock("main advanced before Autofix submission intent")
    encoded_name = urllib.parse.quote(name, safe="")
    rows = api.list_all(
        f"/commits/{main_sha}/check-runs?filter=all&check_name={encoded_name}",
        max_pages=2,
    )
    matches = [
        row
        for row in rows
        if _exact_autofix_intent_check(
            row,
            name=name,
            external_id=external_id,
            main_sha=main_sha,
        )
    ]
    if len(matches) > 2:
        raise PolicyBlock("Autofix submission intent has excessive duplicate evidence")
    if matches:
        return False

    payload = {
        "name": name,
        "head_sha": main_sha,
        "status": "completed",
        "conclusion": "neutral",
        "external_id": external_id,
        "output": {
            "title": "Autofix provider submission intent persisted",
            "summary": (
                f"Alert #{record['alertNumber']} exact-main Autofix attempt {attempt}; "
                "non-authoritative replay-suppression evidence only."
            ),
        },
    }
    created = api.post("/check-runs", payload)
    if not _exact_autofix_intent_check(
        created,
        name=name,
        external_id=external_id,
        main_sha=main_sha,
    ):
        raise AutohealError("GitHub did not acknowledge exact Autofix submission intent")
    if _current_main(api, config) != main_sha:
        raise PolicyBlock("main advanced after Autofix submission intent")
    return True


def _autofix_evidence(api: GitHubApi, alert_number: int) -> str:
    if not isinstance(alert_number, int) or isinstance(alert_number, bool) or alert_number < 1:
        raise AutohealError("route planning received an invalid alert number")
    status, payload = api.request_status("GET", f"/code-scanning/alerts/{alert_number}/autofix")
    state = (payload or {}).get("status") if isinstance(payload, dict) else None
    if status == 200:
        if state == "success":
            return "available"
        if state in {"pending", "in_progress", "queued"}:
            return "unknown"
        if state in {"failure", "unavailable"}:
            return "unavailable"
        raise AutohealError(
            f"GitHub CodeQL Autofix returned an unsupported evidence state: {state}"
        )
    if status == 404:
        return "unknown"
    raise AutohealError(
        f"GitHub CodeQL Autofix evidence request failed: status={status} state={state}"
    )


def _route_record_for_alert(
    api: GitHubApi,
    alert: dict[str, Any],
    main_sha: str,
    config: dict[str, Any],
    *,
    autofix_eligibility: str | None = None,
) -> dict[str, Any]:
    number = alert.get("number")
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise AutohealError("route planning received an invalid alert identity")
    try:
        provisional = route_security_alert(
            alert,
            main_sha=main_sha,
            config=config,
            autofix_eligibility=autofix_eligibility or "unknown",
        )
        strategy = provisional["strategy"]
        if not isinstance(strategy, str) or not strategy:
            raise AutohealError("routing policy produced an invalid remediation strategy")
        evidence = autofix_eligibility or "unknown"
        if (
            autofix_eligibility is None
            and strategy == MODEL_AUTOFIX_STRATEGY
            and provisional.get("decision") == "blocked-external-evidence"
        ):
            evidence = _autofix_evidence(api, number)
        attempts = _attempt_count(api, number, strategy, main_sha)
        return route_security_alert(
            alert,
            main_sha=main_sha,
            config=config,
            attempts_by_strategy={strategy: attempts},
            autofix_eligibility=evidence,
        )
    except RoutingPolicyError as exc:
        raise AutohealError(f"deterministic security routing failed closed: {exc}") from exc


def _subject_from_route(record: dict[str, Any]) -> dict[str, Any]:
    required = {
        "alertNumber": int,
        "rule": str,
        "securitySeverity": (int, float),
        "path": str,
        "line": int,
        "baseSha": str,
        "fingerprint": str,
        "strategy": str,
        "recordDigest": str,
    }
    for key, expected in required.items():
        value = record.get(key)
        if isinstance(value, bool) or not isinstance(value, expected):
            raise PolicyBlock(f"routing record field is malformed: {key}")
    return {
        "number": record["alertNumber"],
        "rule": record["rule"],
        "severity": float(record["securitySeverity"]),
        "path": record["path"],
        "line": record["line"],
        "baseSha": _require_sha(record["baseSha"], "routing record base SHA"),
        "fingerprint": record["fingerprint"],
    }


def _canonical_route_plan(plan: dict[str, Any]) -> bytes:
    raw = dict(plan)
    digest = raw.pop("planDigest", None)
    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise AutohealError("route plan digest is missing or malformed")
    records = raw.get("records")
    if not isinstance(records, list) or len(records) > 100:
        raise AutohealError("route plan records are malformed or exceed the bounded alert limit")
    seen: set[int] = set()
    for record in records:
        if not isinstance(record, dict):
            raise AutohealError("route plan contains a non-object routing record")
        try:
            canonical_routing_record(record)
        except RoutingPolicyError as exc:
            raise AutohealError(f"route plan contains invalid routing evidence: {exc}") from exc
        number = record.get("alertNumber")
        if not isinstance(number, int) or isinstance(number, bool) or number < 1 or number in seen:
            raise AutohealError("route plan contains an invalid or duplicate alert identity")
        seen.add(number)
    canonical = json.dumps(raw, separators=(",", ":"), sort_keys=True).encode("utf-8")
    expected = hashlib.sha256(canonical).hexdigest()
    if digest != expected:
        raise AutohealError("route plan digest does not match its canonical content")
    raw["planDigest"] = digest
    payload = (json.dumps(raw, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    if len(payload) > ROUTE_PLAN_MAX_BYTES:
        raise AutohealError("route plan exceeds the bounded persistence limit")
    return payload


def _validated_live_alert_numbers(alerts: list[dict[str, Any]]) -> set[int]:
    numbers: set[int] = set()
    for alert in alerts:
        if not isinstance(alert, dict):
            raise AutohealError("GitHub returned a non-object CodeQL alert")
        number = alert.get("number")
        if (
            not isinstance(number, int)
            or isinstance(number, bool)
            or number < 1
            or number in numbers
        ):
            raise AutohealError("GitHub returned an invalid or duplicate CodeQL alert identity")
        numbers.add(number)
    return numbers


def _build_route_plan(
    api: GitHubApi,
    config: dict[str, Any],
    main_sha: str,
) -> dict[str, Any]:
    query = urllib.parse.urlencode(
        {"state": "open", "ref": "refs/heads/main", "tool_name": "CodeQL"},
        quote_via=urllib.parse.quote,
    )
    alerts = api.list_all(
        f"/code-scanning/alerts?{query}",
        max_pages=2,
        max_items=101,
    )
    if len(alerts) > 100:
        raise AutohealError("live CodeQL alert set exceeds the bounded routing limit")
    _validated_live_alert_numbers(alerts)
    records = [_route_record_for_alert(api, alert, main_sha, config) for alert in alerts]
    records.sort(key=lambda record: int(record["alertNumber"]))
    if _current_main(api, config) != main_sha:
        raise AutohealError("main advanced while deterministic route planning was in progress")
    plan: dict[str, Any] = {
        "schemaVersion": ROUTE_PLAN_SCHEMA_VERSION,
        "repository": config["repository"],
        "workflowId": SECURITY_AUTOHEAL_WORKFLOW_ID,
        "workflowRunId": _current_positive_int_env("GITHUB_RUN_ID"),
        "workflowRunAttempt": _current_positive_int_env("GITHUB_RUN_ATTEMPT"),
        "mainSha": main_sha,
        "records": records,
    }
    canonical = json.dumps(plan, separators=(",", ":"), sort_keys=True).encode("utf-8")
    plan["planDigest"] = hashlib.sha256(canonical).hexdigest()
    _canonical_route_plan(plan)
    return plan


def _route_plan_output_path() -> Path:
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    root = Path(runner_temp)
    if not runner_temp or not root.is_absolute():
        raise AutohealError("route plan persistence requires an absolute RUNNER_TEMP")
    return root / ROUTE_PLAN_ARTIFACT_PREFIX / ROUTE_PLAN_FILENAME


def _require_private_directory(info: os.stat_result, *, label: str) -> None:
    if not stat.S_ISDIR(info.st_mode):
        raise AutohealError(f"{label} is not a directory")
    if info.st_uid != os.geteuid():
        raise AutohealError(f"{label} is not owned by the controller process")
    if info.st_mode & 0o022:
        raise AutohealError(f"{label} is writable by group or other users")


def _write_route_plan(path: Path, plan: dict[str, Any]) -> None:
    payload = _canonical_route_plan(plan)
    expected = _route_plan_output_path()
    if path != expected:
        raise AutohealError("route plan output must use the exact runner-owned temp path")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    if not nofollow or not directory:
        raise AutohealError("route plan persistence requires no-follow directory APIs")

    root = expected.parent.parent
    try:
        root_fd = os.open(root, os.O_RDONLY | directory | nofollow)
    except OSError as exc:
        raise AutohealError("RUNNER_TEMP is unavailable as a no-follow directory") from exc
    try:
        _require_private_directory(os.fstat(root_fd), label="RUNNER_TEMP")
        try:
            os.mkdir(ROUTE_PLAN_ARTIFACT_PREFIX, 0o700, dir_fd=root_fd)
        except FileExistsError as exc:
            raise AutohealError("route plan directory already exists before planning") from exc
        except OSError as exc:
            raise AutohealError("unable to create exclusive route plan directory") from exc
        os.fsync(root_fd)

        try:
            parent_fd = os.open(
                ROUTE_PLAN_ARTIFACT_PREFIX,
                os.O_RDONLY | directory | nofollow,
                dir_fd=root_fd,
            )
        except OSError as exc:
            raise AutohealError("route plan directory is unavailable after creation") from exc
        try:
            _require_private_directory(
                os.fstat(parent_fd),
                label="route plan directory",
            )
            try:
                fd = os.open(
                    ROUTE_PLAN_FILENAME,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow,
                    0o600,
                    dir_fd=parent_fd,
                )
            except OSError as exc:
                raise AutohealError("unable to create exclusive route plan evidence") from exc
            try:
                view = memoryview(payload)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise AutohealError("route plan persistence made no forward progress")
                    view = view[written:]
                info = os.fstat(fd)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or info.st_size != len(payload)
                ):
                    raise AutohealError("route plan file lost its private regular-file invariant")
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        os.close(root_fd)


def plan_routes(config: dict[str, Any], output: Path) -> dict[str, Any]:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    if repository != config["repository"]:
        raise AutohealError("workflow repository does not match security auto-heal config")
    api = GitHubApi(os.environ.get("GITHUB_TOKEN", ""), repository)
    main_sha = _current_main(api, config)
    plan = _build_route_plan(api, config, main_sha)
    _write_route_plan(output, plan)
    print(
        json.dumps(
            {
                "decision": "route-plan-persisted",
                "mainSha": main_sha,
                "planDigest": plan["planDigest"],
                "records": len(plan["records"]),
                "workflowRunId": plan["workflowRunId"],
                "workflowRunAttempt": plan["workflowRunAttempt"],
            },
            sort_keys=True,
        )
    )
    return plan


def _load_route_plan(path: Path, config: dict[str, Any]) -> dict[str, Any]:
    if path != _route_plan_output_path():
        raise AutohealError("route plan input must use the exact runner-owned temp path")
    try:
        plan = read_routing_json_evidence(
            path,
            max_bytes=ROUTE_PLAN_MAX_BYTES,
            label="security auto-heal route plan",
        )
    except RoutingPolicyError as exc:
        raise AutohealError(f"unable to read route plan evidence: {exc}") from exc
    if not isinstance(plan, dict):
        raise AutohealError("security auto-heal route plan must be a JSON object")
    if set(plan) != {
        "schemaVersion",
        "repository",
        "workflowId",
        "workflowRunId",
        "workflowRunAttempt",
        "mainSha",
        "records",
        "planDigest",
    }:
        raise AutohealError("route plan keys must equal the reviewed schema")
    if (
        plan.get("schemaVersion") != ROUTE_PLAN_SCHEMA_VERSION
        or plan.get("repository") != config["repository"]
        or plan.get("workflowId") != SECURITY_AUTOHEAL_WORKFLOW_ID
        or plan.get("workflowRunId") != _current_positive_int_env("GITHUB_RUN_ID")
        or plan.get("workflowRunAttempt") != _current_positive_int_env("GITHUB_RUN_ATTEMPT")
    ):
        raise AutohealError("route plan is not bound to the exact controller run")
    _require_sha(plan.get("mainSha"), "route plan main SHA")
    _canonical_route_plan(plan)
    return plan


def _require_route_plan_artifact(
    api: GitHubApi,
    plan: dict[str, Any],
    *,
    artifact_id: int,
    artifact_name: str,
    artifact_digest: str,
) -> dict[str, Any]:
    if not isinstance(artifact_id, int) or isinstance(artifact_id, bool) or artifact_id < 1:
        raise AutohealError("route plan artifact id is invalid")
    expected_name = (
        f"{ROUTE_PLAN_ARTIFACT_PREFIX}-{plan['workflowRunId']}-{plan['workflowRunAttempt']}"
    )
    if artifact_name != expected_name:
        raise AutohealError("route plan artifact name is not bound to the exact controller run")
    if ROUTE_ARTIFACT_DIGEST_RE.fullmatch(artifact_digest) is None:
        raise AutohealError("route plan artifact digest is malformed")
    artifact = api.get(f"/actions/artifacts/{artifact_id}")
    workflow_run = (artifact or {}).get("workflow_run") or {}
    if (
        not isinstance(artifact, dict)
        or artifact.get("id") != artifact_id
        or artifact.get("name") != expected_name
        or artifact.get("expired") is not False
        or artifact.get("digest") != artifact_digest
        or not isinstance(artifact.get("size_in_bytes"), int)
        or artifact.get("size_in_bytes") <= 0
        or artifact.get("size_in_bytes") > ROUTE_PLAN_MAX_BYTES
        or workflow_run.get("id") != plan["workflowRunId"]
        or workflow_run.get("head_sha") != plan["mainSha"]
        or workflow_run.get("head_branch") != "main"
    ):
        raise AutohealError("route plan artifact metadata drifted from the exact controller run")
    run = api.get(f"/actions/runs/{plan['workflowRunId']}")
    if (
        not isinstance(run, dict)
        or run.get("id") != plan["workflowRunId"]
        or run.get("workflow_id") != SECURITY_AUTOHEAL_WORKFLOW_ID
        or run.get("path") != SECURITY_AUTOHEAL_WORKFLOW_PATH
        or run.get("run_attempt") != plan["workflowRunAttempt"]
        or run.get("event") not in SECURITY_AUTOHEAL_RECONCILE_EVENTS
        or run.get("head_branch") != "main"
        or run.get("head_sha") != plan["mainSha"]
        or run.get("status") not in {"queued", "in_progress"}
    ):
        raise AutohealError("route plan artifact lacks exact in-progress controller authority")
    return {
        "routePlanDigest": plan["planDigest"],
        "routePlanRunId": plan["workflowRunId"],
        "routePlanRunAttempt": plan["workflowRunAttempt"],
        "routeArtifactId": artifact_id,
        "routeArtifactName": artifact_name,
        "routeArtifactDigest": artifact_digest,
    }


MAX_ROUTE_COMPARE_COMMITS = 250  # GitHub's unpaginated compare response limit.


def _require_forward_route_supersession(
    api: GitHubApi,
    config: dict[str, Any],
    *,
    planned_main_sha: str,
    observed_main_sha: str,
) -> None:
    """Only a complete, one-way GitHub ancestry proof can benignly supersede a plan.

    This helper is used before any alert, branch, review or merge mutation. It
    never interprets an unreadable/malformed plan, missing artifact, branch
    rewrite, transient API failure, or subsequent second advance as a no-op.
    """
    planned = _require_sha(planned_main_sha, "planned main SHA")
    observed = _require_sha(observed_main_sha, "observed main SHA")
    if planned == observed:
        raise AutohealError("route supersession requires a distinct accepted-main head")
    comparison = api.get(f"/compare/{planned}...{observed}")
    if (
        not isinstance(comparison, dict)
        or comparison.get("status") != "ahead"
        or type(comparison.get("ahead_by")) is not int
        or comparison["ahead_by"] < 1
        or type(comparison.get("behind_by")) is not int
        or comparison["behind_by"] != 0
        or not isinstance(comparison.get("base_commit"), dict)
        or comparison["base_commit"].get("sha") != planned
        or not isinstance(comparison.get("merge_base_commit"), dict)
        or comparison["merge_base_commit"].get("sha") != planned
        or type(comparison.get("total_commits")) is not int
        or comparison["total_commits"] != comparison["ahead_by"]
        or comparison["total_commits"] > MAX_ROUTE_COMPARE_COMMITS
        or not isinstance(comparison.get("commits"), list)
        or len(comparison["commits"]) != comparison["total_commits"]
    ):
        raise AutohealError("stale route plan lacks exact forward-only main ancestry proof")

    # GitHub's REST compare response has NO "head_commit" member. The exact
    # head is the last entry in the chronological "commits" array. Reject
    # truncated pages, malformed/duplicated commits, and an unrelated tip
    # instead of declaring a privilege-bearing no-op from incomplete proof.
    commits = comparison["commits"]
    if (
        any(
            not isinstance(row, dict)
            or not isinstance(row.get("sha"), str)
            or SHA.fullmatch(row["sha"]) is None
            for row in commits
        )
        or len({row["sha"] for row in commits}) != len(commits)
        or commits[-1]["sha"] != observed
    ):
        raise AutohealError("stale route plan lacks exact forward-only main ancestry proof")
    if _current_main(api, config) != observed:
        raise AutohealError("main advanced again during stale route plan supersession proof")


def _publish_route_reconcile_output(path: Path | None, *, active: bool) -> None:
    """Write only the fixed-format, runner-owned GitHub Actions output flag."""
    if path is None:
        return
    expected = os.environ.get("GITHUB_OUTPUT", "")
    if not expected or not path.is_absolute() or str(path) != expected:
        raise AutohealError("reconcile output must be the exact runner-owned GITHUB_OUTPUT path")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow:
        raise AutohealError("reconcile output requires no-follow file APIs")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | nofollow)
    except OSError as exc:
        raise AutohealError("unable to open exact runner-owned reconcile output") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise AutohealError("reconcile output is not an owned regular file")
        payload = b"active=true\n" if active else b"active=false\n"
        if os.write(fd, payload) != len(payload):
            raise AutohealError("reconcile output write was incomplete")
    finally:
        os.close(fd)


def _rebind_route_plan(
    api: GitHubApi,
    plan: dict[str, Any],
    config: dict[str, Any],
) -> dict[int, dict[str, Any]]:
    main_sha = _current_main(api, config)
    if main_sha != plan["mainSha"]:
        _require_forward_route_supersession(
            api, config, planned_main_sha=plan["mainSha"], observed_main_sha=main_sha
        )
        raise SupersededRoutePlan("authenticated route plan superseded before live rebinding")
    query = urllib.parse.urlencode(
        {"state": "open", "ref": "refs/heads/main", "tool_name": "CodeQL"},
        quote_via=urllib.parse.quote,
    )
    alerts = api.list_all(
        f"/code-scanning/alerts?{query}",
        max_pages=2,
        max_items=101,
    )
    if len(alerts) > 100:
        raise AutohealError("live CodeQL alert set exceeds the bounded routing limit")
    planned = {int(record["alertNumber"]): record for record in plan["records"]}
    if len(planned) != len(plan["records"]):
        raise AutohealError("route plan contains duplicate alert identities")
    live_numbers = _validated_live_alert_numbers(alerts)
    if set(planned) != live_numbers:
        raise AutohealError("persisted route evidence does not match the live open-alert set")
    for alert in alerts:
        number = int(alert["number"])
        expected = planned[number]
        live = _route_record_for_alert(
            api,
            alert,
            main_sha,
            config,
        )
        try:
            if canonical_routing_record(live) != canonical_routing_record(expected):
                raise AutohealError("live routing truth drifted from persisted route evidence")
        except RoutingPolicyError as exc:
            raise AutohealError(f"persisted route evidence is invalid: {exc}") from exc
    final_main = _current_main(api, config)
    if final_main != main_sha:
        _require_forward_route_supersession(
            api, config, planned_main_sha=main_sha, observed_main_sha=final_main
        )
        raise SupersededRoutePlan("authenticated route plan superseded during live rebinding")
    return planned


def _revalidate_route_record_before_mutation(
    api: GitHubApi,
    record: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    subject = _subject_from_route(record)
    main_sha = _current_main(api, config)
    if main_sha != subject["baseSha"]:
        raise AutohealError("main advanced before selected route mutation revalidation")
    alert = api.get(f"/code-scanning/alerts/{subject['number']}")
    if not isinstance(alert, dict):
        raise AutohealError("selected CodeQL alert revalidation returned a non-object")
    live = _route_record_for_alert(
        api,
        alert,
        main_sha,
        config,
    )
    try:
        if canonical_routing_record(live) != canonical_routing_record(record):
            raise AutohealError("selected CodeQL alert routing truth drifted before mutation")
    except RoutingPolicyError as exc:
        raise AutohealError(f"selected CodeQL alert route cannot be revalidated: {exc}") from exc
    if _current_main(api, config) != main_sha:
        raise AutohealError("main advanced during selected route mutation revalidation")
    return live


def _security_qualification_wake_subject(
    api: GitHubApi,
    number: int,
    config: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        raise PolicyBlock("security qualification wake PR number is invalid")
    pr = api.get(f"/pulls/{number}")
    if not isinstance(pr, dict) or pr.get("number") != number:
        raise PolicyBlock("security qualification wake PR identity drifted")
    if pr.get("state") != "open" or pr.get("draft") is not False:
        raise PolicyBlock("security qualification wake requires an open non-draft repair")
    if not _autoheal_pr_actor_matches(pr.get("user") or {}):
        raise PolicyBlock("security qualification wake repair author identity drifted")
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    if (
        (head.get("repo") or {}).get("full_name") != config["repository"]
        or (base.get("repo") or {}).get("full_name") != config["repository"]
        or base.get("ref") != config["baseBranch"]
    ):
        raise PolicyBlock("security qualification wake repair repository identity drifted")
    branch = head.get("ref")
    if not isinstance(branch, str) or AUTOHEAL_BRANCH_RE.fullmatch(branch) is None:
        raise PolicyBlock("security qualification wake repair branch is outside reviewed authority")
    head_sha = _require_sha(head.get("sha"), "security qualification wake head SHA")
    base_sha = _require_sha(base.get("sha"), "security qualification wake base SHA")
    if _current_main(api, config) != base_sha:
        raise PolicyBlock("security qualification wake repair base is not exact current main")
    metadata = _parse_marker(pr.get("body"))
    if (
        metadata is None
        or metadata.get("version") != 1
        or metadata.get("head") != head_sha
        or metadata.get("base") != base_sha
    ):
        raise PolicyBlock("security qualification wake repair marker drifted")
    return {"number": number, "headSha": head_sha, "baseSha": base_sha}


def _security_qualification_wake_stage(
    api: GitHubApi,
    subject: dict[str, Any],
    config: dict[str, Any],
    *,
    expected_run_id: int | None = None,
    expected_run_attempt: int | None = None,
) -> str | None:
    head_sha = _require_sha(subject.get("headSha"), "security qualification head SHA")
    base_sha = _require_sha(subject.get("baseSha"), "security qualification base SHA")
    if (expected_run_id is None) != (expected_run_attempt is None):
        raise AutohealError("security qualification wake expected run identity is incomplete")
    if expected_run_id is not None and (
        not isinstance(expected_run_id, int)
        or isinstance(expected_run_id, bool)
        or expected_run_id < 1
        or not isinstance(expected_run_attempt, int)
        or isinstance(expected_run_attempt, bool)
        or expected_run_attempt < 1
    ):
        raise AutohealError("security qualification wake expected run identity is invalid")

    rows = api.list_all(f"/commits/{head_sha}/check-runs?filter=all", max_pages=2)
    stages: dict[tuple[int, int], str] = {}
    for row in rows:
        if row.get("name") != SECURITY_QUALIFICATION_WAKE_CHECK:
            continue
        external_id = row.get("external_id")
        if not isinstance(external_id, str):
            raise AutohealError("security qualification wake has no external identity")
        match = SECURITY_QUALIFICATION_WAKE_RE.fullmatch(external_id)
        if match is None:
            raise AutohealError("security qualification wake external identity is malformed")
        if match.group("head") != head_sha or match.group("base") != base_sha:
            raise AutohealError("security qualification wake subject drifted")
        run_id = int(match.group("run"))
        run_attempt = int(match.group("attempt"))
        if expected_run_id is not None and (
            run_id != expected_run_id or run_attempt != expected_run_attempt
        ):
            continue

        app = row.get("app") or {}
        check_id = row.get("id")
        if (
            row.get("head_sha") != head_sha
            or row.get("status") != "completed"
            or row.get("conclusion") != "neutral"
            or app.get("id") != GITHUB_ACTIONS_APP_ID
            or app.get("slug") != GITHUB_ACTIONS_APP_SLUG
            or not isinstance(check_id, int)
            or isinstance(check_id, bool)
            or check_id < 1
        ):
            raise AutohealError("security qualification wake check provenance is invalid")
        if not _actions_check_details_url_is_canonical(
            row.get("details_url"),
            check_id=check_id,
            run_id=run_id,
            repository=config["repository"],
        ):
            raise AutohealError("security qualification wake details URL is not canonical")

        run = api.get(f"/actions/runs/{run_id}")
        repository = (run or {}).get("repository") or {}
        head_repository = (run or {}).get("head_repository") or {}
        observed_attempt = (run or {}).get("run_attempt")
        if (
            not isinstance(observed_attempt, int)
            or isinstance(observed_attempt, bool)
            or observed_attempt < 1
        ):
            raise AutohealError("security qualification wake source run attempt is invalid")
        if observed_attempt < run_attempt:
            raise AutohealError("security qualification wake references a future run attempt")
        if observed_attempt > run_attempt:
            # GitHub re-runs reuse the workflow run id and advance run_attempt.
            # Evidence from an older attempt is stale, not authority and not a poison pill.
            continue

        structural = (
            isinstance(run, dict)
            and run.get("id") == run_id
            and run.get("workflow_id") == SECURITY_AUTOHEAL_WORKFLOW_ID
            and run.get("name") == SECURITY_AUTOHEAL_WORKFLOW_NAME
            and run.get("path") == SECURITY_AUTOHEAL_WORKFLOW_PATH
            and run.get("event") in SECURITY_AUTOHEAL_RECONCILE_EVENTS
            and run.get("head_branch") == config["baseBranch"]
            and run.get("head_sha") == base_sha
            and repository.get("full_name") == config["repository"]
            and head_repository.get("full_name") == config["repository"]
        )
        if not structural:
            raise AutohealError("security qualification wake workflow provenance is invalid")

        stage: str | None = None
        if run.get("status") == "completed":
            if run.get("conclusion") == "success":
                stage = "trusted-gate"
        elif run.get("status") in {"queued", "in_progress"} and run.get("conclusion") is None:
            stage = "published"
        else:
            raise AutohealError("security qualification wake source run state is invalid")
        if stage is None:
            continue

        identity = (run_id, run_attempt)
        if identity in stages:
            raise AutohealError("duplicate security qualification wake for exact run attempt")
        stages[identity] = stage

    if "trusted-gate" in stages.values():
        return "trusted-gate"
    if "published" in stages.values():
        return "published"
    return None


def _security_qualification_current_run_identity() -> tuple[int, int]:
    raw_run_id = os.environ.get("GITHUB_RUN_ID", "")
    raw_attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    if not raw_run_id.isdigit() or not raw_attempt.isdigit():
        raise AutohealError("workflow run identity is required for security qualification wake")
    run_id = int(raw_run_id)
    run_attempt = int(raw_attempt)
    if run_id < 1 or run_attempt < 1:
        raise AutohealError("security qualification wake run identity must be positive")
    return run_id, run_attempt


def _publish_security_qualification_wake(
    api: GitHubApi,
    subject: dict[str, Any],
    config: dict[str, Any],
) -> None:
    head_sha = _require_sha(subject.get("headSha"), "security qualification head SHA")
    base_sha = _require_sha(subject.get("baseSha"), "security qualification base SHA")
    run_id, run_attempt = _security_qualification_current_run_identity()
    run = api.get(f"/actions/runs/{run_id}")
    repository = (run or {}).get("repository") or {}
    head_repository = (run or {}).get("head_repository") or {}
    if (
        not isinstance(run, dict)
        or run.get("id") != run_id
        or run.get("run_attempt") != run_attempt
        or run.get("workflow_id") != SECURITY_AUTOHEAL_WORKFLOW_ID
        or run.get("name") != SECURITY_AUTOHEAL_WORKFLOW_NAME
        or run.get("path") != SECURITY_AUTOHEAL_WORKFLOW_PATH
        or run.get("event") not in SECURITY_AUTOHEAL_RECONCILE_EVENTS
        or run.get("head_branch") != config["baseBranch"]
        or run.get("head_sha") != base_sha
        or run.get("status") not in {"queued", "in_progress"}
        or run.get("conclusion") is not None
        or repository.get("full_name") != config["repository"]
        or head_repository.get("full_name") != config["repository"]
    ):
        raise AutohealError("current Security Auto-Heal run cannot publish qualification wake")
    external_id = (
        f"{SECURITY_QUALIFICATION_WAKE_PREFIX}:{head_sha}:{base_sha}:trusted-gate:"
        f"{run_id}:{run_attempt}"
    )
    response = api.post(
        "/check-runs",
        {
            "name": SECURITY_QUALIFICATION_WAKE_CHECK,
            "head_sha": head_sha,
            "status": "completed",
            "conclusion": "neutral",
            "details_url": (f"https://github.com/{config['repository']}/actions/runs/{run_id}"),
            "external_id": external_id,
            "output": {
                "title": "Trusted-main security qualification wake registered",
                "summary": (
                    "Wake evidence only; this check is not validation authority and cannot "
                    "satisfy Required PR Gate, CodeQL, Trusted PR Gate, or owner approval."
                ),
            },
        },
    )
    app = (response or {}).get("app") or {}
    response_id = (response or {}).get("id")
    if (
        not isinstance(response, dict)
        or response.get("name") != SECURITY_QUALIFICATION_WAKE_CHECK
        or response.get("head_sha") != head_sha
        or response.get("status") != "completed"
        or response.get("conclusion") != "neutral"
        or response.get("external_id") != external_id
        or app.get("id") != GITHUB_ACTIONS_APP_ID
        or app.get("slug") != GITHUB_ACTIONS_APP_SLUG
        or not isinstance(response_id, int)
        or isinstance(response_id, bool)
        or response_id < 1
        or not _actions_check_details_url_is_canonical(
            response.get("details_url"),
            check_id=response_id,
            run_id=run_id,
            repository=config["repository"],
        )
    ):
        raise AutohealError("GitHub did not acknowledge exact security qualification wake")


def _ensure_security_qualification_wake(
    api: GitHubApi,
    number: int,
    config: dict[str, Any],
) -> None:
    subject = _security_qualification_wake_subject(api, number, config)
    run_id, run_attempt = _security_qualification_current_run_identity()
    if (
        _security_qualification_wake_stage(
            api,
            subject,
            config,
            expected_run_id=run_id,
            expected_run_attempt=run_attempt,
        )
        is not None
    ):
        return
    _publish_security_qualification_wake(api, subject, config)
    print(
        json.dumps(
            {
                "decision": "security-qualification-wake-published",
                "pr": number,
                "head": subject["headSha"],
                "base": subject["baseSha"],
            },
            sort_keys=True,
        )
    )


def _create_repair(
    api: GitHubApi,
    author_api: GitHubApi,
    subject: dict[str, Any],
    config: dict[str, Any],
    *,
    attempt: int,
    strategy: str,
    route_record: dict[str, Any],
    route_evidence: dict[str, Any],
) -> int:
    _validate_route_evidence_fields(route_evidence)
    if _current_main(api, config) != subject["baseSha"]:
        raise PolicyBlock("main advanced before route-authorized repair mutation")
    route_plan_digest = str(route_evidence["routePlanDigest"])
    route_artifact_digest = str(route_evidence["routeArtifactDigest"])
    branch = _branch_name(subject, attempt)
    expected_strategy = _repair_strategy(subject)
    deterministic = strategy != MODEL_AUTOFIX_STRATEGY
    if strategy != expected_strategy or route_record.get("strategy") != strategy:
        raise PolicyBlock("repair creation strategy drifted from the persisted route")
    expected_decision = (
        "ordinary-deterministic-autoheal" if deterministic else "ordinary-bounded-autofix"
    )
    if route_record.get("decision") != expected_decision:
        raise PolicyBlock("persisted route does not authorize repair creation")
    deterministic_content = _deterministic_repair(subject) if deterministic else None
    deterministic_only = _is_deterministic_only(subject["path"], config)
    if deterministic and deterministic_content is None:
        raise PolicyBlock("code-owned deterministic repair strategy no longer reproduces")
    if deterministic_only and not deterministic:
        raise PolicyBlock("protected verifier alert has no code-owned deterministic repair recipe")

    if deterministic:
        _create_branch(api, branch, subject["baseSha"])
        head_sha = _commit_deterministic_repair(
            api,
            branch,
            subject["baseSha"],
            subject["path"],
            deterministic_content,
            subject["number"],
            str(route_record["recordDigest"]),
            route_plan_digest,
            route_artifact_digest,
        )
    else:
        if not _model_path_allowed(subject["path"], config):
            raise PolicyBlock("alert path is outside model-autofix authority")
        if route_record.get("autofixEligibility") != "available":
            raise PolicyBlock("persisted route lacks affirmative Autofix availability")
        head_sha = _commit_copilot_autofix(
            api,
            subject["number"],
            branch,
            subject["baseSha"],
            str(route_record["recordDigest"]),
            route_plan_digest,
            route_artifact_digest,
        )

    files = _changed_files(api, subject["baseSha"], head_sha)
    _validate_candidate_diff(files, subject, config, deterministic=deterministic)
    pr_number = _create_pull_request(
        api,
        author_api,
        branch,
        head_sha,
        subject,
        attempt,
        deterministic=deterministic,
        strategy=strategy,
        route_record=route_record,
        route_evidence=route_evidence,
    )
    # Bind the branch name into the marker after creation only through the immutable branch
    # convention. The live validator derives it from the PR head and accepts an absent marker key.
    print(
        json.dumps(
            {
                "alert": subject["number"],
                "decision": "repair-created",
                "pr": pr_number,
                "generator": "deterministic" if deterministic else "github-codeql-autofix",
            },
            sort_keys=True,
        )
    )
    return pr_number


def reconcile(
    config: dict[str, Any],
    *,
    allow_merge: bool,
    route_plan_path: Path,
    route_artifact_id: int,
    route_artifact_name: str,
    route_artifact_digest: str,
) -> int:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    if repository != config["repository"]:
        raise AutohealError("workflow repository does not match security auto-heal config")
    api = GitHubApi(os.environ.get("GITHUB_TOKEN", ""), repository)
    if not config["enabled"]:
        print("security auto-heal disabled")
        return 0

    main_sha = _current_main(api, config)
    plan = _load_route_plan(route_plan_path, config)
    # Bind and authenticate the exact-run artifact *before* any benign stale
    # decision. A forged/corrupt route plan must fail, even when main advanced.
    route_evidence = _require_route_plan_artifact(
        api,
        plan,
        artifact_id=route_artifact_id,
        artifact_name=route_artifact_name,
        artifact_digest=route_artifact_digest,
    )
    if plan["mainSha"] != main_sha:
        _require_forward_route_supersession(
            api, config, planned_main_sha=plan["mainSha"], observed_main_sha=main_sha
        )
        raise SupersededRoutePlan("authenticated route plan superseded before mutation")
    route_records = _rebind_route_plan(api, plan, config)
    if _reconcile_terminal_closure(api, main_sha, config):
        return 0
    pulls = _open_pulls(api)
    repairs = _generated_repairs(pulls)
    legacy_repairs = _legacy_generated_repairs(pulls)
    active_alerts: set[int] = set()
    active_deterministic_effects: set[tuple[str, str, str, str]] = set()
    closed_stale = 0

    for summary in legacy_repairs:
        number = summary.get("number")
        if not isinstance(number, int) or isinstance(number, bool) or number < 1:
            raise PolicyBlock("legacy generated repair has invalid PR identity")
        base_sha = _require_sha(
            ((summary.get("base") or {}).get("sha")),
            "legacy generated repair base SHA",
        )
        if base_sha == main_sha:
            raise PolicyBlock(
                "legacy GitHub-Actions repair still targets exact current main; refusing migration cleanup"
            )
        branch = str((summary.get("head") or {}).get("ref") or "")
        stale_head_sha = _require_sha(
            ((summary.get("head") or {}).get("sha")),
            "legacy generated repair head SHA",
        )
        _close_stale_repair(
            api,
            number,
            branch,
            stale_head_sha,
            main_sha,
            allow_legacy_cleanup=True,
        )
        print(
            json.dumps(
                {
                    "pr": number,
                    "decision": "legacy-repair-retired",
                    "reason": STALE_SUPERSESSION_REASON,
                },
                sort_keys=True,
            )
        )

    for summary in repairs:
        number = summary.get("number")
        if not isinstance(number, int):
            continue
        metadata = _parse_marker(summary.get("body")) or {}
        alert_number = metadata.get("alert")
        if isinstance(alert_number, int):
            active_alerts.add(alert_number)
        validated_metadata: dict[str, Any] | None = None
        try:
            live_pr = api.get(f"/pulls/{number}")
            live_base_ref = ((live_pr or {}).get("base") or {}).get("ref")
            if (
                isinstance(live_base_ref, str)
                and STAGING_BASE_RE.fullmatch(live_base_ref) is not None
            ):
                author_token = os.environ.get(AUTOHEAL_AUTHOR_TOKEN_ENV, "")
                if not author_token:
                    raise AutohealError(
                        "independent security repair publisher App token is required for staged "
                        "repair recovery"
                    )
                _autoheal_author_identity()
                author_api = GitHubApi(author_token, repository)
                live_pr = _retarget_staged_repair_pr(api, author_api, live_pr, config)
            validated_metadata, live = assess_trusted_admission(
                api, live_pr, config, require_checks=False
            )
            if not allow_merge:
                _ensure_security_qualification_wake(api, number, config)
            if allow_merge and config["automergeEnabled"]:
                try:
                    _require_scheduled_security_trusted_gate(
                        api,
                        number,
                        validated_metadata,
                        live,
                    )
                except TrustedStatusError as exc:
                    raise PolicyBlock("automatic Trusted PR Gate is not yet admissible") from exc
                _merge(api, number, validated_metadata, live, config)
                print(
                    json.dumps(
                        {
                            "pr": number,
                            "decision": "repair-merged",
                        },
                        sort_keys=True,
                    )
                )
                return max(0, len(repairs) - closed_stale - 1)
            _record_active_deterministic_effect(
                validated_metadata,
                active_deterministic_effects,
            )
        except PolicyBlock as exc:
            if validated_metadata is not None:
                _record_active_deterministic_effect(
                    validated_metadata,
                    active_deterministic_effects,
                )
            logged_reason = _repair_waiting_log_reason(exc)
            print(
                json.dumps(
                    {"pr": number, "decision": "repair-waiting", "reason": logged_reason},
                    sort_keys=True,
                )
            )
            if logged_reason == REPAIR_WAITING_LOG_STALE:
                branch = str((summary.get("head") or {}).get("ref") or "")
                stale_head_sha = _require_sha(
                    ((summary.get("head") or {}).get("sha")),
                    "stale repair summary head SHA",
                )
                _close_stale_repair(api, number, branch, stale_head_sha, main_sha)
                closed_stale += 1
                if isinstance(alert_number, int):
                    active_alerts.discard(alert_number)

    remaining_repairs = len(repairs) - closed_stale

    query = urllib.parse.urlencode(
        {"state": "open", "ref": "refs/heads/main", "tool_name": "CodeQL"},
        quote_via=urllib.parse.quote,
    )
    alerts = api.list_all(
        f"/code-scanning/alerts?{query}",
        max_pages=2,
        max_items=101,
    )
    for alert in alerts:
        instance = alert.get("most_recent_instance") or {}
        if instance.get("ref") != "refs/heads/main":
            continue
        alert_instance_sha = _require_sha(instance.get("commit_sha"), "alert instance SHA")
        if alert_instance_sha == main_sha:
            continue
        observation = _observe_current_main_codeql(api, main_sha, config)
        print(
            json.dumps(
                {
                    "alert": alert.get("number"),
                    "decision": "codeql-refresh-waiting",
                    "reason": "stale-alert-requires-external-exact-main-validation",
                    "staleSha": alert_instance_sha,
                    "currentMain": main_sha,
                    **observation,
                },
                sort_keys=True,
            )
        )
        return remaining_repairs

    preserve_branches = _recoverable_model_autofix_branches(alerts, main_sha, config)
    _prune_orphan_staging_refs(api, pulls)
    _prune_orphan_repair_refs(
        api,
        pulls,
        preserve_branches=preserve_branches,
    )

    capacity = max(0, int(config["maxOpenRepairs"]) - remaining_repairs)
    if capacity == 0:
        return remaining_repairs

    created = 0
    for alert in alerts:
        if created >= capacity:
            break
        try:
            number = alert.get("number")
            if not isinstance(number, int) or isinstance(number, bool) or number < 1:
                raise PolicyBlock("live alert identity is invalid after route-plan revalidation")
            record = route_records.get(number)
            if record is None:
                raise PolicyBlock("live alert lacks persisted route-plan evidence")
            if number in active_alerts:
                continue
            decision = record.get("decision")
            strategy = record.get("strategy")
            prior = record.get("strategyAttemptCount")
            if (
                not isinstance(strategy, str)
                or not strategy
                or not isinstance(prior, int)
                or isinstance(prior, bool)
                or prior < 0
            ):
                raise PolicyBlock("persisted route record strategy accounting is malformed")

            if (
                decision == "blocked-external-evidence"
                and strategy == MODEL_AUTOFIX_STRATEGY
                and record.get("autofixEligibility") == "unknown"
            ):
                record = _revalidate_route_record_before_mutation(api, record, config)
                subject = _subject_from_route(record)
                if _ensure_autofix_submission_intent(api, record, config):
                    if _current_main(api, config) != subject["baseSha"]:
                        raise PolicyBlock(
                            "main advanced immediately before Autofix provider submission"
                        )
                    _ensure_copilot_autofix(api, subject["number"])
                    intent_state = "provider-submission-attempted"
                else:
                    intent_state = "provider-submission-already-intended"
                print(
                    json.dumps(
                        {
                            "alert": subject["number"],
                            "decision": "autofix-evidence-waiting",
                            "intentState": intent_state,
                            "routeRecordDigest": record["recordDigest"],
                        },
                        sort_keys=True,
                    )
                )
                return remaining_repairs + created

            if decision not in {
                "ordinary-deterministic-autoheal",
                "ordinary-bounded-autofix",
            }:
                print(
                    json.dumps(
                        {
                            "alert": number,
                            "decision": "route-blocked",
                            "routeDecision": decision,
                            "routeReason": record.get("reason"),
                            "routeRecordDigest": record.get("recordDigest"),
                        },
                        sort_keys=True,
                    )
                )
                continue

            record = _revalidate_route_record_before_mutation(api, record, config)
            subject = _subject_from_route(record)
            repair_effect = _deterministic_repair_effect(subject)
            if repair_effect is not None and repair_effect in active_deterministic_effects:
                print(
                    json.dumps(
                        {
                            "alert": subject["number"],
                            "decision": "equivalent-deterministic-repair-active",
                            "effectDigest": repair_effect[3],
                            "path": repair_effect[1],
                            "strategy": repair_effect[2],
                        },
                        sort_keys=True,
                    )
                )
                continue
            if prior >= config["maxAttemptsPerAlert"]:
                raise PolicyBlock("persisted route exceeded bounded automatic remediation attempts")
            author_token = os.environ.get(AUTOHEAL_AUTHOR_TOKEN_ENV, "")
            if not author_token:
                raise AutohealError(
                    "independent security repair publisher App token is required for new repair creation"
                )
            _autoheal_author_identity()
            author_api = GitHubApi(author_token, repository)
            pr_number = _create_repair(
                api,
                author_api,
                subject,
                config,
                attempt=prior + 1,
                strategy=strategy,
                route_record=record,
                route_evidence=route_evidence,
            )
            if not allow_merge:
                _ensure_security_qualification_wake(api, pr_number, config)
            created += 1
            active_alerts.add(subject["number"])
            return remaining_repairs + created
        except RetryLater:
            number = alert.get("number")
            print(
                json.dumps(
                    {
                        "alert": number,
                        "decision": "autofix-pending",
                        "reason": AUTOFIX_PENDING_LOG_REASON,
                    },
                    sort_keys=True,
                )
            )
            return remaining_repairs + created
        except PolicyBlock:
            number = alert.get("number")
            print(
                json.dumps(
                    {
                        "alert": number,
                        "decision": "blocked",
                        "reason": REPAIR_WAITING_LOG_BLOCKED,
                    },
                    sort_keys=True,
                )
            )
    return remaining_repairs + created


def selftest(config: dict[str, Any]) -> None:
    owned_commit = {
        "sha": "d" * 40,
        "author": {"login": GITHUB_ACTIONS_LOGIN, "id": GITHUB_ACTIONS_USER_ID},
        "commit": {
            "message": (
                "security: auto-heal CodeQL alert #7\n\n"
                "Co-authored-by: Copilot Autofix powered by AI <bot@example.invalid>"
            )
        },
    }
    if not _owned_generated_repair_commit(owned_commit, "d" * 40):
        raise AutohealError("canonical generated auto-heal commit ownership was rejected")
    for drifted in (
        {**owned_commit, "sha": "e" * 40},
        {**owned_commit, "author": {"login": "portyu9", "id": 35150859}},
        {**owned_commit, "commit": {"message": "security: unrelated maintenance"}},
    ):
        if _owned_generated_repair_commit(drifted, "d" * 40):
            raise AutohealError("non-canonical generated auto-heal ownership was accepted")

    app_actor = {"login": AUTOHEAL_AUTHOR_LOGIN, "id": AUTOHEAL_AUTHOR_USER_ID}
    legacy_actor = {"login": GITHUB_ACTIONS_LOGIN, "id": GITHUB_ACTIONS_USER_ID}
    if not _autoheal_pr_actor_matches(app_actor):
        raise AutohealError("canonical independent security repair publisher identity was rejected")
    if _autoheal_pr_actor_matches(legacy_actor):
        raise AutohealError("legacy GitHub Actions PR author retained security repair admission")
    if not _legacy_autoheal_pr_actor_matches(legacy_actor):
        raise AutohealError("legacy cleanup identity was not recognized")

    class _EmptyPaginationApi(GitHubApi):
        def __init__(self) -> None:
            pass

        def get(self, path: str) -> Any:
            if "/check-runs" in path:
                return {"check_runs": []}
            if "/actions/runs" in path:
                return {"workflow_runs": []}
            raise AutohealError(f"unexpected self-test pagination path: {path}")

    empty_api = _EmptyPaginationApi()
    if empty_api.list_all("/commits/" + "f" * 40 + "/check-runs", max_pages=2) != []:
        raise AutohealError("pagination rejected canonical empty check_runs response")
    if empty_api.list_all("/actions/runs?head_sha=" + "f" * 40, max_pages=2) != []:
        raise AutohealError("pagination rejected canonical empty workflow_runs response")

    current_main_sha = "6" * 40
    canonical_codeql = {
        "id": 801,
        "workflow_id": MAIN_CODEQL_WORKFLOW_ID,
        "run_attempt": 1,
        "name": MAIN_CODEQL_NAME,
        "path": MAIN_CODEQL_PATH,
        "head_branch": "main",
        "head_sha": current_main_sha,
        "event": "workflow_dispatch",
        "status": "queued",
        "conclusion": None,
    }
    selected_codeql = _select_main_codeql_run([canonical_codeql], current_main_sha)
    if selected_codeql != canonical_codeql:
        raise AutohealError("canonical exact-main CodeQL refresh run was not selected")
    for field, value in (
        ("head_sha", "5" * 40),
        ("event", "pull_request"),
    ):
        drifted = {**canonical_codeql, field: value}
        if _select_main_codeql_run([drifted], current_main_sha) is not None:
            raise AutohealError(f"drifted exact-main CodeQL {field} was accepted")
    for field, value in (
        ("workflow_id", MAIN_CODEQL_WORKFLOW_ID + 1),
        ("path", ".github/workflows/ci.yml"),
        ("name", "Lookalike CodeQL"),
    ):
        try:
            _select_main_codeql_run([{**canonical_codeql, field: value}], current_main_sha)
        except AutohealError as exc:
            if "mismatched workflow identity" not in str(exc):
                raise
        else:
            raise AutohealError(f"drifted exact-main CodeQL {field} identity was accepted")
    failed_codeql = {
        **canonical_codeql,
        "status": "completed",
        "conclusion": "failure",
    }
    if _select_main_codeql_run([failed_codeql], current_main_sha) is not None:
        raise AutohealError("failed exact-main CodeQL run was accepted as liveness evidence")

    class _MainCodeqlObservationApi(GitHubApi):
        def __init__(self, *, move_main: bool = False, existing: bool = False) -> None:
            self.move_main = move_main
            self.existing = existing
            self.main_reads = 0

        def get(self, path: str) -> Any:
            if path == "/branches/main":
                self.main_reads += 1
                observed = "4" * 40 if self.move_main and self.main_reads >= 2 else current_main_sha
                return {"commit": {"sha": observed}}
            raise AutohealError(f"unexpected CodeQL observation self-test GET path: {path}")

        def list_all(
            self,
            path: str,
            *,
            max_pages: int = 10,
            max_items: int | None = None,
        ) -> list[dict[str, Any]]:
            expected = (
                f"/actions/workflows/{MAIN_CODEQL_WORKFLOW_ID}/runs?head_sha={current_main_sha}"
            )
            if path != expected or max_pages != 1 or max_items != MAIN_CODEQL_MAX_RUNS:
                raise AutohealError(f"unexpected CodeQL observation self-test list path: {path}")
            if self.existing:
                return [
                    {
                        **canonical_codeql,
                        "status": "completed",
                        "conclusion": "success",
                    }
                ]
            return []

        def post(
            self,
            path: str,
            payload: dict[str, Any] | None = None,
            *,
            token: str | None = None,
        ) -> Any:
            raise AutohealError(f"CodeQL liveness observation attempted mutation: {path}")

    missing_codeql_api = _MainCodeqlObservationApi()
    missing_codeql = _observe_current_main_codeql(missing_codeql_api, current_main_sha, config)
    if missing_codeql != {"codeqlObserved": False}:
        raise AutohealError("missing exact-main CodeQL was not represented as unavailable evidence")

    existing_codeql_api = _MainCodeqlObservationApi(existing=True)
    existing_codeql = _observe_current_main_codeql(existing_codeql_api, current_main_sha, config)
    if existing_codeql != {
        "codeqlObserved": True,
        "codeqlRunId": 801,
        "codeqlRunAttempt": 1,
        "codeqlEvent": "workflow_dispatch",
        "codeqlStatus": "completed",
    }:
        raise AutohealError("existing exact-main CodeQL evidence payload drifted")

    moved_codeql_api = _MainCodeqlObservationApi(move_main=True)
    try:
        _observe_current_main_codeql(moved_codeql_api, current_main_sha, config)
    except AutohealError as exc:
        if str(exc) != "current main changed during CodeQL liveness observation":
            raise AutohealError("moved-main CodeQL observation guard changed semantics") from exc
    else:
        raise AutohealError("moved main was accepted during CodeQL liveness observation")

    merge_sha = "9" * 40
    base_sha = "a" * 40
    head_sha = "b" * 40
    source_tree = "6" * 40
    bridge_run = {
        "id": 901,
        "workflow_id": 902,
        "run_attempt": 1,
        "name": POST_MERGE_BRIDGE_NAME,
        "path": POST_MERGE_BRIDGE_PATH,
        "head_branch": "main",
        "head_sha": merge_sha,
        "event": POST_MERGE_BRIDGE_EVENT,
        "status": "completed",
        "conclusion": "success",
    }
    bridge_job = {
        "id": 903,
        "name": POST_MERGE_REQUIRED_JOB_NAME,
        "status": "completed",
        "conclusion": "success",
    }

    class _PostMergeEvidenceApi(GitHubApi):
        def __init__(
            self,
            *,
            move_main: bool = False,
            drift_tree: bool = False,
            bridge_rows: list[dict[str, Any]] | None = None,
            required_job: dict[str, Any] | None = None,
        ) -> None:
            self.move_main = move_main
            self.drift_tree = drift_tree
            self.bridge_rows = [bridge_run] if bridge_rows is None else bridge_rows
            self.required_job = bridge_job if required_job is None else required_job

        def get(self, path: str) -> Any:
            if path == f"/git/commits/{merge_sha}":
                return {
                    "parents": [{"sha": base_sha}, {"sha": head_sha}],
                    "tree": {"sha": "5" * 40 if self.drift_tree else source_tree},
                }
            if path == f"/git/commits/{head_sha}":
                return {"tree": {"sha": source_tree}}
            if path == "/branches/main":
                return {"commit": {"sha": "7" * 40 if self.move_main else merge_sha}}
            expected_runs = (
                f"/actions/workflows/{POST_MERGE_BRIDGE_WORKFLOW}/runs"
                f"?head_sha={merge_sha}&event={POST_MERGE_BRIDGE_EVENT}"
                f"&per_page={POST_MERGE_BRIDGE_PAGE_SIZE}&page=1"
            )
            if path == expected_runs:
                return {"workflow_runs": self.bridge_rows}
            if path == (
                f"/actions/runs/{bridge_run['id']}/jobs"
                f"?filter=latest&per_page={POST_MERGE_BRIDGE_MAX_JOBS}"
            ):
                jobs = [] if self.required_job is None else [self.required_job]
                return {"total_count": len(jobs), "jobs": jobs}
            raise AutohealError(f"unexpected post-merge self-test GET path: {path}")

    post_merge_api = _PostMergeEvidenceApi()
    selected_bridge = _select_post_merge_bridge(post_merge_api, merge_sha)
    if selected_bridge != {"run": bridge_run, "requiredJob": bridge_job}:
        raise AutohealError("canonical accepted-main post-merge bridge evidence was not selected")

    skipped_api = _PostMergeEvidenceApi(
        required_job={**bridge_job, "conclusion": "skipped"},
    )
    if _select_post_merge_bridge(skipped_api, merge_sha) is not None:
        raise AutohealError("skipped post-merge bridge gate was accepted as terminal evidence")

    failed_api = _PostMergeEvidenceApi(
        required_job={**bridge_job, "conclusion": "failure"},
    )
    try:
        _select_post_merge_bridge(failed_api, merge_sha)
    except AutohealError as exc:
        if "required-gate job completed non-successfully" not in str(exc):
            raise AutohealError("failed post-merge bridge gate failed unexpectedly") from exc
    else:
        raise AutohealError("failed post-merge bridge gate was accepted")

    class _DuplicatePostMergeEvidenceApi(_PostMergeEvidenceApi):
        def get(self, path: str) -> Any:
            if path == (
                f"/actions/runs/904/jobs?filter=latest&per_page={POST_MERGE_BRIDGE_MAX_JOBS}"
            ):
                return {
                    "total_count": 1,
                    "jobs": [{**bridge_job, "id": 905}],
                }
            return super().get(path)

    duplicate_api = _DuplicatePostMergeEvidenceApi(
        bridge_rows=[bridge_run, {**bridge_run, "id": 904}],
    )
    try:
        _select_post_merge_bridge(duplicate_api, merge_sha)
    except AutohealError as exc:
        if "ambiguous post-merge bridge evidence" not in str(exc):
            raise AutohealError("duplicate post-merge bridge evidence failed unexpectedly") from exc
    else:
        raise AutohealError("duplicate post-merge bridge evidence was accepted")

    evidence = _finalize_post_merge_evidence(
        post_merge_api,
        {"sha": merge_sha},
        {"baseSha": base_sha, "headSha": head_sha},
        config,
    )
    if evidence != {
        "mergeSha": merge_sha,
        "sourceTreeSha": source_tree,
        "postMergeBinding": ("exact-current-main-parents-validated-source-tree-validation-pending"),
    }:
        raise AutohealError("post-merge structural binding evidence payload drifted")

    drift_tree_api = _PostMergeEvidenceApi(drift_tree=True)
    try:
        _finalize_post_merge_evidence(
            drift_tree_api,
            {"sha": merge_sha},
            {"baseSha": base_sha, "headSha": head_sha},
            config,
        )
    except AutohealError as exc:
        if "merge tree differs from the validated repair head tree" not in str(exc):
            raise AutohealError("post-merge tree-drift guard changed semantics") from exc
    else:
        raise AutohealError("drifted post-merge source tree was accepted")

    moved_api = _PostMergeEvidenceApi(move_main=True)
    try:
        _finalize_post_merge_evidence(
            moved_api,
            {"sha": merge_sha},
            {"baseSha": base_sha, "headSha": head_sha},
            config,
        )
    except AutohealError as exc:
        expected = (
            f"main advanced during guarded security merge: expected {merge_sha}, got {'7' * 40}"
        )
        if str(exc) != expected:
            raise AutohealError("moved-main post-merge guard changed semantics") from exc
    else:
        raise AutohealError("moved main was accepted as post-merge binding authority")

    stale_lifecycle = {"state": "open", "draft": False, "mergeable": False}
    try:
        _require_repair_lifecycle(
            stale_lifecycle,
            {"base": "a" * 40},
            base_sha="a" * 40,
            main_sha="c" * 40,
        )
    except PolicyBlock as exc:
        if str(exc) != STALE_REPAIR_POLICY_REASON:
            raise AutohealError("stale repair lifecycle ordering changed") from exc
    else:
        raise AutohealError("stale repair did not fail as stale")

    if (
        _repair_waiting_log_reason(PolicyBlock(STALE_REPAIR_POLICY_REASON))
        != REPAIR_WAITING_LOG_STALE
        or _repair_waiting_log_reason(PolicyBlock("untrusted diagnostic detail"))
        != REPAIR_WAITING_LOG_BLOCKED
        or AUTOFIX_PENDING_LOG_REASON != "provider-pending"
    ):
        raise AutohealError("repair-waiting diagnostic redaction changed semantics")

    try:
        _require_repair_lifecycle(
            stale_lifecycle,
            {"base": "c" * 40},
            base_sha="c" * 40,
            main_sha="c" * 40,
        )
    except PolicyBlock as exc:
        if str(exc) != "generated repair PR is not definitively mergeable":
            raise AutohealError("repair mergeability guard changed semantics") from exc
    else:
        raise AutohealError("current non-mergeable repair did not fail closed")

    errors = validate_config(config)
    if errors:
        raise AutohealError("security auto-heal config self-test failed: " + "; ".join(errors))

    marker = _marker(
        {
            "version": 1,
            "alert": 7,
            "base": "a" * 40,
            "head": "b" * 40,
            "fingerprint": "c" * 64,
        }
    )
    parsed = _parse_marker(marker)
    if parsed is None or parsed.get("alert") != 7:
        raise AutohealError("auto-heal marker round-trip failed")

    stale_marker_metadata = {
        "version": 1,
        "alert": 7,
        "attempt": 1,
        "base": "a" * 40,
        "head": "b" * 40,
        "fingerprint": "c" * 64,
        "generator": "deterministic",
        "path": "examples/reference_sut/app.py",
        "rule": "py/reflective-xss",
        "severity": 7.0,
        "strategy": REFERENCE_SUT_REFLECTIVE_XSS_STRATEGY,
    }
    stale_body = _marker(stale_marker_metadata) + "\nGenerated repair."
    superseded_body = _with_stale_supersession_marker(
        stale_body,
        stale_marker_metadata,
        "d" * 40,
    )
    superseded_marker = _parse_marker(superseded_body)
    if (
        superseded_marker is None
        or superseded_marker.get("supersessionReason") != STALE_SUPERSESSION_REASON
        or superseded_marker.get("supersededByMain") != "d" * 40
    ):
        raise AutohealError("stale repair supersession marker binding failed")

    def _closed_repair_row(
        number: int,
        *,
        head: str,
        base: str,
        body: str,
        closed_at: str,
    ) -> dict[str, Any]:
        return {
            "number": number,
            "state": "closed",
            "merged_at": None,
            "closed_at": closed_at,
            "user": {"login": AUTOHEAL_AUTHOR_LOGIN, "id": AUTOHEAL_AUTHOR_USER_ID},
            "head": {"ref": f"{BRANCH_PREFIX}7-{head[:12]}", "sha": head},
            "base": {"sha": base},
            "body": body,
        }

    explicit_metadata = dict(stale_marker_metadata)
    explicit_metadata["head"] = "1" * 40
    explicit_metadata["supersessionReason"] = STALE_SUPERSESSION_REASON
    explicit_metadata["supersededByMain"] = "f" * 40
    refreshed_base_metadata = dict(stale_marker_metadata)
    refreshed_base_metadata["head"] = "6" * 40
    refreshed_base_metadata["supersessionReason"] = STALE_SUPERSESSION_REASON
    refreshed_base_metadata["supersededByMain"] = "f" * 40
    unrelated_base_metadata = dict(stale_marker_metadata)
    unrelated_base_metadata["head"] = "7" * 40
    unrelated_base_metadata["supersessionReason"] = STALE_SUPERSESSION_REASON
    unrelated_base_metadata["supersededByMain"] = "f" * 40
    wrong_run_revision_metadata = dict(stale_marker_metadata)
    wrong_run_revision_metadata["head"] = "8" * 40
    wrong_run_revision_metadata["supersessionReason"] = STALE_SUPERSESSION_REASON
    wrong_run_revision_metadata["supersededByMain"] = "f" * 40
    legacy_record = LEGACY_STALE_SUPERSESSIONS[207]
    legacy_metadata = dict(stale_marker_metadata)
    legacy_metadata["base"] = legacy_record["base"]
    legacy_metadata["head"] = legacy_record["head"]
    legacy_metadata["fingerprint"] = legacy_record["fingerprint"]
    future_metadata = dict(stale_marker_metadata)
    future_metadata["head"] = "3" * 40
    human_metadata = dict(stale_marker_metadata)
    human_metadata["head"] = "4" * 40
    forged_metadata = dict(stale_marker_metadata)
    forged_metadata["head"] = "5" * 40
    forged_metadata["supersessionReason"] = STALE_SUPERSESSION_REASON
    forged_metadata["supersededByMain"] = "f" * 40

    attempt_rows = [
        _closed_repair_row(
            101,
            head="1" * 40,
            base="a" * 40,
            body=_marker(explicit_metadata),
            closed_at="2026-09-23T00:20:00Z",
        ),
        _closed_repair_row(
            106,
            head="6" * 40,
            base="f" * 40,
            body=_marker(refreshed_base_metadata),
            closed_at="2026-09-23T00:20:00Z",
        ),
        _closed_repair_row(
            107,
            head="7" * 40,
            base="e" * 40,
            body=_marker(unrelated_base_metadata),
            closed_at="2026-09-23T00:20:00Z",
        ),
        _closed_repair_row(
            108,
            head="8" * 40,
            base="f" * 40,
            body=_marker(wrong_run_revision_metadata),
            closed_at="2026-09-23T00:20:00Z",
        ),
        _closed_repair_row(
            207,
            head=legacy_record["head"],
            base=legacy_record["base"],
            body=_marker(legacy_metadata),
            closed_at=legacy_record["closedAt"],
        ),
        _closed_repair_row(
            103,
            head="3" * 40,
            base="a" * 40,
            body=_marker(future_metadata),
            closed_at="2026-09-23T00:20:00Z",
        ),
        _closed_repair_row(
            104,
            head="4" * 40,
            base="a" * 40,
            body=_marker(human_metadata),
            closed_at="2026-09-23T00:10:00Z",
        ),
        _closed_repair_row(
            105,
            head="5" * 40,
            base="a" * 40,
            body=_marker(forged_metadata),
            closed_at="2026-09-23T00:20:00Z",
        ),
    ]
    explicit_certificate = _stale_supersession_certificate(
        explicit_metadata,
        101,
        "f" * 40,
        workflow_run_id=9001,
        workflow_run_attempt=1,
    )
    explicit_comment = {
        "id": 9001,
        "body": _stale_supersession_comment(explicit_certificate),
        "user": {"login": GITHUB_ACTIONS_LOGIN, "id": GITHUB_ACTIONS_USER_ID},
        "created_at": "2026-09-23T00:19:59Z",
        "updated_at": "2026-09-23T00:19:59Z",
    }
    refreshed_base_certificate = _stale_supersession_certificate(
        refreshed_base_metadata,
        106,
        "f" * 40,
        workflow_run_id=9002,
        workflow_run_attempt=1,
    )
    refreshed_base_comment = {
        "id": 9002,
        "body": _stale_supersession_comment(refreshed_base_certificate),
        "user": {"login": GITHUB_ACTIONS_LOGIN, "id": GITHUB_ACTIONS_USER_ID},
        "created_at": "2026-09-23T00:19:59Z",
        "updated_at": "2026-09-23T00:19:59Z",
    }
    unrelated_base_certificate = _stale_supersession_certificate(
        unrelated_base_metadata,
        107,
        "f" * 40,
        workflow_run_id=9003,
        workflow_run_attempt=1,
    )
    unrelated_base_comment = {
        "id": 9003,
        "body": _stale_supersession_comment(unrelated_base_certificate),
        "user": {"login": GITHUB_ACTIONS_LOGIN, "id": GITHUB_ACTIONS_USER_ID},
        "created_at": "2026-09-23T00:19:59Z",
        "updated_at": "2026-09-23T00:19:59Z",
    }
    wrong_run_revision_certificate = _stale_supersession_certificate(
        wrong_run_revision_metadata,
        108,
        "f" * 40,
        workflow_run_id=9004,
        workflow_run_attempt=1,
    )
    wrong_run_revision_comment = {
        "id": 9004,
        "body": _stale_supersession_comment(wrong_run_revision_certificate),
        "user": {"login": GITHUB_ACTIONS_LOGIN, "id": GITHUB_ACTIONS_USER_ID},
        "created_at": "2026-09-23T00:19:59Z",
        "updated_at": "2026-09-23T00:19:59Z",
    }

    class _AttemptAccountingApi(GitHubApi):
        def __init__(self) -> None:
            pass

        def get(self, path: str) -> Any:
            run_match = re.fullmatch(r"/actions/runs/(9001|9002|9003|9004)", path)
            if run_match is not None:
                run_id = int(run_match.group(1))
                return {
                    "id": run_id,
                    "workflow_id": SECURITY_AUTOHEAL_WORKFLOW_ID,
                    "path": SECURITY_AUTOHEAL_WORKFLOW_PATH,
                    "run_attempt": 1,
                    "event": "schedule",
                    "head_branch": "main",
                    "head_sha": ("e" if run_id == 9004 else "f") * 40,
                    "status": "completed",
                    "conclusion": "success",
                }
            raise AutohealError(f"unexpected attempt-accounting GET path: {path}")

        def list_all(
            self,
            path: str,
            *,
            max_pages: int = 10,
            max_items: int | None = None,
        ) -> list[dict[str, Any]]:
            if path == "/pulls?state=closed&sort=updated&direction=desc":
                if max_pages != CLOSED_REPAIR_HISTORY_MAX_PAGES:
                    raise AutohealError("attempt-accounting pull pagination bound changed")
                return attempt_rows
            comment_match = re.fullmatch(r"/issues/([0-9]+)/comments", path)
            if comment_match is not None:
                if max_pages != 2:
                    raise AutohealError("attempt-accounting comment pagination bound changed")
                number = int(comment_match.group(1))
                if number == 101:
                    return [explicit_comment]
                if number == 106:
                    return [refreshed_base_comment]
                if number == 107:
                    return [unrelated_base_comment]
                if number == 108:
                    return [wrong_run_revision_comment]
                return []
            match = re.fullmatch(r"/issues/([0-9]+)/events", path)
            if match is None or max_pages != 2:
                raise AutohealError(f"unexpected attempt-accounting API path: {path}")
            number = int(match.group(1))
            actor = (
                {"login": "portyu9", "id": 35150859}
                if number == 104
                else {"login": GITHUB_ACTIONS_LOGIN, "id": GITHUB_ACTIONS_USER_ID}
            )
            row = next((item for item in attempt_rows if item["number"] == number), None)
            if row is None:
                raise AutohealError(f"unexpected attempt-accounting issue number: {number}")
            return [
                {
                    "id": number,
                    "event": "closed",
                    "created_at": row["closed_at"],
                    "actor": actor,
                }
            ]

    counted = _attempt_count(
        _AttemptAccountingApi(),
        7,
        REFERENCE_SUT_REFLECTIVE_XSS_STRATEGY,
        "f" * 40,
    )
    if counted != 5:
        raise AutohealError(
            f"stale supersession attempt accounting changed: expected 5 counted attempts, got {counted}"
        )

    _validate_api_path(f"/compare/{'a' * 40}...{'b' * 40}")
    for unsafe_path in (
        "../outside",
        "/repos/../outside",
        "/repos/%2e%2e/outside",
        "//example.invalid/repos/portyu9/ai-qa-automation",
        "/repos\\outside",
    ):
        try:
            _validate_api_path(unsafe_path)
        except AutohealError:
            pass
        else:
            raise AutohealError(f"unsafe GitHub API path passed validation: {unsafe_path}")

    if _security_severity({"rule": {"security_severity_level": "high"}}) != 7.0:
        raise AutohealError("REST security severity level mapping self-test failed")
    if _security_severity({"rule": {"security_severity": "7.8"}}) != 7.8:
        raise AutohealError("numeric security severity compatibility self-test failed")
    try:
        _security_severity({"rule": {"security_severity_level": "warning"}})
    except PolicyBlock:
        pass
    else:
        raise AutohealError("unsupported security severity level did not fail closed")

    original_root = globals()["ROOT"]
    try:
        with tempfile.TemporaryDirectory(prefix="security-autoheal-selftest-") as temporary:
            root = Path(temporary)
            globals()["ROOT"] = root

            permission_path = root / "tests" / "example.py"
            permission_path.parent.mkdir(parents=True)
            permission_path.write_text(
                "def wrapped_open(path: object, flags: int, mode: int = 0o777) -> int:\n"
                "    return 1\n",
                encoding="utf-8",
            )
            permission = _deterministic_repair(
                {
                    "rule": "py/overly-permissive-file",
                    "path": "tests/example.py",
                    "line": 1,
                }
            )
            if permission is None or "0o600" not in permission or "0o777" in permission:
                raise AutohealError("permission repair recipe self-test failed")

            for relative, (old, new) in DETERMINISTIC_LOG_REPAIRS.items():
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(old + "\n", encoding="utf-8")
                repaired = _deterministic_repair(
                    {
                        "rule": "py/clear-text-logging-sensitive-data",
                        "path": relative,
                        "line": 1,
                    }
                )
                if repaired is None or old in repaired or new not in repaired:
                    raise AutohealError(f"logging repair recipe self-test failed: {relative}")
    finally:
        globals()["ROOT"] = original_root

    if _model_path_allowed(".github/workflows/ci.yml", config):
        raise AutohealError("model autofix authority expanded into .github")
    if not _model_path_allowed("tests/unit/test_example.py", config):
        raise AutohealError("model autofix authority unexpectedly excludes tests")
    if not _is_deterministic_only("scripts/verify_ci_contract.py", config):
        raise AutohealError("CI verifier must remain deterministic-only repair authority")
    canonical_generated = {
        "user": {"login": AUTOHEAL_AUTHOR_LOGIN, "id": AUTOHEAL_AUTHOR_USER_ID},
        "head": {"ref": f"{BRANCH_PREFIX}7-{'c' * 64}-a1"},
        "body": marker,
    }
    legacy_generated = {
        "user": {"login": GITHUB_ACTIONS_LOGIN, "id": GITHUB_ACTIONS_USER_ID},
        "head": {"ref": f"{BRANCH_PREFIX}7-{'c' * 64}-a1"},
        "body": marker,
    }
    spoofed = {
        "user": {"login": "attacker", "id": 1},
        "head": {"ref": f"{BRANCH_PREFIX}7-{'c' * 64}-a1"},
        "body": marker,
    }
    if _generated_repairs([canonical_generated]) != [canonical_generated]:
        raise AutohealError("canonical App-authored generated repair was not discovered")
    if _generated_repairs([legacy_generated]) or _generated_repairs([spoofed]):
        raise AutohealError("non-App PR retained generated-repair admission")
    if _legacy_generated_repairs([legacy_generated]) != [legacy_generated]:
        raise AutohealError("legacy GitHub Actions repair was not isolated for cleanup")
    print("security-autoheal self-test: ok")


def main() -> None:
    parser = argparse.ArgumentParser(description="Fail-closed exact-subject CodeQL auto-heal")
    parser.add_argument("--validate-config", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--plan-routes", action="store_true")
    parser.add_argument("--route-plan-output", type=Path)
    parser.add_argument("--reconcile", action="store_true")
    parser.add_argument("--allow-merge", action="store_true")
    parser.add_argument("--approve-owner-review", action="store_true")
    parser.add_argument("--github-output")
    parser.add_argument("--merge-approved-pr", type=int)
    parser.add_argument("--route-plan", type=Path)
    parser.add_argument("--route-artifact-id", type=int)
    parser.add_argument("--route-artifact-name")
    parser.add_argument("--route-artifact-digest")
    parser.add_argument("--reconcile-output", type=Path)
    args = parser.parse_args()
    if args.github_output and not args.approve_owner_review:
        parser.error("--github-output requires --approve-owner-review")
    if args.reconcile_output is not None and not args.reconcile:
        parser.error("--reconcile-output requires --reconcile")

    isolated_extras = (
        args.validate_config,
        args.self_test,
        args.plan_routes,
        args.route_plan_output is not None,
        args.reconcile,
        args.allow_merge,
        args.route_plan is not None,
        args.route_artifact_id is not None,
        args.route_artifact_name is not None,
        args.route_artifact_digest is not None,
        args.reconcile_output is not None,
    )
    if args.approve_owner_review and (any(isolated_extras) or args.merge_approved_pr is not None):
        parser.error("--approve-owner-review must be an isolated controller mode")
    if args.merge_approved_pr is not None and (any(isolated_extras) or args.approve_owner_review):
        parser.error("--merge-approved-pr must be an isolated controller mode")

    config = load_config()
    if args.validate_config:
        print("security-autoheal config: valid")
    if args.self_test:
        selftest(config)
    if args.plan_routes:
        if args.route_plan_output is None:
            parser.error("--plan-routes requires --route-plan-output")
        plan_routes(config, args.route_plan_output)
    if args.approve_owner_review:
        publish_security_owner_review(config, github_output=args.github_output)
        return
    if args.merge_approved_pr is not None:
        merge_approved_security_repair(config, pr_number=args.merge_approved_pr)
        return
    if args.reconcile:
        if (
            args.route_plan is None
            or args.route_artifact_id is None
            or args.route_artifact_name is None
            or args.route_artifact_digest is None
        ):
            parser.error(
                "--reconcile requires --route-plan, --route-artifact-id, "
                "--route-artifact-name, and --route-artifact-digest"
            )
        try:
            reconcile(
                config,
                allow_merge=args.allow_merge,
                route_plan_path=args.route_plan,
                route_artifact_id=args.route_artifact_id,
                route_artifact_name=args.route_artifact_name,
                route_artifact_digest=args.route_artifact_digest,
            )
        except SupersededRoutePlan:
            print(json.dumps({"decision": "authenticated-route-plan-superseded", "active": False}))
            _publish_route_reconcile_output(args.reconcile_output, active=False)
        else:
            _publish_route_reconcile_output(args.reconcile_output, active=bool(config["enabled"]))
    if not (
        args.validate_config
        or args.self_test
        or args.plan_routes
        or args.reconcile
        or args.approve_owner_review
        or args.merge_approved_pr is not None
    ):
        parser.error(
            "choose --validate-config, --self-test, --plan-routes, --reconcile, "
            "--approve-owner-review, or --merge-approved-pr"
        )


if __name__ == "__main__":
    main()
