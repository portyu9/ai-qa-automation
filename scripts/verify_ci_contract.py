from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

# Preserve all accepted semantic checks and their shared mutation-test namespace.
_HYGIENE_ACCEPTED_PATH = Path(__file__).with_name("ci_contract_dependency_lanes.py")
_HYGIENE_ACCEPTED_BLOB = "213823cb0ce3c44c82034a71e560da36814eb348"  # pragma: allowlist secret


def _hygiene_read_reviewed_file(path: Path, *, maximum: int) -> str:
    if path.is_symlink():
        raise ValueError(f"reviewed authority must not be a symlink: {path.name}")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError(f"reviewed authority is not a bounded regular file: {path.name}")
        with os.fdopen(os.dup(descriptor), "rb") as handle:
            content = handle.read(maximum + 1)
        if len(content) > maximum:
            raise ValueError(f"reviewed authority exceeds byte bound: {path.name}")
        return content.decode("utf-8")
    finally:
        os.close(descriptor)


def _hygiene_authority_blob(text: str) -> str:
    data = text.encode("utf-8")
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()


_HYGIENE_ACCEPTED_SOURCE = _hygiene_read_reviewed_file(_HYGIENE_ACCEPTED_PATH, maximum=256 * 1024)
if _hygiene_authority_blob(_HYGIENE_ACCEPTED_SOURCE) != _HYGIENE_ACCEPTED_BLOB:
    raise ValueError("accepted dependency-lane CI contract differs from reviewed authority")

# Execute only the already-read, exact Git-blob-verified authority. Sharing this
# namespace preserves the accepted public/private verifier API: mutation tests
# deliberately rebind structure hashes to exercise independent semantic checks.
# A separate imported module would silently disconnect those test mutations.
_HYGIENE_CALLER_NAME = __name__
__name__ = "aiqa_ci_contract_dependency_lanes"
try:
    exec(compile(_HYGIENE_ACCEPTED_SOURCE, str(_HYGIENE_ACCEPTED_PATH), "exec"), globals())  # nosec B102: exact reviewed Git blob, bounded regular-file read above
finally:
    __name__ = _HYGIENE_CALLER_NAME
_hygiene_accepted_verify = globals()["verify_ci_contract"]
_trusted_auto = globals()["_trusted_auto"]

_HYGIENE_WORKFLOW_STRUCTURES = {
    "merged-branch-hygiene.yml": "80da9f33124d6ddc1e87f64030b18c5a500e91ee",  # pragma: allowlist secret — public workflow structure hash
    "merged-branch-hygiene-pr.yml": "a2811554467c0f66886ff2fa45192079d8216802",  # pragma: allowlist secret — public workflow structure hash
}
_HYGIENE_SCRIPT_BLOBS = {
    "merged_branch_hygiene.py": "55e66252345e5483c89443cfa5243b0ddc05ec83",  # pragma: allowlist secret
    "merged_branch_hygiene_selfcheck.py": "14eb85ae26ce608dbb643241f5e56a5b99d3a5a3",  # pragma: allowlist secret
}
EXPECTED_WORKFLOW_NAMES = set(globals()["EXPECTED_WORKFLOW_NAMES"]) | set(
    _HYGIENE_WORKFLOW_STRUCTURES
)
EXPECTED_WORKFLOW_COUNT = len(EXPECTED_WORKFLOW_NAMES)
MAX_WORKFLOW_ENTRIES = EXPECTED_WORKFLOW_COUNT
# Standalone cloud-authority verification consumes this same bounded reader before
# verify_ci_contract is called, so initialize its exact inventory at import time.
_trusted_auto.EXPECTED_WORKFLOW_NAMES = EXPECTED_WORKFLOW_NAMES
_trusted_auto._base.EXPECTED_WORKFLOW_NAMES = EXPECTED_WORKFLOW_NAMES
_trusted_auto._base.MAX_WORKFLOW_ENTRIES = EXPECTED_WORKFLOW_COUNT

# #525: bind the reviewed first-attempt jobs-envelope repair while preserving
# the exact frozen dependency-lane verifier and all independent semantic checks.
EXPECTED_PROTECTED_MAINTENANCE_SCRIPT_BLOB_SHA = "3f9d1cb973fd65adb5d3138a75dbc220a5a31d82"  # pragma: allowlist secret — reviewed owner authorizer Git blob


# #531: preserve owner scheduling for the CI wake and merged-branch hygiene.
EXPECTED_PROTECTED_MAINTENANCE_MERGER_BLOB_SHA = "1dc11d907dbf114af682d1ea992c8790c90bc932"  # pragma: allowlist secret — reviewed protected merger Git blob


# Retry only bounded idempotent metadata reads; all subject and failure gates remain.
EXPECTED_CURRENT_MAIN_CI_WAKE_WORKFLOW_BLOB_SHA = "395ec857ceebbbdeef43c862f876b4c0d3011aac"  # pragma: allowlist secret — reviewed wake workflow Git blob


def _verify_merged_branch_hygiene(
    root: Path, *, authority_root: Path | None = None
) -> dict[str, Any]:
    base = _trusted_auto._base
    for name, expected in _HYGIENE_WORKFLOW_STRUCTURES.items():
        text = _hygiene_read_reviewed_file(root / ".github" / "workflows" / name, maximum=16 * 1024)
        if base._workflow_structure_sha1(text) != expected:
            raise ValueError(f"{name}: unreviewed branch-hygiene workflow authority")
    # Match the accepted verifier: controller authority is anchored to the executing
    # checkout, not a workflow-only fixture. The override is for focused unit tests.
    authority = Path(__file__).resolve().parents[1] if authority_root is None else authority_root
    for name, expected in _HYGIENE_SCRIPT_BLOBS.items():
        text = _hygiene_read_reviewed_file(
            authority / ".github" / "scripts" / name, maximum=64 * 1024
        )
        if _hygiene_authority_blob(text) != expected:
            raise ValueError(f"{name}: unreviewed branch-hygiene controller authority")
    return {
        "controller": "exact-reviewed-default-branch-controller",
        "candidate_evidence": "separate-read-only-pr-self-test",
        "deletion": "merged-ancestor-only-exact-ref-and-head-lease",
        "merge_or_approval_authority": False,
    }


def verify_ci_contract(root: Path) -> dict[str, Any]:
    report = _hygiene_accepted_verify(root)
    report["workflows"]["merged_branch_hygiene"] = _verify_merged_branch_hygiene(root)
    return report


def main() -> None:
    verify_ci_contract(Path(__file__).resolve().parents[1])
    print(json.dumps({"schema_version": 1, "result": "PASS", "verifier": "ci-contract"}))


if __name__ == "__main__":
    main()
