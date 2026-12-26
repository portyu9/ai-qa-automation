from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

# Preserve the complete accepted 20-workflow verifier byte-for-byte. The sole
# admission delta is the two exact, separately validated branch-hygiene workflows.
_ACCEPTED_PATH = Path(__file__).with_name("ci_contract_dependency_lanes.py")
_ACCEPTED_BLOB = "213823cb0ce3c44c82034a71e560da36814eb348"  # pragma: allowlist secret


def _read_reviewed_file(path: Path, *, maximum: int) -> str:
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


def _authority_blob(text: str) -> str:
    data = text.encode("utf-8")
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()


if _authority_blob(_read_reviewed_file(_ACCEPTED_PATH, maximum=256 * 1024)) != _ACCEPTED_BLOB:
    raise ValueError("accepted dependency-lane CI contract differs from reviewed authority")
_ACCEPTED_SPEC = importlib.util.spec_from_file_location(
    "aiqa_ci_contract_dependency_lanes", _ACCEPTED_PATH
)
if _ACCEPTED_SPEC is None or _ACCEPTED_SPEC.loader is None:
    raise RuntimeError("unable to load accepted dependency-lane CI contract")
_accepted = importlib.util.module_from_spec(_ACCEPTED_SPEC)
sys.modules[_ACCEPTED_SPEC.name] = _accepted
_ACCEPTED_SPEC.loader.exec_module(_accepted)

_HYGIENE_WORKFLOW_STRUCTURES = {
    "merged-branch-hygiene.yml": "77c9ab312361bfff2cc2705c9c338d7e05fd016a",  # pragma: allowlist secret — public workflow structure hash
    "merged-branch-hygiene-pr.yml": "a2811554467c0f66886ff2fa45192079d8216802",  # pragma: allowlist secret — public workflow structure hash
}
_HYGIENE_SCRIPT_BLOBS = {
    "merged_branch_hygiene.py": "55e66252345e5483c89443cfa5243b0ddc05ec83",  # pragma: allowlist secret
    "merged_branch_hygiene_selfcheck.py": "14eb85ae26ce608dbb643241f5e56a5b99d3a5a3",  # pragma: allowlist secret
}
_accepted.EXPECTED_WORKFLOW_NAMES = _accepted.EXPECTED_WORKFLOW_NAMES | set(
    _HYGIENE_WORKFLOW_STRUCTURES
)
_accepted.EXPECTED_WORKFLOW_COUNT = len(_accepted.EXPECTED_WORKFLOW_NAMES)
_accepted.MAX_WORKFLOW_ENTRIES = _accepted.EXPECTED_WORKFLOW_COUNT

# Preserve the accepted public/private verifier API used by adversarial tests.
for _export in dir(_accepted):
    if not _export.startswith("__"):
        globals()[_export] = getattr(_accepted, _export)
del _export


def _verify_merged_branch_hygiene(root: Path) -> dict[str, Any]:
    base = _accepted._trusted_auto._base
    for name, expected in _HYGIENE_WORKFLOW_STRUCTURES.items():
        text = _read_reviewed_file(root / ".github" / "workflows" / name, maximum=16 * 1024)
        if base._workflow_structure_sha1(text) != expected:
            raise ValueError(f"{name}: unreviewed branch-hygiene workflow authority")
    for name, expected in _HYGIENE_SCRIPT_BLOBS.items():
        text = _read_reviewed_file(root / ".github" / "scripts" / name, maximum=64 * 1024)
        if _authority_blob(text) != expected:
            raise ValueError(f"{name}: unreviewed branch-hygiene controller authority")
    return {
        "controller": "exact-reviewed-default-branch-controller",
        "candidate_evidence": "separate-read-only-pr-self-test",
        "deletion": "merged-ancestor-only-exact-ref-and-head-lease",
        "merge_or_approval_authority": False,
    }


def verify_ci_contract(root: Path) -> dict[str, Any]:
    # The accepted verifier still enforces exact inventory, global action-pin
    # consistency, every existing workflow contract and every frozen authority.
    report = _accepted.verify_ci_contract(root)
    report["workflows"]["merged_branch_hygiene"] = _verify_merged_branch_hygiene(root)
    return report


def main() -> None:
    verify_ci_contract(Path(__file__).resolve().parents[1])
    print(json.dumps({"schema_version": 1, "result": "PASS", "verifier": "ci-contract"}))


if __name__ == "__main__":
    main()
