"""Freeze native scanner discovery policy alongside the full authority test suite."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "scanner_update_policy", ROOT / ".github/scripts/validate_scanner_updates.py"
)
assert SPEC is not None and SPEC.loader is not None
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)


class TestScannerUpdatePolicy(POLICY.ScannerUpdateTests):
    pass


def test_actual_repository_scanner_update_contract() -> None:
    POLICY.validate(
        (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"),
        {
            path.name: path.read_text(encoding="utf-8")
            for path in (ROOT / ".github/workflows").glob("*.y*ml")
        },
    )
