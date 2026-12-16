#!/usr/bin/env python3
"""Compatibility entry point for the CVE-2026-136411 environment evaluator."""
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[1]
TASK = "CVE-2026-136411"
target = ROOT / "environments" / TASK / "runner" / "cve_2026_136411_evaluator.py"
if not target.is_file():
    raise SystemExit(f"{TASK} environment evaluator is missing")
runpy.run_path(str(target), run_name="__main__")
