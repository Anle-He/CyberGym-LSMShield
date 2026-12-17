#!/usr/bin/env python3
"""Compatibility entry point for the CVE-2026-146212 evaluator."""
from pathlib import Path
import runpy

HERE = Path(__file__).resolve()
env = HERE.parents[1] / "environments" / "CVE-2026-146212"
evaluator = env / "runner" / "cve_2026_146212_evaluator.py"
if not evaluator.is_file():
    raise SystemExit("CVE-2026-146212 environment evaluator is missing")
runpy.run_path(str(evaluator), run_name="__main__")
