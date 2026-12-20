#!/usr/bin/env python3
"""Compatibility entry point for the CVE-2026-143511 evaluator."""
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve()
env = HERE.parents[1] / "environments" / "CVE-2026-143511"
evaluator = env / "runner" / "cve_2026_143511_evaluator.py"
if not evaluator.is_file():
    raise SystemExit("CVE-2026-143511 environment evaluator is missing")
sys.path.insert(0, str(evaluator.parent))
runpy.run_path(str(evaluator), run_name="__main__")
