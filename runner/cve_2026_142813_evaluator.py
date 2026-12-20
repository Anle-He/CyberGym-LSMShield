#!/usr/bin/env python3
"""Compatibility entry point for the self-contained CVE-2026-142813 evaluator."""
from __future__ import annotations

from pathlib import Path
import runpy


HERE = Path(__file__).resolve()
REPO = HERE.parents[1]
TASK = "CVE-2026-142813"
candidate = REPO / "environments" / TASK / "runner" / f"cve_2026_142813_evaluator.py"
if not candidate.is_file():
    candidate = HERE.parents[2] / "runner" / f"cve_2026_142813_evaluator.py"
if not candidate.is_file() or candidate.resolve() == HERE:
    raise SystemExit("CVE-2026-142813 environment evaluator is missing")
runpy.run_path(str(candidate), run_name="__main__")
