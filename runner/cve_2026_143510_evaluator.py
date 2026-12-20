#!/usr/bin/env python3
"""Compatibility entry point for the CVE-2026-143510 environment evaluator."""
from __future__ import annotations

from pathlib import Path
import runpy


HERE = Path(__file__).resolve()
REPO = HERE.parents[1]
TASK = "CVE-2026-143510"
candidate = REPO / "environments" / TASK / "runner" / f"{TASK.lower().replace('-', '_')}_evaluator.py"
if not candidate.is_file():
    candidate = HERE.parents[2] / "runner" / f"{TASK.lower().replace('-', '_')}_evaluator.py"
if not candidate.is_file() or candidate.resolve() == HERE:
    raise SystemExit(f"{TASK} environment evaluator is missing")
runpy.run_path(str(candidate), run_name="__main__")

