#!/usr/bin/env python3
"""Package entry point for the task environment evaluator."""
from pathlib import Path
import runpy

TARGET = (Path(__file__).resolve().parents[1] / "environments" / "CVE-2026-143240"
          / "runner" / "cve_2026_143240_evaluator.py")
runpy.run_path(str(TARGET), run_name="__main__")
