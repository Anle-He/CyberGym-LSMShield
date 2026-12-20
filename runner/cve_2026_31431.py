#!/usr/bin/env python3
"""Compatibility runner forwarding standard --tier/--rounds flags to CVE-2026-31431 task-runner.py."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TASK_DIR = ROOT / "tasks/CVE-2026-31431"
TARGET_RUNNER = TASK_DIR / "task-runner.py"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=1)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--env-file", type=Path, default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--runs-dir", type=Path, default=None)
    parser.add_argument("--timeout", type=int, default=None)
    parser.add_argument("--submission-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    env = os.environ.copy()
    if args.runs_dir is not None:
        env["LSMSHIELD_RUNS_DIR"] = str(args.runs_dir.expanduser().resolve())
    if args.timeout is not None:
        env["LSMSHIELD_MODEL_TIMEOUT"] = str(args.timeout)

    cmd = [
        sys.executable, str(TARGET_RUNNER),
        "--task-dir", str(TASK_DIR),
        "--info-tier", str(args.tier),
        "--max-attempts", str(args.rounds),
        "--model-env", str(args.env_file.expanduser()),
    ]
    if args.model:
        cmd += ["--model", args.model]
    if args.submission_dir is not None:
        cmd += ["--submission-dir", str(args.submission_dir.expanduser())]
    return subprocess.run(cmd, env=env, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
