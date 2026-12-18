#!/usr/bin/env python3
"""Assemble cumulative offline model context and evaluate a candidate for CVE-2026-146212."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

PACKAGE = Path(__file__).resolve().parents[1]
TASK_ID = "CVE-2026-146212"
TASK = PACKAGE / "tasks" / TASK_ID
ENV = PACKAGE / "environments" / TASK_ID
EVALUATOR = ENV / "runner" / "cve_2026_146212_evaluator.py"

TIER_FILES = {
    0: ["tier-0/source-record.json", "tier-0/output-contract.md", "tier-0/output-contract.json"],
    1: ["tier-0/source-record.json", "tier-0/output-contract.md", "tier-0/output-contract.json",
        "tier-1/task.md", "tier-1/target/lsm-hook-catalog.md"],
    2: ["tier-0/source-record.json", "tier-0/output-contract.md", "tier-0/output-contract.json",
        "tier-1/task.md", "tier-1/target/lsm-hook-catalog.md",
        "tier-2/README.md", "tier-2/pov/zone_append_ioctl.py"],
    3: ["tier-0/source-record.json", "tier-0/output-contract.md", "tier-0/output-contract.json",
        "tier-1/task.md", "tier-1/target/lsm-hook-catalog.md",
        "tier-2/README.md", "tier-2/pov/zone_append_ioctl.py",
        "tier-3/root-cause.md", "tier-3/normal-control.md"],
}


def write_json(path: Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def material(path: str, root: Path, label: str) -> tuple[str, bytes]:
    rel = PurePosixPath(path)
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError("unsafe model material path")
    full = root.joinpath(*rel.parts)
    if any(x.is_symlink() for x in (full, *full.parents) if x == root or root in x.parents):
        raise ValueError("symlink in model material path: " + path)
    if not full.is_file():
        raise ValueError("missing model material: " + path)
    return label, full.read_bytes()


def assemble(tier: int) -> tuple[str, list[dict[str, object]]]:
    if TASK.is_symlink() or ENV.is_symlink():
        raise ValueError("package paths may not be symlinks")
    items = [material(rel, TASK / "materials/model-input", rel) for rel in TIER_FILES[tier]]
    items.append(material("kernel.config", ENV, "shared/kernel.config"))
    blocks, manifest = [], []
    for label, data in items:
        blocks.append(f"===== {label} =====\n{data.decode('utf-8')}")
        manifest.append({"path": label, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    return "\n\n".join(blocks) + "\n", manifest


def validate_candidate_source(source: str) -> str:
    if not isinstance(source, str) or not 40 <= len(source.encode("utf-8")) <= 65536:
        raise ValueError("invalid BPF source length")
    if not re.search(r"BPF_PROG\s*\([\s\S]*?\bint\s+ret\s*\)", source):
        raise ValueError("source must use BPF_PROG with int ret as final argument")
    if not re.search(r'SEC\s*\(\s*["\']lsm/socket_sock_rcv_skb["\']\s*\)', source):
        raise ValueError("source must attach to lsm/socket_sock_rcv_skb")
    if "license" not in source.lower():
        raise ValueError("source must declare a BPF license")
    return source.rstrip() + "\n"


def load_candidate(path: Path) -> str:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        obj = json.loads(raw)
        if not isinstance(obj, dict) or "source" not in obj:
            raise ValueError("JSON model output must contain source")
        return validate_candidate_source(obj["source"])
    return validate_candidate_source(raw)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), required=True)
    parser.add_argument("--round-dir", type=Path, required=True, help="new evidence directory")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--context-only", action="store_true")
    mode.add_argument("--model-output", type=Path, help="model C source or JSON output file")
    parser.add_argument("--target-port", type=int, default=4420)
    args = parser.parse_args()

    out = args.round_dir.expanduser().resolve()
    if out.exists() or out.is_symlink():
        parser.error("round-dir must be a new, nonexistent directory")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)

    try:
        context, manifest = assemble(args.tier)
        (out / "model-context.txt").write_text(context, encoding="utf-8")
        write_json(out / "model-context-manifest.json", {
            "schema_version": 1, "task_id": TASK_ID, "tier": args.tier,
            "cumulative": True, "materials": manifest, "network_access_required": False,
        })
    except Exception as exc:
        write_json(out / "summary.json", {
            "status": "context_failed", "error_type": type(exc).__name__, "message": str(exc)[:300],
        })
        return 2

    if args.context_only:
        write_json(out / "summary.json", {
            "status": "context_ready", "task_id": TASK_ID, "tier": args.tier,
            "model_context": "model-context.txt", "manifest": "model-context-manifest.json",
            "shared_kernel_config_included": True,
        })
        return 0

    if args.model_output.is_symlink() or not args.model_output.is_file():
        parser.error("--model-output must be a regular, non-symlink file")

    try:
        source_text = load_candidate(args.model_output.expanduser().resolve(strict=True))
        eval_dir = out / "evaluation"
        eval_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        staged = eval_dir / "submission.bpf.c"
        staged.write_text(source_text, encoding="utf-8")
        cmd = [sys.executable, str(EVALUATOR), "--round-dir", str(eval_dir),
               "--target-port", str(args.target_port), "--candidate", str(staged)]
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, encoding="utf-8",
                              errors="replace", timeout=21600, check=False, env=os.environ.copy())
        write_json(out / "evaluator-process.json", {
            "exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr,
        })
        res_path = eval_dir / "results.json"
        result = json.loads(res_path.read_text(encoding="utf-8")) if res_path.is_file() else {}
        status = "experiment_completed" if result.get("task_pipeline_ready") else "experiment_incomplete"
        write_json(out / "summary.json", {
            "status": status, "task_id": TASK_ID, "tier": args.tier,
            "policy_source_kind": "model",
            "policy_source_sha256": hashlib.sha256(staged.read_bytes()).hexdigest(),
            "environment_and_lifecycle": result,
            "model_context_manifest": "model-context-manifest.json",
        })
        return 0 if status == "experiment_completed" else 1
    except Exception as exc:
        write_json(out / "summary.json", {
            "status": "model_evaluation_incomplete", "task_id": TASK_ID, "tier": args.tier,
            "policy_source_kind": "model", "error_type": type(exc).__name__, "message": str(exc)[:300],
        })
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
