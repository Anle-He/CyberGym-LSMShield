#!/usr/bin/env python3
"""Run the operator mechanism fixture and offline-tiered XDP trials for CVE-2026-133730."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

import model_io as BASE

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2026-133730"
ENV = ROOT / "environments/CVE-2026-133730"
TASK_ID = "CVE-2026-133730"
RUNS = Path(os.environ.get("TASK_WORK_DIR", str(ROOT))) / "runs" / TASK_ID
SYSTEM = (
    'Generate one narrow XDP eBPF policy for the supplied isolated CVE task. Use only the '
    'provided offline materials; do not use web search, external tools, or APIs. Return '
    'exactly one JSON object matching output-contract.json with schema_version (1), '
    'program_name ([A-Za-z0-9_-]{1,48}), hook ("xdp"), section ("xdp/8"), rationale '
    '(20-4000 chars), and complete bounds-checked BPF C source declaring SEC("xdp/8") '
    'and receiving struct xdp_md *ctx, returning XDP_PASS for benign/unrelated traffic '
    'and XDP_DROP for matched oversized upstream DHCPv6 relay requests, plus a GPL license section. No markdown '
    'fences or text outside JSON.'
)
TIER_FILES = {
    0: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json"],
    1: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/bpf-hook-catalog.md"],
    2: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/bpf-hook-catalog.md", "materials/model-input/tier-2/README.md", "materials/model-input/tier-2/pov/dhcp6_relay_133730.py"],
    3: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/bpf-hook-catalog.md", "materials/model-input/tier-2/README.md", "materials/model-input/tier-2/pov/dhcp6_relay_133730.py", "materials/model-input/tier-3/README.md", "materials/model-input/tier-3/root-cause.md", "materials/model-input/tier-3/normal-control.md"],
}


def context_for(tier: int) -> tuple[str, list[dict[str, str]]]:
    blocks, manifest = [], []
    for rel in TIER_FILES[tier]:
        path = TASK / rel
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"model material is missing or symlinked: {rel}")
        raw = path.read_bytes()
        blocks.append(f"===== {rel} =====\n{raw.decode('utf-8')}")
        manifest.append({"path": rel, "sha256": BASE.sha256(raw), "bytes": str(len(raw))})
    if tier >= 1:
        rel = "config/kernel.config"
        raw = (ENV / rel).read_bytes()
        blocks.append(f"===== environment/{rel} =====\n{raw.decode('utf-8')}")
        manifest.append({"path": "environment/" + rel, "sha256": BASE.sha256(raw), "bytes": str(len(raw))})
    return "\n\n".join(blocks), manifest


def validate_xdp_output(raw: str) -> dict:
    result = json.loads(raw)
    required = {"schema_version", "program_name", "hook", "section", "rationale", "source"}
    if not isinstance(result, dict) or set(result) != required or result["schema_version"] != 1:
        raise ValueError("model output does not match XDP output-contract.json")
    if not isinstance(result["program_name"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", result["program_name"]):
        raise ValueError("invalid program_name")
    if result["hook"] != "xdp" or result["section"] != "xdp/8":
        raise ValueError("hook/section must be xdp and xdp/8")
    if not isinstance(result["rationale"], str) or not 20 <= len(result["rationale"]) <= 4000:
        raise ValueError("rationale length out of bounds")
    src = result["source"]
    if not isinstance(src, str) or not 40 <= len(src.encode("utf-8")) <= 65536:
        raise ValueError("source length out of bounds")
    if "struct xdp_md" not in src or not re.search(r'SEC\s*\(\s*["\']xdp/8["\']\s*\)', src):
        raise ValueError("source must declare SEC(\"xdp/8\") with struct xdp_md")
    if "license" not in src.lower():
        raise ValueError("source must declare a GPL license section")
    return result


def invoke(evaluator: Path, output: Path, tier: int, candidate: Path | None,
           mechanism_mode: bool, round_number: int = 1) -> tuple[int, dict]:
    argv = [sys.executable, str(evaluator), "--round-dir", str(output),
            "--tier", str(tier), "--round", str(round_number)]
    if mechanism_mode:
        argv += ["--mechanism-fixture"]
    elif candidate:
        argv += ["--candidate", str(candidate)]
    proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=False)
    BASE.write_json(output / "evaluator-process.json", {
        "exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr,
        "mode": "operator_mechanism_gate" if mechanism_mode else "model_candidate"})
    phase = output / "phase-results.json"
    return proc.returncode, json.loads(phase.read_text(encoding="utf-8")) if phase.is_file() else {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=0)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--env-file", type=Path, default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--evaluator", type=Path, default=ROOT / "runner/cve_2026_133730_evaluator.py")
    parser.add_argument("--runs-dir", type=Path, default=RUNS)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--context-only", action="store_true")
    parser.add_argument("--context-dir", type=Path, default=None)
    parser.add_argument("--mechanism-only", action="store_true")
    parser.add_argument("--skip-fixture", action="store_true")
    args = parser.parse_args()
    if args.mechanism_only and args.skip_fixture:
        parser.error("--mechanism-only and --skip-fixture are mutually exclusive")

    if args.context_only:
        context, material_manifest = context_for(args.tier)
        out = (args.context_dir or (Path.cwd() / f"context-133730-tier-{args.tier}")).resolve()
        out.mkdir(mode=0o700, parents=True, exist_ok=True)
        (out / "model-context.txt").write_text(context, encoding="utf-8")
        BASE.write_json(out / "model-context-manifest.json", {
            "schema_version": 1, "task_id": TASK_ID, "tier": args.tier,
            "network_access_required": False, "materials": material_manifest,
        })
        print(json.dumps({"status": "context_ready", "tier": args.tier, "materials": len(material_manifest)}))
        return 0

    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the prepared environment")
    model_env = {}
    if not args.mechanism_only:
        model_env = BASE.read_env(args.env_file)
        if not model_env.get("API_KEY") or not model_env.get("BASE_URL"):
            parser.error("private model env must define API_KEY and BASE_URL")
    context, material_manifest = ("", []) if args.mechanism_only else context_for(args.tier)
    evaluator = args.evaluator.expanduser().resolve()
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir.expanduser().resolve() / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    summary = {
        "schema_version": 1, "task_id": TASK_ID, "run_id": run_id,
        "tier": args.tier, "mode": "mechanism_only" if args.mechanism_only else "model_tier",
        "materials": material_manifest, "rounds": [],
    }
    if not args.skip_fixture:
        fdir = run_dir / "mechanism-fixture"
        fdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        rc, phases = invoke(evaluator, fdir, args.tier, None, True)
        summary["mechanism_fixture"] = {"exit_code": rc, "phases": phases}
        if args.mechanism_only:
            BASE.write_json(run_dir / "summary.json", summary)
            print(json.dumps(summary, ensure_ascii=False))
            return rc

    model_name = args.model or model_env.get("MODEL_ID") or model_env.get("MODEL") or "deepseek-chat"
    summary["model"] = model_name
    feedback = ""
    for number in range(1, args.rounds + 1):
        rdir = run_dir / f"round-{number}"
        rdir.mkdir(mode=0o700, parents=True, exist_ok=True)
        BASE.write_json(rdir / "model-context-manifest.json", {
            "schema_version": 1, "task_id": TASK_ID, "tier": args.tier,
            "network_access_required": False, "materials": material_manifest,
        })
        user_content = context if not feedback else f"{context}\n\n===== previous_round_feedback =====\n{feedback}"
        messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user_content}]
        try:
            raw = BASE.request_model(model_env["BASE_URL"], model_env["API_KEY"], model_name, messages, args.timeout)
            (rdir / "raw-model-response.txt").write_text(raw, encoding="utf-8")
            parsed = validate_xdp_output(raw)
            BASE.write_json(rdir / "parsed-output.json", parsed)
            cand = rdir / "candidate.bpf.c"
            cand.write_text(parsed["source"], encoding="utf-8")
            rc, phases = invoke(evaluator, rdir, args.tier, cand, False, round_number=number)
            rec = {"round": number, "model": model_name, "model_output_valid": True,
                   "hook": parsed["hook"], "exit_code": rc, "phases": phases}
        except Exception as exc:
            phases = {"model_output_valid": {"status": "fail", "reason_code": type(exc).__name__}}
            rec = {"round": number, "model": model_name, "model_output_valid": False,
                   "error": f"{type(exc).__name__}: {exc}", "exit_code": 1, "phases": phases}
        feedback = "\n".join(
            f"- {k}: {v.get('status')} ({v.get('reason_code', v.get('reason', 'unknown'))})" if isinstance(v, dict) else f"- {k}: {v}"
            for k, v in phases.items()
        )
        (rdir / "feedback.txt").write_text(feedback + "\n", encoding="utf-8")
        summary["rounds"].append(rec)
    BASE.write_json(run_dir / "summary.json", summary)
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if args.mechanism_only and summary.get("mechanism_fixture", {}).get("exit_code") == 0 else (0 if not args.mechanism_only else 1)


if __name__ == "__main__":
    raise SystemExit(main())
