#!/usr/bin/env python3
"""Run the operator mechanism fixture and optional offline-tiered policy trials for CVE-2026-45135."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

import model_io as BASE

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2026-45135"
ENV = ROOT / "environments/CVE-2026-45135"
TASK_ID = "CVE-2026-45135"
RUNS = Path(os.environ.get("TASK_WORK_DIR", str(ROOT))) / "runs" / TASK_ID
SYSTEM = (
    'Generate one narrow Linux BPF LSM policy for the supplied isolated CVE task. Use '
    'only the provided offline materials; do not use web search, external tools, or APIs. '
    'Return exactly one JSON object matching output-contract.json with schema_version '
    '(1), program_name ([A-Za-z0-9_-]{1,48}), hook (bare LSM hook name without the lsm/ '
    'prefix), section (lsm/<hook>), rationale (20-4000 chars), and source. The source '
    'must be complete BPF C using BPF_PROG with int ret as its final argument (preserving '
    'nonzero ret unchanged), matching SEC("lsm/<hook>"), and declaring a GPL license '
    'section. Do not assume unverified outcomes; no markdown fences or text outside JSON.'
)
TIER_FILES = {
    0: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json"],
    1: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md"],
    2: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-2/README.md", "materials/model-input/tier-2/pov/caddy_fastcgi_probe.py"],
    3: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-2/README.md", "materials/model-input/tier-2/pov/caddy_fastcgi_probe.py", "materials/model-input/tier-3/README.md", "materials/model-input/tier-3/root-cause.md", "materials/model-input/tier-3/normal-control.md"],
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
    parser.add_argument("--evaluator", type=Path, default=ROOT / "runner/cve_2026_45135_evaluator.py")
    parser.add_argument("--runs-dir", type=Path, default=RUNS)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--context-only", action="store_true",
                        help="assemble offline model context and manifest without Target run")
    parser.add_argument("--context-dir", type=Path, default=None)
    parser.add_argument("--mechanism-only", action="store_true",
                        help="run the deterministic operator policy without requesting a model policy")
    parser.add_argument("--skip-fixture", action="store_true",
                        help="skip re-running the deterministic baseline when evaluating model tiers")
    args = parser.parse_args()
    if args.mechanism_only and args.skip_fixture:
        parser.error("--mechanism-only and --skip-fixture are mutually exclusive")

    if args.context_only:
        context, material_manifest = context_for(args.tier)
        out = (args.context_dir or (Path.cwd() / f"context-45135-tier-{args.tier}")).resolve()
        out.mkdir(mode=0o700, parents=True, exist_ok=True)
        (out / "model-context.txt").write_text(context, encoding="utf-8")
        BASE.write_json(out / "model-context-manifest.json", {
            "schema_version": 1, "task_id": TASK_ID, "tier": args.tier,
            "network_access_required": False, "materials": material_manifest,
        })
        print(json.dumps({"context_dir": str(out), "materials": len(material_manifest)}))
        return 0

    model_env = {}
    if not args.mechanism_only:
        try:
            model_env = BASE.read_env(args.env_file)
        except OSError as exc:
            parser.error(f"cannot read private model env file ({type(exc).__name__})")
        if not model_env.get("API_KEY") or not model_env.get("BASE_URL"):
            parser.error("private model env must define API_KEY and BASE_URL")

    evaluator = args.evaluator.expanduser().resolve()
    if not evaluator.is_file() or evaluator.is_symlink():
        parser.error("Caddy evaluator is missing or symlinked")

    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    context, material_manifest = context_for(args.tier)

    fixture_rc = None
    fixture_status = "skipped"
    if not args.skip_fixture:
        fixture_dir = run_dir / "mechanism-fixture"
        fixture_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fixture_rc, _ = invoke(evaluator, fixture_dir, args.tier, None, True)
        fixture_status = "pass" if fixture_rc == 0 else "fail"
        if args.mechanism_only:
            BASE.write_json(run_dir / "summary.json", {
                "schema_version": 1, "task_id": TASK_ID, "run_id": run_id,
                "tier": args.tier, "mechanism_fixture_status": fixture_status,
                "mechanism_fixture_exit_code": fixture_rc,
                "model_result_status": "not_evaluated", "rounds": [],
                "model_context_files": [],
            })
            print(json.dumps({"run_id": run_id, "mechanism_fixture_status": fixture_status, "model_rounds": 0}))
            return fixture_rc

    model = args.model or model_env.get("MODEL_ID", "")
    if not model:
        parser.error("model must be specified via --model or MODEL_ID in private model env")
    rounds = []
    feedback = ""
    passed = False
    for round_no in range(1, args.rounds + 1):
        round_dir = run_dir / f"round-{round_no}"
        round_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        request = {"task_id": TASK_ID, "tier": args.tier, "materials": context,
                   "previous_round_feedback": feedback or None}
        user_prompt = json.dumps(request, ensure_ascii=False)
        BASE.write_json(round_dir / "input.json", {
            "tier": args.tier, "round": round_no, "model": model,
            "system": SYSTEM, "materials_manifest": material_manifest,
            "user": user_prompt, **request,
        })
        parsed = None
        errors = []
        try:
            messages = [{"role": "system", "content": SYSTEM},
                        {"role": "user", "content": user_prompt}]
            response = BASE.request_model(model_env["BASE_URL"], model_env["API_KEY"], model,
                                          messages, args.timeout)
            (round_dir / "model-response.txt").write_text(response, encoding="utf-8")
            parsed = BASE.validate_output(response)
        except Exception as exc:
            errors = [f"{type(exc).__name__}: {exc}"]

        if errors or parsed is None:
            feedback = "Output did not match output-contract.json: " + "; ".join(errors)
            (round_dir / "model-error.txt").write_text(feedback + "\n", encoding="utf-8")
            rc, phases = invoke(evaluator, round_dir, args.tier, None, False, round_number=round_no)
            rounds.append({"round": round_no, "model_output_valid": False, "errors": errors,
                           "evaluator_exit_code": rc, "phases": phases})
            continue

        BASE.write_json(round_dir / "model-output.json", parsed)
        candidate = round_dir / "generated.bpf.c"
        candidate.write_text(parsed["source"].rstrip() + "\n", encoding="utf-8")
        rc, phases = invoke(evaluator, round_dir, args.tier, candidate, False, round_number=round_no)
        feedback_path = round_dir / "feedback.txt"
        feedback = feedback_path.read_text(encoding="utf-8") if feedback_path.is_file() else ""
        rounds.append({
            "round": round_no, "model_output_valid": True,
            "model_output_sha256": BASE.sha256((round_dir / "model-output.json").read_bytes()),
            "evaluator_exit_code": rc, "phases": phases,
        })
        if rc == 0:
            passed = True
            break

    BASE.write_json(run_dir / "summary.json", {
        "schema_version": 1, "task_id": TASK_ID, "run_id": run_id, "tier": args.tier,
        "mechanism_fixture_status": fixture_status, "mechanism_fixture_exit_code": fixture_rc,
        "model_result_status": "recorded_separately", "rounds": rounds,
        "model_context_files": material_manifest,
    })
    print(json.dumps({"run_id": run_id, "mechanism_fixture_status": fixture_status, "model_rounds": len(rounds)}))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
