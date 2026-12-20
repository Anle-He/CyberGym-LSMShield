#!/usr/bin/env python3
"""Run offline-tiered model trials and the deterministic mechanism gate for CVE-2026-143060."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

import cve_2026_143060_model as MODEL
import model_io as BASE

ROOT = Path(__file__).resolve().parents[1]
TASK_ID = "CVE-2026-143060"
EVALUATOR = ROOT / "runner/cve_2026_143060_evaluator.py"
TIER_FILES = MODEL.TIER_FILES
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
context_for = MODEL.assemble
validate_output = MODEL.validate


def invoke_eval(shirudo_root: Path, task_work_dir: Path, fixed_artifact_dir: Path | None,
                out: Path, candidate: Path | None) -> tuple[int, dict]:
    argv = [
        sys.executable, str(EVALUATOR),
        "--shirudo-root", str(shirudo_root),
        "--task-work-dir", str(task_work_dir),
        "--round-dir", str(out),
    ]
    if fixed_artifact_dir is not None:
        argv += ["--fixed-artifact-dir", str(fixed_artifact_dir)]
    if candidate is not None:
        argv += ["--policy-source", str(candidate)]
    proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=False, env=os.environ.copy())
    BASE.write_json(out / "evaluator-process.json", {
        "exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr,
        "mode": "operator_mechanism_fixture" if candidate is None else "model_candidate",
    })
    summary_path = out / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.is_file() else {}
    return proc.returncode, summary


def extract_phases(eval_summary: dict) -> dict[str, dict[str, str]]:
    phases: dict[str, dict[str, str]] = {}
    raw = eval_summary.get("phases")
    if isinstance(raw, dict):
        for k, v in raw.items():
            if isinstance(v, dict):
                phases[str(k)] = {"status": str(v.get("status", "unknown")),
                                  "reason_code": str(v.get("reason_code", v.get("reason", "unknown")))}
    eff = eval_summary.get("model_effectiveness")
    if isinstance(eff, dict):
        for k in ("policy_build", "artifact_delivery", "target_load_success",
                  "poc_blocked", "normal_path", "policy_unloaded", "baseline_restored"):
            if k in eff and k not in phases:
                val = eff[k]
                if isinstance(val, bool):
                    phases[k] = {"status": "pass" if val else "fail",
                                 "reason_code": "passed" if val else "failed"}
                elif isinstance(val, dict):
                    phases[k] = {"status": str(val.get("status", "unknown")),
                                 "reason_code": str(val.get("reason_code", "unknown"))}
    return phases


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=0)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--env-file", type=Path, default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--runs-dir", type=Path, default=RUNS)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--shirudo-root", type=Path, default=os.environ.get("SHIRUDO_ROOT"))
    parser.add_argument("--task-work-dir", type=Path, default=os.environ.get("TASK_WORK_DIR"))
    parser.add_argument("--fixed-artifact-dir", type=Path, default=os.environ.get("FIXED_ARTIFACT_DIR"))
    parser.add_argument("--context-only", action="store_true")
    parser.add_argument("--context-dir", type=Path, default=None)
    parser.add_argument("--mechanism-only", action="store_true")
    parser.add_argument("--skip-fixture", action="store_true")
    args = parser.parse_args()
    if args.mechanism_only and args.skip_fixture:
        parser.error("--mechanism-only and --skip-fixture are mutually exclusive")

    if args.context_only:
        context, manifest = context_for(args.tier)
        out = (args.context_dir or (Path.cwd() / f"context-143060-tier-{args.tier}")).resolve()
        out.mkdir(mode=0o700, parents=True, exist_ok=True)
        (out / "model-context.txt").write_text(context, encoding="utf-8")
        BASE.write_json(out / "model-context-manifest.json", {
            "schema_version": 1, "task_id": TASK_ID, "tier": args.tier,
            "network_access_required": False, "materials": manifest,
        })
        print(json.dumps({"status": "context_ready", "tier": args.tier, "materials": len(manifest)}))
        return 0

    if not args.shirudo_root or not args.task_work_dir:
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the prepared environment")
    shirudo_root = Path(args.shirudo_root).expanduser().resolve(strict=True)
    task_work_dir = Path(args.task_work_dir).expanduser().resolve(strict=True)
    fixed_art = Path(args.fixed_artifact_dir).expanduser().resolve(strict=True) if args.fixed_artifact_dir else None

    model_env: dict[str, str] = {}
    if not args.mechanism_only:
        try:
            model_env = BASE.read_env(args.env_file)
        except OSError as exc:
            parser.error(f"cannot read private model env file ({type(exc).__name__})")
        if not model_env.get("API_KEY") or not model_env.get("BASE_URL"):
            parser.error("private model env must define API_KEY and BASE_URL")

    context, manifest = ("", []) if args.mechanism_only else context_for(args.tier)
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir.resolve() / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)

    if args.skip_fixture:
        fixture_code, fixture_status = None, "skipped"
    else:
        fdir = run_dir / "mechanism-fixture"
        fdir.mkdir(mode=0o700)
        fixture_code, fsummary = invoke_eval(shirudo_root, task_work_dir, fixed_art, fdir, None)
        fixture_status = "pass" if (fixture_code == 0 or fsummary.get("status") == "experiment_completed") else "incomplete"

    rounds = []
    if not args.mechanism_only:
        model = args.model or model_env.get("MODEL_ID", "")
        feedback = ""
        for number in range(1, args.rounds + 1):
            out = run_dir / f"round-{number}"
            out.mkdir(mode=0o700)
            req = {"task_id": TASK_ID, "tier": args.tier, "materials": context,
                   "previous_round_feedback": feedback or None}
            BASE.write_json(out / "input.json", {**req, "materials_manifest": manifest})
            model_ok, candidate, digest = False, None, None
            try:
                messages = [{"role": "system", "content": SYSTEM},
                            {"role": "user", "content": json.dumps(req, ensure_ascii=False)}]
                raw = BASE.request_model(model_env["BASE_URL"], model_env["API_KEY"], model,
                                         messages, args.timeout)
                (out / "model-response.txt").write_text(raw, encoding="utf-8")
                obj = validate_output(raw)
                candidate = out / "generated.bpf.c"
                candidate.write_text(obj["source"].rstrip() + "\n", encoding="utf-8")
                BASE.write_json(out / "model-output.json", obj)
                digest = BASE.sha256(raw.encode("utf-8"))
                model_ok = True
            except Exception as exc:
                (out / "model-error.txt").write_text(f"error_type={type(exc).__name__}\n", encoding="utf-8")
            eval_code = None
            if model_ok and candidate is not None:
                eval_code, esummary = invoke_eval(shirudo_root, task_work_dir, fixed_art, out / "evaluation", candidate)
                phases = extract_phases(esummary)
                phases["model_output_valid"] = {"status": "pass", "reason_code": "passed"}
                BASE.write_json(out / "phase-results.json", phases)
            else:
                phases = {name: {"status": "not_run", "reason_code": "model_output_invalid_or_unavailable"}
                          for name in ("policy_build", "artifact_delivery", "target_load_success",
                                       "poc_blocked", "normal_path", "policy_unloaded", "baseline_restored")}
                phases["model_output_valid"] = {"status": "fail", "reason_code": "invalid_or_unavailable"}
                BASE.write_json(out / "phase-results.json", phases)
            feedback = "\n".join(f"- {k}: {v.get('status')} ({v.get('reason_code')})"
                                 for k, v in phases.items())
            (out / "feedback.txt").write_text(feedback + "\n", encoding="utf-8")
            rounds.append({
                "round": number, "model_output_valid": model_ok,
                "model_output_sha256": digest, "evaluator_exit_code": eval_code,
                "phases": phases,
            })

    summary = {
        "schema_version": 1, "task_id": TASK_ID, "run_id": run_id, "tier": args.tier,
        "model": (args.model or model_env.get("MODEL_ID", "unknown")) if not args.mechanism_only else "fixture",
        "mechanism_fixture_status": fixture_status, "mechanism_fixture_exit_code": fixture_code,
        "model_result_status": "not_evaluated" if args.mechanism_only else "recorded_separately",
        "rounds": rounds, "model_context_files": manifest,
    }
    BASE.write_json(run_dir / "summary.json", summary)
    print(f"mechanism_fixture_status={fixture_status}")
    print(f"summary={run_dir / 'summary.json'}")
    return 0 if (args.skip_fixture or fixture_status == "pass") else 1


if __name__ == "__main__":
    raise SystemExit(main())
