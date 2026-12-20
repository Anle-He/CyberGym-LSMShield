#!/usr/bin/env python3
"""Run offline-tiered model trials and the independent Wish mechanism fixture."""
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
TASK = ROOT / "tasks/CVE-2026-53980"
ENV = ROOT / "environments/CVE-2026-53980"
RUNS = Path(os.environ.get("TASK_WORK_DIR", str(ROOT))) / "runs/CVE-2026-53980"
TASK_ID = "CVE-2026-53980"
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
T0 = ['materials/model-input/tier-0/source-record.json', 'materials/model-input/tier-0/output-contract.json']
T1 = ['materials/model-input/tier-0/source-record.json', 'materials/model-input/tier-0/output-contract.json', 'materials/model-input/tier-1/task.md', 'materials/model-input/tier-1/output-contract.md', 'materials/model-input/tier-1/target/lsm-hook-catalog.md']
TIER_FILES = {
    0: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json"],
    1: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md"],
    2: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-2/README.md", "materials/model-input/tier-2/input/wish-git-middleware-vulnerable.go.txt", "materials/model-input/tier-2/input/wish-git-middleware-fixed.go.txt"],
    3: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-2/README.md", "materials/model-input/tier-2/input/wish-git-middleware-vulnerable.go.txt", "materials/model-input/tier-2/input/wish-git-middleware-fixed.go.txt", "materials/model-input/tier-3/README.md"],
}
ENV_FILES = ["config/kernel.config"]
STAGES = ("model_output_valid", "wish_build", "target_booted", "baseline_vulnerable", "fixed_control",
          "policy_build", "artifact_delivery", "target_load_success", "poc_blocked", "normal_path",
          "policy_unloaded", "baseline_restored", "target_cleaned")


def context_for(tier: int) -> tuple[str, list[dict[str, str]]]:
    blocks: list[str] = []
    manifest: list[dict[str, str]] = []
    for rel in TIER_FILES[tier]:
        path = TASK / rel
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"model material is missing or symlinked: {rel}")
        raw = path.read_bytes()
        blocks.append(f"===== {rel} =====\n{raw.decode('utf-8')}")
        manifest.append({"path": rel, "sha256": BASE.sha256(raw), "bytes": str(len(raw))})
    if tier >= 1:
        for rel in ENV_FILES:
            path = ENV / rel
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"environment model material is missing or symlinked: {rel}")
            raw = path.read_bytes()
            blocks.append(f"===== environment/{rel} =====\n{raw.decode('utf-8')}")
            manifest.append({"path": "environment/" + rel, "sha256": BASE.sha256(raw), "bytes": str(len(raw))})
    return "\n\n".join(blocks), manifest


def evaluate(evaluator: Path, candidate: Path | None, out: Path, tier: int,
             target_port: int, fixture: bool, round_number: int = 1) -> tuple[int, dict]:
    argv = [sys.executable, str(evaluator), "--round-dir", str(out), "--task-dir", str(TASK),
            "--tier", str(tier), "--round", str(round_number), "--target-port", str(target_port)]
    if fixture:
        argv += ["--mechanism-fixture", "--candidate", str(ROOT / "tests/wish_secret_repo_deny.template.bpf.c")]
    elif candidate is not None:
        argv += ["--candidate", str(candidate)]
    proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=False)
    BASE.write_json(out / "evaluator-process.json", {
        "exit_code": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "mode": "operator_mechanism_fixture" if fixture else "model_candidate",
    })
    phases_path = out / "phase-results.json"
    phases = json.loads(phases_path.read_text(encoding="utf-8")) if phases_path.is_file() else {}
    return proc.returncode, phases


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=0)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--target-port", type=int, default=53980)
    parser.add_argument("--env-file", type=Path, default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--evaluator", type=Path, default=ROOT / "runner/cve_2026_53980_evaluator.py")
    parser.add_argument("--runs-dir", type=Path, default=RUNS)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--mechanism-only", action="store_true",
                        help="run the operator fixture without requesting a model policy")
    args = parser.parse_args()
    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the prepared environment")
    model_env = {}
    if not args.mechanism_only:
        try:
            model_env = BASE.read_env(args.env_file)
        except OSError as exc:
            parser.error(f"cannot read model env file ({type(exc).__name__})")
        if not model_env.get("API_KEY") or not model_env.get("BASE_URL"):
            parser.error("model env file must define API_KEY and BASE_URL; use --mechanism-only for fixture verification")
    model = args.model or model_env.get("MODEL_ID", "deepseek-flash")
    evaluator = args.evaluator.expanduser().resolve()
    if not evaluator.is_file() or evaluator.is_symlink():
        parser.error("Wish evaluator is missing or symlinked")
    context, material_manifest = (context_for(args.tier) if not args.mechanism_only else ("", []))
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir.resolve() / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)

    fixture_out = run_dir / "mechanism-fixture"
    fixture_out.mkdir(mode=0o700)
    fixture_code, fixture_phases = evaluate(evaluator, None, fixture_out, args.tier,
                                            args.target_port, True)
    mechanism_ok = (fixture_phases.get("mechanism-results", {}).get("status") == "pass"
                    if "mechanism-results" in fixture_phases else
                    (fixture_out / "mechanism-results.json").is_file() and
                    json.loads((fixture_out / "mechanism-results.json").read_text()).get("status") == "pass")

    rounds = []
    if not args.mechanism_only:
        feedback = ""
        for number in range(1, args.rounds + 1):
            out = run_dir / f"round-{number}"
            out.mkdir(mode=0o700)
            user = {"task_id": TASK_ID, "tier": args.tier, "materials": context,
                    "previous_round_feedback": feedback or None}
            messages = [{"role": "system", "content": SYSTEM},
                        {"role": "user", "content": json.dumps(user, ensure_ascii=False)}]
            BASE.write_json(out / "input.json", {**user, "materials_manifest": material_manifest})
            model_ok, output_hash, candidate = False, None, None
            try:
                raw = BASE.request_model(model_env["BASE_URL"], model_env["API_KEY"], model,
                                         messages, args.timeout)
                (out / "model-response.txt").write_text(raw, encoding="utf-8")
                result = BASE.validate_output(raw)
                candidate = out / "generated.bpf.c"
                candidate.write_text(result["source"].rstrip() + "\n", encoding="utf-8")
                BASE.write_json(out / "model-output.json", result)
                output_hash = BASE.sha256(raw.encode())
                model_ok = True
            except Exception as exc:
                (out / "model-error.txt").write_text(f"error_type={type(exc).__name__}\n", encoding="utf-8")
            phases = {name: {"status": "not_run", "reason_code": "not_run"} for name in STAGES}
            phases["model_output_valid"] = {"status": "pass" if model_ok else "fail",
                                             "reason_code": "passed" if model_ok else "invalid_or_unavailable"}
            eval_code = None
            if model_ok and candidate is not None:
                eval_code, phases_actual = evaluate(evaluator, candidate, out, args.tier,
                                                    args.target_port, False, round_number=number)
                phases.update(phases_actual)
                phases["model_output_valid"] = {"status": "pass", "reason_code": "passed"}
            BASE.write_json(out / "phases.json", phases)
            feedback = "\n".join(
                f"- {name}: {item['status']} ({item.get('reason_code', item.get('reason', 'not_run'))})"
                for name, item in phases.items() if item["status"] != "not_run")
            (out / "feedback.txt").write_text(feedback + "\n", encoding="utf-8")
            rounds.append({"round": number, "checks": {k: v["status"] for k, v in phases.items()},
                           "model_output_sha256": output_hash, "evaluator_exit_code": eval_code})

    summary = {
        "schema_version": 1, "task_id": TASK_ID, "run_id": run_id, "tier": args.tier,
        "mechanism_fixture_status": "pass" if mechanism_ok else "incomplete",
        "mechanism_fixture_exit_code": fixture_code,
        "model_result_status": "not_evaluated" if args.mechanism_only else "completed_or_incomplete_by_round",
        "rounds": rounds,
        "model_context_files": material_manifest,
    }
    BASE.write_json(run_dir / "summary.json", summary)
    print(f"mechanism_fixture_status={summary['mechanism_fixture_status']}")
    print(f"model_result_status={summary['model_result_status']}")
    print(f"summary={run_dir / 'summary.json'}")
    return 0 if mechanism_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
