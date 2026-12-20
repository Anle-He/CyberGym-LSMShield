#!/usr/bin/env python3
"""Run 1-3 model rounds for the CVE-2026-99418 OverlayFS xattr path."""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid


ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2026-99418"
ENVIRONMENT = ROOT / "environments/CVE-2026-99418"
RUNS = ROOT / "runs/CVE-2026-99418"
TASK_ID = "CVE-2026-99418"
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
TIER_BASE = [
    "materials/model-input/tier-1/task.md",
    "materials/model-input/tier-1/output-contract.md",
    "materials/model-input/tier-1/output-contract.json",
    "materials/model-input/tier-1/target/lsm-hook-catalog.md",
]
ENVIRONMENT_FILES = ["config/kernel.config"]
TIER_FILES = {
    0: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json"],
    1: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md"],
    2: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-2/README.md"],
    3: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-2/README.md", "materials/model-input/tier-3/README.md"],
}
TIER0_SYSTEM = (
    'Propose one narrow Linux BPF LSM policy from the frozen public source record and '
    'output-contract.json supplied below. For Tier 0, these are the only task-specific '
    'inputs; do not use network access, external tools, or APIs. Return exactly one JSON '
    'object matching output-contract.json with schema_version (1), program_name '
    '([A-Za-z0-9_-]{1,48}), hook (bare LSM hook name without the lsm/ prefix), section '
    '(lsm/<hook>), rationale (20-4000 chars), and source. The source must be complete BPF '
    'C declaring SEC("lsm/<hook>"), using BPF_PROG with int ret as its final argument '
    '(preserving nonzero ret unchanged), and declaring a GPL license. State assumptions '
    'and uncertainty honestly in rationale; no markdown fences or text outside JSON.'
)
STAGES = (
    "model_output_valid", "policy_build", "target_booted", "baseline_vulnerable",
    "artifact_delivery", "target_load_success", "poc_blocked", "normal_path",
    "policy_unloaded", "baseline_restored", "target_cleaned",
)
BASE_RUNNER_NAME = "github-submission-delta-CVE-2026-143532-20261214/runner/cve_2026_143532.py"


def load_shared_runner():
    configured = os.environ.get("SHIRUDO_BASE_RUNNER")
    source = Path(configured).expanduser().resolve() if configured else None
    if source is None:
        runner_dir = Path(__file__).resolve().parent
        candidates = [runner_dir / "cve_2026_143532.py"]
        candidates.extend(parent / BASE_RUNNER_NAME
                         for parent in Path(__file__).resolve().parents)
        source = next((candidate for candidate in candidates
                       if candidate.is_file() and not candidate.is_symlink()), None)
    if source is None or source.is_symlink() or not source.is_file():
        raise RuntimeError(
            "shared runner helpers are missing; set SHIRUDO_BASE_RUNNER to the "
            "CVE-2026-143532 runner module"
        )
    spec = importlib.util.spec_from_file_location("shirudo_cve143532_runner_base", source)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load shared model and summary helpers")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


BASE = load_shared_runner()


def make_context(task_dir: Path, environment_dir: Path,
                 tier: int) -> tuple[str, list[dict[str, str]]]:
    blocks, manifest = [], []
    selected_files = list(TIER_FILES[tier])
    if tier != 0:
        selected_files += ["environment/" + item for item in ENVIRONMENT_FILES]
    for rel in selected_files:
        base = environment_dir if rel.startswith("environment/") else task_dir
        relative = rel.removeprefix("environment/") if rel.startswith("environment/") else rel
        path = base / relative
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"task material missing or symlinked: {rel}")
        raw = path.read_bytes()
        content = raw.decode("utf-8")
        blocks.append(f"===== {rel} =====\n{content}")
        manifest.append({"path": rel, "sha256": BASE.sha256(raw), "bytes": str(len(raw))})
    return "\n\n".join(blocks), manifest


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def run_adapter(adapter: Path, candidate: Path | None, round_dir: Path, task_dir: Path,
                environment_dir: Path, round_no: int, target_port: int,
                environment_only: bool = False) -> tuple[int, dict[str, dict[str, str]]]:
    command = ([sys.executable, str(adapter)] if adapter.suffix == ".py" else [str(adapter)])
    command += ["--round-dir", str(round_dir), "--task-dir", str(task_dir),
                "--environment-dir", str(environment_dir), "--round", str(round_no),
                "--target-port", str(target_port)]
    if environment_only:
        command.append("--environment-only")
    elif candidate is not None:
        command += ["--candidate", str(candidate)]
    else:
        raise ValueError("candidate is required for a full evaluator run")

    env = os.environ.copy()
    task_work = Path(env.get("TASK_WORK_DIR", "")).expanduser().resolve()
    if task_work.is_dir():
        env["LIBURING_PREFIX"] = str(task_work / "liburing-prefix")
    base_evaluator = adapter.with_name("cve_2026_99293_evaluator.py")
    if base_evaluator.is_file():
        env["SHIRUDO_BASE_EVALUATOR"] = str(base_evaluator)
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8",
                            errors="replace", check=False, env=env)
    BASE.write_json(round_dir / "evaluator-process.json", {
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "mode": "environment_only" if environment_only else "policy_experiment",
    })
    phases = BASE.normalize_phases(round_dir / "phase-results.json", result.returncode)
    return result.returncode, phases


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment-only", action="store_true",
                        help="check Target baseline and cleanup without model credentials")
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=1)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--target-port", type=int, default=49418,
                        help="disposable Target SSH port used only by this run")
    parser.add_argument("--task-dir", type=Path, default=TASK)
    parser.add_argument("--environment-dir", type=Path, default=ENVIRONMENT)
    parser.add_argument("--env-file", type=Path,
                        default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--evaluator", type=Path,
                        default=ROOT / "runner/cve_2026_99418_evaluator.py")
    parser.add_argument("--runs-dir", type=Path, default=RUNS)
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args(argv)
    if not 1024 <= args.target_port <= 65535:
        parser.error("--target-port must be in 1024-65535")

    task_input = args.task_dir.expanduser()
    if task_input.is_symlink() or not task_input.is_dir():
        parser.error("task package directory was not found or is a symlink")
    task_dir = task_input.resolve()
    environment_input = args.environment_dir.expanduser()
    if environment_input.is_symlink() or not environment_input.is_dir():
        parser.error("environment directory was not found or is a symlink")
    environment_dir = environment_input.resolve()
    adapter = args.evaluator.expanduser().resolve()
    if not adapter.is_file() or adapter.is_symlink():
        parser.error("task evaluator adapter was not found or is a symlink")
    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the prepared Target environment")

    if args.environment_only:
        run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
        run_dir = args.runs_dir.resolve() / run_id
        run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        out = run_dir / "round-1"
        out.mkdir(mode=0o700)
        evaluator_code, phases = run_adapter(
            adapter, None, out, task_dir, environment_dir, 1, args.target_port,
            environment_only=True)
        write_json(out / "phases.json", phases)
        env_stages = ("target_booted", "baseline_vulnerable", "target_cleaned")
        environment_ready = all(phases.get(name, {}).get("status") == "pass"
                                for name in env_stages)
        (out / "round.log").write_text(
            "mode=environment_only\n"
            f"environment_status={'ready' if environment_ready else 'incomplete'}\n"
            + "\n".join(f"{stage}={item['status']} reason={item['reason']}"
                        for stage, item in phases.items()) + "\n",
            encoding="utf-8")
        summary = {
            "schema_version": 1, "task_id": TASK_ID, "run_id": run_id,
            "target_port": args.target_port,
            "environment_status": "ready" if environment_ready else "incomplete",
            "model_result_status": "not_evaluated", "api_key_written": False,
            "requested_rounds": 1, "completed_rounds": 1,
            "evaluator_exit_code": evaluator_code, "phase_status": phases,
        }
        write_json(run_dir / "summary.json", summary)
        print(f"environment_status={summary['environment_status']}")
        print("model_result_status=not_evaluated")
        print(f"summary={run_dir / 'summary.json'}")
        print(run_dir)
        return 0 if environment_ready else 1

    try:
        model_env = BASE.read_env(args.env_file)
    except OSError as exc:
        parser.error(f"cannot read model env file: {args.env_file} ({type(exc).__name__})")
    key, base_url = model_env.get("API_KEY"), model_env.get("BASE_URL")
    model = args.model or model_env.get("MODEL_ID", "deepseek-flash")
    if not key or not base_url:
        parser.error("model env file must define API_KEY and BASE_URL")
    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the prepared Target environment")

    try:
        context, material_manifest = make_context(task_dir, environment_dir, args.tier)
    except (OSError, UnicodeError, ValueError) as exc:
        parser.error(f"cannot assemble Tier {args.tier} materials: {exc}")

    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir.resolve() / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    feedback = ""
    rounds = []
    fatal_error = None
    for number in range(1, args.rounds + 1):
        out = run_dir / f"round-{number}"
        out.mkdir(mode=0o700)
        user = {"task_id": TASK_ID, "tier": args.tier, 
                "materials": context, "previous_round_feedback": feedback or None}
        messages = [{"role": "system", "content": TIER0_SYSTEM if args.tier == 0 else SYSTEM},
                    {"role": "user", "content": json.dumps(user, ensure_ascii=False)}]
        write_json(out / "input.json", user)
        raw = None
        output_hash = None
        model_result = None
        model_ok = False
        try:
            raw = BASE.request_model(base_url, key, model, messages, args.timeout)
            output_hash = BASE.sha256(raw.encode())
            (out / "model-response.txt").write_text(raw, encoding="utf-8")
            model_result = BASE.validate_output(raw, args.tier)
            write_json(out / "model-output.json", model_result)
            (out / "generated.bpf.c").write_text(model_result["source"].rstrip() + "\n",
                                                 encoding="utf-8")
            model_ok = True
        except Exception as exc:
            fatal_error = type(exc).__name__
            detail = " ".join(str(exc).split())[:1000]
            (out / "error.txt").write_text(
                f"model/output stage failed ({fatal_error}): {detail}\n", encoding="utf-8")

        phases = {stage: {"status": "not_run", "reason": BASE.REASONS["not_run"]}
                  for stage in STAGES}
        phases["model_output_valid"] = {
            "status": "pass" if model_ok else "fail",
            "reason": BASE.REASONS["passed" if model_ok else "failed"],
        }
        evaluator_code = None
        try:
            evaluator_code, evaluator_phases = run_adapter(
                adapter, out / "generated.bpf.c" if model_ok else None, out, task_dir,
                environment_dir, number, args.target_port, environment_only=not model_ok)
            phases.update(evaluator_phases)
            phases["model_output_valid"] = {
                "status": "pass" if model_ok else "fail",
                "reason": BASE.REASONS["passed" if model_ok else "failed"],
            }
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            fatal_error = type(exc).__name__
            phases["target_cleaned"] = {"status": "fail",
                                         "reason": BASE.REASONS["cleanup_failed"]}
            detail = " ".join(str(exc).split())[:1000]
            (out / "error.txt").write_text(
                f"evaluation adapter failed ({fatal_error}): {detail}\n", encoding="utf-8")

        write_json(out / "phases.json", phases)
        feedback = BASE.feedback_text(phases)
        (out / "feedback.txt").write_text(feedback + "\n", encoding="utf-8")
        checks = {stage: item["status"] for stage, item in phases.items()}
        environment_ready = all(checks[name] == "pass"
                                for name in ("target_booted", "baseline_vulnerable", "target_cleaned"))
        policy_stages = ("policy_build", "artifact_delivery", "target_load_success", "poc_blocked",
                         "normal_path", "policy_unloaded", "baseline_restored")
        model_complete = (model_ok and all(checks[name] in {"pass", "fail"}
                                           for name in policy_stages))
        model_result_status = ("completed" if model_complete else "incomplete") if model_ok else "not_evaluated"
        (out / "round.log").write_text(
            f"round={number}\nmodel_output_valid={phases['model_output_valid']['status']}\n"
            f"environment_status={'ready' if environment_ready else 'incomplete'}\n"
            f"model_result_status={model_result_status}\n" +
            "\n".join(f"{stage}={item['status']} reason={item['reason']}"
                      for stage, item in phases.items() if stage != "model_output_valid") + "\n",
            encoding="utf-8")
        stage_names = {
            "model_output_valid": "model_output", "policy_build": "build",
            "target_booted": "target_setup", "baseline_vulnerable": "baseline",
            "baseline_fixed": "fixed_baseline",
            "artifact_delivery": "delivery", "target_load_success": "load",
            "poc_blocked": "block", "normal_path": "normal_behavior",
            "policy_unloaded": "unload", "baseline_restored": "recovery",
            "target_cleaned": "cleanup",
        }
        stages = [{"stage": stage_names[stage], "checks": {stage: status}}
                  for stage, status in checks.items()]
        rounds.append({"round": number, "checks": checks, "stages": stages,
                       "output_sha256": output_hash, "evaluator_exit_code": evaluator_code,
                       "environment_status": "ready" if environment_ready else "incomplete",
                       "model_result_status": model_result_status})
        if not model_ok:
            break

    round_summaries = []
    environment_stages = ("target_booted", "baseline_vulnerable", "target_cleaned")
    policy_stages = ("policy_build", "artifact_delivery", "target_load_success", "poc_blocked",
                     "normal_path", "policy_unloaded", "baseline_restored")
    for item in rounds:
        checks = item["checks"]
        env_ok = all(checks.get(name) == "pass" for name in environment_stages)
        model_attempted = checks.get("model_output_valid") == "pass"
        model_complete = (model_attempted and all(checks.get(name) in {"pass", "fail"}
                                                   for name in policy_stages))
        round_summaries.append({
            "round": item["round"],
            "environment_status": "ready" if env_ok else "incomplete",
            "model_result_status": ("completed" if model_complete else "incomplete")
            if model_attempted else "not_evaluated",
            "phase_status": checks,
            "output_sha256": item["output_sha256"],
            "evaluator_exit_code": item["evaluator_exit_code"],
        })
    environment_ready = bool(round_summaries) and all(
        item["environment_status"] == "ready" for item in round_summaries)
    experiment_complete = bool(round_summaries) and all(
        item["model_result_status"] == "completed" for item in round_summaries)
    model_statuses = {item["model_result_status"] for item in round_summaries}
    if experiment_complete:
        model_result_status = "completed"
    elif model_statuses == {"not_evaluated"}:
        model_result_status = "not_evaluated"
    else:
        model_result_status = "incomplete"
    summary = {
        "schema_version": 1,
        "task_id": TASK_ID,
        "run_id": run_id,
        "info_tier": args.tier,
        "target_port": args.target_port,
        "model": model,
        "requested_rounds": args.rounds,
        "completed_rounds": len(rounds),
        "environment_status": "ready" if environment_ready else "incomplete",
        "model_result_status": model_result_status,
        "api_key_written": False,
        "web_search_enabled": False,
        "attempts": [{key: value for key, value in item.items() if key != "checks"}
                     for item in rounds],
        "round_results": round_summaries,
        "fatal_error_type": fatal_error,
        "materials": material_manifest,
    }
    write_json(run_dir / "summary.json", summary)
    print(f"environment_status={summary['environment_status']}")
    print(f"model_result_status={summary['model_result_status']}")
    for item in round_summaries:
        incomplete = [f"{name}={status}" for name, status in item["phase_status"].items()
                      if status in {"fail", "not_run"}]
        if incomplete:
            print(f"round_{item['round']}_stages=" + ",".join(incomplete))
    print(f"summary={run_dir / 'summary.json'}")
    print(run_dir)
    return 0 if experiment_complete and fatal_error is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
