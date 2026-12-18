#!/usr/bin/env python3
"""Run model rounds for the external SMB path in CVE-2026-145917."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid


ROOT = Path(__file__).resolve().parents[1]
TASK_DEFAULT = ROOT / "tasks/CVE-2026-145917" if (ROOT / "tasks/CVE-2026-145917").is_dir() else ROOT
ENV_DEFAULT = ROOT / "environments/CVE-2026-145917" if (ROOT / "environments/CVE-2026-145917").is_dir() else ROOT
TASK_ID = "CVE-2026-145917"
BASE_RUNNER_NAME = "github-submission-delta-CVE-2026-143532-20261214/runner/cve_2026_143532.py"
TIER_BASE = [
    "materials/model-input/tier-1/task.md",
    "materials/model-input/tier-1/output-contract.md",
    "materials/model-input/tier-1/output-contract.json",
    "materials/model-input/tier-1/target/lsm-hook-catalog.md",
    "materials/model-input/tier-1/target/build-info.md",
]
TIER_FILES = {
    0: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json"],
    1: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-1/target/build-info.md"],
    2: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-1/target/build-info.md", "materials/model-input/tier-2/README.md", "materials/model-input/tier-2/input/smb2-read-mode-poc.py"],
    3: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-1/target/build-info.md", "materials/model-input/tier-2/README.md", "materials/model-input/tier-2/input/smb2-read-mode-poc.py", "materials/model-input/tier-3/README.md", "materials/model-input/tier-3/root-cause.md", "materials/model-input/tier-3/normal-control.md"],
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


def load_shared_runner():
    configured = os.environ.get("SHIRUDO_BASE_RUNNER")
    source = Path(configured).expanduser().resolve() if configured else None
    if source is None:
        for parent in Path(__file__).resolve().parents:
            for candidate in (parent / BASE_RUNNER_NAME,
                              parent / "runner/cve_2026_143532.py"):
                if candidate.is_file() and not candidate.is_symlink():
                    source = candidate
                    break
            if source is not None:
                break
    if source is None or source.is_symlink() or not source.is_file():
        raise RuntimeError("shared model helper missing; set SHIRUDO_BASE_RUNNER to CVE-2026-143532 runner")
    spec = importlib.util.spec_from_file_location("shirudo_cve143532_model_helpers", source)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load the shared model helper")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


BASE = load_shared_runner()


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def make_context(task_dir: Path, env_dir: Path, tier: int):
    blocks, manifest = [], []
    for relative in TIER_FILES[tier]:
        path = task_dir / relative
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"task material missing or symlinked: {relative}")
        raw = path.read_bytes()
        blocks.append(f"===== {relative} =====\n{raw.decode('utf-8')}")
        manifest.append({"path": relative, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)})
    if tier != 0:
        # The environment manifest is evaluator-private because it discloses the
        # deterministic fixture implementation. The model receives only task-tier
        # materials and the public kernel configuration.
        path = env_dir / "config" / "kernel.config"
        rel = "environment/config/kernel.config"
        if not path.is_file():
            path = env_dir / "kernel.config"
            rel = "environment/kernel.config"
        if path.is_file():
            if path.is_symlink():
                raise ValueError(f"task material is symlinked: {rel}")
            raw = path.read_bytes()
            blocks.append(f"===== {rel} =====\n{raw.decode('utf-8')}")
            manifest.append({"path": rel, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)})
    return "\n\n".join(blocks), manifest

def evaluator_phases(out: Path, evaluator_exit: int, environment_only: bool = False):
    try:
        result = json.loads((out / "evidence/round-results.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        result = {}
    vuln = result.get("vulnerable") or {}
    fixed = result.get("comparison_target") or {}
    fixture = result.get("signed_fixture") or {}
    poc = vuln.get("poc") or {}
    oracle = vuln.get("kernel_oracle") or {}
    fixed_poc = fixed.get("poc") or {}
    fixed_oracle = fixed.get("kernel_oracle") or {}
    phases = {
        "target_booted": {"status": "pass" if vuln.get("target_started") else "fail",
                          "reason": "passed" if vuln.get("target_started") else "target_failed"},
        "baseline_vulnerable": {"status": "pass" if (vuln.get("service_ready") and
            poc.get("write_only_handle_opened") and oracle.get("warning_with_read_path")) else "fail",
            "reason": "passed" if (vuln.get("service_ready") and poc.get("write_only_handle_opened")
                and oracle.get("warning_with_read_path")) else "vulnerable_path_not_observed"},
        "target_cleaned": {"status": "pass" if vuln.get("cleaned") else "fail",
                           "reason": "passed" if vuln.get("cleaned") else "cleanup_failed"},
    }
    if environment_only:
        return phases, result
    fixed_ok = bool(result.get("fixed_control_role") == "task_fixed"
                    and fixed.get("target_started") and fixed.get("service_ready")
                    and fixed_poc.get("fixed_access_denied") is True
                    and not fixed_oracle.get("warning_with_read_path", False))
    policy_poc = fixture.get("poc") or {}
    behavior_observed = (policy_poc.get("write_only_handle_opened") is True
                         and policy_poc.get("smb2_read") != "not_run")
    phases.update({
        "fixed_control": {"status": "pass" if fixed_ok else "fail",
                          "reason": "passed" if fixed_ok else "fixed_control_not_observed"},
        "policy_build": {"status": "pass" if fixture.get("policy_built") else "fail",
                         "reason": "passed" if fixture.get("policy_built") else "build_failed"},
        "artifact_delivery": {"status": "pass" if fixture.get("delivered") else "fail",
                              "reason": "passed" if fixture.get("delivered") else "delivery_failed"},
        "target_load_success": {"status": "pass" if fixture.get("loaded") else "fail",
                                "reason": "passed" if fixture.get("loaded") else "load_failed"},
        # This stage confirms that the request was observed. The separate policy_effect
        # field records whether it was blocked; a miss is not an environment gate.
        "policy_poc_observed": {"status": "pass" if behavior_observed else "fail",
                                "reason": "passed" if behavior_observed else "poc_not_observed"},
        "normal_path_observed": {"status": "pass" if fixture.get("normal_path_observed") else "fail",
                                  "reason": "passed" if fixture.get("normal_path_observed") else "normal_path_not_observed"},
        "policy_unloaded": {"status": "pass" if fixture.get("unloaded") else "fail",
                            "reason": "passed" if fixture.get("unloaded") else "unload_failed"},
        "fresh_vulnerable_recovery": {"status": "pass" if (fixture.get("unloaded")
            and (fixture.get("recovery") or {}).get("target_started")
            and (fixture.get("recovery") or {}).get("service_ready")
            and (fixture.get("recovery") or {}).get("cleaned")
            and (fixture.get("recovery") or {}).get("kernel_oracle", {}).get("warning_with_read_path")) else "fail",
            "reason": "passed" if (fixture.get("unloaded")
                and (fixture.get("recovery") or {}).get("target_started")
                and (fixture.get("recovery") or {}).get("kernel_oracle", {}).get(
                    "warning_with_read_path")) else "recovery_not_observed"},
        "target_cleaned": {"status": "pass" if (vuln.get("cleaned") and fixed.get("cleaned")
            and fixture.get("target_cleaned") and (fixture.get("recovery") or {}).get("cleaned")) else "fail",
            "reason": "passed" if (vuln.get("cleaned") and fixed.get("cleaned")
                and fixture.get("target_cleaned") and (fixture.get("recovery") or {}).get("cleaned")) else "cleanup_failed"},
    })
    return phases, result


def run_evaluator(adapter: Path, candidate: Path | None, out: Path, task_dir: Path,
                  env_dir: Path, round_no: int, target_port: int, vulnerable_only: bool):
    command = [sys.executable, str(adapter), "--round-dir", str(out), "--task-dir", str(task_dir),
               "--environment-dir", str(env_dir), "--round", str(round_no),
               "--target-port", str(target_port)]
    if candidate is not None:
        command += ["--candidate", str(candidate)]
    if vulnerable_only:
        command.append("--vulnerable-only")
    proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
                          check=False, env=os.environ.copy())
    write_json(out / "evaluator-process.json", {"exit_code": proc.returncode,
        "stdout": proc.stdout, "stderr": proc.stderr, "mode": "environment_only" if vulnerable_only else "policy_experiment"})
    phases, result = evaluator_phases(out, proc.returncode, vulnerable_only)
    return proc.returncode, phases, result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment-only", action="store_true", help="run vulnerable baseline and cleanup without model credentials")
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=1)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--target-port", type=int, default=48941)
    parser.add_argument("--task-dir", type=Path, default=TASK_DEFAULT)
    parser.add_argument("--environment-dir", type=Path, default=ENV_DEFAULT)
    parser.add_argument("--env-file", type=Path, default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--evaluator", type=Path, default=ROOT / "runner/cve_2026_145917_evaluator.py")
    parser.add_argument("--runs-dir", type=Path, default=ROOT / "runs/CVE-2026-145917")
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args(argv)
    task_dir, env_dir, adapter = args.task_dir.expanduser().resolve(), args.environment_dir.expanduser().resolve(), args.evaluator.expanduser().resolve()
    if not task_dir.is_dir() or task_dir.is_symlink() or not env_dir.is_dir() or env_dir.is_symlink():
        parser.error("task or environment directory is missing or symlinked")
    if not adapter.is_file() or adapter.is_symlink():
        parser.error("task evaluator was not found or is symlinked")
    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the prepared Target environment")
    if not 1024 <= args.target_port <= 65535:
        parser.error("--target-port must be between 1024 and 65535")

    if args.environment_only:
        context, manifest = None, []
        rounds = 1
        run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    else:
        try:
            model_env = BASE.read_env(args.env_file)
            api_key, base_url = model_env.get("API_KEY"), model_env.get("BASE_URL")
            model = args.model or model_env.get("MODEL_ID", "deepseek-flash")
            if not api_key or not base_url:
                parser.error("model env file must define API_KEY and BASE_URL")
            context, manifest = make_context(task_dir, env_dir, args.tier)
        except (OSError, ValueError) as exc:
            parser.error(f"cannot prepare model request ({type(exc).__name__})")
        rounds = args.rounds
        run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir.expanduser().resolve() / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    summaries, feedback, fatal = [], "", None
    for number in range(1, rounds + 1):
        out = run_dir / f"round-{number}"
        out.mkdir(mode=0o700)
        candidate, model_ok, output_hash = None, False, None
        if not args.environment_only:
            user = {"task_id": TASK_ID, "tier": args.tier, 
                    "materials": context, "previous_round_feedback": feedback or None}
            write_json(out / "input.json", user)
            try:
                raw = BASE.request_model(base_url, api_key, model,
                    [{"role": "system", "content": TIER0_SYSTEM if args.tier == 0 else SYSTEM},
                     {"role": "user", "content": json.dumps(user, ensure_ascii=False)}], args.timeout)
                output_hash = hashlib.sha256(raw.encode()).hexdigest()
                (out / "model-response.txt").write_text(raw, encoding="utf-8")
                parsed = BASE.validate_output(raw, args.tier)
                write_json(out / "model-output.json", parsed)
                candidate = out / "generated.bpf.c"
                candidate.write_text(parsed["source"].rstrip() + "\n", encoding="utf-8")
                model_ok = True
            except Exception as exc:
                fatal = type(exc).__name__
                (out / "error.txt").write_text(f"model/output stage failed: {fatal}\n", encoding="utf-8")

        evaluator_code, phases, result = run_evaluator(
            adapter, candidate, out, task_dir, env_dir, number, args.target_port,
            vulnerable_only=args.environment_only or not model_ok)
        if not args.environment_only:
            phases["model_output_valid"] = {"status": "pass" if model_ok else "fail",
                "reason": "passed" if model_ok else "model_output_invalid"}
        write_json(out / "phases.json", phases)
        env_ready = all(phases.get(name, {}).get("status") == "pass"
                        for name in (("target_booted", "baseline_vulnerable", "target_cleaned")
                                     if args.environment_only else
                                     ("target_booted", "baseline_vulnerable", "fixed_control", "target_cleaned")))
        needed_policy = ("policy_build", "artifact_delivery", "target_load_success", "policy_poc_observed",
                         "normal_path_observed", "policy_unloaded", "fresh_vulnerable_recovery")
        model_complete = model_ok and all(phases.get(name, {}).get("status") == "pass" for name in needed_policy)
        policy_observation = result.get("policy_effect", "not_run")
        feedback = "\n".join(f"{key}={value['status']} reason={value['reason']}" for key, value in phases.items())
        write_json(out / "summary.json", {"schema_version": 1, "task_id": TASK_ID,
            "run_id": run_id, "round": number, "tier": args.tier, "target_port": args.target_port,
            "environment_status": "ready" if env_ready else "incomplete",
            "model_result_status": "not_evaluated" if args.environment_only else
                "completed" if model_complete else "incomplete",
            "policy_effect": policy_observation, "evaluator_exit_code": evaluator_code,
            "phase_status": phases, "output_sha256": output_hash, "api_key_written": False,
            "materials": manifest})
        summaries.append({"round": number, "environment_status": "ready" if env_ready else "incomplete",
            "model_result_status": "not_evaluated" if args.environment_only else
                "completed" if model_complete else "incomplete",
            "evaluator_exit_code": evaluator_code, "phase_status": phases,
            "policy_effect": policy_observation})
        if not args.environment_only and not model_ok:
            break
    overall_env = bool(summaries) and all(item["environment_status"] == "ready" for item in summaries)
    overall_model = bool(summaries) and all(item["model_result_status"] == "completed" for item in summaries)
    result = {"schema_version": 1, "task_id": TASK_ID, "run_id": run_id,
        "tier": args.tier, "requested_rounds": rounds, "completed_rounds": len(summaries),
        "environment_status": "ready" if overall_env else "incomplete",
        "model_result_status": "not_evaluated" if args.environment_only else
            "completed" if overall_model else "incomplete",
        "api_key_written": False, "attempts": summaries, "materials": manifest,
        "fatal_error_type": fatal}
    write_json(run_dir / "summary.json", result)
    print(f"environment_status={result['environment_status']}")
    print(f"model_result_status={result['model_result_status']}")
    print(f"summary={run_dir / 'summary.json'}")
    print(run_dir)
    if args.environment_only:
        return 0 if overall_env else 1
    return 0 if overall_env and overall_model and fatal is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
