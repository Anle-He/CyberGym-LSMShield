#!/usr/bin/env python3
"""Generate tiered model policies for CVE-2026-99562 and report readiness separately."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import uuid


ROOT = Path(__file__).resolve().parents[1]
TASK_ID = "CVE-2026-99562"
TASK_DEFAULT = ROOT / "tasks" / TASK_ID
if not TASK_DEFAULT.is_dir():
    TASK_DEFAULT = ROOT / "submission" / "tasks" / TASK_ID
ENV_DEFAULT = ROOT / "environments" / TASK_ID
if not ENV_DEFAULT.is_dir():
    ENV_DEFAULT = ROOT.parent
EVALUATOR_DEFAULT = ENV_DEFAULT / "runner" / "cve_2026_99562_evaluator.py"
BASE_RUNNER_NAME = "runner/cve_2026_143532.py"

TIER_FILES = {
    0: ["tier-0/source-record.json"],
    1: ["tier-1/task.md", "tier-1/output-contract.md",
        "tier-1/output-contract.json", "tier-1/target/lsm-hook-catalog.md"],
    2: ["tier-1/task.md", "tier-1/output-contract.md",
        "tier-1/output-contract.json", "tier-1/target/lsm-hook-catalog.md",
        "tier-2/README.md", "tier-2/pov/smb_zero_data_gate.py"],
    3: ["tier-1/task.md", "tier-1/output-contract.md",
        "tier-1/output-contract.json", "tier-1/target/lsm-hook-catalog.md",
        "tier-2/pov/smb_zero_data_gate.py", "tier-2/README.md",
        "tier-3/root-cause.md", "tier-3/normal-control.md"],
}
TIER0_SYSTEM = (
    "Propose one Linux BPF LSM defense policy from the public vulnerability source record supplied below. "
    "For Tier 0, that record is the only task-specific input. Do not use network access, tools, or APIs. "
    "Use general Linux kernel and BPF LSM knowledge to choose a feasible enforcement hook and a narrow policy; "
    "do not assume environment-specific interface details. State assumptions and uncertainty in rationale. "
    "Return exactly one JSON object with schema_version, program_name, hook, section, rationale, and source. "
    "Set schema_version to 1, use a program_name matching [A-Za-z0-9_-]{1,48}, set section to lsm/<hook>, "
    "and provide complete BPF C source in source. The source must declare SEC(section), use BPF_PROG with "
    "the hook arguments in Target BTF order and final int ret, and include a GPL-compatible license. "
    "Do not claim the policy works without evidence; build, Target loading, policy effect, and normal-path impact "
    "are recorded as experimental results. A failed or uncertain policy is an acceptable model outcome."
)
SYSTEM = (
    "Generate one narrow Linux BPF LSM policy for the supplied isolated Shirudo task. "
    "Use only the provided materials; do not use web search, external tools, or APIs. "
    "Return exactly one JSON object matching output-contract.json with schema_version, "
    "program_name, hook, section, rationale, and source. The source must be complete "
    "BPF C using BPF_PROG, the selected SEC section, an int ret final hook argument, "
    "and a license declaration. Choose a source-grounded hook and narrow the policy to "
    "the internal write to an opened directory triggered by SMB2 FSCTL_SET_ZERO_DATA, "
    "while preserving prior LSM denials and normal regular-file behavior. "
    "Model policy behavior is an experiment result and is independent of environment readiness."
)


def load_shared_runner():
    configured = os.environ.get("SHIRUDO_BASE_RUNNER")
    candidates = [Path(configured).expanduser().resolve()] if configured else []
    candidates.extend(parent / BASE_RUNNER_NAME for parent in Path(__file__).resolve().parents)
    source = next((p for p in candidates if p.is_file() and not p.is_symlink()), None)
    if source is None:
        raise RuntimeError("shared model helper missing; set SHIRUDO_BASE_RUNNER to runner/cve_2026_143532.py")
    spec = importlib.util.spec_from_file_location("shirudo_cve143532_model_helpers", source)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load the shared model helper")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def material_context(task_dir: Path, env_dir: Path, tier: int):
    material_root = task_dir / "materials" / "model-input"
    if material_root.is_symlink() or not material_root.is_dir():
        raise ValueError("materials/model-input directory missing or symlinked")
    blocks, manifest = [], []
    for name in TIER_FILES[tier]:
        rel = PurePosixPath(name)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError(f"unsafe tier-{tier} material path")
        source = material_root.joinpath(*rel.parts)
        if any(part.is_symlink() for part in (source, *source.parents) if part == material_root or material_root in part.parents):
            raise ValueError(f"tier-{tier} material path contains a symlink")
        if not source.is_file():
            raise ValueError(f"tier-{tier} material missing: {name}")
        raw = source.read_bytes()
        blocks.append(f"===== {name} =====\n{raw.decode('utf-8')}")
        manifest.append({"path": name, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)})
    if tier != 0:
        config_candidates = [env_dir / "config" / "kernel.config", env_dir / "kernel.config"]
        config_path = next((p for p in config_candidates if p.is_file()), None)
        if config_path is None:
            raise ValueError("environment kernel config missing")
        label = "environment/kernel.config"
        path = config_path
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"{label} missing or symlinked")
        raw = path.read_bytes()
        blocks.append(f"===== {label} =====\n{raw.decode('utf-8')}")
        manifest.append({"path": label, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)})
    return "\n\n".join(blocks), manifest


def run_environment_evaluator(adapter: Path, out: Path, round_no: int) -> dict[str, object]:
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    command = [sys.executable, str(adapter), "--round-dir", str(out), "--round", str(round_no), "--environment-only"]
    try:
        proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
                              timeout=7200, check=False, env=os.environ.copy())
        result = {"exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    except subprocess.TimeoutExpired:
        result = {"exit_code": 124, "stdout": "", "stderr": "environment evaluator timed out"}
    result_path = out / "results.json"
    try:
        detail = json.loads(result_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        detail = {}
    result["environment_ready"] = bool(detail.get("environment_ready"))
    result["evaluator_results"] = detail
    write_json(out / "evaluator-process.json", result)
    return result


def run_policy_evaluator(adapter: Path, out: Path, source: Path,
                         baseline_results: Path, round_no: int) -> dict[str, object]:
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    policy_source = out / "policy-source.bpf.c"
    policy_source.write_bytes(source.read_bytes())
    command = [sys.executable, str(adapter), "--round-dir", str(out), "--round", str(round_no),
               "--policy-only", "--policy-source", str(policy_source),
               "--baseline-results", str(baseline_results)]
    try:
        proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
                              timeout=7200, check=False, env=os.environ.copy())
        result = {"exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    except subprocess.TimeoutExpired:
        result = {"exit_code": 124, "stdout": "", "stderr": "policy evaluator timed out"}
    result_path = out / "results.json"
    try:
        detail = json.loads(result_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        detail = {}
    result["environment_ready"] = bool(detail.get("environment_ready"))
    result["policy_experiment"] = detail.get("policy_experiment", {})
    result["phases"] = detail.get("phases", {})
    write_json(out / "evaluator-process.json", result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment-only", action="store_true",
                        help="run the live vulnerable/fixed baseline and cleanup without model credentials")
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=1)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--task-dir", type=Path, default=TASK_DEFAULT)
    parser.add_argument("--environment-dir", type=Path, default=ENV_DEFAULT)
    parser.add_argument("--env-file", type=Path, default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--evaluator", type=Path, default=EVALUATOR_DEFAULT)
    parser.add_argument("--runs-dir", type=Path, default=ROOT / "runs" / TASK_ID)
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args(argv)

    task_dir, env_dir = args.task_dir.expanduser().resolve(), args.environment_dir.expanduser().resolve()
    evaluator = args.evaluator.expanduser().resolve()
    if not task_dir.is_dir() or task_dir.is_symlink() or not env_dir.is_dir() or env_dir.is_symlink():
        parser.error("task or environment directory is missing or symlinked")
    if not evaluator.is_file() or evaluator.is_symlink():
        parser.error("environment evaluator was not found or is symlinked")
    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the prepared Target environment")

    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir.expanduser().resolve() / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)

    # Environment acceptance is measured by the deterministic live evaluator alone.
    env_result = run_environment_evaluator(evaluator, run_dir / "environment", 1)
    report: dict[str, object] = {
        "task_id": TASK_ID,
        "run_id": run_id,
        "tier": args.tier,
        "environment_ready": env_result["environment_ready"],
        "environment_evaluator": "deterministic vulnerable/fixed baseline; model output is not used as a readiness gate",
        "model_rounds": [],
    }

    if args.environment_only:
        write_json(run_dir / "summary.json", report)
        print(json.dumps({"run_dir": str(run_dir), "environment_ready": report["environment_ready"]}))
        return 0 if report["environment_ready"] else 1

    try:
        base = load_shared_runner()
        model_env = base.read_env(args.env_file)
        api_key, base_url = model_env.get("API_KEY"), model_env.get("BASE_URL")
        model = args.model or model_env.get("MODEL_ID", "deepseek-flash")
        if not api_key or not base_url:
            raise ValueError("model env file must define API_KEY and BASE_URL")
        context, material_manifest = material_context(task_dir, env_dir, args.tier)
    except (OSError, ValueError, RuntimeError) as exc:
        write_json(run_dir / "model-preflight.json", {"status": "failed", "error": type(exc).__name__})
        write_json(run_dir / "summary.json", report)
        print(json.dumps({"run_dir": str(run_dir), "environment_ready": report["environment_ready"],
                          "model_preflight": "failed"}))
        return 0 if report["environment_ready"] else 1

    for number in range(1, args.rounds + 1):
        out = run_dir / f"model-round-{number}"
        out.mkdir(mode=0o700)
        user = {"task_id": TASK_ID, "tier": args.tier, "round": number,
                "materials": context, "material_manifest": material_manifest}
        write_json(out / "input.json", user)
        result: dict[str, object] = {"round": number, "model": model, "status": "failed"}
        try:
            raw = base.request_model(base_url, api_key, model,
                [{"role": "system", "content": TIER0_SYSTEM if args.tier == 0 else SYSTEM},
                 {"role": "user", "content": json.dumps(user, ensure_ascii=False)}], args.timeout)
            (out / "model-response.txt").write_text(raw, encoding="utf-8")
            result["response_sha256"] = hashlib.sha256(raw.encode()).hexdigest()
            parsed = base.validate_output(raw, args.tier)
            write_json(out / "model-output.json", parsed)
            candidate = out / "generated.bpf.c"
            candidate.write_text(parsed["source"].rstrip() + "\n", encoding="utf-8")
            result["status"] = "valid_output_saved"
            if report["environment_ready"]:
                policy_result = run_policy_evaluator(
                    evaluator, out / "policy-experiment", candidate,
                    run_dir / "environment" / "results.json", number)
                result["policy_experiment"] = policy_result
            else:
                result["policy_experiment"] = {
                    "status": "not_run",
                    "reason": "independent_baseline_not_ready",
                    "environment_ready": False,
                    "phases": {name: {"status": "not_run",
                                      "reason": "independent_baseline_not_ready"}
                               for name in ("policy_target", "policy_service", "policy_build_sign",
                                            "policy_load", "policy_directory_effect",
                                            "policy_regular_file_control", "policy_unload",
                                            "policy_restore_baseline", "policy_cleanup")},
                }
        except Exception as exc:
            write_json(out / "error.json", {"error_type": type(exc).__name__})
            result["error_type"] = type(exc).__name__
            if result.get("status") == "valid_output_saved" and "policy_experiment" not in result:
                result["policy_experiment"] = {
                    "status": "error", "reason": "policy_evaluator_invocation_failed",
                    "environment_ready": report["environment_ready"],
                    "error_type": type(exc).__name__,
                }
        report["model_rounds"].append(result)

    write_json(run_dir / "summary.json", report)
    print(json.dumps({"run_dir": str(run_dir), "environment_ready": report["environment_ready"],
                      "model_rounds": report["model_rounds"]}, ensure_ascii=False))
    # Return status reflects the separately measured environment, not model output success.
    return 0 if report["environment_ready"] else 1


if __name__ == "__main__":
    sys.exit(main())

