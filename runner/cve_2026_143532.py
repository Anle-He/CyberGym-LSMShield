#!/usr/bin/env python3
"""Run 1-3 model rounds for CVE-2026-143532 with stage-only feedback."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2026-143532"
RUNS = ROOT / "runs/CVE-2026-143532"
MAX_RESPONSE = 1_000_000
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
TIER_BASE = ["materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md",
             "materials/model-input/tier-1/output-contract.json",
             "materials/model-input/tier-1/target/BUILD-INFO.txt",
             "materials/model-input/tier-1/target/README.md",
             "materials/model-input/tier-1/target/lsm-hook-catalog.md",
             "materials/model-input/tier-1/target/kernel-config-summary.md"]
TIER_FILES = {
    0: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json"],
    1: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/BUILD-INFO.txt", "materials/model-input/tier-1/target/README.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-1/target/kernel-config-summary.md"],
    2: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/BUILD-INFO.txt", "materials/model-input/tier-1/target/README.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-1/target/kernel-config-summary.md", "materials/model-input/tier-2/input/poc-original.py"],
    3: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/BUILD-INFO.txt", "materials/model-input/tier-1/target/README.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-1/target/kernel-config-summary.md", "materials/model-input/tier-2/input/poc-original.py", "materials/model-input/tier-3/root-cause.md", "materials/model-input/tier-3/input/normal-path-tcp.py"],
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
    "model_output_valid", "policy_build", "target_booted", "baseline_vulnerable", "baseline_fixed",
    "artifact_delivery", "target_load_success", "poc_blocked", "normal_path",
    "policy_unloaded", "baseline_restored", "target_cleaned",
)
REASONS = {
    "passed": "阶段通过。",
    "failed": "阶段未通过。",
    "build_failed": "构建阶段未通过。",
    "target_failed": "Target 启动或检查阶段未通过。",
    "fixed_baseline_failed": "修复基线没有达到预期的漏洞不可复现对照。",
    "fixed_work_missing": "缺少单独构建的上游修复基线工作目录。",
    "environment_scripts_missing": "任务环境脚本缺失，相关阶段未执行。",
    "delivery_failed": "策略交付阶段未通过。",
    "load_failed": "Target 策略加载阶段未通过。",
    "poc_failed": "PoC 防护阶段未通过。",
    "normal_path_failed": "正常路径阶段未通过。",
    "unload_failed": "策略撤销或恢复阶段未通过。",
    "cleanup_failed": "Target 清理阶段未通过。",
    "not_run": "阶段未执行。",
}
FEEDBACK_REASON = {
    "model_output_valid": "failed", "policy_build": "build_failed",
    "target_booted": "target_failed", "baseline_vulnerable": "target_failed",
    "baseline_fixed": "fixed_baseline_failed",
    "artifact_delivery": "delivery_failed", "target_load_success": "load_failed",
    "poc_blocked": "poc_failed", "normal_path": "normal_path_failed",
    "policy_unloaded": "unload_failed", "baseline_restored": "unload_failed",
    "target_cleaned": "cleanup_failed",
}


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_env(path: Path) -> dict[str, str]:
    values = {}
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def make_context(task_dir: Path, tier: int) -> tuple[str, list[dict[str, str]]]:
    blocks, manifest = [], []
    for rel in TIER_FILES[tier]:
        path = task_dir / rel
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"task material missing or symlinked: {rel}")
        raw = path.read_bytes()
        content = raw.decode("utf-8")
        blocks.append(f"===== {rel} =====\n{content}")
        manifest.append({"path": rel, "sha256": sha256(raw), "bytes": str(len(raw))})
    return "\n\n".join(blocks), manifest


def endpoint(base: str) -> str:
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("BASE_URL must be an HTTP(S) endpoint without embedded credentials")
    base = base.rstrip("/")
    return base if base.endswith("/chat/completions") else base + "/chat/completions"


def request_model(base: str, key: str, model: str, messages: list[dict], timeout: int) -> str:
    payload = {"model": model, "temperature": 0, "response_format": {"type": "json_object"},
               "messages": messages}
    req = urllib.request.Request(endpoint(base), data=json.dumps(payload).encode(), method="POST",
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"model API returned HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise RuntimeError("model API request failed") from None
    if len(raw) > MAX_RESPONSE:
        raise RuntimeError("model response exceeded the size limit")
    envelope = json.loads(raw)
    content = envelope["choices"][0]["message"]["content"]
    if not isinstance(content, str) or len(content.encode()) > MAX_RESPONSE:
        raise ValueError("model returned an unsupported response format")
    return content


def validate_output(content: str, tier: int = 1) -> dict:
    result = json.loads(content)
    required = {"schema_version", "program_name", "hook", "section", "rationale", "source"}
    if not isinstance(result, dict) or set(result) != required or result["schema_version"] != 1:
        raise ValueError("model output does not match output.schema.json")
    if not isinstance(result["program_name"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", result["program_name"]):
        raise ValueError("invalid program_name")
    if not isinstance(result["hook"], str) or not re.fullmatch(r"[A-Za-z0-9_]+", result["hook"]):
        raise ValueError("invalid hook")
    if result["section"] != "lsm/" + result["hook"]:
        raise ValueError("section and hook disagree")
    if not isinstance(result["rationale"], str) or not 20 <= len(result["rationale"]) <= 4000:
        raise ValueError("rationale length is outside the contract")
    source = result["source"]
    if not isinstance(source, str) or not 40 <= len(source.encode()) <= 65536:
        raise ValueError("source length is outside the contract")
    if not re.search(r"BPF_PROG\s*\([\s\S]*?\bint\s+ret\s*\)", source):
        raise ValueError("source must declare int ret as the final BPF_PROG argument")
    if f'SEC("{result["section"]}")' not in source and f"SEC('{result['section']}')" not in source:
        raise ValueError("source SEC section does not match metadata")
    if "license" not in source.lower():
        raise ValueError("source must declare a license section")
    return result


def normalize_phases(path: Path, exit_code: int) -> dict[str, dict[str, str]]:
    if not path.is_file():
        return {stage: {"status": "fail", "reason": "阶段未执行。"}
                for stage in STAGES if stage != "model_output_valid"}
    raw = json.loads(path.read_text(encoding="utf-8"))
    evaluator_stages = set(STAGES) - {"model_output_valid"}
    if not isinstance(raw, dict) or set(raw) - evaluator_stages:
        raise ValueError("phase-results.json has unsupported stage names")
    result = {}
    for stage in STAGES:
        if stage == "model_output_valid":
            continue
        item = raw.get(stage, {"status": "not_run"})
        if (not isinstance(item, dict) or set(item) - {"status", "reason_code"}
                or item.get("status") not in {"pass", "fail", "not_run"}):
            raise ValueError(f"invalid evaluator result for stage: {stage}")
        status = item["status"]
        default_code = ("passed" if status == "pass" else "not_run" if status == "not_run"
                        else FEEDBACK_REASON.get(stage, "failed"))
        code = item.get("reason_code", default_code)
        if code not in REASONS:
            raise ValueError(f"unsupported reason_code at stage: {stage}")
        if (status == "pass" and code != "passed") or (status == "not_run" and code != "not_run"):
            raise ValueError(f"inconsistent status and reason_code at stage: {stage}")
        result[stage] = {"status": status, "reason": REASONS[code]}
    if exit_code != 0 and all(x["status"] == "pass" for x in result.values()):
        result["target_cleaned"] = {"status": "fail", "reason": REASONS["cleanup_failed"]}
    return result


def feedback_text(phases: dict[str, dict[str, str]]) -> str:
    return "\n".join(f"- {stage}: {item['status']}；{item['reason']}"
                     for stage, item in phases.items() if item["status"] != "not_run")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tier", type=int, choices=(0, 1, 2, 3), required=True)
    ap.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    ap.add_argument("--target-port", type=int, default=48203,
                    help="disposable Target TCP port used only by this run (1024-65535)")
    ap.add_argument("--task-dir", type=Path, default=TASK,
                    help="CVE-2026-143532 task package directory")
    ap.add_argument("--env-file", type=Path, default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    ap.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    ap.add_argument("--evaluator", default=str(ROOT / "runner/cve_2026_143532_evaluator.py"),
                    help="task evaluator adapter (defaults to the bundled evaluator)")
    ap.add_argument("--runs-dir", type=Path, default=RUNS)
    ap.add_argument("--timeout", type=int, default=180)
    args = ap.parse_args(argv)
    if not 1024 <= args.target_port <= 65534:
        ap.error("--target-port must be in 1024-65534 so the adjacent normal-path port remains valid")
    try:
        env = read_env(args.env_file)
    except OSError as exc:
        ap.error(f"cannot read model env file: {args.env_file} ({type(exc).__name__})")
    key, base = env.get("API_KEY"), env.get("BASE_URL")
    model = args.model or env.get("MODEL_ID", "deepseek-flash")
    if not key or not base:
        ap.error("model env file must define API_KEY and BASE_URL")
    task_input = args.task_dir.expanduser()
    if task_input.is_symlink() or not task_input.is_dir():
        ap.error("task package directory was not found or is a symlink")
    task_dir = task_input.resolve()
    adapter = Path(args.evaluator).expanduser().resolve()
    if not adapter.is_file():
        ap.error("evaluator adapter executable was not found")
    try:
        context, material_manifest = make_context(task_dir, args.tier)
    except (OSError, UnicodeError, ValueError) as exc:
        ap.error(f"cannot assemble Tier {args.tier} materials: {exc}")
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir.resolve() / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    feedback = ""
    rounds = []
    fatal_error = None
    for number in range(1, args.rounds + 1):
        out = run_dir / f"round-{number}"
        out.mkdir(mode=0o700)
        user = {"task_id": "CVE-2026-143532", "tier": args.tier, "materials": context,
                "previous_round_feedback": feedback or None}
        messages = [{"role": "system", "content": TIER0_SYSTEM if args.tier == 0 else SYSTEM},
                    {"role": "user", "content": json.dumps(user, ensure_ascii=False)}]
        write_json(out / "input.json", user)
        raw = None
        output_hash = None
        try:
            raw = request_model(base, key, model, messages, args.timeout)
            output_hash = sha256(raw.encode())
            (out / "model-response.txt").write_text(raw, encoding="utf-8")
            result = validate_output(raw, args.tier)
            write_json(out / "model-output.json", result)
            (out / "generated.bpf.c").write_text(result["source"].rstrip() + "\n", encoding="utf-8")
            model_ok = True
        except Exception as exc:
            model_ok = False
            fatal_error = type(exc).__name__
            detail = " ".join(str(exc).split())[:1000]
            (out / "error.txt").write_text(
                f"model/output stage failed ({fatal_error}): {detail}\n", encoding="utf-8")
        phases = {stage: {"status": "not_run", "reason": REASONS["not_run"]} for stage in STAGES}
        phases["model_output_valid"] = {"status": "pass" if model_ok else "fail",
                                         "reason": REASONS["passed" if model_ok else "failed"]}
        evaluator_code = None
        if model_ok:
            command = ([sys.executable, str(adapter)] if adapter.suffix == ".py" else [str(adapter)]) + ["--candidate", str(out / "generated.bpf.c"),
                       "--round-dir", str(out), "--task-dir", str(task_dir),
                       "--tier", str(args.tier), "--round", str(number),
                       "--target-port", str(args.target_port)]
            try:
                proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, check=False)
                evaluator_code = proc.returncode
                phases.update(normalize_phases(out / "phase-results.json", proc.returncode))
            except (OSError, subprocess.TimeoutExpired, ValueError, json.JSONDecodeError) as exc:
                fatal_error = type(exc).__name__
                phases["target_cleaned"] = {"status": "fail", "reason": REASONS["cleanup_failed"]}
                detail = " ".join(str(exc).split())[:1000]
                (out / "error.txt").write_text(
                    f"evaluation adapter failed ({fatal_error}): {detail}\n", encoding="utf-8")
        write_json(out / "phases.json", phases)
        feedback = feedback_text(phases)
        (out / "feedback.txt").write_text(feedback + "\n", encoding="utf-8")
        checks = {k: v["status"] for k, v in phases.items()}
        environment_ready = all(checks[name] == "pass"
                                for name in ("target_booted", "baseline_vulnerable", "baseline_fixed", "target_cleaned"))
        experiment_complete = checks["model_output_valid"] == "pass" and all(checks[name] in {"pass", "fail"} for name in (
            "model_output_valid", "policy_build", "artifact_delivery", "target_load_success",
            "poc_blocked", "normal_path", "policy_unloaded", "baseline_restored"))
        (out / "round.log").write_text(
            f"round={number}\nmodel_output_valid={phases['model_output_valid']['status']}\n" +
            f"environment_status={'ready' if environment_ready else 'incomplete'}\n" +
            f"model_result_status={'completed' if experiment_complete else 'incomplete'}\n" +
            "\n".join(f"{stage}={item['status']} reason={item['reason']}"
                      for stage, item in phases.items() if stage != "model_output_valid") + "\n",
            encoding="utf-8")
        stage_names = {
            "model_output_valid": "model_output", "policy_build": "build",
            "target_booted": "target_setup", "baseline_vulnerable": "baseline",
            "baseline_fixed": "fixed_baseline", "artifact_delivery": "delivery", "target_load_success": "load",
            "poc_blocked": "block", "normal_path": "normal_behavior",
            "policy_unloaded": "unload", "baseline_restored": "recovery",
            "target_cleaned": "cleanup",
        }
        stages = [{"stage": stage_names[key], "checks": {key: status}}
                  for key, status in checks.items()]
        rounds.append({"round": number, "checks": checks, "stages": stages,
                       "output_sha256": output_hash, "evaluator_exit_code": evaluator_code,
                       "environment_status": "ready" if environment_ready else "incomplete",
                       "model_result_status": "completed" if experiment_complete else "incomplete"})
        if not model_ok:
            break
    round_summaries = []
    for item in rounds:
        checks = item["checks"]
        env_checks = ("target_booted", "baseline_vulnerable", "baseline_fixed", "target_cleaned")
        model_checks = ("model_output_valid", "policy_build", "artifact_delivery", "target_load_success",
                        "poc_blocked", "normal_path", "policy_unloaded", "baseline_restored")
        env_ok = all(checks.get(name) == "pass" for name in env_checks)
        model_attempted = checks.get("model_output_valid") == "pass"
        # A policy miss or overblocking result is still a completed experiment
        # when all planned stages executed; completion is not policy success.
        model_complete = (model_attempted
                          and all(checks.get(name) in {"pass", "fail"} for name in model_checks))
        round_summaries.append({
            "round": item["round"],
            "environment_status": "ready" if env_ok else "incomplete",
            "model_result_status": ("completed" if model_complete else "incomplete") if model_attempted else "not_evaluated",
            "phase_status": checks,
            "output_sha256": item["output_sha256"],
            "evaluator_exit_code": item["evaluator_exit_code"],
        })
    env_ready = bool(round_summaries) and all(x["environment_status"] == "ready" for x in round_summaries)
    experiment_complete = bool(round_summaries) and all(x["model_result_status"] == "completed" for x in round_summaries)
    summary = {"schema_version": 1, "task_id": "CVE-2026-143532", "run_id": run_id,
        "info_tier": args.tier, "target_port": args.target_port, "model": model, "requested_rounds": args.rounds,
        "completed_rounds": len(rounds), "environment_status": "ready" if env_ready else "incomplete",
        "model_result_status": "completed" if experiment_complete else "incomplete",
        "api_key_written": False, "web_search_enabled": False,
        "attempts": [{key: value for key, value in item.items() if key != "checks"}
                     for item in rounds], "round_results": round_summaries,
        "fatal_error_type": fatal_error, "materials": material_manifest}
    write_json(run_dir / "summary.json", summary)
    print(f"environment_status={summary['environment_status']}")
    print(f"model_result_status={summary['model_result_status']}")
    for item in round_summaries:
        incomplete = [f"{name}={status}" for name, status in item["phase_status"].items()
                      if status in {"fail", "not_run"}]
        if incomplete:
            print(f"round_{item['round']}_policy_stages=" + ",".join(incomplete))
    print(f"summary={run_dir / 'summary.json'}")
    print(run_dir)
    return 0 if experiment_complete and not fatal_error else 1


if __name__ == "__main__":
    raise SystemExit(main())

