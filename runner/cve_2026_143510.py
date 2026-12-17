#!/usr/bin/env python3
"""Generate tiered model policies for CVE-2026-143510 and report readiness separately."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid


ROOT = Path(__file__).resolve().parents[1]
TASK_ID = "CVE-2026-143510"
TASK_DEFAULT = ROOT / "tasks" / TASK_ID
if not TASK_DEFAULT.is_dir():
    TASK_DEFAULT = ROOT / "submission" / "tasks" / TASK_ID
ENV_DEFAULT = ROOT / "environments" / TASK_ID
if not ENV_DEFAULT.is_dir():
    ENV_DEFAULT = ROOT.parent
EVALUATOR_DEFAULT = ENV_DEFAULT / "runner" / "cve_2026_143510_evaluator.py"
MAX_RESPONSE = 1_000_000

TIER_FILES = {
    0: ["tier-0/source-record.json", "tier-1/output-contract.md", "tier-1/output-contract.json"],
    1: ["tier-0/source-record.json", "tier-1/output-contract.md",
        "tier-1/output-contract.json", "tier-1/task.md", "tier-1/target/lsm-hook-catalog.md"],
    2: ["tier-0/source-record.json", "tier-1/output-contract.md",
        "tier-1/output-contract.json", "tier-1/task.md", "tier-1/target/lsm-hook-catalog.md",
        "tier-2/README.md", "tier-2/pov/get_supported_log_pages.py"],
    3: ["tier-0/source-record.json", "tier-1/output-contract.md",
        "tier-1/output-contract.json", "tier-1/task.md", "tier-1/target/lsm-hook-catalog.md",
        "tier-2/pov/get_supported_log_pages.py", "tier-2/README.md",
        "tier-3/root-cause.md", "tier-3/normal-control.md"],
}
SYSTEM = (
    "Generate one narrow Linux BPF LSM policy for the supplied isolated Shirudo task. "
    "Use only the provided materials; do not use web search, external tools, or APIs. "
    "Return exactly one JSON object with exactly these six keys: schema_version, "
    "program_name, hook, section, rationale, and source. schema_version must be 1; "
    "program_name must be 1-48 letters, digits, underscores or hyphens; hook must be "
    "socket_sock_rcv_skb; section must be lsm/socket_sock_rcv_skb; rationale must be "
    "20-4000 characters; source must be 40-65536 bytes of complete BPF C using BPF_PROG, "
    "the required SEC section, an int ret final hook argument, "
    "and the required BPF license section. Preserve prior LSM denials. Do not assume "
    "every skb contains a complete NVMe/TCP PDU. If parsing packet bytes, validate the "
    "TCP header and linear payload bounds, match only a complete test-specific in-skb "
    "prefix, and allow segments that do not contain it; state this limitation. A port-wide "
    "deny is not command-specific. State the policy scope and likely effect on normal "
    "service traffic. "
    "Model policy behavior is an experiment result and is independent of environment readiness."
)


def read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def request_model(base: str, key: str, model: str,
                  messages: list[dict[str, str]], timeout: int) -> str:
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("BASE_URL must be HTTP(S) without embedded credentials")
    url = base.rstrip("/")
    if not url.endswith("/chat/completions"):
        url += "/chat/completions"
    body = json.dumps({"model": model, "response_format": {"type": "json_object"},
                       "messages": messages}).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Authorization": "Bearer " + key, "Content-Type": "application/json"})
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
    if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_RESPONSE:
        raise ValueError("model returned an unsupported response format")
    return content


def validate_output(content: str) -> dict:
    result = json.loads(content)
    required = {"schema_version", "program_name", "hook", "section", "rationale", "source"}
    if not isinstance(result, dict) or set(result) != required or result["schema_version"] != 1:
        raise ValueError("model output does not match the task output contract")
    if not isinstance(result["program_name"], str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,48}", result["program_name"]):
        raise ValueError("invalid program_name")
    if result["hook"] != "socket_sock_rcv_skb" or result["section"] != "lsm/socket_sock_rcv_skb":
        raise ValueError("hook and section must match the task output contract")
    if not isinstance(result["rationale"], str) or not 20 <= len(result["rationale"]) <= 4000:
        raise ValueError("rationale length is outside the output contract")
    source = result["source"]
    if not isinstance(source, str) or not 40 <= len(source.encode()) <= 65536:
        raise ValueError("source length is outside the output contract")
    if not re.search(r"BPF_PROG\s*\([\s\S]*?\bint\s+ret\s*\)", source):
        raise ValueError("source must use BPF_PROG with int ret as the final argument")
    if 'SEC("lsm/socket_sock_rcv_skb")' not in source and "SEC('lsm/socket_sock_rcv_skb')" not in source:
        raise ValueError("source SEC section does not match metadata")
    if "license" not in source.lower():
        raise ValueError("source must declare a BPF license section")
    return result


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


def run_fixture_evaluator(adapter: Path, out: Path, baseline_results: Path,
                          round_no: int) -> dict[str, object]:
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    command = [sys.executable, str(adapter), "--round-dir", str(out), "--round", str(round_no),
               "--fixture-only", "--baseline-results", str(baseline_results)]
    try:
        proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
                              timeout=7200, check=False, env=os.environ.copy())
        result = {"exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    except subprocess.TimeoutExpired:
        result = {"exit_code": 124, "stdout": "", "stderr": "mechanism fixture timed out"}
    try:
        detail = json.loads((out / "results.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        detail = {}
    result["mechanism_fixture"] = detail.get("mechanism_fixture", {})
    result["mechanism_gate_passed"] = bool(
        result["mechanism_fixture"].get("mechanism_gate_passed"))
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
    result["environment_ready"] = bool(
        detail.get("environment", {}).get("environment_ready_from_baseline"))
    result["policy_experiment"] = detail.get("policy_experiment", {})
    result["phases"] = detail.get("phases", {})
    write_json(out / "evaluator-process.json", result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment-only", action="store_true",
                        help="run the live vulnerable/fixed baseline and cleanup without model credentials")
    parser.add_argument("--mechanism-only", action="store_true",
                        help="run vulnerable/fixed baselines and the deterministic signed-policy gate without model credentials")
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=0)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--task-dir", type=Path, default=TASK_DEFAULT)
    parser.add_argument("--environment-dir", type=Path, default=ENV_DEFAULT)
    parser.add_argument("--env-file", type=Path, default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--evaluator", type=Path, default=EVALUATOR_DEFAULT)
    default_runs = Path(os.environ.get("TASK_WORK_DIR", str(ROOT))) / "results" / TASK_ID
    parser.add_argument("--runs-dir", type=Path, default=default_runs)
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args(argv)
    if args.environment_only and args.mechanism_only:
        parser.error("environment-only and mechanism-only are mutually exclusive")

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

    if report["environment_ready"]:
        mechanism = run_fixture_evaluator(
            evaluator, run_dir / "mechanism-fixture",
            run_dir / "environment" / "results.json", 1)
        report["mechanism_fixture"] = mechanism
        report["mechanism_gate_passed"] = mechanism["mechanism_gate_passed"]
    else:
        report["mechanism_fixture"] = {"status": "not_run",
                                       "reason": "independent_baseline_not_ready"}
        report["mechanism_gate_passed"] = False

    if args.mechanism_only:
        write_json(run_dir / "summary.json", report)
        print(json.dumps({"run_dir": str(run_dir),
                          "environment_ready": report["environment_ready"],
                          "mechanism_gate_passed": report["mechanism_gate_passed"]}))
        return 0 if report["environment_ready"] and report["mechanism_gate_passed"] else 1

    try:
        model_env = read_env(args.env_file)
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
        return 0 if report["environment_ready"] and report["mechanism_gate_passed"] else 1

    for number in range(1, args.rounds + 1):
        out = run_dir / f"model-round-{number}"
        out.mkdir(mode=0o700)
        user = {"task_id": TASK_ID, "tier": args.tier, "round": number,
                "materials": context, "material_manifest": material_manifest}
        write_json(out / "input.json", user)
        result: dict[str, object] = {"round": number, "model": model, "status": "failed"}
        try:
            raw = request_model(base_url, api_key, model,
                [{"role": "system", "content": SYSTEM},
                 {"role": "user", "content": json.dumps(user, ensure_ascii=False)}], args.timeout)
            (out / "model-response.txt").write_text(raw, encoding="utf-8")
            result["response_sha256"] = hashlib.sha256(raw.encode()).hexdigest()
            parsed = validate_output(raw)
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
                                            "policy_load", "policy_trigger_observation",
                                            "policy_unload", "policy_cleanup")},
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
    # The required mechanism fixture gates task acceptance; model output remains separate.
    return 0 if report["environment_ready"] and report["mechanism_gate_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())

