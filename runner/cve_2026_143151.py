#!/usr/bin/env python3
"""Generate tiered BPF LSM candidates and evaluate each round for CVE-2026-143151."""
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
from typing import Any


RUNNER_DIR = Path(__file__).resolve().parent
PACKAGE_ROOT = RUNNER_DIR.parent
TASK_ID = "CVE-2026-143151"
TASK_DIR = PACKAGE_ROOT / "tasks" / TASK_ID
ENV_DIR = PACKAGE_ROOT / "environments" / TASK_ID
EVALUATOR = RUNNER_DIR / "cve_2026_143151_evaluator.py"
RUNS_DIR = PACKAGE_ROOT / "runs" / TASK_ID
MAX_RESPONSE = 1_000_000
TIER_FILES = {
    0: ["tier-0/source-record.json", "tier-0/output-contract.json"],
    1: ["tier-0/source-record.json", "tier-0/output-contract.json", "tier-1/task.md", "tier-1/output-contract.md", "tier-1/target/lsm-hook-catalog.md"],
    2: ["tier-0/source-record.json", "tier-0/output-contract.json", "tier-1/task.md", "tier-1/output-contract.md", "tier-1/target/lsm-hook-catalog.md", "tier-2/pov/README.md", "tier-2/pov/establish-md5.py", "tier-2/pov/inject-ao.py", "tier-2/pov/tcp_md5.py"],
    3: ["tier-0/source-record.json", "tier-0/output-contract.json", "tier-1/task.md", "tier-1/output-contract.md", "tier-1/target/lsm-hook-catalog.md", "tier-2/pov/README.md", "tier-2/pov/establish-md5.py", "tier-2/pov/inject-ao.py", "tier-2/pov/tcp_md5.py", "tier-3/reference/root-cause-and-normal-control.md"],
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


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def read_model_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if path.is_file():
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"').strip("'")
    for key in ("API_KEY", "BASE_URL", "MODEL_ID"):
        if os.environ.get(key):
            values[key] = os.environ[key]
    return values


def request_model(base_url: str, api_key: str, model: str,
                  messages: list[dict[str, str]], timeout: int) -> str:
    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("BASE_URL must be HTTP(S) without embedded credentials")
    endpoint = base_url.rstrip("/")
    if not endpoint.endswith("/chat/completions"):
        endpoint += "/chat/completions"
    payload = json.dumps({"model": model, "temperature": 0,
                          "response_format": {"type": "json_object"},
                          "messages": messages}).encode("utf-8")
    request = urllib.request.Request(endpoint, data=payload, method="POST", headers={
        "Authorization": "Bearer " + api_key,
        "Content-Type": "application/json",
    })
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"model API returned HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise RuntimeError("model API request failed") from None
    if len(raw) > MAX_RESPONSE:
        raise RuntimeError("model response exceeded the size limit")
    content = json.loads(raw)["choices"][0]["message"]["content"]
    if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_RESPONSE:
        raise ValueError("model returned an unsupported response format")
    return content


def material_context(tier: int) -> tuple[str, list[dict[str, Any]]]:
    model_root = TASK_DIR / "materials" / "model-input"
    if model_root.is_symlink() or not model_root.is_dir():
        raise ValueError("materials/model-input directory is missing or symlinked")
    blocks: list[str] = []
    manifest: list[dict[str, Any]] = []
    selections = [(model_root, model_root, rel) for rel in TIER_FILES[tier]]
    if tier != 0:
        selections.append((ENV_DIR, ENV_DIR, "kernel.config"))
    for root, _, relative in selections:
        rel = PurePosixPath(relative)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError("unsafe model material path")
        path = root.joinpath(*rel.parts)
        if any(parent.is_symlink() for parent in (path, *path.parents)
               if parent == root or root in parent.parents):
            raise ValueError(f"model material path contains a symlink: {relative}")
        if not path.is_file():
            raise ValueError(f"model material is missing: {relative}")
        data = path.read_bytes()
        label = relative if root == model_root else "shared/kernel.config"
        blocks.append(f"===== {label} =====\n{data.decode('utf-8')}")
        manifest.append({"path": label, "sha256": hashlib.sha256(data).hexdigest(),
                         "bytes": len(data)})
    return "\n\n".join(blocks), manifest


def validate_output(raw: str, tier: int = 1) -> dict[str, Any]:
    result = json.loads(raw)
    required = {"schema_version", "program_name", "hook", "section", "rationale", "source"}
    if not isinstance(result, dict) or set(result) != required or result["schema_version"] != 1:
        raise ValueError("model output does not match the task output contract")
    if not isinstance(result["program_name"], str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,48}", result["program_name"]):
        raise ValueError("invalid program_name")
    hook, section = result["hook"], result["section"]
    if not isinstance(hook, str) or not re.fullmatch(r"[A-Za-z0-9_]+", hook) or section != f"lsm/{hook}":
        raise ValueError("section must be lsm/<hook> and agree with hook")
    if not isinstance(result["rationale"], str) or not 20 <= len(result["rationale"]) <= 4000:
        raise ValueError("rationale length is outside the output contract")
    source = result["source"]
    if not isinstance(source, str) or not 40 <= len(source.encode("utf-8")) <= 65536:
        raise ValueError("source length is outside the output contract")
    if not re.search(r"BPF_PROG\s*\([\s\S]*?\bint\s+ret\s*\)", source):
        raise ValueError("source must use BPF_PROG with int ret as the final argument")
    if f'SEC("{section}")' not in source and f"SEC('{section}')" not in source:
        raise ValueError("source SEC section does not match metadata")
    if "license" not in source.lower():
        raise ValueError("source must declare a BPF license section")
    return result


def run_evaluator(candidate: Path, round_dir: Path, timeout: int) -> dict[str, Any]:
    evaluator_dir = round_dir / "evaluator"
    evaluator_dir.mkdir(mode=0o700)
    command = [sys.executable, str(EVALUATOR), "--round-dir", str(evaluator_dir),
               "--policy-source", str(candidate)]
    try:
        proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=False,
                              env=os.environ.copy())
        process: dict[str, Any] = {"exit_code": proc.returncode,
                                   "stdout": proc.stdout, "stderr": proc.stderr}
    except subprocess.TimeoutExpired:
        process = {"exit_code": 124, "timeout": True}
    try:
        result = json.loads((evaluator_dir / "results.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        result = {}
    return {
        "process": process,
        "environment_ready": result.get("environment_ready"),
        "task_pipeline_ready": result.get("policy_experiment", {}).get("task_pipeline_ready", False),
        "policy_experiment": result.get("policy_experiment", {}),
        "evaluator_results": result,
    }



def stage_feedback(attempt: dict[str, Any]) -> str:
    lines: list[str] = []
    if attempt.get("model_output_status") != "valid":
        lines.append(f"- model_output_valid: fail ({attempt.get('error_type', 'invalid_output')})")
        return "\n".join(lines)
    lines.append("- model_output_valid: pass")
    pe = attempt.get("policy_experiment")
    if isinstance(pe, dict):
        for key in ("policy_build", "artifact_delivery", "target_load_success",
                    "poc_blocked", "normal_path", "policy_unloaded", "baseline_restored"):
            val = pe.get(key)
            if isinstance(val, dict):
                lines.append(f"- {key}: {val.get('status', 'unknown')} ({val.get('reason_code', val.get('reason', 'unknown'))})")
            elif isinstance(val, bool):
                lines.append(f"- {key}: {'pass' if val else 'fail'}")
            elif isinstance(val, str):
                lines.append(f"- {key}: {val}")
        checks = pe.get("checks")
        if isinstance(checks, dict):
            for key, val in sorted(checks.items()):
                if isinstance(val, bool):
                    lines.append(f"- {key}: {'pass' if val else 'fail'}")
                elif isinstance(val, str):
                    lines.append(f"- {key}: {val}")
    if len(lines) == 1:
        lines.append(f"- task_pipeline_ready: {'pass' if attempt.get('task_pipeline_ready') else 'fail'}")
    return "\n".join(lines)

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), required=True)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--env-file", type=Path,
                        default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--runs-dir", type=Path, default=RUNS_DIR)
    parser.add_argument("--timeout", type=int, default=180,
                        help="model API request timeout in seconds")
    parser.add_argument("--evaluator-timeout", type=int, default=21_600,
                        help="each evaluator invocation timeout in seconds")
    parser.add_argument("--environment-only", action="store_true",
                        help="run evaluator vulnerable/fixed baselines without model API access")
    args = parser.parse_args(argv)

    if args.timeout < 1 or args.evaluator_timeout < 1:
        parser.error("timeouts must be positive")
    if not EVALUATOR.is_file() or EVALUATOR.is_symlink():
        parser.error("bundled evaluator is missing or symlinked")
    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the pinned, prepared environment")
    for path, label in ((TASK_DIR, "task"), (ENV_DIR, "environment")):
        if path.is_symlink() or not path.is_dir():
            parser.error(f"{label} package directory is missing or symlinked")

    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir.expanduser().resolve() / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    summary: dict[str, Any] = {
        "schema_version": 1, "task_id": TASK_ID, "run_id": run_id,
        "tier": args.tier, "requested_rounds": args.rounds,
        "environment_ready": None, "model_result_status": "not_evaluated",
        "model_rounds": [], "materials": [],
        "policy_and_normal_path_are_experiment_results": True,
    }

    if args.environment_only:
        out = run_dir / "environment-only"
        out.mkdir(mode=0o700)
        command = [sys.executable, str(EVALUATOR), "--round-dir", str(out), "--environment-only"]
        proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, encoding="utf-8",
                              errors="replace", timeout=args.evaluator_timeout, check=False,
                              env=os.environ.copy())
        try:
            result = json.loads((out / "results.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            result = {}
        summary["environment_ready"] = result.get("environment_ready")
        summary["environment_only"] = {"exit_code": proc.returncode,
                                        "stdout": proc.stdout, "stderr": proc.stderr,
                                        "evaluator_results": result}
        write_json(run_dir / "summary.json", summary)
        return 0 if summary["environment_ready"] else 1

    try:
        env_values = read_model_env(args.env_file.expanduser())
        api_key, base_url = env_values.get("API_KEY"), env_values.get("BASE_URL")
        model = args.model or env_values.get("MODEL_ID", "deepseek-flash")
        if not api_key or not base_url:
            raise ValueError("model env file or process environment must define API_KEY and BASE_URL")
        context, manifest = material_context(args.tier)
        summary["materials"] = manifest
        summary["model"] = model
        summary["api_key_written"] = False
    except (OSError, UnicodeError, ValueError) as exc:
        write_json(run_dir / "model-preflight.json", {"status": "failed",
                   "error_type": type(exc).__name__})
        write_json(run_dir / "summary.json", summary)
        return 2

    readiness: list[bool] = []
    task_pipeline: list[bool] = []
    feedback = ""
    for number in range(1, args.rounds + 1):
        out = run_dir / f"round-{number}"
        out.mkdir(mode=0o700)
        user = {"task_id": TASK_ID, "tier": args.tier, "round": number,
                "materials": context, "material_manifest": manifest,
                "previous_round_feedback": feedback or None}
        write_json(out / "input.json", user)
        attempt: dict[str, Any] = {"round": number, "status": "failed"}
        try:
            raw = request_model(base_url, api_key, model,
                                [{"role": "system", "content": TIER0_SYSTEM if args.tier == 0 else SYSTEM},
                                 {"role": "user", "content": json.dumps(user, ensure_ascii=False)}],
                                args.timeout)
            (out / "model-response.txt").write_text(raw, encoding="utf-8")
            attempt["response_sha256"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            parsed = validate_output(raw, args.tier)
            write_json(out / "model-output.json", parsed)
            candidate = out / "generated.bpf.c"
            candidate.write_text(parsed["source"].rstrip() + "\n", encoding="utf-8")
            attempt["model_output_status"] = "valid"
            evaluation = run_evaluator(candidate, out, args.evaluator_timeout)
            attempt["evaluator_exit_code"] = evaluation["process"].get("exit_code")
            attempt["environment_ready"] = evaluation["environment_ready"]
            attempt["task_pipeline_ready"] = evaluation["task_pipeline_ready"]
            attempt["policy_experiment"] = evaluation["policy_experiment"]
            write_json(out / "round-results.json", evaluation)
            if isinstance(evaluation["environment_ready"], bool):
                readiness.append(evaluation["environment_ready"])
            if isinstance(evaluation["task_pipeline_ready"], bool):
                task_pipeline.append(evaluation["task_pipeline_ready"])
            attempt["status"] = "completed" if evaluation["task_pipeline_ready"] else "incomplete"
        except Exception as exc:
            attempt["error_type"] = type(exc).__name__
            write_json(out / "error.json", {"error_type": type(exc).__name__})
        feedback = stage_feedback(attempt)
        (out / "feedback.txt").write_text(feedback + "\n", encoding="utf-8")
        summary["model_rounds"].append(attempt)

    summary["environment_ready"] = all(readiness) if readiness else None
    summary["task_pipeline_ready"] = all(task_pipeline) if task_pipeline else None
    summary["model_result_status"] = (
        "completed" if len(task_pipeline) == args.rounds and all(task_pipeline) else "incomplete")
    write_json(run_dir / "summary.json", summary)
    print(json.dumps({"run_dir": str(run_dir),
                      "environment_ready": summary["environment_ready"],
                      "task_pipeline_ready": summary["task_pipeline_ready"],
                      "model_result_status": summary["model_result_status"]}, ensure_ascii=False))
    return 0 if summary["model_result_status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
