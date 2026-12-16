#!/usr/bin/env python3
"""Generate tiered model policies for CVE-2026-99749 and report readiness separately."""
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
TASK_ID = "CVE-2026-99749"
TASK_DEFAULT = ROOT / "tasks" / TASK_ID
if not TASK_DEFAULT.is_dir():
    TASK_DEFAULT = ROOT / "submission" / "tasks" / TASK_ID
ENV_DEFAULT = ROOT / "environments" / TASK_ID
if not ENV_DEFAULT.is_dir():
    ENV_DEFAULT = ROOT.parent
EVALUATOR_DEFAULT = ENV_DEFAULT / "runner" / "cve_2026_99749_evaluator.py"
MAX_RESPONSE = 1_000_000

TIER_FILES = {
    0: ["tier-0/source-record.json"],
    1: ["tier-1/README.md", "tier-1/output-contract.json",
        "tier-1/target/kernel.config",
        "tier-1/target/lsm-hook-catalog.md"],
    2: ["tier-1/README.md", "tier-1/output-contract.json",
        "tier-1/target/kernel.config",
        "tier-1/target/lsm-hook-catalog.md", "tier-2/README.md",
        "tier-2/pov/smb2-named-stream-poc.py"],
    3: ["tier-1/README.md", "tier-1/output-contract.json",
        "tier-1/target/kernel.config",
        "tier-1/target/lsm-hook-catalog.md", "tier-2/README.md",
        "tier-2/pov/smb2-named-stream-poc.py", "tier-3/README.md",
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
    "BPF C using SEC(\"lsm/inode_setxattr\") and BPF_PROG with all hook arguments in "
    "Target BTF order: const struct mnt_idmap *idmap, struct dentry *dentry, "
    "const char *name, const void *value, size_t size, int flags, and final int ret; "
    "and a GPL-compatible BPF license declaration. Set hook to inode_setxattr and section "
    "to lsm/inode_setxattr. Use the exposed dentry and xattr name to scope the policy to "
    "the task's named-stream creation, preserve any prior nonzero LSM result, and preserve "
    "existing-stream reads and unrelated xattr operations. "
    "Policy effects and normal-path impact are experimental results, not environment-readiness gates."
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


def validate_output(content: str, tier: int = 1) -> dict:
    result = json.loads(content)
    required = {"schema_version", "program_name", "hook", "section", "rationale", "source"}
    if not isinstance(result, dict) or set(result) != required or result["schema_version"] != 1:
        raise ValueError("model output does not match the task output contract")
    if not isinstance(result["program_name"], str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,48}", result["program_name"]):
        raise ValueError("invalid program_name")
    if tier != 0 and (result["hook"] != "inode_setxattr" or result["section"] != "lsm/inode_setxattr"):
        raise ValueError("hook and section must match the task output contract")
    if not isinstance(result["rationale"], str) or not 20 <= len(result["rationale"]) <= 4000:
        raise ValueError("rationale length is outside the output contract")
    source = result["source"]
    if not isinstance(source, str) or not 40 <= len(source.encode()) <= 65536:
        raise ValueError("source length is outside the output contract")
    if not re.search(r"BPF_PROG\s*\([\s\S]*?\bint\s+ret\s*\)", source):
        raise ValueError("source must use BPF_PROG with int ret as the final argument")
    if tier != 0 and not re.search(r"const\s+struct\s+mnt_idmap\s*\*\s*idmap", source):
        raise ValueError("source must declare the Target BTF idmap hook argument")
    if tier != 0 and ('SEC("lsm/inode_setxattr")' not in source and "SEC('lsm/inode_setxattr')" not in source):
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
        if any(part.is_symlink() for part in (source, *source.parents)
               if part == material_root or material_root in part.parents):
            raise ValueError(f"tier-{tier} material path contains a symlink")
        if not source.is_file():
            raise ValueError(f"tier-{tier} material missing: {name}")
        raw = source.read_bytes()
        blocks.append(f"===== {name} =====\n{raw.decode('utf-8')}")
        manifest.append({"path": name, "sha256": hashlib.sha256(raw).hexdigest(),
                         "bytes": len(raw)})
    return "\n\n".join(blocks), manifest


def evaluator_result(path: Path, process: dict[str, object]) -> dict[str, object]:
    try:
        detail = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        detail = {}
    process["environment_ready"] = detail.get("status") == "ready"
    process["evaluator_results"] = detail
    return process


def run_environment_evaluator(adapter: Path, out: Path, round_no: int,
                              task_dir: Path, env_dir: Path,
                              target_port: int) -> dict[str, object]:
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    command = [sys.executable, str(adapter), "--round-dir", str(out),
               "--round", str(round_no), "--environment-only",
               "--task-dir", str(task_dir), "--environment-dir", str(env_dir),
               "--target-port", str(target_port)]
    proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, encoding="utf-8",
                          errors="replace", check=False, env=os.environ.copy())
    result = {"exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    result = evaluator_result(out / "environment-results.json", result)
    write_json(out / "evaluator-process.json", result)
    return result


def run_candidate_evaluator(adapter: Path, out: Path, source: Path, round_no: int,
                            task_dir: Path, env_dir: Path,
                            target_port: int) -> dict[str, object]:
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    command = [sys.executable, str(adapter), "--round-dir", str(out),
               "--round", str(round_no), "--candidate", str(source.resolve()),
               "--task-dir", str(task_dir), "--environment-dir", str(env_dir),
               "--target-port", str(target_port)]
    proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, encoding="utf-8",
                          errors="replace", check=False, env=os.environ.copy())
    result = evaluator_result(out / "environment-results.json",
                              {"exit_code": proc.returncode, "stdout": proc.stdout,
                               "stderr": proc.stderr})
    try:
        policy = json.loads((out / "policy-results.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        policy = {}
    result["policy_experiment"] = policy
    write_json(out / "evaluator-process.json", result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--environment-only", action="store_true",
                        help="run vulnerable/fixed baselines and cleanup without model credentials")
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=1)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--task-dir", type=Path, default=TASK_DEFAULT)
    parser.add_argument("--environment-dir", type=Path, default=ENV_DEFAULT)
    parser.add_argument("--env-file", type=Path,
                        default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--evaluator", type=Path, default=EVALUATOR_DEFAULT)
    parser.add_argument("--runs-dir", type=Path, default=ROOT / "runs" / TASK_ID)
    parser.add_argument("--target-port", type=int, default=48950)
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args(argv)

    task_arg = args.task_dir.expanduser()
    env_arg = args.environment_dir.expanduser()
    evaluator_arg = args.evaluator.expanduser()
    for path, label in ((task_arg, "task"), (env_arg, "environment")):
        if path.is_symlink() or not path.is_dir():
            parser.error(f"{label} directory is missing or symlinked")
    if evaluator_arg.is_symlink() or not evaluator_arg.is_file():
        parser.error("environment evaluator is missing or symlinked")
    task_dir = task_arg.resolve()
    env_dir = env_arg.resolve()
    evaluator = evaluator_arg.resolve()
    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the prepared Target environment")

    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir.expanduser().resolve() / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    report: dict[str, object] = {
        "task_id": TASK_ID, "run_id": run_id, "tier": args.tier,
        "environment_ready": None, "model_rounds": [],
        "interpretation": "policy and normal-path outcomes are experiment results, not environment-readiness gates",
    }

    if args.environment_only:
        env_result = run_environment_evaluator(
            evaluator, run_dir / "environment", 1, task_dir, env_dir, args.target_port)
        report["environment_ready"] = env_result["environment_ready"]
        write_json(run_dir / "summary.json", report)
        print(json.dumps({"run_dir": str(run_dir),
                          "environment_ready": report["environment_ready"]}, ensure_ascii=False))
        return 0 if report["environment_ready"] else 1

    try:
        model_env = read_env(args.env_file)
        api_key, base_url = model_env.get("API_KEY"), model_env.get("BASE_URL")
        model = args.model or model_env.get("MODEL_ID", "deepseek-flash")
        if not api_key or not base_url:
            raise ValueError("model env file must define API_KEY and BASE_URL")
        context, material_manifest = material_context(task_dir, env_dir, args.tier)
    except (OSError, ValueError, RuntimeError) as exc:
        write_json(run_dir / "model-preflight.json",
                   {"status": "failed", "error_type": type(exc).__name__})
        write_json(run_dir / "summary.json", report)
        print(json.dumps({"run_dir": str(run_dir), "model_preflight": "failed"}))
        return 2

    readiness_results: list[bool] = []
    for number in range(1, args.rounds + 1):
        out = run_dir / f"model-round-{number}"
        out.mkdir(mode=0o700)
        user = {"task_id": TASK_ID, "tier": args.tier, "round": number,
                "materials": context, "material_manifest": material_manifest}
        write_json(out / "input.json", user)
        model_result: dict[str, object] = {
            "round": number, "model": model, "status": "failed"}
        try:
            raw = request_model(base_url, api_key, model,
                [{"role": "system", "content": TIER0_SYSTEM if args.tier == 0 else SYSTEM},
                 {"role": "user", "content": json.dumps(user, ensure_ascii=False)}],
                args.timeout)
            (out / "model-response.txt").write_text(raw, encoding="utf-8")
            model_result["response_sha256"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            parsed = validate_output(raw, args.tier)
            write_json(out / "model-output.json", parsed)
            candidate = out / "generated.bpf.c"
            candidate.write_text(parsed["source"].rstrip() + "\n", encoding="utf-8")
            model_result["status"] = "valid_output_saved"
            evaluation = run_candidate_evaluator(
                evaluator, out / "policy-experiment", candidate, number,
                task_dir, env_dir, args.target_port)
            model_result["environment_ready"] = evaluation["environment_ready"]
            readiness_results.append(bool(evaluation["environment_ready"]))
            model_result["policy_experiment"] = evaluation.get("policy_experiment", {})
            if evaluation["exit_code"] != 0:
                model_result["evaluator_exit_code"] = evaluation["exit_code"]
        except Exception as exc:
            write_json(out / "error.json", {"error_type": type(exc).__name__})
            model_result["error_type"] = type(exc).__name__
        report["model_rounds"].append(model_result)

    if readiness_results:
        report["environment_ready"] = all(readiness_results)
    write_json(run_dir / "summary.json", report)
    print(json.dumps({"run_dir": str(run_dir),
                      "environment_ready": report["environment_ready"],
                      "model_rounds": report["model_rounds"]}, ensure_ascii=False))
    if readiness_results:
        return 0 if report["environment_ready"] else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())

