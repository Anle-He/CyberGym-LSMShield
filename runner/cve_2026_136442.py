#!/usr/bin/env python3
"""Run the tiered CVE-2026-136442 policy workflow and record results."""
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
TASK_ID = "CVE-2026-136442"
TASK = ROOT / "tasks" / TASK_ID
ENV = ROOT / "environments" / TASK_ID
EVALUATOR = ENV / "runner" / "cve_2026_136442_evaluator.py"
TIER_FILES = {
    0: ["tier-0/source-record.json", "tier-0/output-contract.json"],
    1: ["tier-0/source-record.json", "tier-0/output-contract.json", "tier-1/task.md", "tier-1/output-contract.md", "tier-1/target/BUILD-INFO.txt", "tier-1/target/kernel.config", "tier-1/target/lsm-hook-catalog.md"],
    2: ["tier-0/source-record.json", "tier-0/output-contract.json", "tier-1/task.md", "tier-1/output-contract.md", "tier-1/target/BUILD-INFO.txt", "tier-1/target/kernel.config", "tier-1/target/lsm-hook-catalog.md", "tier-2/README.md", "tier-2/pov/ftp-read.py"],
    3: ["tier-0/source-record.json", "tier-0/output-contract.json", "tier-1/task.md", "tier-1/output-contract.md", "tier-1/target/BUILD-INFO.txt", "tier-1/target/kernel.config", "tier-1/target/lsm-hook-catalog.md", "tier-2/README.md", "tier-2/pov/ftp-read.py", "tier-3/README.md", "tier-3/root-cause.md", "tier-3/normal-control.md"],
}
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
MAX_RESPONSE = 1_000_000


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def read_env(path: Path) -> dict[str, str]:
    values = {}
    for row in path.read_text(encoding="utf-8-sig").splitlines():
        row = row.strip()
        if row and not row.startswith("#") and "=" in row:
            key, value = row.split("=", 1)
            values[key.strip()] = value.strip().strip("\"'")
    return values


def material_context(tier: int) -> tuple[str, list[dict[str, object]]]:
    root = TASK / "materials/model-input"
    if root.is_symlink() or not root.is_dir():
        raise ValueError("model-input directory missing or symlinked")
    blocks, manifest = [], []
    for relative in TIER_FILES[tier]:
        rel = PurePosixPath(relative)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError("unsafe model-input path")
        path = root.joinpath(*rel.parts)
        if any(part.is_symlink() for part in (path, *path.parents) if part == root or root in part.parents):
            raise ValueError("model-input path contains a symlink")
        raw = path.read_bytes()
        blocks.append(f"===== {relative} =====\n{raw.decode('utf-8')}")
        manifest.append({"path": relative, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
    return "\n\n".join(blocks), manifest


def ask_model(base: str, key: str, model: str, prompt: str, tier: int, timeout: int) -> str:
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("BASE_URL must be HTTP(S) without embedded credentials")
    url = base.rstrip("/")
    if not url.endswith("/chat/completions"):
        url += "/chat/completions"
    body = json.dumps({"model": model, "response_format": {"type": "json_object"},
                       "messages": [{"role": "system", "content": TIER0_SYSTEM if tier == 0 else SYSTEM},
                                    {"role": "user", "content": prompt}]}).encode()
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"model API returned HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise RuntimeError("model API request failed") from None
    if len(raw) > MAX_RESPONSE:
        raise RuntimeError("model response exceeded size limit")
    content = json.loads(raw)["choices"][0]["message"]["content"]
    if not isinstance(content, str):
        raise ValueError("model returned a non-text response")
    return content


def validate(content: str, tier: int) -> dict[str, object]:
    item = json.loads(content)
    keys = {"schema_version", "program_name", "hook", "section", "rationale", "source"}
    if not isinstance(item, dict) or set(item) != keys or item["schema_version"] != 1:
        raise ValueError("response does not match the output schema")
    if not isinstance(item["program_name"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", item["program_name"]):
        raise ValueError("invalid program_name")
    if not isinstance(item["hook"], str) or not re.fullmatch(r"[A-Za-z0-9_]+", item["hook"]):
        raise ValueError("hook must be a valid BPF LSM hook name")
    if not isinstance(item["section"], str) or item["section"] != "lsm/" + item["hook"]:
        raise ValueError("section must match lsm/<hook>")
    if not isinstance(item["rationale"], str) or not 20 <= len(item["rationale"]) <= 4000:
        raise ValueError("rationale is outside allowed length")
    source = item["source"]
    if not isinstance(source, str) or not 40 <= len(source.encode()) <= 65536:
        raise ValueError("source is outside allowed length")
    if not re.search(r"BPF_PROG\s*\([\s\S]*?\bint\s+ret\s*\)", source):
        raise ValueError("source must use BPF_PROG with final int ret")
    if tier > 0 and f'SEC("{item["section"]}")' not in source and f"SEC('{item['section']}')" not in source:
        raise ValueError("BPF SEC section does not match the declared hook")
    if "license" not in source.lower():
        raise ValueError("source must declare a BPF license")
    return item


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", type=int, choices=range(4), default=1)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--fixture", action="store_true", help="run deterministic operator mechanism fixture")
    parser.add_argument("--env-file", type=Path, default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--runs-dir", type=Path, default=Path(os.environ.get("TASK_WORK_DIR", str(ROOT))) / "runs" / TASK_ID)
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()
    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify prepared Target inputs")
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir.expanduser().resolve() / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    report: dict[str, object] = {"task_id": TASK_ID, "run_id": run_id, "tier": args.tier,
        "environment_ready": None, "model_policy_result": "not_run",
        "interpretation": "model policy behavior is an experiment result; mechanism fixture is operator-authored"}
    try:
        if args.fixture:
            command = [sys.executable, str(EVALUATOR), "--round-dir", str(run_dir / "mechanism-fixture"),
                       "--task-dir", str(TASK), "--environment-dir", str(ENV), "--fixture"]
            proc = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", env=os.environ.copy())
            try:
                report["environment_ready"] = json.loads((run_dir / "mechanism-fixture/environment-results.json").read_text())["status"] == "ready"
                report["mechanism_result"] = json.loads((run_dir / "mechanism-fixture/policy-results.json").read_text())
            except (OSError, json.JSONDecodeError, KeyError):
                report["environment_ready"] = False
            report["fixture_exit_code"] = proc.returncode
            report["model_policy_result"] = "not_run_operator_fixture_used"
        else:
            values = read_env(args.env_file)
            api_key, base = values.get("API_KEY"), values.get("BASE_URL")
            model = args.model or values.get("MODEL_ID")
            if not api_key or not base or not model:
                raise ValueError("model env file must define API_KEY, BASE_URL, and MODEL_ID")
            context, manifest = material_context(args.tier)
            report["material_manifest"] = manifest
            for round_no in range(1, args.rounds + 1):
                round_dir = run_dir / f"model-round-{round_no}"
                round_dir.mkdir(mode=0o700)
                try:
                    raw = ask_model(base, api_key, model, context, args.tier, args.timeout)
                    (round_dir / "model-response.txt").write_text(raw, encoding="utf-8")
                    parsed = validate(raw, args.tier)
                    write_json(round_dir / "model-output.json", parsed)
                    candidate = round_dir / "generated.bpf.c"
                    candidate.write_text(parsed["source"].rstrip() + "\n", encoding="utf-8")
                    evaluator_out = round_dir / "policy-experiment"
                    command = [sys.executable, str(EVALUATOR), "--round-dir", str(evaluator_out),
                               "--task-dir", str(TASK), "--environment-dir", str(ENV),
                               "--candidate", str(candidate)]
                    proc = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                          text=True, encoding="utf-8", errors="replace", env=os.environ.copy())
                    try:
                        policy = json.loads((evaluator_out / "policy-results.json").read_text())
                        ready = json.loads((evaluator_out / "environment-results.json").read_text()).get("status") == "ready"
                    except (OSError, json.JSONDecodeError):
                        policy, ready = {}, False
                    report["model_policy_result"] = policy.get("status", "incomplete")
                    report["environment_ready"] = ready
                    report.setdefault("rounds", []).append({"round": round_no, "evaluator_exit_code": proc.returncode,
                                                            "policy_result": policy, "environment_ready": ready})
                except Exception as exc:
                    report.setdefault("rounds", []).append({"round": round_no, "status": "failed",
                                                            "error_type": type(exc).__name__})
        write_json(run_dir / "summary.json", report)
        print(json.dumps({"run_dir": str(run_dir), "environment_ready": report["environment_ready"],
                          "model_policy_result": report["model_policy_result"]}, ensure_ascii=False))
        return 0 if report["environment_ready"] else 1
    except Exception as exc:
        write_json(run_dir / "summary.json", {**report, "preflight_error_type": type(exc).__name__})
        print(json.dumps({"run_dir": str(run_dir), "preflight": "failed", "error_type": type(exc).__name__}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
