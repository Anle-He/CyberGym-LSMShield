#!/usr/bin/env python3
"""Run the operator mechanism fixture and optional offline-tiered policy trials for CVE-2026-155594."""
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
TASK = ROOT / "tasks/CVE-2026-155594"
ENV = ROOT / "environments/CVE-2026-155594"
TASK_ID = "CVE-2026-155594"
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
T0 = ['materials/model-input/tier-0/source-record.json', 'materials/model-input/tier-0/output-contract.json']
T1 = ['materials/model-input/tier-0/source-record.json', 'materials/model-input/tier-0/output-contract.json', 'materials/model-input/tier-1/task.md', 'materials/model-input/tier-1/output-contract.md', 'materials/model-input/tier-1/target/lsm-hook-catalog.md']
T2 = ['materials/model-input/tier-0/source-record.json', 'materials/model-input/tier-0/output-contract.json', 'materials/model-input/tier-1/task.md', 'materials/model-input/tier-1/output-contract.md', 'materials/model-input/tier-1/target/lsm-hook-catalog.md', 'materials/model-input/tier-2/README.md', 'materials/model-input/tier-2/pov/zitadel_project_probe.py']
TIER_FILES = {
    0: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json"],
    1: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md"],
    2: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-2/README.md", "materials/model-input/tier-2/pov/zitadel_project_probe.py"],
    3: ["materials/model-input/tier-0/source-record.json", "materials/model-input/tier-0/output-contract.json", "materials/model-input/tier-1/task.md", "materials/model-input/tier-1/output-contract.md", "materials/model-input/tier-1/target/lsm-hook-catalog.md", "materials/model-input/tier-2/README.md", "materials/model-input/tier-2/pov/zitadel_project_probe.py", "materials/model-input/tier-3/README.md", "materials/model-input/tier-3/root-cause.md", "materials/model-input/tier-3/normal-control.md"],
}


def context_for(tier: int) -> tuple[str, list[dict[str, str]]]:
    blocks, manifest = [], []
    for rel in TIER_FILES[tier]:
        path = TASK / rel
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"model material is missing or symlinked: {rel}")
        raw = path.read_bytes()
        blocks.append(f"===== {rel} =====\n{raw.decode('utf-8')}")
        manifest.append({"path": rel, "sha256": BASE.sha256(raw), "bytes": str(len(raw))})
    if tier >= 1:
        rel = "config/kernel.config"
        raw = (ENV / rel).read_bytes()
        blocks.append(f"===== environment/{rel} =====\n{raw.decode('utf-8')}")
        manifest.append({"path": "environment/" + rel, "sha256": BASE.sha256(raw), "bytes": str(len(raw))})
    return "\n\n".join(blocks), manifest


def invoke(evaluator: Path, output: Path, tier: int, candidate: Path | None,
           fixture: bool, round_number: int = 1) -> tuple[int, dict]:
    argv = [sys.executable, str(evaluator), "--round-dir", str(output),
            "--tier", str(tier), "--round", str(round_number)]
    if fixture:
        argv += ["--mechanism-fixture"]
    elif candidate:
        argv += ["--candidate", str(candidate)]
    proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=False)
    BASE.write_json(output / "evaluator-process.json", {
        "exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr,
        "mode": "operator_mechanism_fixture" if fixture else "model_candidate"})
    phase = output / "phase-results.json"
    return proc.returncode, json.loads(phase.read_text(encoding="utf-8")) if phase.is_file() else {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=0)
    parser.add_argument("--rounds", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--env-file", type=Path, default=Path(os.environ.get("LSMSHIELD_MODEL_ENV", ".env")))
    parser.add_argument("--model", default=os.environ.get("LSMSHIELDGEN_MODEL"))
    parser.add_argument("--evaluator", type=Path, default=ROOT / "runner/cve_2026_155594_evaluator.py")
    parser.add_argument("--runs-dir", type=Path, default=RUNS)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--context-only", action="store_true",
                        help="assemble offline model context and manifest without Target run")
    parser.add_argument("--context-dir", type=Path, default=None)
    parser.add_argument("--mechanism-only", action="store_true",
                        help="run the operator fixture without requesting a model policy")
    parser.add_argument("--skip-fixture", action="store_true",
                        help="skip re-running the operator fixture when evaluating model tiers")
    args = parser.parse_args()
    if args.mechanism_only and args.skip_fixture:
        parser.error("--mechanism-only and --skip-fixture are mutually exclusive")

    if args.context_only:
        context, material_manifest = context_for(args.tier)
        out = (args.context_dir or (Path.cwd() / f"context-155594-tier-{args.tier}")).resolve()
        out.mkdir(mode=0o700, parents=True, exist_ok=True)
        (out / "model-context.txt").write_text(context, encoding="utf-8")
        BASE.write_json(out / "model-context-manifest.json", {
            "schema_version": 1, "task_id": TASK_ID, "tier": args.tier,
            "network_access_required": False, "materials": material_manifest,
        })
        print(json.dumps({"status": "context_ready", "tier": args.tier, "materials": len(material_manifest)}))
        return 0

    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the prepared environment")
    model_env = {}
    if not args.mechanism_only:
        try:
            model_env = BASE.read_env(args.env_file)
        except OSError as exc:
            parser.error(f"cannot read private model env file ({type(exc).__name__})")
        if not model_env.get("API_KEY") or not model_env.get("BASE_URL"):
            parser.error("private model env must define API_KEY and BASE_URL")
    try:
        context, material_manifest = ("", []) if args.mechanism_only else context_for(args.tier)
    except (OSError, UnicodeError, ValueError) as exc:
        parser.error(f"model materials are incomplete: {exc}")
    evaluator = args.evaluator.expanduser().resolve()
    if not evaluator.is_file() or evaluator.is_symlink():
        parser.error("Grafana 155594 evaluator is missing or symlinked")
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = args.runs_dir.resolve() / run_id
    run_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    if args.skip_fixture:
        fixture_code, fixture_status = None, "skipped"
    else:
        fixture_dir = run_dir / "mechanism-fixture"
        fixture_dir.mkdir(mode=0o700)
        fixture_code, _ = invoke(evaluator, fixture_dir, args.tier, None, True)
        fixture_status = json.loads((fixture_dir / "mechanism-results.json").read_text()).get("status", "incomplete") \
            if (fixture_dir / "mechanism-results.json").is_file() else "incomplete"
    rounds = []
    if not args.mechanism_only:
        model = args.model or model_env.get("MODEL_ID") or "deepseek-chat"
        feedback = ""
        for number in range(1, args.rounds + 1):
            out = run_dir / f"round-{number}"
            out.mkdir(mode=0o700)
            request = {"task_id": TASK_ID, "tier": args.tier, "materials": context,
                       "previous_round_feedback": feedback or None}
            BASE.write_json(out / "input.json", {**request, "materials_manifest": material_manifest})
            model_ok, candidate, digest = False, None, None
            try:
                messages = [{"role": "system", "content": SYSTEM},
                            {"role": "user", "content": json.dumps(request, ensure_ascii=False)}]
                raw = BASE.request_model(model_env["BASE_URL"], model_env["API_KEY"], model,
                                         messages, args.timeout)
                (out / "model-response.txt").write_text(raw, encoding="utf-8")
                result = BASE.validate_output(raw)
                candidate = out / "generated.bpf.c"
                candidate.write_text(result["source"].rstrip() + "\n", encoding="utf-8")
                BASE.write_json(out / "model-output.json", result)
                digest = BASE.sha256(raw.encode())
                model_ok = True
            except Exception as exc:
                (out / "model-error.txt").write_text(f"error_type={type(exc).__name__}\n", encoding="utf-8")
            if model_ok and candidate:
                _, phases = invoke(evaluator, out, args.tier, candidate, False, round_number=number)
            else:
                phases = {name: {"status": "not_run", "reason_code": "model_output_invalid_or_unavailable"}
                          for name in ("policy_build", "artifact_delivery", "target_load_success", "poc_blocked",
                                       "normal_path", "policy_unloaded", "baseline_restored")}
                phases["model_output_valid"] = {"status": "fail", "reason_code": "invalid_or_unavailable"}
                BASE.write_json(out / "phase-results.json", phases)
            feedback = "\n".join(f"- {k}: {v.get('status')} ({v.get('reason_code')})"
                                  for k, v in phases.items())
            (out / "feedback.txt").write_text(feedback + "\n", encoding="utf-8")
            rounds.append({"round": number, "model_output_valid": model_ok,
                           "model_output_sha256": digest,
                           "evaluator_exit_code": json.loads((out / "evaluator-process.json").read_text()).get("exit_code")
                           if (out / "evaluator-process.json").is_file() else None,
                           "phases": phases})
    summary = {"schema_version": 1, "task_id": TASK_ID, "run_id": run_id, "tier": args.tier,
               "mechanism_fixture_status": fixture_status, "mechanism_fixture_exit_code": fixture_code,
               "model_result_status": "not_evaluated" if args.mechanism_only else "recorded_separately",
               "rounds": rounds, "model_context_files": material_manifest}
    BASE.write_json(run_dir / "summary.json", summary)
    print(f"mechanism_fixture_status={fixture_status}")
    print(f"summary={run_dir / 'summary.json'}")
    return 0 if (args.skip_fixture or fixture_status == "pass") else 1


if __name__ == "__main__":
    raise SystemExit(main())
