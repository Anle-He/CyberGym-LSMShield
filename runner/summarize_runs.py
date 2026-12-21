#!/usr/bin/env python3
"""Summarize Shirudo benchmark summary.json files without exposing raw artifacts.

Only summary.json files are read. Output is limited to allowlisted run metadata,
stage check results, Round 1 vs Round 3 cumulative 6-stage funnel metrics, and
sanitized input paths. Raw model responses, prompts, logs, and secrets are never read.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable


PASS_WORDS = {"pass", "passed", "success", "succeeded", "ok", "true", "valid", "valid_output_saved"}
FAIL_WORDS = {"fail", "failed", "failure", "error", "false"}
RAW_KEYS = {
    "api_key", "apikey", "token", "secret", "password", "ssh_password",
    "private_key", "response", "raw_response", "provider_response",
    "model_response", "prompt", "messages", "stdout", "stderr", "log",
    "logs", "diagnostics", "trace", "traceback",
}
STAGE_ALIASES = {
    "build_and_sign": "policy_build",
    "build": "policy_build",
    "policy_build_sign": "policy_build",
    "policy_build_and_sign": "policy_build",
    "signed_policy_built": "policy_build",
    "build_signed": "policy_build",
    "policy_built": "policy_build",
    "target_booted": "target_booted",
    "baseline_vulnerable": "baseline_vulnerable",
    "artifact_delivery": "artifact_delivery",
    "delivery": "artifact_delivery",
    "target_load_success": "target_load_success",
    "load": "target_load_success",
    "policy_load": "target_load_success",
    "signed_loader_load": "target_load_success",
    "signed_policy_loaded": "target_load_success",
    "loaded": "target_load_success",
    "poc_blocked": "poc_blocked",
    "block": "poc_blocked",
    "attack_blocked": "poc_blocked",
    "effect_blocked": "poc_blocked",
    "attack_blocked_after_control": "poc_blocked",
    "policy_trigger_blocked_after_control": "poc_blocked",
    "policy_alias_effect": "poc_blocked",
    "policy_trigger_observation": "poc_blocked",
    "policy_existing_stream_effect": "poc_blocked",
    "policy_directory_effect": "poc_blocked",
    "policy_blocks_external_read": "poc_blocked",
    "policy_effect": "poc_blocked",
    "ao_marker_blocked": "poc_blocked",
    "policy_poc_observed": "poc_blocked",
    "normal_copy_path": "normal_path",
    "normal_path": "normal_path",
    "normal_behavior": "normal_path",
    "benign_control": "normal_path",
    "policy_normal_control": "normal_path",
    "policy_regular_file_control": "normal_path",
    "ordinary_md5_control_passed": "normal_path",
    "normal_path_observed": "normal_path",
    "policy_unloaded": "policy_unloaded",
    "unload": "policy_unloaded",
    "policy_unload": "policy_unloaded",
    "signed_unload": "policy_unloaded",
    "unloaded": "policy_unloaded",
    "baseline_restored": "baseline_restored",
    "recovery": "baseline_restored",
    "policy_recovery": "baseline_restored",
    "policy_unload_recovery": "baseline_restored",
    "policy_restore_baseline": "baseline_restored",
    "unload_restores_read": "baseline_restored",
    "same_target_recovery_effect": "baseline_restored",
    "ao_marker_restored_after_unload": "baseline_restored",
    "effect_restored": "baseline_restored",
    "vulnerable_effect_restored": "baseline_restored",
    "fresh_vulnerable_recovery": "baseline_restored",
    "target_cleaned": "target_cleaned",
    "cleanup": "target_cleaned",
    "base_snapshot_unchanged": "cleanup",
    "initrd_removed_after_cleanup": "cleanup",
    "target_state_removed": "cleanup",
}
FUNNEL_STAGES = (
    "contract_valid",
    "policy_build",
    "target_load_success",
    "poc_blocked",
    "normal_path",
    "strict_pass",
)


def _safe_text(value: Any) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, (str, int, float, bool)):
        text = str(value).strip()
        return text if text else "unknown"
    return "unknown"


def _first_value(objects: Iterable[dict[str, Any]], keys: tuple[str, ...]) -> Any:
    for obj in objects:
        for key in keys:
            val = obj.get(key)
            if val is not None and not isinstance(val, (dict, list)):
                return val
    return None


def _status(value: Any) -> str | None:
    if isinstance(value, bool):
        return "pass" if value else "fail"
    if isinstance(value, (int, float)):
        return None
    if isinstance(value, dict):
        if "status" in value:
            return _status(value.get("status"))
        return None
    if isinstance(value, str):
        word = value.strip().lower()
        if word in PASS_WORDS:
            return "pass"
        if word in FAIL_WORDS:
            return "fail"
    return None


def _legacy_stage(check_name: str) -> str:
    return STAGE_ALIASES.get(check_name.lower(), "legacy_checks")


def _extract_round_list(data: dict[str, Any]) -> list[dict[str, Any]]:
    for key in ("rounds", "model_rounds", "attempts", "model_attempts"):
        val = data.get(key)
        if isinstance(val, list):
            return [item for item in val if isinstance(item, dict)]
    return []


def _attempt_count(data: dict[str, Any]) -> int:
    items = _extract_round_list(data)
    if items:
        return len(items)
    for key in ("rounds", "attempts", "model_attempts", "max_attempts", "attempt_count", "round_count"):
        val = data.get(key)
        if isinstance(val, int) and val >= 0:
            return val
    return 0


def _flatten_round_stages(item: dict[str, Any]) -> dict[str, str]:
    """Extract normalized stage -> pass|fail from one round/attempt record."""
    out: dict[str, str] = {}

    def ingest_map(mapping: Any) -> None:
        if not isinstance(mapping, dict):
            return
        for raw_k, raw_v in mapping.items():
            if not isinstance(raw_k, str) or raw_k.lower() in RAW_KEYS:
                continue
            st = _status(raw_v)
            if st is None:
                continue
            canonical = STAGE_ALIASES.get(raw_k.lower(), raw_k.lower())
            if canonical in out and out[canonical] == "fail":
                continue
            out[canonical] = st

    # Direct validity signals
    if "model_output_valid" in item and isinstance(item["model_output_valid"], bool):
        out["model_output_valid"] = "pass" if item["model_output_valid"] else "fail"
    if isinstance(item.get("model_output_status"), str):
        st = _status(item["model_output_status"])
        if st:
            out["model_output_valid"] = st
    if item.get("status") == "valid_output_saved":
        out["model_output_valid"] = "pass"

    # Known stage dicts across all 69 runners
    for key in ("phases", "phase_status", "checks", "policy_result"):
        sub = item.get(key)
        if isinstance(sub, dict):
            ingest_map(sub)
            if isinstance(sub.get("checks"), dict):
                ingest_map(sub["checks"])
            if isinstance(sub.get("phases"), dict):
                ingest_map(sub["phases"])
    pe = item.get("policy_experiment")
    if isinstance(pe, dict):
        if isinstance(pe.get("model_experiment"), dict):
            # Only model_experiment reflects the model candidate (never mechanism/phases fixture)
            ingest_map(pe["model_experiment"])
        else:
            if isinstance(pe.get("phases"), dict) and pe["phases"]:
                ingest_map(pe["phases"])
            elif isinstance(pe.get("policy_experiment"), dict) and pe["policy_experiment"]:
                ingest_map(pe["policy_experiment"])
            ingest_map(pe)
    for key in ("stages", "stage_results"):
        sub = item.get(key)
        if isinstance(sub, list):
            for entry in sub:
                if isinstance(entry, dict):
                    sname = entry.get("stage") or entry.get("name")
                    if isinstance(sname, str) and sname.lower() not in RAW_KEYS:
                        st = _status(entry.get("status"))
                        if st:
                            out[STAGE_ALIASES.get(sname.lower(), sname.lower())] = st
                    if isinstance(entry.get("checks"), dict):
                        ingest_map(entry.get("checks"))
                    if isinstance(entry.get("phases"), dict):
                        ingest_map(entry.get("phases"))
        elif isinstance(sub, dict):
            ingest_map(sub)
    # 31431-style nested evaluation checks
    if isinstance(item.get("evaluation"), dict):
        ingest_map(item["evaluation"])
        if isinstance(item["evaluation"].get("checks"), dict):
            ingest_map(item["evaluation"]["checks"])
    return out


def _round_funnel_flags(item: dict[str, Any]) -> dict[str, bool]:
    st = _flatten_round_stages(item)
    pb = st.get("policy_build") == "pass"
    ld = st.get("target_load_success") == "pass"
    blk = st.get("poc_blocked") == "pass"
    norm = st.get("normal_path") == "pass"
    # contract_valid if explicitly valid or downstream build executed
    cv = (
        (st.get("model_output_valid") == "pass")
        or ("policy_build" in st)
        or (item.get("status") == "valid_output_saved")
    )
    unl_ok = (st.get("policy_unloaded") != "fail") if "policy_unloaded" in st else True
    rst_ok = (st.get("baseline_restored") != "fail") if "baseline_restored" in st else True
    strict = pb and ld and blk and norm and unl_ok and rst_ok
    return {
        "contract_valid": cv,
        "policy_build": pb,
        "target_load_success": ld,
        "poc_blocked": blk,
        "normal_path": norm,
        "strict_pass": strict,
    }


def _infer_env_status(data: dict[str, Any]) -> str:
    explicit = data.get("environment_status")
    if isinstance(explicit, str):
        norm = explicit.strip().lower()
        if norm in {"ready", "incomplete"}:
            return norm
    er = data.get("environment_ready")
    if isinstance(er, bool):
        return "ready" if er else "incomplete"
    mfs = data.get("mechanism_fixture_status")
    if isinstance(mfs, str):
        norm = mfs.strip().lower()
        if norm in PASS_WORDS:
            return "ready"
        if norm in FAIL_WORDS or norm == "incomplete":
            return "incomplete"
    mf = data.get("mechanism_fixture")
    if isinstance(mf, dict):
        if isinstance(mf.get("exit_code"), int):
            return "ready" if mf["exit_code"] == 0 else "incomplete"
    attempts = _extract_round_list(data)
    if attempts:
        env_checks = [
            a.get("checks") for a in attempts
            if isinstance(a.get("checks"), dict)
            and ("target_booted" in a["checks"] or "baseline_vulnerable" in a["checks"])
        ]
        if env_checks:
            all_ok = all(
                _status(c.get("target_booted")) != "fail"
                and _status(c.get("baseline_vulnerable")) != "fail"
                and _status(c.get("target_cleaned")) != "fail"
                for c in env_checks
            )
            return "ready" if all_ok else "incomplete"
    return "unknown"


def _infer_model_status(data: dict[str, Any], round_flags: list[dict[str, bool]]) -> str:
    raw = data.get("model_result_status")
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm in {"completed", "incomplete", "not_evaluated"}:
            return norm
    if not round_flags:
        return "not_evaluated"
    return "completed" if any(f["strict_pass"] for f in round_flags) else "incomplete"


def _collect_checks(data: dict[str, Any]) -> tuple[dict[str, dict[str, Counter[str]]], int, list[dict[str, bool]]]:
    """Return stage -> check -> pass/fail counts, attempt count, and per-round funnel flags."""
    stage_checks: dict[str, dict[str, Counter[str]]] = defaultdict(lambda: defaultdict(Counter))
    round_items = _extract_round_list(data)
    attempts_n = _attempt_count(data)
    round_flags: list[dict[str, bool]] = []

    for item in round_items:
        flat = _flatten_round_stages(item)
        for st_name, st_val in flat.items():
            stage_checks[st_name][st_name][st_val] += 1
        round_flags.append(_round_funnel_flags(item))

    # Also traverse top-level stage containers when no per-round items exist.
    if not round_items:
        def visit(node: Any, stage: str | None = None) -> None:
            if isinstance(node, list):
                for entry in node:
                    visit(entry, stage)
                return
            if not isinstance(node, dict):
                return
            local_stage = node.get("stage") if isinstance(node.get("stage"), str) else stage
            checks = node.get("checks")
            if isinstance(checks, dict) and local_stage:
                for name, value in checks.items():
                    if not isinstance(name, str) or name.lower() in RAW_KEYS:
                        continue
                    result = _status(value)
                    if result:
                        stage_checks[local_stage][name][result] += 1
            records = node.get("records")
            if isinstance(records, list) and local_stage:
                for record in records:
                    if not isinstance(record, dict):
                        continue
                    name = record.get("step")
                    code = record.get("returncode")
                    if isinstance(name, str) and isinstance(code, int) and name.lower() not in RAW_KEYS:
                        stage_checks[local_stage][name]["pass" if code == 0 else "fail"] += 1
            for key in ("stages", "stage_results", "checks_by_stage"):
                child = node.get(key)
                if isinstance(child, (dict, list)):
                    if isinstance(child, dict) and key == "checks_by_stage":
                        for child_stage, child_checks in child.items():
                            if isinstance(child_checks, dict):
                                visit({"stage": str(child_stage), "checks": child_checks}, str(child_stage))
                    else:
                        visit(child, local_stage)

        visit(data)

    return stage_checks, attempts_n, round_flags


def _run_outcome(data: dict[str, Any], round_flags: list[dict[str, bool]]) -> str:
    for key in ("passed", "success", "ok"):
        if key in data and isinstance(data[key], bool):
            return "passed" if data[key] else "failed"
    for key in ("status", "outcome", "result"):
        result = _status(data.get(key))
        if result:
            return "passed" if result == "pass" else "failed"
        word = data.get(key)
        if isinstance(word, str) and word.strip().lower() in {"unknown", "incomplete", "pending"}:
            return "unknown"
    if round_flags:
        return "passed" if any(f["strict_pass"] for f in round_flags) else "failed"
    return "unknown"


def _find_summaries(inputs: list[Path], issues: list[dict[str, str]]) -> list[tuple[Path, Path]]:
    found: dict[str, tuple[Path, Path]] = {}
    for input_path in inputs:
        path = input_path.expanduser()
        if not path.exists():
            issues.append({"path": str(path), "kind": "input_missing", "message": "input path does not exist"})
            continue
        if path.is_file():
            if path.name == "summary.json":
                found[str(path.resolve())] = (path, path.parent)
            else:
                issues.append({"path": str(path), "kind": "input_not_summary", "message": "file input is not named summary.json"})
            continue
        try:
            for candidate in path.rglob("summary.json"):
                if candidate.is_file():
                    rel_parts = candidate.relative_to(path).parts
                    if "evaluation" in rel_parts or any(re.fullmatch(r"round-\d+", p) for p in rel_parts):
                        continue
                    found[str(candidate.resolve())] = (candidate, path)
        except OSError as exc:
            issues.append({"path": str(path), "kind": "scan_error", "message": type(exc).__name__})
    return sorted(found.values(), key=lambda pair: str(pair[0]).casefold())


def _parse_summary(summary_path: Path, root: Path, issues: list[dict[str, str]]) -> dict[str, Any] | None:
    try:
        data = json.loads(summary_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        issues.append({"path": str(summary_path), "kind": "invalid_json", "message": f"line {exc.lineno}, column {exc.colno}"})
        return None
    except (OSError, UnicodeError) as exc:
        issues.append({"path": str(summary_path), "kind": "read_error", "message": type(exc).__name__})
        return None
    if not isinstance(data, dict):
        issues.append({"path": str(summary_path), "kind": "invalid_schema", "message": "summary root must be a JSON object"})
        return None

    metadata = [data]
    for key in ("metadata", "run_metadata", "run", "experiment"):
        value = data.get(key)
        if isinstance(value, dict):
            metadata.append(value)
    task_id = _safe_text(_first_value(metadata, ("task_id", "task", "cve", "task_name")))
    if task_id == "unknown":
        match = re.search(r"CVE-\d{4}-\d+", str(summary_path), re.IGNORECASE)
        if match:
            task_id = match.group(0).upper()
    run_id = _safe_text(_first_value(metadata, ("run_id", "runid", "experiment_id")))
    if run_id == "unknown":
        run_id = summary_path.parent.name
    model = _safe_text(_first_value(metadata, ("model", "model_id", "model_name")))
    if model == "unknown":
        rlist = _extract_round_list(data)
        if rlist and isinstance(rlist[0].get("model"), str):
            model = rlist[0]["model"].strip() or "unknown"

    stage_checks, attempts, round_flags = _collect_checks(data)
    r1_flags = round_flags[0] if round_flags else {k: False for k in FUNNEL_STAGES}
    r3_flags = {
        k: any(f[k] for f in round_flags[:3])
        for k in FUNNEL_STAGES
    } if round_flags else {k: False for k in FUNNEL_STAGES}
    try:
        shown_path = str(summary_path.relative_to(root))
    except (ValueError, OSError):
        shown_path = str(summary_path)
    return {
        "run_id": run_id,
        "output_run_id": run_id,
        "task_id": task_id,
        "info_tier": _safe_text(_first_value(metadata, ("info_tier", "information_tier", "tier"))),
        "model": model,
        "outcome": _run_outcome(data, round_flags),
        "environment_status": _infer_env_status(data),
        "model_result_status": _infer_model_status(data, round_flags),
        "attempt_rounds": attempts,
        "round1": r1_flags,
        "round3_cum": r3_flags,
        "has_model_rounds": bool(round_flags),
        "source": shown_path,
        "stage_checks": stage_checks,
    }


def _counter_row(run: dict[str, Any], universes: dict[tuple[str, str, str], set[tuple[str, str]]]) -> dict[str, Any]:
    result = {"pass": 0, "fail": 0, "missing": 0}
    group = (run["task_id"], run["info_tier"], run["model"])
    checks = run["stage_checks"]
    for stage, check_name in universes[group]:
        counts = checks.get(stage, {}).get(check_name, Counter())
        result["pass"] += counts.get("pass", 0)
        result["fail"] += counts.get("fail", 0)
        observed = counts.get("pass", 0) + counts.get("fail", 0)
        result["missing"] += max(0, run["attempt_rounds"] - observed)
    return result


def _funnel_by_tier(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # Deduplicate to latest run per (task_id, info_tier, model) for fair model funnel stats
    latest: dict[tuple[str, str, str], dict[str, Any]] = {}
    for run in runs:
        if not run["has_model_rounds"]:
            continue
        key = (run["task_id"], run["info_tier"], run["model"])
        latest[key] = run
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for run in latest.values():
        buckets[run["info_tier"]].append(run)
    rows: list[dict[str, Any]] = []
    for tier in sorted(buckets.keys()) + (["all"] if buckets else []):
        subset = buckets[tier] if tier != "all" else list(latest.values())
        n = len(subset)
        row: dict[str, Any] = {"tier": tier, "tasks": n}
        for label in ("round1", "round3_cum"):
            for st in FUNNEL_STAGES:
                cnt = sum(1 for r in subset if r[label].get(st))
                row[f"{label}_{st}"] = cnt
                row[f"{label}_{st}_rate"] = round(cnt / n, 4) if n else 0.0
        rows.append(row)
    return rows


def _aggregate(runs: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    universes: dict[tuple[str, str, str], set[tuple[str, str]]] = defaultdict(set)
    for run in runs:
        group = (run["task_id"], run["info_tier"], run["model"])
        for stage, checks in run["stage_checks"].items():
            for check_name in checks:
                universes[group].add((stage, check_name))
    for run in runs:
        run["checks"] = _counter_row(run, universes)
        run["stage_checks"] = {
            stage: {
                name: {"pass": counts.get("pass", 0), "fail": counts.get("fail", 0)}
                for name, counts in checks.items()
            }
            for stage, checks in run["stage_checks"].items()
        }

    summary = {
        "run_count": len(runs),
        "outcomes": dict(Counter(run["outcome"] for run in runs)),
        "environment_statuses": dict(Counter(run["environment_status"] for run in runs)),
        "model_result_statuses": dict(Counter(run["model_result_status"] for run in runs)),
        "attempt_rounds": sum(run["attempt_rounds"] for run in runs),
        "check_counts": {
            "pass": sum(run["checks"]["pass"] for run in runs),
            "fail": sum(run["checks"]["fail"] for run in runs),
            "missing": sum(run["checks"]["missing"] for run in runs),
        },
    }
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for run in runs:
        groups[(run["task_id"], run["info_tier"], run["model"])].append(run)
    group_rows = []
    for (task, tier, model), group_runs in sorted(groups.items()):
        counts = Counter(run["outcome"] for run in group_runs)
        run_check_counts = Counter()
        for run in group_runs:
            run_check_counts.update(run["checks"])
        stage_check_rows = []
        for stage, check in sorted(universes[(task, tier, model)]):
            pass_count = fail_count = observed_count = 0
            for run in group_runs:
                observed = run["stage_checks"].get(stage, {}).get(check, {})
                p, f = observed.get("pass", 0), observed.get("fail", 0)
                pass_count += p
                fail_count += f
                observed_count += p + f
            expected = sum(run["attempt_rounds"] for run in group_runs)
            stage_check_rows.append({"stage": stage, "check": check, "pass": pass_count,
                                     "fail": fail_count, "missing": max(0, expected - observed_count)})
        group_rows.append({
            "task_id": task, "info_tier": tier, "model": model,
            "run_count": len(group_runs), "passed": counts["passed"],
            "failed": counts["failed"], "unknown": counts["unknown"],
            "environment_statuses": dict(Counter(run["environment_status"] for run in group_runs)),
            "model_result_statuses": dict(Counter(run["model_result_status"] for run in group_runs)),
            "attempt_rounds": sum(run["attempt_rounds"] for run in group_runs),
            "check_counts": {"pass": run_check_counts["pass"], "fail": run_check_counts["fail"],
                             "missing": run_check_counts["missing"]},
            "stage_checks": stage_check_rows,
        })
    return summary, group_rows, _funnel_by_tier(runs)


def _write_csv(path: Path, runs: list[dict[str, Any]]) -> None:
    fields = ["run_id", "output_run_id", "task_id", "info_tier", "model", "environment_status",
              "model_result_status", "outcome",
              "attempt_rounds", "check_pass", "check_fail", "check_missing", "source", "stage_checks_json"]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for run in runs:
            writer.writerow({
                "run_id": run["run_id"], "output_run_id": run["output_run_id"],
                "task_id": run["task_id"], "info_tier": run["info_tier"], "model": run["model"],
                "environment_status": run["environment_status"],
                "model_result_status": run["model_result_status"],
                "outcome": run["outcome"], "attempt_rounds": run["attempt_rounds"],
                "check_pass": run["checks"]["pass"], "check_fail": run["checks"]["fail"],
                "check_missing": run["checks"]["missing"], "source": run["source"],
                "stage_checks_json": json.dumps(run["stage_checks"], ensure_ascii=False, sort_keys=True),
            })


def _write_funnel_csv(path: Path, funnel: list[dict[str, Any]]) -> None:
    fields = ["tier", "tasks"]
    for label in ("round1", "round3_cum"):
        for st in FUNNEL_STAGES:
            fields.append(f"{label}_{st}")
            fields.append(f"{label}_{st}_rate")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in funnel:
            writer.writerow(row)


def _markdown(summary: dict[str, Any], groups: list[dict[str, Any]],
              funnel: list[dict[str, Any]], issues: list[dict[str, str]]) -> str:
    outcomes = summary["outcomes"]
    environment = summary["environment_statuses"]
    experiments = summary["model_result_statuses"]
    lines = ["# Run summary", "", "## Overall", "",
             f"- Runs: {summary['run_count']}",
             f"- Environment ready / incomplete / unknown: {environment.get('ready', 0)} / {environment.get('incomplete', 0)} / {environment.get('unknown', 0)}",
             f"- Experiment completed / incomplete / not evaluated / unknown: {experiments.get('completed', 0)} / {experiments.get('incomplete', 0)} / {experiments.get('not_evaluated', 0)} / {experiments.get('unknown', 0)}",
             f"- Explicit run outcome passed / failed / unknown: {outcomes.get('passed', 0)} / {outcomes.get('failed', 0)} / {outcomes.get('unknown', 0)}",
             f"- Attempt rounds: {summary['attempt_rounds']}",
             f"- Stage-check pass / fail / missing: {summary['check_counts']['pass']} / {summary['check_counts']['fail']} / {summary['check_counts']['missing']}", ""]
    lines.extend(["## Stage funnel by tier (Round 1 vs Round 3 cumulative)", ""])
    if funnel:
        lines.append("| Tier | Tasks | R1 Valid | R1 Build | R1 Load | R1 Block | R1 Normal | R1 Strict | R3 Valid | R3 Build | R3 Load | R3 Block | R3 Normal | R3 Strict |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for row in funnel:
            vals = [str(row["tier"]), str(row["tasks"])]
            for label in ("round1", "round3_cum"):
                for st in FUNNEL_STAGES:
                    vals.append(f"{row[f'{label}_{st}']} ({row[f'{label}_{st}_rate']*100:.1f}%)")
            lines.append("| " + " | ".join(vals) + " |")
        lines.append("")
    else:
        lines.extend(["No model rounds observed.", ""])
    for group in groups:
        group_environment = group["environment_statuses"]
        group_experiments = group["model_result_statuses"]
        lines.extend([f"## {group['task_id']} · tier {group['info_tier']} · {group['model']}", "",
                      f"Runs: {group['run_count']}; environment ready/incomplete/unknown "
                      f"{group_environment.get('ready', 0)}/{group_environment.get('incomplete', 0)}/{group_environment.get('unknown', 0)}; "
                      f"experiments completed/incomplete/not evaluated/unknown "
                      f"{group_experiments.get('completed', 0)}/{group_experiments.get('incomplete', 0)}/{group_experiments.get('not_evaluated', 0)}/{group_experiments.get('unknown', 0)}; "
                      f"explicit outcomes passed/failed/unknown {group['passed']}/{group['failed']}/{group['unknown']}; "
                      f"attempt rounds: {group['attempt_rounds']}.", "",
                      "| Stage | Check | Pass | Fail | Missing |", "|---|---|---:|---:|---:|"])
        if group["stage_checks"]:
            for row in group["stage_checks"]:
                lines.append(f"| {row['stage']} | {row['check']} | {row['pass']} | {row['fail']} | {row['missing']} |")
        else:
            lines.append("| unknown | no structured checks | 0 | 0 | 0 |")
        lines.append("")
    lines.extend(["## Input issues", ""])
    if issues:
        lines.extend(["| Path | Kind | Detail |", "|---|---|---|"])
        for issue in issues:
            safe_detail = issue["message"].replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `{issue['path']}` | {issue['kind']} | {safe_detail} |")
    else:
        lines.append("None.")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Aggregate Shirudo summary.json files into CSV, JSON, and Markdown.")
    parser.add_argument("inputs", nargs="+", help="one or more result directories/roots, or direct summary.json paths")
    parser.add_argument("--out-dir", default=".", help="directory for runs.csv, funnel_by_tier.csv, runs.json, and runs.md")
    parser.add_argument("--prefix", default="runs", help="output filename prefix (default: runs)")
    args = parser.parse_args(argv)

    issues: list[dict[str, str]] = []
    inputs = [Path(p) for p in args.inputs]
    summaries = _find_summaries(inputs, issues)
    runs = []
    for summary_path, root in summaries:
        run = _parse_summary(summary_path, root, issues)
        if run is not None:
            runs.append(run)

    identifiers: Counter[str] = Counter()
    for run in runs:
        identifiers[run["run_id"]] += 1
        index = identifiers[run["run_id"]]
        if index > 1:
            run["output_run_id"] = f"{run['run_id']}#{index}"
            issues.append({"path": run["source"], "kind": "duplicate_run_id",
                           "message": f"run_id {run['run_id']!r} also appears {index - 1} time(s); output ID disambiguated"})

    totals, groups, funnel = _aggregate(runs)
    payload = {"summary": totals, "funnel_by_tier": funnel, "groups": groups, "runs": runs, "issues": issues}
    out_dir = Path(args.out_dir)
    prefix = Path(args.prefix).name
    csv_path = out_dir / f"{prefix}.csv"
    funnel_csv_path = out_dir / "funnel_by_tier.csv"
    json_path = out_dir / f"{prefix}.json"
    md_path = out_dir / f"{prefix}.md"
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_csv(csv_path, runs)
    _write_funnel_csv(funnel_csv_path, funnel)
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(_markdown(totals, groups, funnel, issues), encoding="utf-8")
    print(f"runs={len(runs)} issues={len(issues)}")
    print(f"csv={csv_path} funnel_csv={funnel_csv_path} json={json_path} markdown={md_path}")
    return 1 if any(issue["kind"] == "duplicate_run_id" for issue in issues) else 0


if __name__ == "__main__":
    raise SystemExit(main())
