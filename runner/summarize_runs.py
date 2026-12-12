#!/usr/bin/env python3
"""Summarize Shirudo benchmark run summaries without exposing raw artifacts.

Only summary.json files are read. Output is limited to allowlisted run metadata,
check results, aggregate counts, and sanitized input paths. Legacy numeric scores
are deliberately ignored.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable


PASS_WORDS = {"pass", "passed", "success", "succeeded", "ok", "true"}
FAIL_WORDS = {"fail", "failed", "failure", "error", "false"}
RAW_KEYS = {
    "api_key", "apikey", "token", "secret", "password", "ssh_password",
    "private_key", "response", "raw_response", "provider_response",
    "model_response", "prompt", "messages", "stdout", "stderr", "log",
    "logs", "diagnostics", "trace", "traceback",
}
STAGE_ALIASES = {
    "build_and_sign": "build",
    "target_booted": "target_setup",
    "baseline_vulnerable": "baseline",
    "artifact_delivery": "delivery",
    "target_load_success": "load",
    "poc_blocked": "block",
    "normal_copy_path": "normal_behavior",
    "policy_unloaded": "unload",
    "baseline_restored": "recovery",
    "target_cleaned": "cleanup",
    "base_snapshot_unchanged": "cleanup",
    "initrd_removed_after_cleanup": "cleanup",
    "target_state_removed": "cleanup",
}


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
    if isinstance(value, str):
        word = value.strip().lower()
        if word in PASS_WORDS:
            return "pass"
        if word in FAIL_WORDS:
            return "fail"
    return None


def _legacy_stage(check_name: str) -> str:
    return STAGE_ALIASES.get(check_name.lower(), "legacy_checks")


def _attempt_count(data: dict[str, Any]) -> int:
    for key in ("attempts", "rounds", "model_attempts"):
        val = data.get(key)
        if isinstance(val, list):
            return len(val)
        if isinstance(val, int) and val >= 0:
            return val
    for key in ("max_attempts", "attempt_count", "round_count"):
        val = data.get(key)
        if isinstance(val, int) and val >= 0:
            return val
    return 0


def _collect_checks(data: dict[str, Any]) -> tuple[dict[str, dict[str, Counter[str]]], int]:
    """Return stage -> check -> pass/fail occurrence counts and attempt count."""
    stage_checks: dict[str, dict[str, Counter[str]]] = defaultdict(lambda: defaultdict(Counter))
    attempts_n = _attempt_count(data)

    # Legacy evaluator schema: attempts[].checks is a flat boolean map.
    attempts = data.get("attempts")
    if isinstance(attempts, list):
        for attempt in attempts:
            if not isinstance(attempt, dict):
                continue
            checks = attempt.get("checks")
            if isinstance(checks, dict):
                for name, value in checks.items():
                    if not isinstance(name, str) or name.lower() in RAW_KEYS:
                        continue
                    result = _status(value)
                    if result:
                        stage_checks[_legacy_stage(name)][name][result] += 1

    # Newer stage-oriented schema. Traverse only structural stage/check nodes;
    # never inspect command output, logs, model response, or arbitrary payloads.
    def visit(node: Any, stage: str | None = None, attempt_scope: bool = False) -> None:
        if isinstance(node, list):
            for item in node:
                visit(item, stage, attempt_scope)
            return
        if not isinstance(node, dict):
            return
        local_stage = node.get("stage") if isinstance(node.get("stage"), str) else stage
        if "attempt" in node and ("checks" in node or "stages" in node):
            attempt_scope = True
        checks = node.get("checks")
        if isinstance(checks, dict) and local_stage:
            for name, value in checks.items():
                if not isinstance(name, str) or name.lower() in RAW_KEYS:
                    continue
                result = _status(value)
                if result:
                    stage_checks[local_stage][name][result] += 1
        # New stage-runner summaries store explicit command check records.
        # Count only step + return code; stdout/stderr are intentionally ignored.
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
                            visit({"stage": str(child_stage), "checks": child_checks}, str(child_stage), attempt_scope)
                else:
                    visit(child, local_stage, attempt_scope)

    # Do not revisit attempts[] checks in the generic stage traversal.
    without_attempts = {k: v for k, v in data.items() if k != "attempts"}
    visit(without_attempts)
    # Some newer writers nest stage results inside each attempt/round. Visit
    # only those stage containers so flat legacy attempt checks are not counted twice.
    for container_key in ("attempts", "rounds", "model_attempts"):
        items = data.get(container_key)
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                for child_key in ("stages", "stage_results", "checks_by_stage"):
                    child = item.get(child_key)
                    if isinstance(child, (dict, list)):
                        visit({child_key: child})
    return stage_checks, attempts_n


def _run_outcome(data: dict[str, Any]) -> str:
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
    attempts = data.get("attempts")
    if isinstance(attempts, list):
        explicit = [a.get("passed") for a in attempts if isinstance(a, dict) and isinstance(a.get("passed"), bool)]
        if explicit:
            return "passed" if any(explicit) else "failed"
    return "unknown"


def _categorical_status(data: dict[str, Any], key: str, allowed: set[str]) -> str:
    value = data.get(key)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in allowed:
            return normalized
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
    stage_checks, attempts = _collect_checks(data)
    try:
        shown_path = str(summary_path.relative_to(root))
    except (ValueError, OSError):
        shown_path = str(summary_path)
    return {
        "run_id": run_id,
        "output_run_id": run_id,
        "task_id": task_id,
        "info_tier": _safe_text(_first_value(metadata, ("info_tier", "information_tier", "tier"))),
        "model": _safe_text(_first_value(metadata, ("model", "model_id", "model_name"))),
        "outcome": _run_outcome(data),
        "environment_status": _categorical_status(data, "environment_status", {"ready", "incomplete"}),
        "model_result_status": _categorical_status(
            data, "model_result_status", {"completed", "incomplete", "not_evaluated"}
        ),
        "attempt_rounds": attempts,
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


def _aggregate(runs: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    # A check is expected once per attempt for every run in its task/tier/model group.
    universes: dict[tuple[str, str, str], set[tuple[str, str]]] = defaultdict(set)
    for run in runs:
        group = (run["task_id"], run["info_tier"], run["model"])
        for stage, checks in run["stage_checks"].items():
            for check_name in checks:
                universes[group].add((stage, check_name))
    for run in runs:
        check_counts = _counter_row(run, universes)
        run["checks"] = check_counts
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
        stage_pairs = sorted(universes[(task, tier, model)])
        for stage, check in stage_pairs:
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
    return summary, group_rows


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


def _markdown(summary: dict[str, Any], groups: list[dict[str, Any]], issues: list[dict[str, str]]) -> str:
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
    lines.extend(["", "Missing counts expected stage-check slots absent from a run summary. Expected slots are the checks observed for the same task/tier/model group multiplied by each run's attempt count.", ""])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Aggregate Shirudo summary.json files into CSV, JSON, and Markdown.")
    parser.add_argument("inputs", nargs="+", help="one or more result directories/roots, or direct summary.json paths")
    parser.add_argument("--out-dir", default=".", help="directory for runs.csv, runs.json, and runs.md (default: current directory)")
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

    totals, groups = _aggregate(runs)
    payload = {"summary": totals, "groups": groups, "runs": runs, "issues": issues}
    out_dir = Path(args.out_dir)
    prefix = Path(args.prefix).name
    csv_path, json_path, md_path = out_dir / f"{prefix}.csv", out_dir / f"{prefix}.json", out_dir / f"{prefix}.md"
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_csv(csv_path, runs)
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(_markdown(totals, groups, issues), encoding="utf-8")
    print(f"runs={len(runs)} issues={len(issues)}")
    print(f"csv={csv_path} json={json_path} markdown={md_path}")
    return 1 if any(issue["kind"] == "duplicate_run_id" for issue in issues) else 0


if __name__ == "__main__":
    raise SystemExit(main())

