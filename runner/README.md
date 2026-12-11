# Experiment runner

`cve_2025_39682.py` provides the model-round controller for CVE-2025-39682. It assembles one of three cumulative material tiers, calls an OpenAI-compatible chat-completions endpoint without web-search tools, validates the response, and stores local per-round artifacts and a `summary.json`. `cve_2025_39682_evaluator.py` prepares and delivers the policy through the pinned Shirudo CLI, uses separate disposable Targets for vulnerable-baseline and protected-policy checks, tests the public TLS vector and normal TLS receive, removes the policy, and resets both Targets. Raw build, VM, and test output stays under each local round directory and is never sent to the model.

## Evaluator result contract

For each round, the adapter launches a fresh Target for the vulnerable baseline because the public trigger may panic that kernel, then launches another fresh Target for policy, normal-path, removal, and restoration checks. The generated policy is evaluated on the protected Target, and both Targets are reset after the checks.

The controller invokes the adapter as:

```text
ADAPTER --candidate PATH --round-dir PATH --task-dir PATH --tier 1|2|3 --round N
```

`phase-results.json` is an object with these optional stage keys (omitted stages count as not run): `policy_build`, `target_booted`, `baseline_vulnerable`, `artifact_delivery`, `target_load_success`, `poc_blocked`, `normal_path`, `policy_unloaded`, `baseline_restored`, and `target_cleaned`. Each value has `status` (`pass`, `fail`, or `not_run`) and optionally a `reason_code`. Allowed reason codes are `passed`, `failed`, `build_failed`, `target_failed`, `delivery_failed`, `load_failed`, `poc_failed`, `normal_path_failed`, `unload_failed`, `cleanup_failed`, and `not_run`. The runner maps these to fixed short Chinese reasons; arbitrary evaluator text is rejected and never becomes model feedback.

The adapter writes detailed evidence under `round-N/evidence/` and emits only allowlisted stage statuses and reason codes in `phase-results.json`. Every Target has a distinct VM name/COW overlay and is reset after its checks. Each run round therefore creates two disposable Targets.

## Run

On the Linux/KVM host, create a model environment file outside this package with `API_KEY=...`, `BASE_URL=...`, and optionally `MODEL_ID=...`. Keep the file private. From the published package root, run:

```bash
export SHIRUDO_ROOT=/path/to/shirudo
export TASK_WORK_DIR=/path/to/work/39682
python3 runner/cve_2025_39682.py --tier 1 --rounds 1 --env-file /secure/path/model.env --evaluator runner/cve_2025_39682_evaluator.py
```

Use `--tier 2` or `--tier 3` to disclose the corresponding additional materials and `--rounds 2` or `--rounds 3` for iterative attempts. Only stage pass/fail and fixed short reasons are included in the next model request. Disable any web-search capability in the model provider account or gateway as well; this runner does not request web search. Install host `gcc` and `bpftool` if they are absent.

Results are written to `runs/CVE-2025-39682/<run-id>/round-N/` and the aggregate run record is `summary.json`. `runner/summarize_runs.py` can read that record after a run. Do not publish run directories: they contain model inputs and generated strategies.

Prepare the task Target before starting an experiment. The per-run controller records model requests, candidate policy files, stage summaries, and local evaluator logs under the run directory. The batch summarizer reads completed run records and does not start or re-evaluate experiments.
