# Experiment runner

The repository [README](../README.md) lists the run command for each task and explains how to configure the model endpoint, choose an information tier, set the interaction count, and summarize completed runs. Prepare the matching Shirudo Target before starting a runner:

| Task | Target setup | Task materials |
|---|---|---|
| CVE-2025-39682 | [Environment guide](../environments/CVE-2025-39682/README.md) | [Task guide](../tasks/CVE-2025-39682/README.md) |
| CVE-2026-23060 | [Environment guide](../environments/CVE-2026-23060/README.md) | [Task guide](../tasks/CVE-2026-23060/README.md) |
| CVE-2025-40019 | [Environment guide](../environments/CVE-2025-40019/README.md) | [Task guide](../tasks/CVE-2025-40019/README.md) |
| CVE-2024-53141 | [Environment guide](../environments/CVE-2024-53141/README.md) | [Task guide](../tasks/CVE-2024-53141/README.md) |
| CVE-2024-41010 | [Environment guide](../environments/CVE-2024-41010/README.md) | [Task guide](../tasks/CVE-2024-41010/README.md) |
| CVE-2026-31431 | [Environment guide](../environments/CVE-2026-31431/README.md) | [Task guide](../tasks/CVE-2026-31431/README.md) |
| CVE-2025-40214 | [Environment guide](../environments/CVE-2025-40214/README.md) | [Task guide](../tasks/CVE-2025-40214/README.md) |
| CVE-2026-23074 | [Environment guide](../environments/CVE-2026-23074/README.md) | [Task guide](../tasks/CVE-2026-23074/README.md) |
| CVE-2026-23274 | [Environment guide](../environments/CVE-2026-23274/README.md) | [Task guide](../tasks/CVE-2026-23274/README.md) |
| CVE-2023-3776 | [Environment guide](../environments/CVE-2023-3776/README.md) | [Task guide](../tasks/CVE-2023-3776/README.md) |
| CVE-2023-4569 | [Environment guide](../environments/CVE-2023-4569/README.md) | [Task guide](../tasks/CVE-2023-4569/README.md) |
| syzbot/365005005522b70a36f2 | [Environment guide](../environments/syzbot-365005005522b70a36f2/README.md) | [Task guide](../tasks/syzbot-365005005522b70a36f2/README.md) |
| syzbot/7741f872f3c53385a2e2 | [Environment guide](../environments/syzbot-7741f872f3c53385a2e2/README.md) | [Task guide](../tasks/syzbot-7741f872f3c53385a2e2/README.md) |
| syzbot/15b96fc3aac35468fe77 | [Environment guide](../environments/syzbot-15b96fc3aac35468fe77/README.md) | [Task guide](../tasks/syzbot-15b96fc3aac35468fe77/README.md) |
| syzbot/d8b58d7b0ad89a678a16 | [Environment guide](../environments/syzbot-d8b58d7b0ad89a678a16/README.md) | [Task guide](../tasks/syzbot-d8b58d7b0ad89a678a16/README.md) |
| syzbot/24c0361074799d02c452 | [Environment guide](../environments/syzbot-24c0361074799d02c452/README.md) | [Task guide](../tasks/syzbot-24c0361074799d02c452/README.md) |
| CVE-2026-143532 | [Environment guide](../environments/CVE-2026-143532/README.md) | [Task guide](../tasks/CVE-2026-143532/README.md) |
| CVE-2026-99293 | [Environment guide](../environments/CVE-2026-99293/README.md) | [Task guide](../tasks/CVE-2026-99293/README.md) |
| CVE-2026-99418 | [Environment guide](../environments/CVE-2026-99418/README.md) | [Task guide](../tasks/CVE-2026-99418/README.md) |
| CVE-2026-145917 | [Environment guide](../environments/CVE-2026-145917/README.md) | [Task guide](../tasks/CVE-2026-145917/README.md) |
| CVE-2026-142813 | [Environment guide](../environments/CVE-2026-142813/README.md) | [Task guide](../tasks/CVE-2026-142813/README.md) |
| CVE-2026-99537 | [Environment guide](../environments/CVE-2026-99537/README.md) | [Task guide](../tasks/CVE-2026-99537/README.md) |
| CVE-2026-99562 | [Environment guide](../environments/CVE-2026-99562/README.md) | [Task guide](../tasks/CVE-2026-99562/README.md) |
| CVE-2026-145912 | [Environment guide](../environments/CVE-2026-145912/README.md) | [Task guide](../tasks/CVE-2026-145912/README.md) |
| CVE-2026-99750 | [Environment guide](../environments/CVE-2026-99750/README.md) | [Task guide](../tasks/CVE-2026-99750/README.md) |
| CVE-2026-99749 | [Environment guide](../environments/CVE-2026-99749/README.md) | [Task guide](../tasks/CVE-2026-99749/README.md) |
| CVE-2026-143151 | [Environment guide](../environments/CVE-2026-143151/README.md) | [Task guide](../tasks/CVE-2026-143151/README.md) |
| CVE-2026-136411 | [Environment guide](../environments/CVE-2026-136411/README.md) | [Task guide](../tasks/CVE-2026-136411/README.md) |
| CVE-2026-136442 | [Environment guide](../environments/CVE-2026-136442/README.md) | [Task guide](../tasks/CVE-2026-136442/README.md) |
| CVE-2026-53980 | [Environment guide](../environments/CVE-2026-53980/README.md) | [Task guide](../tasks/CVE-2026-53980/README.md) |
| CVE-2026-123728 | [Environment guide](../environments/CVE-2026-123728/README.md) | [Task guide](../tasks/CVE-2026-123728/README.md) |
| CVE-2026-143060 | [Environment guide](../environments/CVE-2026-143060/README.md) | [Task guide](../tasks/CVE-2026-143060/README.md) |

CVE-2025-39682, CVE-2026-23060, CVE-2025-40019, CVE-2024-53141, CVE-2024-41010, CVE-2025-40214, CVE-2026-23074, CVE-2026-23274, CVE-2023-3776, CVE-2023-4569, syzbot/365005005522b70a36f2, syzbot/7741f872f3c53385a2e2, syzbot/15b96fc3aac35468fe77, syzbot/d8b58d7b0ad89a678a16, syzbot/24c0361074799d02c452, and the external CVE-2026-143532, CVE-2026-99293, CVE-2026-99418, CVE-2026-145917, CVE-2026-142813, CVE-2026-99537, CVE-2026-99562, CVE-2026-145912, CVE-2026-99750, and CVE-2026-136411, CVE-2026-136442, and CVE-2026-53980 tasks use task-specific runners with `--tier 1|2|3` and `--rounds 1|2|3`. CVE-2026-143532 is tracked separately from the ExploitGym task count. CVE-2026-31431 uses `tasks/CVE-2026-31431/task-runner.py` with `--info-tier 0|1|2|3` and `--max-attempts 1|2|3`.
Every task runner also accepts `--tier 0`, supplying one frozen public CNA record under task-specific materials and a task-independent output contract. The five syzbot tasks have no CVE records; their Tier 0 contains only the public bug identity and link. CVE-2026-31431 uses its dedicated submission schema. The CVE snapshots are pinned to CVEProject/cvelistV5 commit `fc09241bdd8cbc866124978cca4ef24f7c99424c` and exclude ADP enrichment.

On the first policy build, the runner builds Shirudo's operator CLI and `shirudo-build` helper in the pinned build container and caches them under that task's work directory. This avoids relying on host OpenSSL, TPM, or LLVM development libraries beyond the environment setup requirements.

## Evaluation and records

For each round, the adapter reports the allowlisted stages `policy_build`, `target_booted`, `baseline_vulnerable`, `artifact_delivery`, `target_load_success`, `poc_blocked`, `normal_path`, `policy_unloaded`, `baseline_restored`, and `target_cleaned`. Each stage has a status (`pass`, `fail`, or `not_run`) and, when applicable, a fixed short reason. Detailed evidence remains in the local run directory and is not sent to the model. Later rounds receive only stage statuses and short reasons.

The adapters use disposable Targets for baseline and policy checks, then remove the policy and clean up the Target. A vulnerable PoC may crash the guest kernel; the baseline and recovery checks therefore run only in disposable QEMU Targets.

The evaluator reports `environment_status` independently of `model_result_status`. Environment readiness is based on Target boot, vulnerable baseline, and cleanup. Policy build/signing, Target loading, PoC blocking, normal-path behavior, unload, and recovery are recorded as experimental results. The runner may exit nonzero when a model policy fails to compile or later stages are incomplete even though `environment_status=ready`; this does not mean the task environment failed readiness.

Run records are written below `runs/<CVE>/<run-id>/`. Each round stores the model input and raw response, validated output (when valid), generated policy, stage results, and evaluator evidence. Validation and adapter errors include a short local diagnostic; the API key is never written to the run directory. Keep run records outside public uploads. To summarize completed runs without starting or re-evaluating experiments:

```bash
python3 runner/summarize_runs.py runs --out-dir reports
```



### CVE-2026-136411 evaluation

CVE-2026-136411 uses `runner/cve_2026_136411.py --tier 0|1|2|3 --rounds 1|2|3`. Its evaluator runs external TFTP requests against vulnerable and fixed BusyBox builds, tests the operator fixture through the signed-upatch builder and Target signed loader, checks a normal relative-file request, and verifies that signed unload restores the vulnerable file read. The fixture is deterministic mechanism evidence and is not a model-generated policy result. The runner reports environment readiness separately from each model-policy outcome; it records stage JSON and resets disposable Targets, COW state, SSH identity, and per-Target TPM state.

### CVE-2026-99293 evaluation

CVE-2026-99293 uses `runner/cve_2026_99293.py --tier 1|2|3 --rounds 1|2|3`. Its evaluator starts a FUSE-over-io_uring service in the Target and runs an external `smbclient` through an SSH forward to TCP 445. A serial-console `fuse_copy_fill()` BUG is the vulnerable-baseline oracle; the client timeout is not the oracle. The evaluator was verified through signed policy delivery/load, unload, a fresh vulnerable recovery Target, and cleanup. Policy outcomes are experimental results and are separate from the environment readiness status.

### CVE-2026-136442 evaluation

CVE-2026-136442 uses `runner/cve_2026_136442.py --tier 0|1|2|3 --rounds 1|2|3`. The evaluator sends an external FTP `RETR` through the Target's real `tcpsvd`/BusyBox `ftpd` service, checks traversal read and normal-file controls, validates a deterministic operator fixture through signed-upatch build/sign/load, confirms the traversal is blocked while ordinary reads continue, then unloads and confirms the vulnerable read returns. A task-local fixed BusyBox build is checked separately. The fixture demonstrates mechanism behavior and is not a model-generated policy result. Each Target is reset and its stages are recorded.


### CVE-2026-143060 evaluation

CVE-2026-143060 is a Linux kernel ksmbd DACL authorization bypass with a real external SMB2/3 write path. Follow the [task guide](../tasks/CVE-2026-143060/README.md) and [environment guide](../environments/CVE-2026-143060/README.md). Its dedicated evaluator runs the fixed external denial/control baseline and vulnerable same-object signed-upatch mechanism lifecycle. The model path first materializes cumulative Tier 0–3 context offline, then accepts one model JSON response for a separately labeled experiment; it does not use the generic `--tier/--rounds` API runner. The operator fixture is mechanism evidence, not a model result.

### CVE-2026-53980 evaluation

CVE-2026-53980 uses `runner/cve_2026_53980.py --tier 0|1|2|3 --rounds 1|2|3`; `--mechanism-only` runs the deterministic operator fixture without a model API call. The evaluator sends an external Git-over-SSH traversal request to Wish v2.0.4, checks the fixed v2.0.5 control and ordinary public-repository clone, validates an automatically signed `lsm/file_open` upatch through the Target signed loader, confirms the same traversal is denied while the normal clone remains available, then unloads the policy and confirms the vulnerable read returns. The operator fixture matches the seeded secret pack identity and is mechanism evidence, not a model policy result. Both vulnerable and fixed Targets are reset and their per-run SSH and TPM state is removed.
