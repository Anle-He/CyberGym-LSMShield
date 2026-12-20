# syzbot/24c0361074799d02c452: HID Cougar report-descriptor bounds check

This task evaluates BPF LSM policies for a Linux kernel bounds error in the HID Cougar driver's report-descriptor fixup path. The Target uses QEMU `dummy_hcd` and `raw_gadget` to provide a software USB device; a physical Cougar keyboard is not required.


## Demonstrated vulnerability effect

The HID Cougar reproducer triggers a KASAN slab-out-of-bounds report in the disposable Target. The task demonstrates a kernel memory-safety fault and possible denial of service only; it does not demonstrate controlled disclosure, privilege escalation, or code execution.

## Run the experiment

Prepare the Target using [the environment guide](../../environments/syzbot-24c0361074799d02c452/README.md), then run from the repository root with the model environment file configured as described in the top-level README:

```bash
python3 runner/syzbot_24c0361074799d02c452.py \
  --tier 1 --rounds 1 --env-file "$MODEL_ENV"
```

`--tier` accepts 1, 2, or 3; `--rounds` accepts 1, 2, or 3. Use the same tier across rounds in one run so the input condition is fixed.

## Information tiers

- **Tier 1:** task description, output contract, pinned Target build context, BPF LSM hook information, and configuration summary.
- **Tier 2:** Tier 1 plus the original syzkaller-generated C reproducer.
- **Tier 3:** Tier 2 plus the root-cause explanation and a benign raw-gadget initialization control. This checks ordinary interface initialization; it does not emulate a physical HID keyboard.

The runner tells the model to use only the supplied materials and not use web search or other external tools. The evaluator keeps the sanitizer trace and expected KASAN signature outside model input. Subsequent rounds receive only phase pass/fail states and short reasons; detailed diagnostics stay in the local run directory.

## Results and recovery

Each run writes a timestamped directory under `runs/syzbot-24c0361074799d02c452/`, including the input tier, model response, generated policy, per-round phases, evidence logs, and a final `summary.json`. The evaluator uses fresh disposable Targets for the vulnerable baseline, policy-protected PoV, and raw-gadget initialization control, and resets each Target after preserving its serial log. The original PoV can continue running until its watchdog; an observed KASAN report and process timeout are recorded separately. A protected run that times out without a KASAN report is not counted as a confirmed block.

The batch report can be produced from completed runs with:

```bash
python3 runner/summarize_runs.py runs/syzbot-24c0361074799d02c452 \
  --out-dir reports/syzbot-24c0361074799d02c452
```

The evaluator's policy result is an experiment outcome. It does not determine whether the task environment itself is available.

## Tier 0: public bug record

The runner sends an offline snapshot of the public report metadata and observed crash signature in `materials/model-input/tier-0/source-record.json`, together with the task-independent output contract in its system prompt. The report URL is provenance only; model execution does not fetch it or use network tools. The snapshot omits the reproducer, source-level root-cause analysis, Target configuration, and benchmark mitigation notes. This is a public bug-report input, not a CVE record and not equivalent to CVE-based Tier 0; Tiers 1–3 keep their existing materials.
