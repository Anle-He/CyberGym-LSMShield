# syzbot/7741f872f3c53385a2e2

This task evaluates BPF LSM policies for the Linux AFS address-preferences parser. A malformed write to `/proc/self/net/afs/addr_prefs` can trigger a one-byte out-of-bounds read. The Target runs a task-pinned Shirudo kernel with KASAN and BTF.

## Run

Prepare the matching Target using the [environment guide](../../environments/syzbot-7741f872f3c53385a2e2/README.md), configure a private model API file as described in the repository [README](../../README.md), then run from the repository root:

```bash
python3 runner/syzbot_7741f872f3c53385a2e2.py --tier 1 --rounds 1 --env-file "$MODEL_ENV"
```

Choose `--tier 0`, `--tier 1`, `--tier 2`, or `--tier 3` to select the information supplied to the model, and `--rounds 1|2|3` for the number of model interactions. Disable web search and other external tools in the model service. Later rounds receive stage pass/fail feedback with short reasons; detailed evidence remains in the run directory.

The evaluator checks the vulnerable PoV on a disposable baseline Target, then builds and loads the candidate policy through Shirudo on separate disposable Targets. It records PoV, normal-path, unload/recovery, and cleanup stages. A successful result for this specific environment or a particular policy is an experiment outcome, not a claim that the policy is suitable for other AFS workloads.

## Model input tiers

- **Tier 1:** vulnerability and Target overview, build details, kernel configuration summary, hook catalog, and output contract.
- **Tier 2:** Tier 1 plus the original PoV source.
- **Tier 3:** Tier 2 plus the vulnerable source and root-cause explanation, and a normal-path AFS control program.

Tier 1 sends the task contract, output schema, Target build identity, hook catalog, and kernel configuration summary. The full `kernel.config` and SHA-256 reference files remain available in the task directory but are not sent to the model. The evaluator generates `vmlinux.h` from the Target BTF and verifies it against the packaged `vmlinux.h.sha256sum` before compiling a submitted policy.

## Source attribution

This task is derived from ExploitGym's pinned syzbot data. See [NOTICE.md](NOTICE.md) for the source revision, applicable data license, bug report, and syzkaller attribution.

## Tier 0: public bug record

The runner accepts `--tier 0` and supplies the public syzbot issue identity and report link with the task-independent output contract. This is not a CVE record and is not equivalent to CVE-based Tier 0. The supplied material does not include Target configuration or task-specific mitigation notes; Tiers 1–3 keep their existing materials.
