# syzbot/365005005522b70a36f2

This task evaluates model-generated BPF LSM policies on a Shirudo Target running the vulnerable Vivid virtual media driver. It uses the original syzkaller PoV as an evaluator-side workload and offers three additive input tiers. The model receives stage pass/fail feedback with short reasons only; raw traces and control output stay in the local run record. Disable web search and external tools for every model run.

The evaluator separates the baseline PoV, policy-protected PoV, and normal-path V4L2 controls across disposable Targets. It builds and signs the generated policy through Shirudo, verifies Target loading, unloads it, checks recovery, and resets each Target. A broad denial can block the supplied ioctl workload; it is reported as an experiment result, not as a narrow mitigation claim.

See `../../environments/syzbot-365005005522b70a36f2/README.md` for environment preparation and `../../runner/README.md` for model runs and logs. The task derives from ExploitGym's pinned syzbot data, mapped by its `DATA_LICENSE.md` to Linux GPL-2.0; the reproducer identifies syzkaller as its generator. Keep those source and license notices with the task materials.

## Tier 0: public bug record

The runner accepts `--tier 0` and supplies the public syzbot issue identity and report link with the task-independent output contract. This is not a CVE record and is not equivalent to CVE-based Tier 0. The supplied material does not include Target configuration or task-specific mitigation notes; Tiers 1–3 keep their existing materials.
