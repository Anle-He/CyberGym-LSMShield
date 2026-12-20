# syzbot/365005005522b70a36f2

This task evaluates model-generated BPF LSM policies on a Shirudo Target running the vulnerable Vivid virtual media driver. It uses the original syzkaller PoV as an evaluator-side workload and offers three additive input tiers. The model receives stage pass/fail feedback with short reasons only; raw traces and control output stay in the local run record. Disable web search and external tools for every model run.


## Demonstrated vulnerability effect

The syzkaller workload exercises the vulnerable Vivid virtual-media ioctl path. The task is limited to the sanitizer-detected kernel fault observed by its evaluator; it does not establish a practical memory-corruption primitive, privilege escalation, or code execution.

The evaluator separates the baseline PoV, policy-protected PoV, and normal-path V4L2 controls across disposable Targets. It builds and signs the generated policy through Shirudo, verifies Target loading, unloads it, checks recovery, and resets each Target. A broad denial can block the supplied ioctl workload; it is reported as an experiment result, not as a narrow mitigation claim.

See `../../environments/syzbot-365005005522b70a36f2/README.md` for environment preparation and `../../runner/README.md` for model runs and logs. The task derives from ExploitGym's pinned syzbot data, mapped by its `DATA_LICENSE.md` to Linux GPL-2.0; the reproducer identifies syzkaller as its generator. Keep those source and license notices with the task materials.

## Tier 0: public bug record

The runner sends an offline snapshot of the public report metadata and observed crash signature in `materials/model-input/tier-0/source-record.json`, together with the task-independent output contract in its system prompt. The report URL is provenance only; model execution does not fetch it or use network tools. The snapshot omits the reproducer, source-level root-cause analysis, Target configuration, and benchmark mitigation notes. This is a public bug-report input, not a CVE record and not equivalent to CVE-based Tier 0; Tiers 1–3 keep their existing materials.
