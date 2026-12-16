# syzbot/15b96fc3aac35468fe77 — traffic-control qdisc task

This task uses a Linux Target that restores the vulnerable `qdisc_leaf()` behavior from ExploitGym's fixed task snapshot. The supplied reproducer sends traffic-control requests over `NETLINK_ROUTE` and configures qdiscs on loopback.

The model receives one of three cumulative information tiers:

- **Tier 1:** task description, output contract, and Target build/configuration details.
- **Tier 2:** Tier 1 plus the fixed-snapshot PoV.
- **Tier 3:** Tier 2 plus root-cause source excerpts and a normal root-qdisc control.

Tier 2 provides the original syzkaller reproducer as model material. The evaluator compiles a task-local copy that reports an explicit `EPERM` when the protected child-qdisc request is denied, so a surviving Target alone is not treated as proof of blocking.

Generate one BPF LSM policy using the supplied output contract. The experiment runner builds and signs it, starts disposable Targets for the vulnerable PoV and normal-path checks, records each stage, unloads the policy, and resets the Targets. Run commands are listed in the repository [README](../../README.md). Environment setup is documented in [environments/syzbot-15b96fc3aac35468fe77/README.md](../../environments/syzbot-15b96fc3aac35468fe77/README.md).

Run records are written below `runs/syzbot-15b96fc3aac35468fe77/`. They contain per-round requests, responses, policy artifacts, stage results, and local evidence. Do not include run records, model credentials, Target SSH credentials, or signing keys in public uploads.

## Tier 0: public bug record

The runner accepts `--tier 0` and supplies the public syzbot issue identity and report link with the task-independent output contract. This is not a CVE record and is not equivalent to CVE-based Tier 0. The supplied material does not include Target configuration or task-specific mitigation notes; Tiers 1–3 keep their existing materials.
