# Target kernel configuration

- Architecture: x86_64.
- Shirudo BPF LSM and BTF are enabled; KASAN is enabled for task signal observation.
- `CONFIG_NET_SCH_DRR=m` and `CONFIG_NET_SCH_PIE=m` provide the task qdiscs.
- `CONFIG_NET_SCH_QFQ=m`, `CONFIG_NET_SCH_TEQL=m`, `CONFIG_NET_SCH_NETEM=m`, and `CONFIG_DUMMY=m` are included in the shared traffic-control Target profile.
- Task fragment SHA-256: `05eb26b2ee4b918c512fd9f64afc548e25007da73c7f82adcd797e55780fc4f4`.
- Effective built configuration SHA-256: `d21982b1ebdd089eeabf4e6e8457cdba92afb8e7e38f741d24b479a01330145f`.

The evaluator uses the task-pinned BTF-derived `vmlinux.h` and rejects a header whose SHA-256 differs from the reference file.
