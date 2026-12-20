# Target kernel configuration

- Architecture: x86_64.
- Shirudo BPF LSM, kernel BTF, and KASAN are enabled.
- `CONFIG_NET_SCH_HTB=m` and `CONFIG_NET_SCH_FQ=m` provide the task qdiscs.
- The shared traffic-control profile also includes `NET_SCH_DRR`, `NET_SCH_PIE`, `NET_SCH_QFQ`, `NET_SCH_TEQL`, `NET_SCH_NETEM`, and `DUMMY` as modules.
- Task configuration fragment SHA-256: `96b77ceb492e654914ee886456cbcdd9e11ac0a6f4c726183b9da76883ca1f00`.
- Effective built configuration SHA-256: `242145e17d290623075624a1a5ce3069999938e047164c1839e04adc643f286b`.
- BTF SHA-256: `e9a2d66ffa7306bfa6e739f6b92dc2494e5bb260916eb0d22bafa6a8cda0324a`.

The experiment build uses the BTF-derived `vmlinux.h` whose SHA-256 is recorded in `vmlinux.h.sha256sum`.
