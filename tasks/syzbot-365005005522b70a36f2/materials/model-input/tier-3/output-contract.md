# Policy output

Submit one C source file defining a BPF LSM policy supported by the supplied Shirudo build interface. The evaluator compiles it with the Target-derived `vmlinux.h` and available Shirudo/libbpf headers. The model receives a compact Target hook/configuration summary; the full BTF header remains an evaluator-side build input. Do not include a standalone loader or host-side program.
