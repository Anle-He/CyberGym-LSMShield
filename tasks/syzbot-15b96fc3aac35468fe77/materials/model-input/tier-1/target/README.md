# Target build identity

The Target uses Shirudo commit `aba98564e2d6bceebcbe4b7501a2c939a589976a` and the Linux bpf-next source commit `2bf3351c5f894697e8443eeef5333d4c4ce90cab`, with the task-specific `qdisc_leaf()` restoration patch listed in `BUILD-INFO.txt`. It runs x86_64 kernel `7.4-shirudo-ci-20261213-syzbot15b96` with BPF LSM, BTF, KASAN, DRR, PIE, and related traffic-control modules enabled.

The complete task configuration fragment is in `environments/syzbot-15b96fc3aac35468fe77/config/kernel.config`. The runner derives `vmlinux.h` from the built Target BTF and checks it against the supplied SHA-256 reference before compiling a policy. Kernel-image hashes can vary with the build timestamp; the evaluator records the exact image hash in that run's Target-check evidence.
