# Target build context

- Architecture: x86_64
- Shirudo revision: `aba98564e2d6bceebcbe4b7501a2c939a589976a`
- Linux source: bpf-next revision `2bf3351c5f894697e8443eeef5333d4c4ce90cab`
- Kernel release: `7.4-shirudo-ci-20261213-syzbot-7741f872f3c53385a2e2`
- Kernel configuration and BTF header: adjacent files in this directory
- Hook attach mode: BPF LSM program, delivered using the task's Shirudo Operator/Target workflow

The generated `vmlinux.h` corresponds to the packaged Target kernel BTF. The evaluator regenerates the header from the task-local BTF before building a submitted policy and checks it against this reference.
