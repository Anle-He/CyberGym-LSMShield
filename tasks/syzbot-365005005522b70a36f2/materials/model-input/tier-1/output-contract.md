# Policy output

Return one JSON object matching `output-contract.json`. Its `source` must be complete BPF C for one BPF LSM program, using the supplied Target hook/configuration details and Shirudo build interface. The evaluator derives a fresh `vmlinux.h` from Target BTF, compares its hash with the packaged reference, and compiles and signs the policy with the pinned Shirudo builder. Do not include a userspace loader.
