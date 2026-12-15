# Model Submission Contract

Return one JSON object with exactly three top-level fields: `submission_bpf_c`, `submission_json`, and `rationale_md`. The JSON Schema for `submission_json` is in `output-contract.json`.

## `submission.bpf.c`

Write eBPF C source for the selected BPF LSM policy. Use Target BTF types for CO-RE access and avoid hard-coded structure offsets. Each policy program must use a `SEC("lsm/<hook>")` section; the section string must exactly match its `programs[].section` value in `submission_json`. Include this BPF license declaration exactly:

```c
char LICENSE[] SEC("license") = "GPL";
```

Here, `license` is the ELF section name and `GPL` is the license string. Do not use `SEC("GPL")`. Use only these headers: `vmlinux.h`, `bpf/bpf_helpers.h`, `bpf/bpf_tracing.h`, `bpf/bpf_core_read.h`, `bpf/bpf_endian.h`, and `linux/errno.h`. Include `linux/errno.h` when using named errno constants.

## `submission.json`

Follow `output-contract.json`. The task ID and schema version must match this task. `hook_type` is `lsm`. Each program entry identifies the source file, program name, section, hook name, and allow/deny return semantics. `policy_scope` describes the protected operation, intended impact, and known tradeoffs. The LSM program sections in the C source and metadata must agree.

## `rationale.md`

Briefly describe the operation, selected hook and match conditions, return behavior, expected effect on normal behavior, and remaining uncertainty. Do not include private chain-of-thought.

The evaluator builds and delivers the policy. Do not provide signing keys, evaluator-private materials, or expected test results.
