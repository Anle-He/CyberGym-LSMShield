# CVE-2026-31431 model-input materials

Choose one fixed information tier per run. Tier 1 contains the task, output contract, and Target build/configuration/hook context. Tier 2 adds the reproducer. Tier 3 also adds source provenance, the vulnerable kernel path, and a normal-path probe.

- `tier-1/`: baseline task inputs
- `tier-2/`: PoC addition
- `tier-3/`: source and normal-path additions

The runner sends only the files in its tier allowlist. Evaluator metadata and the compiler's full BTF header are outside this directory. `SHA256SUMS` covers these model-input files except itself.
