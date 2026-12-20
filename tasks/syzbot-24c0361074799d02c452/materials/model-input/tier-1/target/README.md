# Target build inputs

`BUILD-INFO.txt` identifies the pinned Shirudo and Linux source used by the task Target. `kernel.config` is the full generated configuration; `vmlinux.h` is derived from that Target's BTF. The runner keeps the full header and configuration out of the model prompt, then verifies its locally generated header against this reference before compiling a policy.
