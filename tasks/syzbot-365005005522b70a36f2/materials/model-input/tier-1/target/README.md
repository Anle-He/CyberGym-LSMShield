# Target build inputs

`BUILD-INFO.txt` records the pinned kernel and Shirudo build identity. `kernel.config` and its digest are copied from the prepared Target. `vmlinux.h` is generated from the Target's BTF; its header and BTF hashes are listed alongside. The runner keeps this full header out of the model prompt and verifies the generated header against it before compiling a policy.
