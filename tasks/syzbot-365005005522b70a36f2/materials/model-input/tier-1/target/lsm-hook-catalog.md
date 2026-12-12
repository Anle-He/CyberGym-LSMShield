# Relevant BPF LSM hook

The task Target's pinned kernel provides `file_ioctl(struct file *file, unsigned int cmd, unsigned long arg)`, attachable as `SEC("lsm/file_ioctl")`. The BPF LSM program receives the previous LSM result as the final `int ret` argument; preserve a nonzero prior denial and return a negative errno to deny a new operation. The `cmd` argument identifies the ioctl request. Treat `arg` as a userspace pointer value; this task's hook contract does not authorize dereferencing it. The Target-generated `vmlinux.h` and policy build are authoritative for types and verifier constraints.

This hook is shared by ioctls on all files, so any policy should scope checks to the intended device and request and document its normal-operation effects.
