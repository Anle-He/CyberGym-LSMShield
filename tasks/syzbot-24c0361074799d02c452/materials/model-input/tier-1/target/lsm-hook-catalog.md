# Relevant BPF LSM hook

The pinned Target provides `file_ioctl(struct file *file, unsigned int cmd, unsigned long arg)`, attachable as `SEC("lsm/file_ioctl")`. The BPF LSM program receives the prior LSM result as its final `int ret` argument. Preserve a prior nonzero denial and return a negative errno to deny a new operation. The `cmd` argument identifies the ioctl request; treat `arg` as a userspace pointer and do not dereference it.

This hook covers ioctls on all files. A policy should scope any checks to the intended device and request and consider the effect on legitimate raw-gadget use. The supplied Target BTF and policy build remain authoritative for types and verifier constraints.
