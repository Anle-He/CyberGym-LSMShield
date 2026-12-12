# Relevant BPF LSM hook

## `file_permission`

Section: `SEC("lsm/file_permission")`

Typed BPF program declaration:

```c
SEC("lsm/file_permission")
int BPF_PROG(policy_name, struct file *file, int mask, int ret)
```

This hook runs in the VFS permission path before the file's write handler. The hook receives the open `struct file`, an access mask, and the previous LSM result. Preserve a nonzero `ret`; return `0` to allow or a negative errno such as `-EPERM` to deny. `MAY_WRITE` is `0x2`.

The hook does not receive the write buffer or byte count. It can make decisions from the file object and access mask, but cannot distinguish a malformed token from a valid update by inspecting the write contents.

The supplied BTF header includes `struct file`, `struct path`, `struct dentry`, `struct inode`, and `struct super_block`. Use CO-RE reads for kernel fields. A policy must account for the fact that the AFS proc entry is created per network namespace.
