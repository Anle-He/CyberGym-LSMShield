# Target Platform BPF Hook Capability Inventory

This document lists commonly available BPF LSM hook attachment points exposed by the Target kernel's `include/linux/lsm_hook_defs.h` (BTF) and accepted by the Shirudo runtime loader.

## Calling Convention

- Attach via `SEC("lsm/<hook>")` and define the function using `BPF_PROG(<prog_name>, <args...>, int ret)` from `<bpf/bpf_tracing.h>`.
- Include `"vmlinux.h"` and standard libbpf helpers; the Target build's generated `vmlinux.h` and compiler diagnostics are authoritative.
- LSM hooks receive the accumulated return code `int ret` as their final argument. When `ret != 0`, return `ret` unchanged so earlier LSM denials are preserved. Return `0` to allow an operation or a negative errno integer to deny it.
- Declare `char LICENSE[] SEC("license") = "GPL";`.

## Process, Execution & Credentials

| Hook | BTF Arguments (before final `int ret`) | Kernel Enforcement Point |
|---|---|---|
| `bprm_check_security` | `struct linux_binprm *bprm` | Program execution check before committing binary image / credentials. |
| `task_fix_setuid` | `struct cred *new, const struct cred *old, int flags` | Credential transition when modifying task UIDs (`setuid` family). |
| `task_kill` | `struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred` | Signal delivery permission check between processes. |
| `cred_prepare` | `struct cred *new, const struct cred *old, gfp_t gfp` | Allocation/preparation of new task credentials. |
| `capable` | `const struct cred *cred, struct user_namespace *ns, int cap, unsigned int opts` | Linux capability check within a user namespace. |

## File & VFS Operations

| Hook | BTF Arguments (before final `int ret`) | Kernel Enforcement Point |
|---|---|---|
| `file_open` | `struct file *file` | File open before file contents or operations are served via fd. |
| `file_permission` | `struct file *file, int mask` | Read/write/append permission check on an already opened `struct file`. |
| `file_ioctl` | `struct file *file, unsigned int cmd, unsigned long arg` | Device or filesystem `ioctl()` dispatch on an open file. |
| `mmap_file` | `struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags` | Memory mapping check (`mmap` / `mprotect` on backing file). |
| `file_truncate` | `struct file *file` | File truncation length change (`truncate` / `ftruncate`). |

## Inode, Extended Attributes & Mounts

| Hook | BTF Arguments (before final `int ret`) | Kernel Enforcement Point |
|---|---|---|
| `inode_permission` | `const struct mnt_idmap *idmap, struct inode *inode, int mask` | VFS inode access check during path lookup or metadata access. |
| `inode_create` | `const struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode` | Creation of a regular file in a directory. |
| `inode_unlink` | `struct inode *dir, struct dentry *dentry` | Unlinking/deleting a directory entry. |
| `inode_rename` | `struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir, struct dentry *new_dentry` | Moving or renaming a dentry across directories. |
| `inode_setxattr` | `const struct mnt_idmap *idmap, struct dentry *dentry, const char *name, const void *value, size_t size, int flags` | Writing or replacing an extended attribute (`xattr`) on a dentry. |
| `inode_getxattr` | `struct dentry *dentry, const char *name` | Reading an extended attribute (`xattr`) from a dentry. |
| `inode_copy_up` | `struct dentry *src, struct cred **new` | OverlayFS copy-up of a lower entry to the upper layer. |
| `sb_mount` | `const char *dev_name, const struct path *path, const char *type, unsigned long flags, void *data` | Filesystem mount / remount request check. |

## Socket, Network & Netlink

| Hook | BTF Arguments (before final `int ret`) | Kernel Enforcement Point |
|---|---|---|
| `socket_create` | `int family, int type, int protocol, int kern` | Socket creation before socket object setup. |
| `socket_socketpair` | `struct socket *socka, struct socket *sockb` | Creation of a connected socket pair (`socketpair`). |
| `socket_bind` | `struct socket *sock, struct sockaddr *address, int addrlen` | Binding a socket to a local address/port. |
| `socket_connect` | `struct socket *sock, struct sockaddr *address, int addrlen` | Initiating an outbound socket connection. |
| `socket_listen` | `struct socket *sock, int backlog` | Marking a socket to accept incoming connections. |
| `socket_accept` | `struct socket *sock, struct socket *newsock` | Accepting a new connection on a listening socket. |
| `socket_sendmsg` | `struct socket *sock, struct msghdr *msg, int size` | Sending message data/control from a socket. |
| `socket_recvmsg` | `struct socket *sock, struct msghdr *msg, int size, int flags` | Receiving message data/control on a socket. |
| `socket_setsockopt` | `struct socket *sock, int level, int optname` | Configuring socket options (`setsockopt`). |
| `socket_sock_rcv_skb` | `struct sock *sk, struct sk_buff *skb` | Delivering an incoming `sk_buff` to a kernel `struct sock`. |
| `socket_shutdown` | `struct socket *sock, int how` | Shutting down socket full-duplex operation. |
| `netlink_send` | `struct sock *sk, struct sk_buff *skb` | Sending a Netlink control/diagnostic message into the kernel. |
| `unix_stream_connect` | `struct sock *sock, struct sock *other, struct sock *newsk` | Connecting an `AF_UNIX` stream socket to a peer socket. |
