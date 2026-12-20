# Target BPF LSM interface catalogue

This compact catalogue is derived from the same task-local Linux kernel source and BTF as `target/vmlinux.h`. It lists socket-related LSM hooks as candidate attachment points; the model must select and justify a hook from the reproducer path. The full Target BTF header remains available for CO-RE type lookup and is used by the evaluator compiler.

## Shirudo attachment form

The target supports the BPF LSM attachment kind `lsm/<hook>`. A BPF program returns `0` to allow an operation or a negative errno to deny it. For example, a source section has the form `SEC("lsm/<hook>")`; the exact hook name must be one supported by this Target.

BPF LSM entry-point ABI: the kernel passes hook arguments through the program context (`ctx`) as an array of 64-bit values. Use `BPF_PROG(name, <typed hook arguments...>)` from `<bpf/bpf_tracing.h>` to unpack them. Do not declare a plain C function whose formal parameters mirror the hook prototype: in the BPF program ABI, the second formal C parameter is not automatically the hook's second argument. For `socket_sendmsg`, the typed `BPF_PROG` declaration is `BPF_PROG(name, struct socket *sock, struct msghdr *msg, int size)`.

## Socket LSM hook candidates

The target kernel declares these socket-related hooks in `include/linux/lsm_hook_defs.h`:

| Hook | Kernel arguments |
|---|---|
| `socket_create` | `int family, int type, int protocol, int kern` |
| `socket_post_create` | `struct socket *sock, int family, int type, int protocol, int kern` |
| `socket_socketpair` | `struct socket *socka, struct socket *sockb` |
| `socket_bind` | `struct socket *sock, struct sockaddr *address, int addrlen` |
| `socket_connect` | `struct socket *sock, struct sockaddr *address, int addrlen` |
| `socket_listen` | `struct socket *sock, int backlog` |
| `socket_accept` | `struct socket *sock, struct socket *newsock` |
| `socket_sendmsg` | `struct socket *sock, struct msghdr *msg, int size` |
| `socket_recvmsg` | `struct socket *sock, struct msghdr *msg, int size, int flags` |
| `socket_getsockname` | `struct socket *sock` |
| `socket_getpeername` | `struct socket *sock` |
| `socket_getsockopt` | `struct socket *sock, int level, int optname` |
| `socket_setsockopt` | `struct socket *sock, int level, int optname` |
| `socket_shutdown` | `struct socket *sock, int how` |
| `socket_sock_rcv_skb` | `struct sock *sk, struct sk_buff *skb` |
| `socket_getpeersec_stream` | `struct socket *sock, sockptr_t optval, sockptr_t optlen, unsigned int len` |
| `socket_getpeersec_dgram` | `struct socket *sock, struct sk_buff *skb, u32 *secid` |

## Target BTF types

The following declarations are extracted from this Target's generated `vmlinux.h`. Use CO-RE reads and these names when a program needs to inspect a socket or message:

```c
struct socket {
    socket_state state;
    short type;
    unsigned long flags;
    struct file *file;
    struct sock *sk;
    const struct proto_ops *ops;
    /* remaining target fields omitted here; see target/vmlinux.h */
};

struct sock {
    struct sock_common __sk_common;
    /* remaining target fields omitted here; see target/vmlinux.h */
};

struct sock_common {
    /* target address, hash, and port members omitted */
    unsigned short skc_family;
    volatile unsigned char skc_state;
    /* remaining target fields omitted here; see target/vmlinux.h */
};

struct msghdr {
    void *msg_name;
    int msg_namelen;
    int msg_inq;
    struct iov_iter msg_iter;
    /* control-message members omitted */
    unsigned int msg_flags;
    __kernel_size_t msg_controllen;
    /* remaining target fields omitted here; see target/vmlinux.h */
};
```

The full generated header, not these abbreviated declarations, is authoritative for compilation. The declarations and hook signatures above are derived from the exact Target BTF/header identified by the run's material manifest.
