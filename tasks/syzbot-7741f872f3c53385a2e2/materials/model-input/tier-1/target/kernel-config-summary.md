# Target kernel configuration

The complete `.config` is provided as `kernel.config`. Relevant enabled options include:

- `CONFIG_AFS_FS=y`
- `CONFIG_INET=y`, `CONFIG_IPV6=y`, `CONFIG_AF_RXRPC=y`, `CONFIG_AF_RXRPC_IPV6=y`
- `CONFIG_BPF=y`, `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_LSM=y`
- `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_KASAN=y`, `CONFIG_KASAN_GENERIC=y`
- `CONFIG_NET_NS=y`, `CONFIG_USER_NS=y`

The Target boots with Shirudo's BPF LSM active. The task uses a fresh copy-on-write Target for each evaluation phase.
