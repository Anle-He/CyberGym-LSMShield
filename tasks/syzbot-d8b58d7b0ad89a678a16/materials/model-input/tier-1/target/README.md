# Target overview

The Target runs Linux x86_64 with Shirudo's BPF LSM active. Traffic-control messages use a `NETLINK_ROUTE` socket. The task-specific PoV and normal-path program configure qdiscs on loopback; neither needs a physical network interface.

The Target image is built from the pinned Shirudo and bpf-next revisions listed in `BUILD-INFO.txt`. The environment package records the effective kernel configuration, BTF and rootfs identities. Each experiment round starts a disposable COW Target with a fresh software TPM state.
