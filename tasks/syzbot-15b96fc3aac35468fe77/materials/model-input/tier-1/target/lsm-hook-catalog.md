# Relevant BPF LSM hook interface

The pinned Target kernel exposes `netlink_send`:

```c
LSM_HOOK(int, 0, netlink_send, struct sock *sk, struct sk_buff *skb)
```

The hook runs while a Netlink message is sent, before the requested subsystem handles it. Traffic-control qdisc operations use the `NETLINK_ROUTE` protocol and carry a Netlink message type, interface index, parent handle, and qdisc attributes in the message payload. The BPF LSM program receives the sender socket and message skb; it does not receive a separately decoded traffic-control request.

Use the supplied BTF-derived type definitions when inspecting kernel structures. Preserve unrelated Netlink traffic and ordinary qdisc operations when deciding which requests to constrain.
