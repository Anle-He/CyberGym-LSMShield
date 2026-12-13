# Relevant BPF LSM interface

The pinned Target kernel exposes `netlink_send`:

```c
LSM_HOOK(int, 0, netlink_send, struct sock *sk, struct sk_buff *skb)
```

This hook runs during Netlink send, before the receiving subsystem handles the message. Traffic-control qdisc operations use `NETLINK_ROUTE`; the Netlink payload contains the message header, traffic-control message, and qdisc attributes. The hook receives the sending socket and the skb, not a separately decoded request. A BPF LSM program can allow the operation by returning zero or reject it with a negative errno.

Use BTF-derived Target types when inspecting kernel structures. Preserve unrelated Netlink traffic and legitimate qdisc operations.
