/*
 * Test-only signed-upatch probe for CVE-2026-143532.
 * This is a deterministic validation policy, not a model-generated result.
 * It is scoped to one disposable Target's selected high port and blocks
 * TCP SO_REUSEPORT binds there; ordinary TCP binds remain allowed.
 * A legitimate reuseport service on this exact port would also be denied.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#define EACCES 13
#define AF_INET 2
#define AF_INET6 10

#define TEST_PORT 48203

SEC("lsm/socket_bind")
int BPF_PROG(cve143532_reuseport_guard,
	     struct socket *sock,
	     struct sockaddr *address,
	     int addrlen,
	     int ret)
{
	struct sock *sk;
	__u16 family;
	__u16 port = 0;

	if (ret)
		return ret;
	if (!sock || !address || BPF_CORE_READ(sock, type) != SOCK_STREAM)
		return 0;

	sk = BPF_CORE_READ(sock, sk);
	if (!sk || BPF_CORE_READ(sk, sk_protocol) != IPPROTO_TCP)
		return 0;

	family = BPF_CORE_READ(address, sa_family);
	if (family == AF_INET) {
		if (addrlen < (int)sizeof(struct sockaddr_in))
			return 0;
		port = bpf_ntohs(BPF_CORE_READ((struct sockaddr_in *)address, sin_port));
	} else if (family == AF_INET6) {
		if (addrlen < (int)sizeof(struct sockaddr_in6))
			return 0;
		port = bpf_ntohs(BPF_CORE_READ((struct sockaddr_in6 *)address, sin6_port));
	} else {
		return 0;
	}

	if (port == TEST_PORT &&
	    BPF_CORE_READ_BITFIELD_PROBED(sk, __sk_common.skc_reuseport))
		return -EACCES;

	return 0;
}

char LICENSE[] SEC("license") = "GPL";
