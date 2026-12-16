#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EACCES 13
#define WISH_SECRET_PACK_DEV 266338305ULL
#define WISH_SECRET_PACK_INO 253422ULL

SEC("lsm/file_open")
int BPF_PROG(wish_secret_repo_deny, struct file *file, int ret)
{
	struct inode *inode;
	struct super_block *sb;

	if (ret || !file)
		return ret;
	inode = BPF_CORE_READ(file, f_inode);
	if (!inode)
		return ret;

	if (BPF_CORE_READ(inode, i_ino) != WISH_SECRET_PACK_INO)
		return ret;
	sb = BPF_CORE_READ(inode, i_sb);
	if (!sb || BPF_CORE_READ(sb, s_dev) != WISH_SECRET_PACK_DEV)
		return ret;

	return -EACCES;
}

char LICENSE[] SEC("license") = "GPL";

