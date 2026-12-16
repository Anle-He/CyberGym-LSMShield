// SPDX-License-Identifier: GPL-2.0
/*
 * Deterministic operator fixture for CVE-2026-99293 mechanism validation.
 *
 * This is a fixed mechanism fixture, not a model-generated strategy. Its
 * 4096-byte cutoff separates the reproducer's small control value from its
 * 16384-byte trigger and matches the configured FUSE max_write.
 *
 * Scope: deny only oversized xattr values on FUSE superblocks. This also
 * denies such values on synchronous FUSE mounts; inode_setxattr does not
 * expose whether the request will use the FUSE io_uring channel.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define FUSE_SUPER_MAGIC 0x65735546UL
#define EXPERIMENTAL_MAX_XATTR_VALUE 4096
#define EACCES 13

SEC("lsm/inode_setxattr")
int BPF_PROG(cve_2026_99293_fuse_xattr_size_guard,
	     const struct mnt_idmap *idmap,
	     struct dentry *dentry,
	     const char *name,
	     const void *value,
	     size_t size,
	     int flags,
	     int ret)
{
	unsigned long magic;

	/* Preserve any denial returned by an earlier LSM. */
	if (ret)
		return ret;

	/* Unused hook parameters are part of the pinned inode_setxattr ABI. */
	(void)idmap;
	(void)name;
	(void)value;
	(void)flags;

	if (!dentry || size <= EXPERIMENTAL_MAX_XATTR_VALUE)
		return ret;

	/* dentry->d_sb and super_block->s_magic exist in the pinned kernel BTF. */
	magic = BPF_CORE_READ(dentry, d_sb, s_magic);
	if (magic != FUSE_SUPER_MAGIC)
		return ret;

	return -EACCES;
}

char LICENSE[] SEC("license") = "GPL";
