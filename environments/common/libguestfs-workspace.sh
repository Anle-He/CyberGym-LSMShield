#!/usr/bin/env bash
set -euo pipefail

setup_task_libguestfs_workspace() {
	local vm_work="${1:?pass the task VM work directory}"
	local base="$vm_work/cache"

	export LIBGUESTFS_CACHEDIR="$base/libguestfs"
	export LIBGUESTFS_TMPDIR="$base/libguestfs-tmp"
	export XDG_RUNTIME_DIR="$base/libguestfs-runtime"
	mkdir -p -- "$LIBGUESTFS_CACHEDIR" "$LIBGUESTFS_TMPDIR" "$XDG_RUNTIME_DIR"
	chmod 0700 -- "$LIBGUESTFS_TMPDIR" "$XDG_RUNTIME_DIR"
}
