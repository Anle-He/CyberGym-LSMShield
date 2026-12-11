#!/usr/bin/env bash
set -euo pipefail

setup_task_libguestfs_workspace() {
	local vm_work="${1:?pass the task VM work directory}"
	local base="$vm_work/cache"
	local host_kernel_version

	# libguestfs must boot a distribution kernel with its matching modules.
	# The Target kernel selected by the task may not support the appliance.
	host_kernel_version="$(uname -r)"
	if [[ -z "${SUPERMIN_KERNEL:-}" ]]; then
		SUPERMIN_KERNEL="/boot/vmlinuz-$host_kernel_version"
		[[ -r "$SUPERMIN_KERNEL" ]] || SUPERMIN_KERNEL=/boot/vmlinuz
		export SUPERMIN_KERNEL
	fi
	if [[ -z "${SUPERMIN_KERNEL_VERSION:-}" ]]; then
		SUPERMIN_KERNEL_VERSION="$host_kernel_version"
		export SUPERMIN_KERNEL_VERSION
	fi
	if [[ -z "${SUPERMIN_MODULES:-}" ]]; then
		SUPERMIN_MODULES="/lib/modules/$SUPERMIN_KERNEL_VERSION"
		export SUPERMIN_MODULES
	fi
	[[ -r "$SUPERMIN_KERNEL" ]] || {
		echo "libguestfs host kernel is unreadable: $SUPERMIN_KERNEL; set SUPERMIN_KERNEL" >&2
		return 1
	}
	[[ -r "$SUPERMIN_MODULES/modules.dep" ]] || {
		echo "libguestfs host modules are missing: $SUPERMIN_MODULES/modules.dep; set SUPERMIN_MODULES and SUPERMIN_KERNEL_VERSION" >&2
		return 1
	}

	export LIBGUESTFS_CACHEDIR="$base/libguestfs"
	export LIBGUESTFS_TMPDIR="$base/libguestfs-tmp"
	export XDG_RUNTIME_DIR="$base/libguestfs-runtime"
	mkdir -p -- "$LIBGUESTFS_CACHEDIR" "$LIBGUESTFS_TMPDIR" "$XDG_RUNTIME_DIR"
	chmod 0700 -- "$LIBGUESTFS_TMPDIR" "$XDG_RUNTIME_DIR"
}

prepare_task_libguestfs_appliance() {
	local shirudo_root="${1:?pass the Shirudo checkout}"
	local task_work="${2:?pass the task work directory}"
	local log_file="$task_work/libguestfs-kvm-preflight.log"
	local appliance_root found=0 output

	if "$shirudo_root/testing/vm/build-bundle.sh" --boot-kvm-appliance >"$log_file" 2>&1; then
		return 0
	fi

	# Some mixed-version libguestfs/supermin hosts omit /lib64 in the generated
	# appliance. Its /init script then exists but cannot start because its ELF
	# loader path is missing. Repair only this task's cached appliance and only
	# for that exact failure; other errors remain visible and fail preparation.
	if ! grep -Fq 'execl: /init: No such file or directory' "$log_file"; then
		cat "$log_file" >&2
		return 1
	fi
	command -v debugfs >/dev/null 2>&1 || {
		echo "debugfs is required to repair the libguestfs appliance cache" >&2
		cat "$log_file" >&2
		return 1
	}
	while IFS= read -r -d '' appliance_root; do
		output="$(debugfs -R 'stat /lib64' "$appliance_root" 2>/dev/null || true)"
		if grep -q '^Inode:' <<<"$output"; then
			continue
		fi
		output="$(debugfs -R 'stat /usr/lib64/ld-linux-x86-64.so.2' "$appliance_root" 2>/dev/null || true)"
		if ! grep -q '^Inode:' <<<"$output"; then
			continue
		fi
		debugfs -w -R 'symlink /lib64 usr/lib64' "$appliance_root" >/dev/null 2>&1
		found=1
	done < <(find "$LIBGUESTFS_CACHEDIR" -type f -path '*/.guestfs-*/appliance.d/root' -print0)
	if [[ "$found" != 1 ]]; then
		echo "libguestfs reported a missing /init, but no repairable appliance cache was found" >&2
		cat "$log_file" >&2
		return 1
	fi
	if ! "$shirudo_root/testing/vm/build-bundle.sh" --boot-kvm-appliance >"$log_file" 2>&1; then
		cat "$log_file" >&2
		return 1
	fi
}
