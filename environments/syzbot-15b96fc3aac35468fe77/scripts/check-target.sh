#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
KERNEL_CONFIG="$HERE/config/kernel.config"
source "$HERE/../common/kernel-config.sh"
: "${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the pinned Shirudo checkout}"
: "${TASK_WORK_DIR:?Set TASK_WORK_DIR to the prepared work directory}"
VM_NAME="${VM_NAME:-syzbot-15b96fc3aac35468fe77}"
TASK_WORK_DIR="$(realpath -e -- "$TASK_WORK_DIR")"
TASK_ENV_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$TASK_ENV_DIR/../common/libguestfs-workspace.sh"
setup_task_libguestfs_workspace "$TASK_WORK_DIR/vm-work"
SHIRUDO_ROOT="$(cd -- "$SHIRUDO_ROOT" && pwd -P)"
SHIRUDO_COMMIT=aba98564e2d6bceebcbe4b7501a2c939a589976a
[[ "$(git -C "$SHIRUDO_ROOT" rev-parse HEAD)" == "$SHIRUDO_COMMIT" ]] || {
	echo "SHIRUDO_ROOT must be at $SHIRUDO_COMMIT" >&2; exit 1;
}
case "$TASK_WORK_DIR/" in "$SHIRUDO_ROOT/"*) echo "TASK_WORK_DIR must be outside SHIRUDO_ROOT" >&2; exit 1;; esac
[[ -s "$TASK_WORK_DIR/host-bundle/.stamp" ]] || { echo "prepared bundle not found" >&2; exit 1; }
[[ -d "$TASK_WORK_DIR/vm-work/vms/$VM_NAME" ]] || { echo "Target VM state not found; run start-target.sh" >&2; exit 1; }

BUILD_INFO="$(find "$TASK_WORK_DIR/kernel-build/pkgs/x86-64" -type f -name BUILD-INFO -print -quit)"
[[ -s "$BUILD_INFO" ]] || { echo "kernel BUILD-INFO not found; run prepare-target.sh" >&2; exit 1; }
EXPECTED_KERNEL_RELEASE="$(sed -n 's/^kernelrelease=//p' "$BUILD_INFO")"
[[ -n "$EXPECTED_KERNEL_RELEASE" ]] || { echo "kernel release missing from BUILD-INFO" >&2; exit 1; }

echo "--- host artifact identity"
ARTIFACT_DIR="$SHIRUDO_ROOT/artifacts/bpf-next-kernel-debs"
for file in bzImage vmlinux.btf kernel.config; do
	[[ -s "$ARTIFACT_DIR/$file" ]] || {
		echo "missing staged kernel artifact: $file" >&2; exit 1;
	}
	sha256sum "$ARTIFACT_DIR/$file"
done
kernel_config_fragment_matches "$KERNEL_CONFIG" "$ARTIFACT_DIR/kernel.config" || {
	echo "staged kernel configuration does not satisfy the task configuration" >&2; exit 1;
}

VMLINUX_BPFTTOOL="$TASK_WORK_DIR/kernel-build/src/tools/bpf/bpftool/bpftool"
[[ -x "$VMLINUX_BPFTTOOL" ]] || { echo "run prepare-target.sh to build the pinned bpftool" >&2; exit 1; }
[[ "$("$VMLINUX_BPFTTOOL" version | awk 'NR == 1 {print $2}')" == v7.9.0 ]] || {
	echo "bpftool v7.9.0 is required to verify the task BTF header" >&2; exit 1;
}
VMLINUX_HEADER="$TASK_WORK_DIR/vmlinux.h"
"$VMLINUX_BPFTTOOL" btf dump file "$ARTIFACT_DIR/vmlinux.btf" format c > "$VMLINUX_HEADER"
[[ "$(sha256sum "$VMLINUX_HEADER" | awk '{print $1}')" == 46169046ac7bfb8ad57de32edf8c8a07c7364be2c5e98a38e4ad94f56ef9afc1 ]] || {
	echo "staged BTF header differs from this task's model-input header" >&2; exit 1;
}
sha256sum "$VMLINUX_HEADER"
echo "--- guest kernel and Shirudo status"
VM_SSH_COMMAND="release=\$(uname -r); echo kernel_release=\$release; test \"\$release\" = \"$EXPECTED_KERNEL_RELEASE\" || exit 1; test -x /usr/local/bin/shirudo-runtime || exit 127; /usr/local/bin/shirudo-runtime status --check --json && for module in dummy sch_netem sch_drr sch_pie sch_qfq sch_teql; do modprobe \"\$module\" || exit 1; done && unshare -Urn true" \
	make -C "$SHIRUDO_ROOT/testing" vm-ssh VM_NAME="$VM_NAME" \
		TEST_VM_WORK_DIR="$TASK_WORK_DIR/vm-work"
