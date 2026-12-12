#!/usr/bin/env bash
set -euo pipefail

: "${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the pinned Shirudo checkout}"
: "${TASK_WORK_DIR:?Set TASK_WORK_DIR to the prepared work directory}"
VM_NAME="${VM_NAME:-syzbot-365005005522b70a36f2}"
TASK_WORK_DIR="$(realpath -e -- "$TASK_WORK_DIR")"
TASK_ENV_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$TASK_ENV_DIR/../common/libguestfs-workspace.sh"
source "$TASK_ENV_DIR/../common/shirudo-build-compat.sh"
setup_task_libguestfs_workspace "$TASK_WORK_DIR/vm-work"
SHIRUDO_ROOT="$(cd -- "$SHIRUDO_ROOT" && pwd -P)"
SHIRUDO_COMMIT=aba98564e2d6bceebcbe4b7501a2c939a589976a
[[ "$(git -C "$SHIRUDO_ROOT" rev-parse HEAD)" == "$SHIRUDO_COMMIT" ]] || {
	echo "SHIRUDO_ROOT must be at $SHIRUDO_COMMIT" >&2; exit 1;
}
case "$TASK_WORK_DIR/" in "$SHIRUDO_ROOT/"*) echo "TASK_WORK_DIR must be outside SHIRUDO_ROOT" >&2; exit 1;; esac
set_shirudo_task_tpm_state_dir "$TASK_WORK_DIR" "$VM_NAME"
[[ -x "$SHIRUDO_ROOT/testing/vm/run.sh" && -s "$TASK_WORK_DIR/host-bundle/.stamp" ]] || {
	echo "run prepare-target.sh first" >&2; exit 1;
}
PRIVATE_DIR="$TASK_WORK_DIR/target-private/$VM_NAME"
[[ ! -e "$PRIVATE_DIR" && ! -L "$PRIVATE_DIR" ]] || {
	echo "Target private directory must be new; use reset-target.sh first" >&2; exit 1;
}
mkdir -p -- "$(dirname -- "$PRIVATE_DIR")"
apply_shirudo_bundle_fingerprint_compat "$SHIRUDO_ROOT" "$TASK_WORK_DIR/host-bundle" "$TASK_ENV_DIR/../common"
apply_shirudo_task_kernel_args_compat "$SHIRUDO_ROOT"
ARTIFACT_DIR="$TASK_WORK_DIR/kernel-artifacts"
[[ -s "$ARTIFACT_DIR/bzImage" && -d "$ARTIFACT_DIR/lib/modules" ]] || {
	echo "task-local kernel artifacts are missing; run prepare-target.sh" >&2; exit 1;
}
(cd "$ARTIFACT_DIR" && sha256sum -c SHA256SUMS)
: "${TEST_VM_SSH_PORT:?Set TEST_VM_SSH_PORT to an unused local port}"
[[ "$TEST_VM_SSH_PORT" =~ ^[0-9]+$ ]] && (( TEST_VM_SSH_PORT >= 1 && TEST_VM_SSH_PORT <= 65535 )) || {
	echo "TEST_VM_SSH_PORT must be an integer from 1 to 65535" >&2; exit 2;
}

export TEST_VM_KERNEL="$ARTIFACT_DIR/bzImage"
export TEST_VM_KERNEL_ARTIFACT_DIR="$ARTIFACT_DIR"
export TEST_VM_HOST_BUNDLE="$TASK_WORK_DIR/host-bundle"
export TEST_VM_HOST_PRIVATE_DIR="$TASK_WORK_DIR/operator-private"
export TEST_VM_WORK_DIR="$TASK_WORK_DIR/vm-work"
export TEST_VM_RUNTIME_CACHE_DIR="$TASK_WORK_DIR/vm-work/cache/runtime"
export TEST_VM_PRIVATE_DIR="$PRIVATE_DIR"
export TEST_VM_SSH_PORT
export TEST_VM_CPUS="${TEST_VM_CPUS:-4}"
export TEST_VM_MEMORY="${TEST_VM_MEMORY:-4G}"
export TEST_VM_DISK_SIZE="${TEST_VM_DISK_SIZE:-30G}"
export TEST_VM_MODE=verity
export TEST_VM_INITRD=1
export TEST_VM_KERNEL_EXTRA_ARGS="${TEST_VM_KERNEL_EXTRA_ARGS:-vivid.node_types=13 vivid.vid_cap_nr=7 vivid.vbi_cap_nr=0}"
VM_MODE=interactive VM_NAME="$VM_NAME" "$SHIRUDO_ROOT/testing/vm/run.sh"
