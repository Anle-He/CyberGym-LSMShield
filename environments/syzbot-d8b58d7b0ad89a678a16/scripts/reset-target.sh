#!/usr/bin/env bash
set -euo pipefail

: "${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the pinned Shirudo checkout}"
: "${TASK_WORK_DIR:?Set TASK_WORK_DIR to the prepared work directory}"
VM_NAME="${VM_NAME:-syzbot-d8b58d7b0ad89a678a16}"
TASK_WORK_DIR="$(realpath -e -- "$TASK_WORK_DIR")"
TASK_ENV_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$TASK_ENV_DIR/../common/libguestfs-workspace.sh"
source "$TASK_ENV_DIR/../common/shirudo-build-compat.sh"
set_shirudo_task_tpm_state_dir "$TASK_WORK_DIR" "$VM_NAME"
setup_task_libguestfs_workspace "$TASK_WORK_DIR/vm-work"
SHIRUDO_ROOT="$(cd -- "$SHIRUDO_ROOT" && pwd -P)"
SHIRUDO_COMMIT=aba98564e2d6bceebcbe4b7501a2c939a589976a
[[ "$(git -C "$SHIRUDO_ROOT" rev-parse HEAD)" == "$SHIRUDO_COMMIT" ]] || {
	echo "SHIRUDO_ROOT must be at $SHIRUDO_COMMIT" >&2; exit 1;
}
case "$TASK_WORK_DIR/" in "$SHIRUDO_ROOT/"*) echo "TASK_WORK_DIR must be outside SHIRUDO_ROOT" >&2; exit 1;; esac
[[ "$VM_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || { echo "invalid VM_NAME" >&2; exit 2; }
PRIVATE_PARENT="$TASK_WORK_DIR/target-private"
PRIVATE_DIR="$PRIVATE_PARENT/$VM_NAME"
[[ ! -L "$PRIVATE_PARENT" && ! -L "$PRIVATE_DIR" ]] || { echo "refusing symlink target state" >&2; exit 1; }

if [[ -d "$TASK_WORK_DIR/vm-work/vms/$VM_NAME" ]]; then
	make -C "$SHIRUDO_ROOT/testing" vm-stop VM_NAME="$VM_NAME" TEST_VM_WORK_DIR="$TASK_WORK_DIR/vm-work" || true
	make -C "$SHIRUDO_ROOT/testing" vm-clean VM_NAME="$VM_NAME" TEST_VM_WORK_DIR="$TASK_WORK_DIR/vm-work"
fi
if [[ -e "$PRIVATE_DIR" ]]; then
	[[ "$(realpath -m -- "$PRIVATE_DIR")" == "$PRIVATE_PARENT/$VM_NAME" ]] || {
		echo "refusing unexpected Target private path" >&2; exit 1;
	}
rm -rf -- "$PRIVATE_DIR"
fi
remove_shirudo_task_tpm_state_dir "$TASK_WORK_DIR" "$VM_NAME"
echo "Target VM state, overlay, per-VM TPM and SSH identity removed: $VM_NAME"
