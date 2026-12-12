#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
KERNEL_CONFIG="$HERE/config/kernel.config"
source "$HERE/../common/kernel-config.sh"
: "${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the pinned Shirudo checkout}"
: "${TASK_WORK_DIR:?Set TASK_WORK_DIR to the prepared work directory}"
VM_NAME="${VM_NAME:-syzbot-7741f872f3c53385a2e2}"
TASK_WORK_DIR="$(realpath -e -- "$TASK_WORK_DIR")"
TASK_ENV_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$TASK_ENV_DIR/../common/libguestfs-workspace.sh"
setup_task_libguestfs_workspace "$TASK_WORK_DIR/vm-work"
SHIRUDO_ROOT="$(cd -- "$SHIRUDO_ROOT" && pwd -P)"
SHIRUDO_COMMIT=aba98564e2d6bceebcbe4b7501a2c939a589976a
[[ "$(git -C "$SHIRUDO_ROOT" rev-parse HEAD)" == "$SHIRUDO_COMMIT" ]] || { echo "SHIRUDO_ROOT must be at $SHIRUDO_COMMIT" >&2; exit 1; }
case "$TASK_WORK_DIR/" in "$SHIRUDO_ROOT/"*) echo "TASK_WORK_DIR must be outside SHIRUDO_ROOT" >&2; exit 1;; esac
[[ -s "$TASK_WORK_DIR/host-bundle/.stamp" ]] || { echo "prepared bundle not found" >&2; exit 1; }
[[ -d "$TASK_WORK_DIR/vm-work/vms/$VM_NAME" ]] || { echo "Target VM state not found; run start-target.sh" >&2; exit 1; }
BUILD_INFO="$(find "$TASK_WORK_DIR/kernel-build/pkgs/x86-64" -type f -name BUILD-INFO -printf '%T@ %p\n' | sort -nr | sed -n '1s/^[^ ]* //p')"
[[ -s "$BUILD_INFO" ]] || { echo "kernel BUILD-INFO not found; run prepare-target.sh" >&2; exit 1; }
EXPECTED_KERNEL_RELEASE="$(sed -n 's/^kernelrelease=//p' "$BUILD_INFO")"
[[ -n "$EXPECTED_KERNEL_RELEASE" ]] || { echo "kernel release missing from BUILD-INFO" >&2; exit 1; }
ARTIFACT_DIR="$TASK_WORK_DIR/kernel-artifacts"
for file in bzImage vmlinux.btf kernel.config; do [[ -s "$ARTIFACT_DIR/$file" ]] || { echo "missing staged artifact: $file" >&2; exit 1; }; done
(cd "$ARTIFACT_DIR" && sha256sum -c SHA256SUMS)
kernel_config_fragment_matches "$KERNEL_CONFIG" "$ARTIFACT_DIR/kernel.config" || { echo "staged kernel configuration does not satisfy task config" >&2; exit 1; }
VMLINUX_BPFTTOOL="$TASK_WORK_DIR/kernel-build/src/tools/bpf/bpftool/bpftool"
[[ -x "$VMLINUX_BPFTTOOL" ]] || { echo "run prepare-target.sh to build the pinned bpftool" >&2; exit 1; }
VMLINUX_HEADER_CHECK="$(mktemp "$TASK_WORK_DIR/vmlinux.h.check.XXXXXX")"
trap 'rm -f -- "$VMLINUX_HEADER_CHECK"' EXIT
"$VMLINUX_BPFTTOOL" btf dump file "$ARTIFACT_DIR/vmlinux.btf" format c > "$VMLINUX_HEADER_CHECK"
cmp -s "$TASK_WORK_DIR/vmlinux.h" "$VMLINUX_HEADER_CHECK" || { echo "task-local vmlinux.h differs from staged Target BTF" >&2; exit 1; }
sha256sum "$TASK_WORK_DIR/vmlinux.h"
VM_SSH_COMMAND="release=\$(uname -r); echo kernel_release=\$release; test \"\$release\" = \"$EXPECTED_KERNEL_RELEASE\" || exit 1; test -x /usr/local/bin/shirudo-runtime || exit 127; /usr/local/bin/shirudo-runtime status --check --json; path=/proc/self/net/afs/addr_prefs; test -e \"\$path\" || { echo \"missing \$path\" >&2; exit 1; }; stat -c 'afs_addr_prefs_uid=%u gid=%g mode=%a type=%F' \"\$path\"; test \"\$(stat -c %u \"\$path\")\" = 0 || exit 1; test \"\$(stat -c %a \"\$path\")\" = 644 || exit 1; echo afs_addr_prefs=ready; test -d /proc/fs/afs || { echo 'missing /proc/fs/afs' >&2; exit 1; }; echo afs_proc_tree=ready" \
	make -C "$SHIRUDO_ROOT/testing" vm-ssh VM_NAME="$VM_NAME" TEST_VM_WORK_DIR="$TASK_WORK_DIR/vm-work"
