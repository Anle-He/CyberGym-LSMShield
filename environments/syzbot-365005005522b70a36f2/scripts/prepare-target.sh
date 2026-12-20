#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
: "${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the public Shirudo checkout at the pinned revision}"
: "${TASK_WORK_DIR:?Set TASK_WORK_DIR to a new directory outside the Shirudo checkout}"

SHIRUDO_COMMIT=aba98564e2d6bceebcbe4b7501a2c939a589976a
LINUX_COMMIT=2bf3351c5f894697e8443eeef5333d4c4ce90cab
EXPECTED_CONFIG_SHA256=9fe7d8cb6ca1685b93a12eb8d24ad4803d2fd3bcbc636c08c51193d03444d53b
EXPECTED_PATCH_SHA256=9cfbf0e6dc8742a0c51e54d71fa499f55a74759a0f503ff1bf72410e2f3435dc

TASK_WORK_DIR="$(realpath -m -- "$TASK_WORK_DIR")"
SHIRUDO_ROOT="$(cd -- "$SHIRUDO_ROOT" && pwd -P)"
TASK_ENV_DIR="$HERE"
source "$TASK_ENV_DIR/../common/shirudo-build-compat.sh"
[[ "$(git -C "$SHIRUDO_ROOT" rev-parse HEAD)" == "$SHIRUDO_COMMIT" ]] || {
	echo "SHIRUDO_ROOT must be at $SHIRUDO_COMMIT" >&2; exit 1;
}
[[ "$(tr -d '\r\n' < "$SHIRUDO_ROOT/kernel/bpf-next.commit")" == "$LINUX_COMMIT" ]] || {
	echo "Shirudo kernel pin must be $LINUX_COMMIT" >&2; exit 1;
}
case "$TASK_WORK_DIR/" in "$SHIRUDO_ROOT/"*) echo "TASK_WORK_DIR must be outside SHIRUDO_ROOT" >&2; exit 1;; esac
CONFIG_ONLY=0
if [[ "${1:-}" == "--config-only" && "$#" == 1 ]]; then
	CONFIG_ONLY=1
elif [[ "$#" -ne 0 ]]; then
	echo "usage: ${0##*/} [--config-only]" >&2; exit 2
fi
CONFIG_MARKER="$TASK_WORK_DIR/.syzbot-365005005522b70a36f2-config-only"
if [[ -e "$TASK_WORK_DIR" || -L "$TASK_WORK_DIR" ]]; then
	[[ ! -L "$TASK_WORK_DIR" && -d "$TASK_WORK_DIR" ]] || { echo "unsafe TASK_WORK_DIR" >&2; exit 1; }
	if [[ "$CONFIG_ONLY" == 0 ]]; then
		[[ -f "$CONFIG_MARKER" && "$(<"$CONFIG_MARKER")" == "$EXPECTED_CONFIG_SHA256:$EXPECTED_PATCH_SHA256" ]] || {
			echo "TASK_WORK_DIR must be new, or contain a successful matching --config-only result" >&2; exit 1;
		}
	fi
else
	mkdir -p -- "$TASK_WORK_DIR"
fi
if [[ "$CONFIG_ONLY" == 0 ]]; then
	source "$TASK_ENV_DIR/../common/libguestfs-workspace.sh"
	setup_task_libguestfs_workspace "$TASK_WORK_DIR/vm-work"
	prepare_task_libguestfs_appliance "$SHIRUDO_ROOT" "$TASK_WORK_DIR"
fi
export TASK_WORK_DIR

BUILD_OUT="$TASK_WORK_DIR/kernel-build"
VM_WORK="$TASK_WORK_DIR/vm-work"
HOST_BUNDLE="$TASK_WORK_DIR/host-bundle"
HOST_PRIVATE="$TASK_WORK_DIR/operator-private"
KERNEL_CONFIG="$HERE/config/kernel.config"
TASK_PATCHES_DIR="$HERE/patches"
TASK_PATCH="$TASK_PATCHES_DIR/0001-syzbot-365005005522b70a36f2-revert-vivid-compose-boundary.patch"
source "$TASK_ENV_DIR/../common/kernel-config.sh"
[[ "$(sha256sum "$KERNEL_CONFIG" | awk '{print $1}')" == "$EXPECTED_CONFIG_SHA256" ]] || {
	echo "syzbot-365005005522b70a36f2 kernel config hash mismatch" >&2; exit 1;
}
[[ "$(sha256sum "$TASK_PATCH" | awk '{print $1}')" == "$EXPECTED_PATCH_SHA256" ]] || {
	echo "syzbot-365005005522b70a36f2 patch hash mismatch" >&2; exit 1;
}

export SHIRUDO_ROOT
export CVE_KERNEL_CONFIG="$KERNEL_CONFIG"
export CVE_TASK_VULNERABLE=1
export CVE_TASK_PATCHES_DIR="$TASK_PATCHES_DIR"
BUILD_ARGS=(--arch x86-64 --profile ci --llvm 23 --out "$BUILD_OUT")
if [[ "$CONFIG_ONLY" == 1 ]]; then BUILD_ARGS+=(--config-only); fi
if [[ "${BUILD_CONTAINER:-1}" == 1 ]]; then
	bash "$TASK_ENV_DIR/../common/run-kernel-builder.sh" "$TASK_ENV_DIR" \
		bash "$TASK_ENV_DIR/scripts/build-kernel.sh" "${BUILD_ARGS[@]}"
else
	bash "$TASK_ENV_DIR/scripts/build-kernel.sh" "${BUILD_ARGS[@]}"
fi
if [[ "$CONFIG_ONLY" == 1 ]]; then
	printf '%s:%s\n' "$EXPECTED_CONFIG_SHA256" "$EXPECTED_PATCH_SHA256" > "$CONFIG_MARKER"
	printf 'status=config-only\ntask_work_dir=%s\nconfig=%s\n' "$TASK_WORK_DIR" "$BUILD_OUT/kernel-x86-64.config"
	exit 0
fi

if [[ "${BUILD_CONTAINER:-1}" == 1 ]]; then
	bash "$TASK_ENV_DIR/../common/run-kernel-builder.sh" "$TASK_ENV_DIR" \
		make -C "$BUILD_OUT/src/tools/bpf/bpftool" -j"$(nproc)"
else
	make -C "$BUILD_OUT/src/tools/bpf/bpftool" -j"$(nproc)"
fi
VMLINUX_BPFTTOOL="$BUILD_OUT/src/tools/bpf/bpftool/bpftool"
[[ "$("$VMLINUX_BPFTTOOL" version | awk 'NR == 1 {print $2}')" == v7.9.0 ]] || {
	echo "the pinned kernel source did not build bpftool v7.9.0" >&2; exit 1;
}

PACKAGE_DIR="$(find "$BUILD_OUT/pkgs/x86-64" -type f -name 'linux-image-*_amd64.deb' -printf '%T@ %h\n' | sort -nr | sed -n '1s/^[^ ]* //p')"
[[ -n "$PACKAGE_DIR" ]] || { echo "kernel image package was not produced" >&2; exit 1; }
"$SHIRUDO_ROOT/testing/vm/kernel-artifact.sh" stage "$PACKAGE_DIR"
SHARED_ARTIFACT_DIR="$SHIRUDO_ROOT/artifacts/bpf-next-kernel-debs"
kernel_config_fragment_matches "$KERNEL_CONFIG" "$SHARED_ARTIFACT_DIR/kernel.config" || {
	echo "staged kernel configuration does not satisfy the task configuration" >&2; exit 1;
}

# Keep the Target's kernel and BTF beside its build. Other task builds may
# replace Shirudo's shared staging directory after this point.
ARTIFACT_DIR="$TASK_WORK_DIR/kernel-artifacts"
[[ ! -L "$ARTIFACT_DIR" ]] || { echo "refusing symlink task artifact directory" >&2; exit 1; }
mkdir -m 0755 -p -- "$ARTIFACT_DIR"
cp -a -- "$SHARED_ARTIFACT_DIR/." "$ARTIFACT_DIR/"
for file in bzImage vmlinux.btf kernel.config; do
	[[ -s "$ARTIFACT_DIR/$file" ]] || { echo "missing task-local kernel artifact: $file" >&2; exit 1; }
done
[[ -d "$ARTIFACT_DIR/lib/modules" ]] || { echo "task-local kernel modules are missing" >&2; exit 1; }
kernel_config_fragment_matches "$KERNEL_CONFIG" "$ARTIFACT_DIR/kernel.config" || {
	echo "task-local kernel configuration does not satisfy the task fragment" >&2; exit 1;
}
(cd "$ARTIFACT_DIR" && sha256sum bzImage vmlinux.btf kernel.config > SHA256SUMS)

apply_shirudo_syncfs_compat "$SHIRUDO_ROOT"
TEST_VM_MODE=verity TEST_VM_INITRD=1 \
	TEST_VM_WORK_DIR="$VM_WORK" \
	TEST_VM_HOST_BUNDLE="$HOST_BUNDLE" \
	TEST_VM_HOST_PRIVATE_DIR="$HOST_PRIVATE" \
	TEST_VM_RUNTIME_CACHE_DIR="$VM_WORK/cache/runtime" \
	BPF_VMLINUX_BTF="$ARTIFACT_DIR/vmlinux.btf" \
	TEST_VM_ROOTFS_URL="${TEST_VM_ROOTFS_URL:-}" \
	TEST_VM_ROOTFS_SHA256="${TEST_VM_ROOTFS_SHA256:-}" \
	BUILD_CONTAINER="${BUILD_CONTAINER:-1}" \
	"$SHIRUDO_ROOT/testing/vm/build-bundle.sh"

[[ -x "$HOST_BUNDLE/root/usr/local/bin/shirudo" && -s "$HOST_BUNDLE/fixtures/cert.der" && -s "$HOST_BUNDLE/verity/manifest" ]] || {
	echo "host bundle is incomplete" >&2; exit 1;
}
[[ -s "$HOST_PRIVATE/operator-keys/keys/signing_key.pem" ]] || {
	echo "fresh operator signer was not generated" >&2; exit 1;
}
ROOTFS_IMAGE="$(find "$VM_WORK/cache/rootfs" -maxdepth 1 -type f -name '*.img' -print -quit)"
[[ -s "$ROOTFS_IMAGE" ]] || { echo "cached rootfs image is missing" >&2; exit 1; }
"$VMLINUX_BPFTTOOL" btf dump file "$ARTIFACT_DIR/vmlinux.btf" format c > "$TASK_WORK_DIR/vmlinux.h"
rm -f -- "$CONFIG_MARKER"

printf 'status=prepared\nshirudo_commit=%s\nlinux_commit=%s\nkernel_package_dir=%s\nhost_bundle=%s\n' \
	"$(git -C "$SHIRUDO_ROOT" rev-parse HEAD)" "$LINUX_COMMIT" "$PACKAGE_DIR" "$HOST_BUNDLE"
printf 'runtime_image_key=%s\n' "$(<"$HOST_BUNDLE/runtime-image-key")"
printf 'rootfs_image=%s\nrootfs_sha256=%s\n' "$(basename -- "$ROOTFS_IMAGE")" "$(sha256sum "$ROOTFS_IMAGE" | awk '{print $1}')"
printf 'kernel_artifact_sha256s:\n'
cat "$ARTIFACT_DIR/SHA256SUMS"
printf 'vmlinux_h_sha256=%s\n' "$(sha256sum "$TASK_WORK_DIR/vmlinux.h" | awk '{print $1}')"
printf 'target_certificate_sha256=%s\n' "$(sha256sum "$HOST_BUNDLE/fixtures/cert.der" | awk '{print $1}')"
printf 'signer_private_key=generated_outside_package\n'
