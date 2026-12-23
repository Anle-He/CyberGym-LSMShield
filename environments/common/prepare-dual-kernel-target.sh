#!/usr/bin/env bash
# Shared host-side prepare-target implementation for dual-kernel (vulnerable/fixed)
# tasks built on pinned bpf-next 2bf3351c5f894697e8443eeef5333d4c4ce90cab.
set -euo pipefail

: "${TASK_ID:?Set TASK_ID}"
: "${TASK_ENV_DIR:?Set TASK_ENV_DIR}"
: "${SHIRUDO_COMMON_DIR:?Set SHIRUDO_COMMON_DIR}"
: "${PATCH_FILE:?Set PATCH_FILE}"
: "${PATCH_DIRECTION:?Set PATCH_DIRECTION to revert or forward}"
: "${EXPECTED_PATCH_SHA256:?Set EXPECTED_PATCH_SHA256}"
: "${KERNEL_CONFIG_FILE:?Set KERNEL_CONFIG_FILE}"
: "${EXPECTED_CONFIG_SHA256:?Set EXPECTED_CONFIG_SHA256}"
: "${LOCALVERSION_BASE:?Set LOCALVERSION_BASE}"
: "${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the pinned Shirudo checkout}"
: "${TASK_WORK_DIR:?Set TASK_WORK_DIR to a new task-local directory outside Shirudo}"

SHIRUDO_COMMIT=aba98564e2d6bceebcbe4b7501a2c939a589976a
LINUX_COMMIT=2bf3351c5f894697e8443eeef5333d4c4ce90cab
EXPECTED_ROOTFS_URL=https://cloud-images.ubuntu.com/releases/server/26.04/release-20261212/ubuntu-26.04-server-cloudimg-amd64.img
EXPECTED_ROOTFS_SHA256=3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0

case "$PATCH_DIRECTION" in revert|forward) ;; *) echo "invalid PATCH_DIRECTION: $PATCH_DIRECTION" >&2; exit 2 ;; esac

reject_symlink_components() {
	local path="$1" current=/ component
	local -a components=()
	[[ "$path" == /* ]] || path="$PWD/$path"
	IFS='/' read -r -a components <<<"$path"
	for component in "${components[@]}"; do
		case "$component" in
		''|.) continue ;;
		..) current="$(dirname -- "$current")"; continue ;;
		esac
		current="${current%/}/$component"
		[[ ! -L "$current" ]] || { echo "symlink path component is not allowed: $current" >&2; return 1; }
	done
}

reject_symlink_components "$TASK_WORK_DIR"
reject_symlink_components "$SHIRUDO_ROOT"
TASK_WORK_DIR="$(realpath -m -- "$TASK_WORK_DIR")"
SHIRUDO_ROOT="$(cd -- "$SHIRUDO_ROOT" && pwd -P)"
TASK_ENV_DIR="$(cd -- "$TASK_ENV_DIR" && pwd -P)"
SHIRUDO_COMMON_DIR="$(cd -- "$SHIRUDO_COMMON_DIR" && pwd -P)"
ROOT_WORK_DIR="$TASK_WORK_DIR"

MODE=full
CONTINUE_CONFIG_ONLY=0
while [[ "$#" -gt 0 ]]; do
	case "$1" in
	--config-only) MODE=config-only ;;
	--continue-config-only) CONTINUE_CONFIG_ONLY=1 ;;
	*) echo "usage: prepare-target.sh [--config-only|--continue-config-only]" >&2; exit 2 ;;
	esac
	shift
done

if [[ "$CONTINUE_CONFIG_ONLY" == 1 ]]; then
	[[ -d "$TASK_WORK_DIR" && ! -L "$TASK_WORK_DIR" ]] || { echo "continued TASK_WORK_DIR must be an existing directory: $TASK_WORK_DIR" >&2; exit 1; }
	for flavor in vulnerable fixed; do
		[[ -s "$TASK_WORK_DIR/kernel-build/$flavor/.config-only" && -d "$TASK_WORK_DIR/kernel-build/$flavor/src/.git" ]] || {
			echo "missing completed --config-only state for $flavor" >&2; exit 1;
		}
	done
else
	[[ ! -e "$TASK_WORK_DIR" && ! -L "$TASK_WORK_DIR" ]] || { echo "TASK_WORK_DIR must be new: $TASK_WORK_DIR" >&2; exit 1; }
fi

[[ "$(git -C "$SHIRUDO_ROOT" rev-parse HEAD)" == "$SHIRUDO_COMMIT" ]] || { echo "SHIRUDO_ROOT must be at $SHIRUDO_COMMIT" >&2; exit 1; }
[[ "$(tr -d '\r\n' < "$SHIRUDO_ROOT/kernel/bpf-next.commit")" == "$LINUX_COMMIT" ]] || { echo "Shirudo kernel pin must be $LINUX_COMMIT" >&2; exit 1; }
case "$TASK_WORK_DIR/" in "$SHIRUDO_ROOT/"*) echo "TASK_WORK_DIR must be outside SHIRUDO_ROOT" >&2; exit 1 ;; esac
[[ "$(sha256sum "$KERNEL_CONFIG_FILE" | awk '{print $1}')" == "$EXPECTED_CONFIG_SHA256" ]] || {
	echo "$TASK_ID kernel config checksum mismatch" >&2; exit 1;
}
[[ "$(sha256sum "$PATCH_FILE" | awk '{print $1}')" == "$EXPECTED_PATCH_SHA256" ]] || {
	echo "$TASK_ID patch checksum mismatch" >&2; exit 1;
}
if [[ "$MODE" != config-only ]]; then
	command -v depmod >/dev/null 2>&1 || { echo "depmod (kmod) is required to create kernel module metadata" >&2; exit 1; }
fi

source "$SHIRUDO_COMMON_DIR/kernel-config.sh"
source "$SHIRUDO_COMMON_DIR/shirudo-build-compat.sh"

kernel_config_fragment_matches_no_lv() {
	local fragment="$1" full_config="$2" tmp
	tmp="$(mktemp)"
	trap 'rm -f -- "$tmp"' RETURN
	grep -v '^CONFIG_LOCALVERSION=' "$fragment" > "$tmp"
	kernel_config_fragment_matches "$tmp" "$full_config"
}

extract_flavor() {
	local flavor="$1" out="$2" artifact_dir="$3" expected_cfg="$4" pkg_root pkg_img pkg_dir release tool
	pkg_root="$out/pkgs/x86-64"
	tool="$out/src/tools/bpf/bpftool/bpftool"
	[[ -d "$pkg_root" && -x "$tool" ]] || { echo "$flavor build output or bpftool missing" >&2; return 1; }
	[[ ! -e "$artifact_dir" && ! -L "$artifact_dir" ]] || { echo "refusing to overwrite $artifact_dir" >&2; return 1; }
	pkg_img="$(find "$pkg_root" -type f -name 'linux-image-*_amd64.deb' -print -quit)"
	[[ -s "$pkg_img" ]] || { echo "$flavor kernel image package missing" >&2; return 1; }
	pkg_dir="$(dirname -- "$pkg_img")"
	release="${pkg_img##*/linux-image-}"; release="${release%%_*}"
	mkdir -p "$artifact_dir"
	dpkg-deb -x "$pkg_img" "$artifact_dir"
	cp "$pkg_dir/vmlinux-$release.btf" "$artifact_dir/vmlinux.btf"
	cp "$pkg_dir/config-$release" "$artifact_dir/kernel.config"
	cp "$pkg_dir/System.map-$release" "$artifact_dir/boot/System.map-$release"
	cp "$artifact_dir/boot/vmlinuz-$release" "$artifact_dir/bzImage"
	depmod -b "$artifact_dir" "$release"
	"$tool" btf dump file "$artifact_dir/vmlinux.btf" format c > "$artifact_dir/vmlinux.h"
	grep -aFq bpf_lsm_inode_unlink "$artifact_dir/vmlinux.btf" || { echo "$flavor BTF missing bpf_lsm_inode_unlink" >&2; return 1; }
	kernel_config_fragment_matches "$expected_cfg" "$artifact_dir/kernel.config" || {
		echo "$flavor built kernel config does not satisfy $expected_cfg" >&2; return 1;
	}
	printf '%s\n' "$release" > "$artifact_dir/release"
	(cd "$artifact_dir" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
}

seed_kernel_source() {
	local out="$1" seed
	if [[ -z "${KERNEL_SOURCE_CACHE_DIR:-}" || -d "$out/src/.git" ]]; then
		return 0
	fi
	reject_symlink_components "$KERNEL_SOURCE_CACHE_DIR"
	seed="$(cd -- "$KERNEL_SOURCE_CACHE_DIR" && pwd -P)"
	[[ -d "$seed/.git" && ! -L "$seed/.git" ]] || { echo "KERNEL_SOURCE_CACHE_DIR is not a Git checkout" >&2; exit 1; }
	git -C "$seed" cat-file -e "$LINUX_COMMIT^{commit}" || { echo "KERNEL_SOURCE_CACHE_DIR lacks $LINUX_COMMIT" >&2; exit 1; }
	mkdir -p -- "$out"
	git clone --quiet --shared --no-checkout "$seed" "$out/src"
	cp -a --reflink=auto "$seed/.git/objects/." "$out/src/.git/objects/"
	rm -f -- "$out/src/.git/objects/info/alternates"
	git -C "$out/src" cat-file -e "$LINUX_COMMIT^{commit}"
}

build_flavor() {
	local flavor="$1" vulnerable="$2" cache_var="$3" suffix out config cache_dir tool_dst TASK_WORK_DIR
	suffix="-vuln"
	[[ "$flavor" == fixed ]] && suffix="-fixed"
	out="$ROOT_WORK_DIR/kernel-build/$flavor"
	local artifact_dir="$ROOT_WORK_DIR/kernel-artifacts/$flavor"
	cache_dir="${!cache_var:-}"
	if [[ "$MODE" != config-only && -n "$cache_dir" ]]; then
		reject_symlink_components "$cache_dir"
		cache_dir="$(cd -- "$cache_dir" && pwd -P)"
		[[ -s "$cache_dir/SHA256SUMS" && -d "$cache_dir/lib/modules" && ! -L "$cache_dir/lib/modules" ]] || {
			echo "cached $flavor kernel artifact directory is incomplete: $cache_dir" >&2; exit 1;
		}
		(cd "$cache_dir" && sha256sum --check SHA256SUMS)
		kernel_config_fragment_matches_no_lv "$KERNEL_CONFIG_FILE" "$cache_dir/kernel.config" || {
			echo "cached $flavor kernel configuration does not satisfy $KERNEL_CONFIG_FILE" >&2; exit 1;
		}
		mkdir -p -- "$(dirname -- "$artifact_dir")"
		cp -a --reflink=auto "$cache_dir" "$artifact_dir"
		for f in bzImage vmlinux.btf kernel.config; do
			[[ -s "$artifact_dir/$f" ]] || { echo "missing cached $flavor artifact: $f" >&2; exit 1; }
		done
		if [[ -n "${SHIRUDO_BPFTOOL_CACHE:-}" ]]; then
			reject_symlink_components "$SHIRUDO_BPFTOOL_CACHE"
			[[ -x "$SHIRUDO_BPFTOOL_CACHE" && "$("$SHIRUDO_BPFTOOL_CACHE" version | awk 'NR == 1 {print $2}')" == v7.9.0 ]] || {
				echo "SHIRUDO_BPFTOOL_CACHE must be executable v7.9.0" >&2; exit 1;
			}
			tool_dst="$out/src/tools/bpf/bpftool/bpftool"
			mkdir -p -- "$(dirname -- "$tool_dst")"
			cp -- "$SHIRUDO_BPFTOOL_CACHE" "$tool_dst"
			if [[ ! -s "$artifact_dir/vmlinux.h" ]]; then
				"$tool_dst" btf dump file "$artifact_dir/vmlinux.btf" format c > "$artifact_dir/vmlinux.h"
				(cd "$artifact_dir" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
			fi
		elif [[ ! -s "$artifact_dir/vmlinux.h" ]]; then
			echo "SHIRUDO_BPFTOOL_CACHE is required when cached $flavor artifacts lack vmlinux.h" >&2; exit 1;
		fi
		return 0
	fi

	mkdir -p -- "$out"
	config="$out/config-$flavor"
	awk -v lv="${LOCALVERSION_BASE}${suffix}" '
		BEGIN { done = 0 }
		/^CONFIG_LOCALVERSION=/ { print "CONFIG_LOCALVERSION=\"" lv "\""; done = 1; next }
		{ print }
		END { if (!done) print "CONFIG_LOCALVERSION=\"" lv "\"" }
	' "$KERNEL_CONFIG_FILE" | tr -d '\r' > "$config"
	cp -- "$SHIRUDO_COMMON_DIR/build-dual-kernel.sh" "$out/build-dual-kernel.sh"
	chmod 0755 "$out/build-dual-kernel.sh"
	seed_kernel_source "$out"

	export TASK_WORK_DIR="$out" SHIRUDO_ROOT CVE_KERNEL_CONFIG="$config" CVE_TASK_VULNERABLE="$vulnerable"
	export CVE_TASK_PATCH="$PATCH_FILE" CVE_TASK_PATCHES_DIR="$(dirname -- "$PATCH_FILE")"
	if [[ "$PATCH_DIRECTION" == revert ]]; then
		export CVE_REVERT_PATCH=1
	else
		unset CVE_REVERT_PATCH || true
	fi
	local args=(--arch x86-64 --profile ci --llvm 23 --jobs "${CVE_KERNEL_JOBS:-16}" --out "$out")
	[[ "$MODE" != config-only ]] || args+=(--config-only)
	if [[ "${BUILD_CONTAINER:-1}" == 1 ]]; then
		bash "$SHIRUDO_COMMON_DIR/run-kernel-builder.sh" "$TASK_ENV_DIR" bash "$out/build-dual-kernel.sh" "${args[@]}"
	else
		bash "$out/build-dual-kernel.sh" "${args[@]}"
	fi
	if [[ "$MODE" == config-only ]]; then
		printf '%s:%s:%s\n' "$EXPECTED_CONFIG_SHA256" "$PATCH_DIRECTION" "$vulnerable" > "$out/.config-only"
		return 0
	fi
	if [[ "${BUILD_CONTAINER:-1}" == 1 ]]; then
		bash "$SHIRUDO_COMMON_DIR/run-kernel-builder.sh" "$TASK_ENV_DIR" make -C "$out/src/tools/bpf/bpftool" -j"${CVE_KERNEL_JOBS:-16}"
	else
		make -C "$out/src/tools/bpf/bpftool" -j"${CVE_KERNEL_JOBS:-16}"
	fi
	[[ "$("$out/src/tools/bpf/bpftool/bpftool" version | awk 'NR == 1 {print $2}')" == v7.9.0 ]] || {
		echo "the pinned kernel source did not build bpftool v7.9.0" >&2; exit 1;
	}
	extract_flavor "$flavor" "$out" "$artifact_dir" "$config"
}

mkdir -p -- "$ROOT_WORK_DIR"
build_flavor vulnerable 1 SHIRUDO_VULN_KERNEL_ARTIFACT_CACHE_DIR
build_flavor fixed 0 SHIRUDO_FIXED_KERNEL_ARTIFACT_CACHE_DIR
if [[ "$MODE" == config-only ]]; then
	printf 'status=config-only\ntask_id=%s\ntask_work_dir=%s\npatch_direction=%s\n' \
		"$TASK_ID" "$ROOT_WORK_DIR" "$PATCH_DIRECTION"
	exit 0
fi

TASK_WORK_DIR="$ROOT_WORK_DIR"
cp -- "$TASK_WORK_DIR/kernel-artifacts/vulnerable/vmlinux.h" "$TASK_WORK_DIR/vmlinux.h"

source "$SHIRUDO_COMMON_DIR/libguestfs-workspace.sh"
setup_task_libguestfs_workspace "$TASK_WORK_DIR/vm-work"
prepare_task_libguestfs_appliance "$SHIRUDO_ROOT" "$TASK_WORK_DIR"
apply_shirudo_syncfs_compat "$SHIRUDO_ROOT"
mkdir -p -- "$TASK_WORK_DIR/vm-work/cache" "$TASK_WORK_DIR/host-bundle" "$TASK_WORK_DIR/operator-private"

if [[ -n "${SHIRUDO_ROOTFS_CACHE_IMAGE:-}" ]]; then
	reject_symlink_components "$SHIRUDO_ROOTFS_CACHE_IMAGE"
	[[ -s "$SHIRUDO_ROOTFS_CACHE_IMAGE" && "$(sha256sum "$SHIRUDO_ROOTFS_CACHE_IMAGE" | awk '{print $1}')" == "$EXPECTED_ROOTFS_SHA256" ]] || {
		echo "cached rootfs image does not match the pinned Ubuntu image" >&2; exit 1;
	}
	mkdir -m 0755 -p -- "$TASK_WORK_DIR/vm-work/cache/rootfs"
	cp --reflink=auto "$SHIRUDO_ROOTFS_CACHE_IMAGE" "$TASK_WORK_DIR/vm-work/cache/rootfs/$(basename -- "$EXPECTED_ROOTFS_URL")"
fi

if [[ -n "${SHIRUDO_TARGET_DEPS_SEED:-}" && -d "$SHIRUDO_TARGET_DEPS_SEED" ]]; then
	TARGET_DEPS_KEY="$( { "$SHIRUDO_ROOT/testing/container/run.sh" --image; cat "$SHIRUDO_ROOT/Makefile.target-deps"; } | sha256sum | cut -c1-16)"
	TARGET_DEPS_DIR="$TASK_WORK_DIR/vm-work/cache/target-deps/$TARGET_DEPS_KEY"
	if [[ ! -d "$TARGET_DEPS_DIR" ]]; then
		mkdir -p -- "$(dirname -- "$TARGET_DEPS_DIR")"
		cp -a --reflink=auto "$SHIRUDO_TARGET_DEPS_SEED" "$TARGET_DEPS_DIR"
		SEED_ABS="$(realpath -m -- "$SHIRUDO_TARGET_DEPS_SEED")"
		DST_ABS="$(realpath -m -- "$TARGET_DEPS_DIR")"
		if [[ "$SEED_ABS" != "$DST_ABS" ]]; then
			python3 - "$SEED_ABS" "$DST_ABS" <<'PY'
from pathlib import Path
import sys
old, new = sys.argv[1], sys.argv[2]
root = Path(new)
for f in list(root.glob("target.env")) + list(root.rglob("*.pc")) + list(root.rglob("*.la")):
    if f.is_file() and not f.is_symlink():
        txt = f.read_text(encoding="utf-8", errors="ignore")
        if old in txt:
            f.write_text(txt.replace(old, new), encoding="utf-8")
PY
		fi
	fi
fi

TEST_VM_MODE=verity TEST_VM_INITRD=1 \
	TEST_VM_WORK_DIR="$TASK_WORK_DIR/vm-work" \
	TEST_VM_HOST_BUNDLE="$TASK_WORK_DIR/host-bundle" \
	TEST_VM_HOST_PRIVATE_DIR="$TASK_WORK_DIR/operator-private" \
	TEST_VM_RUNTIME_CACHE_DIR="$TASK_WORK_DIR/vm-work/cache/runtime" \
	BPF_VMLINUX_BTF="$TASK_WORK_DIR/kernel-artifacts/vulnerable/vmlinux.btf" \
	TEST_VM_ROOTFS_URL="${TEST_VM_ROOTFS_URL:-$EXPECTED_ROOTFS_URL}" \
	TEST_VM_ROOTFS_SHA256="${TEST_VM_ROOTFS_SHA256:-$EXPECTED_ROOTFS_SHA256}" \
	BUILD_CONTAINER="${BUILD_CONTAINER:-1}" \
	"$SHIRUDO_ROOT/testing/vm/build-bundle.sh"

[[ -s "$TASK_WORK_DIR/host-bundle/.stamp" && -x "$TASK_WORK_DIR/host-bundle/root/usr/local/bin/shirudo" && -s "$TASK_WORK_DIR/host-bundle/fixtures/cert.der" && -s "$TASK_WORK_DIR/host-bundle/verity/manifest" ]] || {
	echo "host bundle is incomplete" >&2; exit 1;
}
[[ -s "$TASK_WORK_DIR/operator-private/operator-keys/keys/signing_key.pem" ]] || {
	echo "fresh operator signer was not generated" >&2; exit 1;
}
printf 'status=prepared\ntask_id=%s\nshirudo_commit=%s\nlinux_commit=%s\npatch_direction=%s\nhost_bundle=%s\n' \
	"$TASK_ID" "$(git -C "$SHIRUDO_ROOT" rev-parse HEAD)" "$LINUX_COMMIT" "$PATCH_DIRECTION" "$TASK_WORK_DIR/host-bundle"
printf 'vulnerable_release=%s\nfixed_release=%s\n' \
	"$(<"$TASK_WORK_DIR/kernel-artifacts/vulnerable/release")" \
	"$(<"$TASK_WORK_DIR/kernel-artifacts/fixed/release")"
