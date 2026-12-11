#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
	echo "usage: ${0##*/} TASK_ENV_DIR COMMAND [ARG...]" >&2
	exit 2
fi

TASK_ENV_DIR="$(cd -- "$1" && pwd -P)"
shift
: "${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the pinned Shirudo checkout}"
: "${TASK_WORK_DIR:?Set TASK_WORK_DIR to a task build directory}"
SHIRUDO_ROOT="$(cd -- "$SHIRUDO_ROOT" && pwd -P)"
TASK_WORK_DIR="$(cd -- "$TASK_WORK_DIR" && pwd -P)"

CONTAINER_ENGINE="${CONTAINER:-$(command -v podman || command -v docker || true)}"
[[ -n "$CONTAINER_ENGINE" ]] || {
	echo "Docker or Podman is required to build the kernel toolchain image" >&2
	exit 1
}

# Build Shirudo's pinned userspace toolchain image first; the kernel compiler
# image below adds the kernel and Debian package tools omitted from that image.
"$SHIRUDO_ROOT/testing/container/run.sh" -- true
BASE_IMAGE="$("$SHIRUDO_ROOT/testing/container/run.sh" --image)"
CONTAINERFILE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/kernel-builder.Containerfile"
UBUNTU_MIRROR="${SHIRUDO_APT_MIRROR:-}"
LLVM_APT_MIRROR="${SHIRUDO_LLVM_APT_MIRROR:-}"
IMAGE_KEY="$(printf '%s\n' "$BASE_IMAGE" "$UBUNTU_MIRROR" "$LLVM_APT_MIRROR" "$(sha256sum "$CONTAINERFILE" | awk '{print $1}')" | sha256sum | cut -c1-16)"
IMAGE="lsmshieldgen-kernel-builder:$IMAGE_KEY"

if ! "$CONTAINER_ENGINE" image inspect "$IMAGE" >/dev/null 2>&1; then
	BUILD_ARGS=(
		--build-arg "SHIRUDO_BUILD_IMAGE=$BASE_IMAGE" \
		--build-arg "UBUNTU_MIRROR=$UBUNTU_MIRROR" \
		--build-arg "LLVM_APT_MIRROR=$LLVM_APT_MIRROR" \
		--file "$CONTAINERFILE" \
		--tag "$IMAGE" \
		"$(dirname -- "$CONTAINERFILE")"
	)
	"$CONTAINER_ENGINE" build "${BUILD_ARGS[@]}"
fi

ARGS=(run --rm --init --workdir "$TASK_ENV_DIR"
	--volume "$SHIRUDO_ROOT:$SHIRUDO_ROOT:ro"
	--volume "$TASK_ENV_DIR:$TASK_ENV_DIR:ro"
	--volume "$TASK_WORK_DIR:$TASK_WORK_DIR")
if [[ "${BPF_NEXT_URL:-}" == file://* ]]; then
	BPF_NEXT_CACHE="${BPF_NEXT_URL#file://}"
	[[ "$BPF_NEXT_CACHE" == /* && -d "$BPF_NEXT_CACHE" ]] || {
		echo "BPF_NEXT_URL file mirror must name an existing absolute directory" >&2
		exit 1
	}
	ARGS+=(--volume "$BPF_NEXT_CACHE:$BPF_NEXT_CACHE:ro")
fi
if [[ "$(basename -- "$CONTAINER_ENGINE")" == podman ]] &&
	[[ "$("$CONTAINER_ENGINE" info --format '{{.Host.Security.Rootless}}' 2>/dev/null || true)" == true ]]; then
	ARGS+=(--userns=keep-id)
else
	ARGS+=(--user "$(id -u):$(id -g)" --ulimit memlock=-1:-1)
fi
for name in SHIRUDO_ROOT TASK_WORK_DIR CVE_KERNEL_CONFIG CVE_TASK_VULNERABLE CVE_TASK_PATCH CVE_TASK_PATCHES_DIR CVE_REVERT_PATCH BPF_NEXT_URL LLVM_CONFIG; do
	if [[ -v "$name" ]]; then ARGS+=(--env "$name"); fi
done
if [[ -n "${BPF_NEXT_URL:-}" ]]; then
	BPF_NEXT_MIRROR="${BPF_NEXT_URL%/}"
	ARGS+=(
		--env GIT_CONFIG_COUNT=1
		--env "GIT_CONFIG_KEY_0=url.${BPF_NEXT_MIRROR}.insteadOf"
		--env "GIT_CONFIG_VALUE_0=https://git.kernel.org/pub/scm/linux/kernel/git/bpf/bpf-next.git"
	)
fi
exec "$CONTAINER_ENGINE" "${ARGS[@]}" "$IMAGE" "$@"

