#!/usr/bin/env bash
set -euo pipefail

: "${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the pinned Shirudo checkout}"
: "${SHIRUDO_COMMIT:?Set SHIRUDO_COMMIT to the pinned revision}"
: "${TASK_WORK_DIR:?Set TASK_WORK_DIR to the prepared task work directory}"
: "${BPF_VMLINUX_BTF:?Set BPF_VMLINUX_BTF to the Target kernel BTF}"
[[ $# -ge 1 ]] || { echo "usage: $0 <shirudo arguments...>" >&2; exit 2; }

SHIRUDO_ROOT="$(cd -- "$SHIRUDO_ROOT" && pwd -P)"
TASK_WORK_DIR="$(realpath -m -- "$TASK_WORK_DIR")"
build_root="$TASK_WORK_DIR/.shirudo-operator-$SHIRUDO_COMMIT"
src="$build_root/source"
cli="$src/shirudo"
helper="$src/tools/shirudo-build/shirudo-build"

if [[ ! -x "$cli" || ! -x "$helper" ]]; then
  mkdir -p -- "$src"
  tar -C "$SHIRUDO_ROOT" \
    --exclude=.git --exclude=./.git --exclude=artifacts --exclude=./artifacts \
    --exclude=build --exclude=./build --exclude=config.mk --exclude=./config.mk \
    --exclude=config-target.mk --exclude=./config-target.mk -cf - . | tar -C "$src" -xf -
  export BPF_VMLINUX_BTF
  SHIRUDO_GIT_DESCRIBE="printf '%s\n' $SHIRUDO_COMMIT" make -s -C "$src" all
  SHIRUDO_GIT_DESCRIBE="printf '%s\n' $SHIRUDO_COMMIT" make -s -C "$src" -f Makefile.shirudo shirudo-build
fi
[[ -x "$cli" && -x "$helper" ]] || {
  echo "pinned Shirudo operator build did not produce the CLI and helper" >&2
  exit 1
}
export SHIRUDO_BUILD="$helper"
exec "$cli" "$@"
