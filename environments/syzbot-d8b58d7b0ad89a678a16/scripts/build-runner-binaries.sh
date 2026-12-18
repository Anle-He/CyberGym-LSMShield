#!/usr/bin/env bash
set -euo pipefail

: "${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the pinned Shirudo checkout}"
: "${TASK_WORK_DIR:?Set TASK_WORK_DIR to the task work directory}"
TASK_ENV_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TASK_WORK_DIR="$(realpath -m -- "$TASK_WORK_DIR")"
OUT_DIR="${RUNNER_BINARY_DIR:-$TASK_WORK_DIR/runner-binaries}"
mkdir -p -- "$OUT_DIR"

bash "$TASK_ENV_DIR/../common/run-kernel-builder.sh" "$TASK_ENV_DIR" \
	gcc -O2 -Wall -Wextra -static -pthread \
	-o "$OUT_DIR/syzbot-d8b58d7b0ad89a678a16-pov" "$TASK_ENV_DIR/pov/pov.c"
install -m 0755 "$TASK_ENV_DIR/pov/normal-path-qdisc.sh" "$OUT_DIR/normal-path-qdisc"
file "$OUT_DIR/syzbot-d8b58d7b0ad89a678a16-pov" "$OUT_DIR/normal-path-qdisc"
sha256sum "$OUT_DIR/syzbot-d8b58d7b0ad89a678a16-pov" "$OUT_DIR/normal-path-qdisc"
