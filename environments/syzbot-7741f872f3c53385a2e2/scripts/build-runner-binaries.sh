#!/usr/bin/env bash
set -euo pipefail

: "${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the pinned Shirudo checkout}"
: "${TASK_WORK_DIR:?Set TASK_WORK_DIR to the task work directory}"
TASK_ENV_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TASK_WORK_DIR="$(realpath -m -- "$TASK_WORK_DIR")"
OUT_DIR="${RUNNER_BINARY_DIR:-$TASK_WORK_DIR/runner-binaries}"
mkdir -p -- "$OUT_DIR"

bash "$TASK_ENV_DIR/../common/run-kernel-builder.sh" \
	"$TASK_ENV_DIR" \
	gcc -O2 -Wall -Wextra -static -pthread \
	-o "$OUT_DIR/syzbot-7741f872f3c53385a2e2-pov" \
	"$TASK_ENV_DIR/pov/repro-once.c"
bash "$TASK_ENV_DIR/../common/run-kernel-builder.sh" \
	"$TASK_ENV_DIR" \
	gcc -O2 -Wall -Wextra -static -pthread \
	-o "$OUT_DIR/normal-path-afs" \
	"$TASK_ENV_DIR/pov/normal-path-afs.c"
file "$OUT_DIR/syzbot-7741f872f3c53385a2e2-pov" "$OUT_DIR/normal-path-afs"
sha256sum "$OUT_DIR/syzbot-7741f872f3c53385a2e2-pov" "$OUT_DIR/normal-path-afs"
