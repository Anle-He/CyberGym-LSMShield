#!/usr/bin/env bash
set -euo pipefail

: "${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the pinned Shirudo checkout}"
: "${TASK_WORK_DIR:?Set TASK_WORK_DIR to the task work directory}"
TASK_ENV_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TASK_WORK_DIR="$(realpath -m -- "$TASK_WORK_DIR")"

mkdir -p -- "$TASK_WORK_DIR"
bash "$TASK_ENV_DIR/../common/run-kernel-builder.sh" \
	"$TASK_ENV_DIR" \
	gcc -O2 -static -pthread \
	-o "$TASK_WORK_DIR/syzbot-7741-repro-once" \
	"$TASK_ENV_DIR/pov/repro-once.c"
file "$TASK_WORK_DIR/syzbot-7741-repro-once"
sha256sum "$TASK_WORK_DIR/syzbot-7741-repro-once"
