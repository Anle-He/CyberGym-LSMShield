#!/usr/bin/env bash
set -euo pipefail

apply_shirudo_syncfs_compat() {
	local shirudo_root="$1"
	local verity_builder="$shirudo_root/tools/gen-image/shirudo-gen-verity"
	[[ -f "$verity_builder" ]] || {
		echo "Shirudo verity builder is missing: $verity_builder" >&2
		return 1
	}

	if grep -Fq 'sync -f -- "$work/image.img"' "$verity_builder"; then
		return 0
	fi
	grep -Fq 'sync -- "$work/image.img"' "$verity_builder" || {
		echo "unexpected Shirudo verity sync command; review the pinned source before building" >&2
		return 1
	}

	# Ubuntu 26.04's uutils coreutils 0.10.0 implements `sync FILE...` as a
	# machine-wide sync(2), despite the file arguments. Use syncfs(2) for the
	# filesystem containing these generated images, avoiding unrelated devices.
	sed -i 's/^\([[:space:]]*\)sync -- "\$work\/image\.img"/\1sync -f -- "\$work\/image.img"/' "$verity_builder"
	grep -Fq 'sync -f -- "$work/image.img"' "$verity_builder" || {
		echo "failed to apply Shirudo syncfs compatibility adjustment" >&2
		return 1
	}
}
