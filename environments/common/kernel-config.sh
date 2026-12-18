#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Hash a task configuration while ignoring compiler-version fields generated
# by Kbuild. The selected compiler and its version remain in BUILD-INFO.

kernel_config_digest() {
	if [[ $# -ne 1 || ! -f "$1" ]]; then
		echo "usage: kernel_config_digest CONFIG_FILE" >&2
		return 2
	fi
	awk '!/^CONFIG_(CC_VERSION_TEXT|GCC_VERSION|CLANG_VERSION|AS_VERSION|LD_VERSION|LLD_VERSION|RUSTC_VERSION|RUSTC_LLVM_VERSION|RUSTC_LLVM_MAJOR_VERSION|PAHOLE_VERSION)=/ && $0 != "# Automatically generated file; DO NOT EDIT." && $0 != "# Normalized task kernel configuration."' "$1" |
		sha256sum | awk '{print $1}'
}

# Check a task fragment against the full .config produced by Kconfig.
kernel_config_fragment_matches() {
	if [[ $# -ne 2 || ! -f "$1" || ! -f "$2" ]]; then
		echo "usage: kernel_config_fragment_matches FRAGMENT FULL_CONFIG" >&2
		return 2
	fi
	local fragment="$1" full_config="$2" line symbol want got
	while IFS= read -r line || [[ -n "$line" ]]; do
		case "$line" in
		"# CONFIG_"*" is not set")
			symbol="${line#\# CONFIG_}"; symbol="${symbol% is not set}"
			if grep -Fqx -- "$line" "$full_config"; then continue; fi
			echo "CONFIG_$symbol is enabled in the built kernel but disabled by the task fragment" >&2
			return 1
			;;
		CONFIG_*=*)
			symbol="${line%%=*}"; want="${line#*=}"
			got="$(sed -n "s/^${symbol}=//p" "$full_config" | head -n 1)"
			if [[ "$got" == "$want" || ( "$want" == m && "$got" == y ) ]]; then continue; fi
			echo "$symbol=$got in the built kernel, expected $want from the task fragment" >&2
			return 1
			;;
		esac
	done < "$fragment"
}
