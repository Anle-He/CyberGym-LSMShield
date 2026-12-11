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

