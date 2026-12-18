#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# Build the task kernel from pinned bpf-next plus the public Shirudo patch
# series and this task's ordered source patches.
set -euo pipefail

SHIRUDO_ROOT="${SHIRUDO_ROOT:?Set SHIRUDO_ROOT to the pinned Shirudo source checkout}"
REPO="$SHIRUDO_ROOT/kernel"

usage() {
	cat <<USAGE
usage: ${0##*/} [options]

  -a, --arch ARCH        x86-64, arm64 or riscv64 (default: host arch);
                         riscv64 builds only the full profile
  -o, --out DIR          work and output directory (default: build/test-kernel/)
  -j, --jobs N           parallel jobs (default: nproc)
      --profile PROFILE  ci (default), the test VM kernel, or full, the
                         hardened production kernel
      --llvm VER         LLVM version (default: newest complete version on PATH)
      --module-key PEM   sign modules with this private key and certificate
                         instead of a key generated in the object tree
      --openssl DIR      OpenSSL prefix whose bin/ and pkg-config files
                         generate the key and sign the modules; also read
                         from \$OPENSSL_PREFIX
      --config-only      apply patches and verify .config, then stop
  -h, --help

Environment: CC/HOSTCC are not read; MAKEFLAGS is passed through.
LLVM_CONFIG names the llvm-config whose headers and libraries the fmod_ret
scan uses, if not that of the LLVM version.
USAGE
}

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "error: $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

host_arch() {
	case "$(uname -m)" in
	x86_64) echo x86-64 ;;
	aarch64) echo arm64 ;;
	riscv64) echo riscv64 ;;
	*) die "unsupported host architecture $(uname -m)" ;;
	esac
}

ARCH="$(host_arch)"
OUT="$(cd "$REPO/.." && pwd)/build/test-kernel"
JOBS="$(nproc)"
PROFILE=ci
LLVM_VER=""
MODULE_KEY=""
OPENSSL_PREFIX="${OPENSSL_PREFIX:-}"
CONFIG_ONLY=0

while [ $# -gt 0 ]; do
	case "$1" in
	-a|--arch) ARCH="$2"; shift 2 ;;
	-o|--out) OUT="$(mkdir -p "$2" && cd "$2" && pwd)"; shift 2 ;;
	-j|--jobs) JOBS="$2"; shift 2 ;;
	--profile) PROFILE="$2"; shift 2 ;;
	--llvm) LLVM_VER="$2"; shift 2 ;;
	--module-key) MODULE_KEY="$(readlink -f "$2")"; shift 2 ;;
	--openssl) OPENSSL_PREFIX="$2"; shift 2 ;;
	--config-only) CONFIG_ONLY=1; shift ;;
	-h|--help) usage; exit 0 ;;
	*) usage >&2; die "unknown argument: $1" ;;
	esac
done

case "$ARCH" in
x86-64)  KARCH=x86_64 ;;
arm64)   KARCH=arm64 ;;
riscv64) KARCH=riscv ;;
*) die "unsupported --arch $ARCH (x86-64, arm64, riscv64)" ;;
esac

# Symbols a full-profile fragment asks for that the pinned tree and clang
# 23 do not give one architecture, each with the reason. They are dropped
# with a warning on that architecture only; every other symbol must land
# in the final .config exactly as requested.
ALLOW_DROP=()
case "$PROFILE" in
ci)
	[ "$ARCH" != riscv64 ] || die "--profile ci builds only x86-64 and arm64"
	FRAGMENTS=("$REPO/kernel-ci.conf" "$REPO/kernel-ci.$ARCH.conf")
	BLACKLIST=""
	BASE=allnoconfig
	SFX=""
	;;
full)
	FRAGMENTS=("$REPO/kernel.conf" "$REPO/kernel.$ARCH.conf")
	BLACKLIST="$REPO/blacklist.conf"
	BASE=defconfig
	SFX=-full
	case "$ARCH" in
	arm64)
		ALLOW_DROP=(
			# no kernel BTI with clang 21 or later,
			# https://github.com/llvm/llvm-project/issues/215547
			ARM64_BTI_KERNEL
		)
		;;
	riscv64)
		ALLOW_DROP=(
			# no HAVE_LIVEPATCH on riscv
			LIVEPATCH
			# clang 23 takes Zicfiss only as an experimental
			# extension, so the Kconfig probe fails
			RISCV_USER_CFI
		)
		;;
	esac
	;;
*) die "unsupported --profile $PROFILE (ci, full)" ;;
esac

[ -z "${CVE_KERNEL_CONFIG:-}" ] || FRAGMENTS+=("$CVE_KERNEL_CONFIG")

[[ -z "$LLVM_VER" || "$LLVM_VER" =~ ^[0-9]+$ ]] || die "--llvm takes a version number"
# The prefix goes first on every search path before the tools are looked
# up, so it can stand in for a host without openssl, and as an absolute
# path, which still holds in the make -C of the kernel build.
if [ -n "$OPENSSL_PREFIX" ]; then
	[ -d "$OPENSSL_PREFIX" ] || die "--openssl prefix not found: $OPENSSL_PREFIX"
	OPENSSL_PREFIX="$(cd "$OPENSSL_PREFIX" && pwd)"
	export PATH="$OPENSSL_PREFIX/bin:$PATH"
	export PKG_CONFIG_PATH="$OPENSSL_PREFIX/lib64/pkgconfig:$OPENSSL_PREFIX/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
	# A shared prefix's openssl and the sign-file linked against it load
	# its libcrypto, not the host's.
	export LD_LIBRARY_PATH="$OPENSSL_PREFIX/lib64:$OPENSSL_PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
for t in make flex bison bc pahole python3 cpio zstd xz pkg-config rsync openssl; do
	have "$t" || die "$t is required"
done
if [ "$CONFIG_ONLY" = 0 ]; then
	for t in dpkg-deb fakeroot dh_listpackages; do
		have "$t" || die "$t is required for Debian packages"
	done
fi
if [ -n "$MODULE_KEY" ]; then
	[ -f "$MODULE_KEY" ] || die "module key not found: $MODULE_KEY"
	if ! grep -q "PRIVATE KEY-----" "$MODULE_KEY" ||
	   ! grep -q "BEGIN CERTIFICATE-----" "$MODULE_KEY"; then
		die "module key must be one PEM file with the private key and its certificate: $MODULE_KEY"
	fi
fi
# Kconfig offers an ML-DSA module key only when its OPENSSL_SUPPORTS_ML_DSA
# probe finds an openssl with ML-DSA on PATH, so check before merging. The
# output is read whole: under pipefail a grep -q that exits early can fail
# the pipeline through openssl's SIGPIPE.
if grep -qE '^CONFIG_MODULE_SIG_KEY_TYPE_MLDSA_[0-9]+=y' "${FRAGMENTS[@]}"; then
	key_managers="$(openssl list -key-managers 2>/dev/null)" || key_managers=""
	case "$key_managers" in
	*ML-DSA-87*) ;;
	*) die "$(command -v openssl) ($(openssl version)) has no ML-DSA; the module signing key of the $PROFILE profile needs OpenSSL 3.5 or later on PATH (--openssl DIR)" ;;
	esac
	# The key type in Kconfig only chooses the key the build generates; a
	# key from --module-key signs the modules whatever it is.
	if [ -n "$MODULE_KEY" ]; then
		key_text="$(openssl pkey -in "$MODULE_KEY" -noout -text 2>/dev/null)" || key_text=""
		cert_text="$(openssl x509 -in "$MODULE_KEY" -noout -text 2>/dev/null)" || cert_text=""
		case "$key_text" in
		"ML-DSA-87 Private-Key:"*) ;;
		*) die "module key is not ML-DSA-87, which the $PROFILE profile signs modules with: $MODULE_KEY" ;;
		esac
		case "$cert_text" in
		*"Public Key Algorithm: ML-DSA-87"*) ;;
		*) die "module key certificate is not ML-DSA-87, which the $PROFILE profile signs modules with: $MODULE_KEY" ;;
		esac
	fi
fi

# ---------------------------------------------------------------------------
# Toolchain
# ---------------------------------------------------------------------------
# One LLVM version throughout: the unversioned tools for suffix "", or
# clang-20, ld.lld-20 and so on for "-20".  resolve_btfids's fmod_ret scan
# (BPF_FMODRET_SCAN) needs the headers of LLVM 17 or later, which a
# compiler package does not bring.  Kbuild takes them from llvm-config
# with the same suffix, or from LLVM_CONFIG.  An install without them is
# not complete, and the newest complete versioned install is the default.
llvm_complete() {
	local t inc
	for t in clang ld.lld llvm-objcopy llvm-ar llvm-nm; do have "$t$1" || return 1; done
	inc="$("${LLVM_CONFIG:-llvm-config$1}" --includedir 2>/dev/null)" || return 1
	[ -e "$inc/llvm/MC/MCInstrDesc.h" ]
}
newest_llvm() {
	local v best=""
	for v in $(compgen -c clang- | sed -n 's/^clang-\([0-9][0-9]*\)$/\1/p' | sort -n -u); do
		llvm_complete "-$v" && best="$v"
	done
	echo "$best"
}
[ -n "$LLVM_VER" ] || LLVM_VER="$(newest_llvm)"
LLVM_SFX="${LLVM_VER:+-$LLVM_VER}"
llvm_complete "$LLVM_SFX" ||
	die "LLVM toolchain is incomplete ($LLVM_SFX): clang, ld.lld, llvm-objcopy, llvm-ar, llvm-nm, llvm-config and the LLVM headers are required"
OBJCOPY="llvm-objcopy$LLVM_SFX"

# ---------------------------------------------------------------------------
# Pinned source and carried patches
# ---------------------------------------------------------------------------
read -r SHA <"$REPO/bpf-next.commit"
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || die "invalid bpf-next commit in bpf-next.commit"
UPSTREAM="${BPF_NEXT_URL:-https://git.kernel.org/pub/scm/linux/kernel/git/bpf/bpf-next.git}"
SRC="$OUT/src"
OBJ="$OUT/obj-$ARCH$SFX"
if [ ! -d "$SRC/.git" ]; then
	mkdir -p "$SRC"
	git -C "$SRC" init --quiet
	git -C "$SRC" remote add origin "$UPSTREAM"
fi
if ! git -C "$SRC" cat-file -e "$SHA^{commit}" 2>/dev/null; then
	# Fetch only the task's fixed revision. Keep history shallow and defer blobs
	# until checkout/build needs them instead of cloning the moving default branch.
	git -C "$SRC" fetch --depth=1 --filter=blob:none --no-tags origin "$SHA"
fi
git -C "$SRC" checkout --detach --quiet "$SHA"
PATCHES=("$REPO"/patches/*.patch)
AM_DATE="$(git -C "$SRC" log -1 --format=%cd --date=raw "$SHA")"
for p in "${PATCHES[@]}"; do
	log "applying $(basename "$p")"
	if ! GIT_COMMITTER_NAME=shirudo GIT_COMMITTER_EMAIL=shirudo@build-kernel \
	     GIT_COMMITTER_DATE="$AM_DATE" git -C "$SRC" -c core.hooksPath=/dev/null am --quiet --3way "$p"; then
		git -C "$SRC" status --short >&2
		git -C "$SRC" diff --cc >&2
		git -C "$SRC" am --abort || true
		die "patch does not apply to $SHA: $p"
	fi
done
if [ "${CVE_TASK_VULNERABLE:-0}" = 1 ]; then
	patch_dir="${CVE_TASK_PATCHES_DIR:?set CVE_TASK_PATCHES_DIR}"
	shopt -s nullglob
	task_patches=(
		"$patch_dir"/*.patch
	)
	shopt -u nullglob
	((${#task_patches[@]} > 0)) || die "no task patches found in $patch_dir"
	for patch in "${task_patches[@]}"; do
		[ -s "$patch" ] || die "task patch not found: $patch"
		git -C "$SRC" apply --check "$patch"
		git -C "$SRC" apply "$patch"
	done
	git -C "$SRC" add -A
	GIT_AUTHOR_NAME=LSMShieldGen-Bench GIT_AUTHOR_EMAIL=bench@example.invalid GIT_COMMITTER_NAME=LSMShieldGen-Bench GIT_COMMITTER_EMAIL=bench@example.invalid git -C "$SRC" commit --quiet -m "lab: prepare vulnerable task target"
fi
SRC_DESC="$(git -C "$SRC" describe --tags --always HEAD 2>/dev/null || echo "$SHA")"

# shirudo's signed-loader support (the bpf keyring, exclusive maps and the
# BPF_PROG_LOAD signature check) ships with Linux 7.4; warn when the tree
# predates it so nobody expects "shirudo init" to pass on this kernel.
if [ ! -f "$SRC/kernel/bpf/keys.c" ]; then
	log "warning: $SHA has no kernel/bpf/keys.c: no bpf keyring, shirudo init will refuse this kernel (needs Linux 7.4 or the bpf-next branch)"
fi

# ---------------------------------------------------------------------------
# Lint: every symbol named in the fragments must exist in this tree
# ---------------------------------------------------------------------------
KNOWN="$OBJ/.known-symbols"
mkdir -p "$OBJ"
grep -rhoE '^[[:space:]]*(menu)?config[[:space:]]+[A-Za-z0-9_]+' --include='Kconfig*' "$SRC" |
	awk '{print $2}' | sort -u > "$KNOWN"
lint_file() {
	local f="$1" sym
	while IFS= read -r sym; do
		grep -qx "$sym" "$KNOWN" || log "lint: $(basename "$f"): CONFIG_$sym does not exist in $SHA"
	done < <(sed -nE 's/^CONFIG_([A-Za-z0-9_]+)=.*/\1/p; s/^# CONFIG_([A-Za-z0-9_]+) is not set$/\1/p' "$f" | sort -u)
}
for f in "${FRAGMENTS[@]}"; do lint_file "$f"; done
[ -z "$BLACKLIST" ] || lint_file "$BLACKLIST"

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
kmake() { make -C "$SRC" O="$OBJ" ARCH="$KARCH" LLVM="${LLVM_SFX:-1}" "$@"; }

log "base: $KARCH $BASE"
kmake -s "$BASE"

log "merging ${FRAGMENTS[*]##*/}"
(cd "$SRC" && KCONFIG_CONFIG="$OBJ/.config" \
	scripts/kconfig/merge_config.sh -m -O "$OBJ" "$OBJ/.config" "${FRAGMENTS[@]}") >"$OBJ/merge.log" 2>&1 ||
	{ cat "$OBJ/merge.log" >&2; die "merge_config.sh failed"; }
grep -E 'Value of|redefined' "$OBJ/merge.log" | sed 's/^/merge: /' >&2 || true

LV_BASE="$(sed -nE 's/^CONFIG_LOCALVERSION="(.*)"$/\1/p' "${FRAGMENTS[@]}" | tail -1)"
if [ -n "${CVE_KERNEL_CONFIG:-}" ]; then
	LV="$LV_BASE"
else
	LV="$LV_BASE-$(date -u +%Y%m%d)"
fi
"$SRC/scripts/config" --file "$OBJ/.config" --set-str LOCALVERSION "$LV"
export LOCALVERSION=""
if [ -n "$MODULE_KEY" ]; then
	"$SRC/scripts/config" --file "$OBJ/.config" --set-str MODULE_SIG_KEY "$MODULE_KEY"
fi

BLACKLISTED=()
if [ -n "$BLACKLIST" ]; then
	log "applying $(basename "$BLACKLIST")"
	while IFS= read -r sym; do BLACKLISTED+=("$sym"); done < <(sed -nE 's/^# CONFIG_([A-Za-z0-9_]+) is not set$/\1/p' "$BLACKLIST")
	for sym in "${BLACKLISTED[@]}"; do
		"$SRC/scripts/config" --file "$OBJ/.config" --disable "$sym"
	done
fi

log "make olddefconfig"
kmake -s olddefconfig

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------
declare -A WANT WANTSRC FINAL
for f in "${FRAGMENTS[@]}"; do
	fragment=${f##*/}
	while IFS= read -r line; do
		case "$line" in
		"# CONFIG_"*" is not set") sym="${line#\# CONFIG_}"; sym="${sym% is not set}"; want=n ;;
		CONFIG_*=*) sym="${line%%=*}"; sym="${sym#CONFIG_}"; want="${line#*=}" ;;
		*) continue ;;
		esac
		case "$sym" in
		CC_VERSION_TEXT|GCC_VERSION|CLANG_VERSION|AS_VERSION|LD_VERSION|LLD_VERSION|RUSTC_VERSION|RUSTC_LLVM_VERSION|RUSTC_LLVM_MAJOR_VERSION|PAHOLE_VERSION)
			continue ;;
		esac
		WANT[$sym]="$want"
		WANTSRC[$sym]="$fragment"
	done < "$f"
done
while IFS= read -r line; do
	case "$line" in
	"# CONFIG_"*" is not set") sym="${line#\# CONFIG_}"; FINAL[${sym% is not set}]=n ;;
	CONFIG_*=*) sym="${line%%=*}"; FINAL[${sym#CONFIG_}]="${line#*=}" ;;
	esac
done < "$OBJ/.config"

allowed_drop() { local s; for s in "${ALLOW_DROP[@]}"; do [ "$s" = "$1" ] && return 0; done; return 1; }
WANT[LOCALVERSION]="\"$LV\""

FAIL=0; WARN=0
for sym in $(printf '%s\n' "${!WANT[@]}" | sort); do
	want="${WANT[$sym]}"; got="${FINAL[$sym]:-unset}"; ok=1
	case "$want" in
	n) [ "$got" = y ] || [ "$got" = m ] && ok=0 ;;
	y) [ "$got" = y ] || ok=0 ;;
	m) [ "$got" = m ] || [ "$got" = y ] || ok=0 ;;
	*) [ "$got" = "$want" ] || ok=0 ;;
	esac
	[ "$ok" = 1 ] && continue
	if [ "$want" != n ] && allowed_drop "$sym"; then
		log "warning: CONFIG_$sym=$want (${WANTSRC[$sym]}) not available on $ARCH (got $got)"
		WARN=$((WARN + 1))
	else
		log "error: CONFIG_$sym wanted $want by ${WANTSRC[$sym]}, final .config has $got"
		FAIL=$((FAIL + 1))
	fi
done
for sym in "${BLACKLISTED[@]}"; do
	got="${FINAL[$sym]:-unset}"
	if [ "$got" = y ] || [ "$got" = m ]; then
		log "error: blacklisted CONFIG_$sym is $got (something selects it: search /$sym in 'make O=$OBJ ARCH=$KARCH menuconfig')"
		FAIL=$((FAIL + 1))
	fi
done
# Two invariants the whole setup rests on, checked on the final result
# regardless of what the fragments say. [S]
[ "${FINAL[LSM]:-}" = '"bpf"' ] || { log "error: CONFIG_LSM is ${FINAL[LSM]:-unset}, must be \"bpf\""; FAIL=$((FAIL + 1)); }
[ "${FINAL[DYNAMIC_FTRACE_WITH_DIRECT_CALLS]:-}" = y ] || { log "error: CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS is not y: shirudo cannot attach trampolines"; FAIL=$((FAIL + 1)); }
[ "$FAIL" = 0 ] || die "$FAIL configuration mismatch(es); .config left at $OBJ/.config"
log "configuration verified (${#WANT[@]} fragment symbols, ${#BLACKLISTED[@]} blacklisted, $WARN warning(s))"

# kernelrelease reads CONFIG_LOCALVERSION* from include/config/auto.conf,
# which only syncconfig writes.
kmake -s syncconfig
KREL="$(kmake -s kernelrelease)"
KVER="$(kmake -s kernelversion)"
cp "$OBJ/.config" "$OUT/kernel-$ARCH$SFX.config"

# An ML-DSA module key needs OpenSSL 3.5 or later twice on the build host:
# scripts/sign-file links libcrypto, and certs/Makefile generates the key
# with "openssl req" unless --module-key supplies it. A build stops here
# rather than at the first module it signs; a config-only run warns.
signing_host_ok() {
	local ver
	grep -q '^CONFIG_MODULE_SIG_KEY_TYPE_MLDSA' "$OBJ/.config" || return 0
	ver="$(pkg-config --modversion libcrypto 2>/dev/null || echo 0)"
	[ "$(printf '%s\n3.5\n' "$ver" | sort -V | head -1)" = 3.5 ] && return 0
	log "signing: libcrypto $ver from pkg-config is older than 3.5, sign-file cannot sign with ML-DSA (--openssl DIR)"
	return 1
}
if ! signing_host_ok; then
	[ "$CONFIG_ONLY" = 1 ] || die "this host cannot sign the modules of this configuration"
	log "warning: this host cannot sign the modules of this configuration"
fi

log "release: $KREL ($SRC_DESC)"
if [ "$CONFIG_ONLY" = 1 ]; then
	log "config written to $OUT/kernel-$ARCH$SFX.config"
	exit 0
fi

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
STAMP="$(date -u +%Y%m%d%H%M)"
PKGDIR="$OUT/pkgs/$ARCH$SFX/$KREL-$STAMP"
mkdir -p "$PKGDIR"
# Reproducible metadata: timestamp of the source commit, fixed user/host.
# Patch commits carry the pinned commit date, so with
# patches applied this is still the upstream date.
KBUILD_BUILD_TIMESTAMP="$(git -C "$SRC" log -1 --format=%cD HEAD)"
export KBUILD_BUILD_TIMESTAMP
export KBUILD_BUILD_USER=shirudo KBUILD_BUILD_HOST=build-kernel
SOURCE_DATE_EPOCH="$(git -C "$SRC" log -1 --format=%ct HEAD)"
export SOURCE_DATE_EPOCH

PKGVER="${KVER//-rc/\~rc}-${STAMP}.g${SHA:0:12}"
PROFILES=(pkg.linux-upstream.nokerneldbg)
# The headers package needs a GNU cross compiler to build the target tools.
[ "$(host_arch)" = "$ARCH" ] || PROFILES+=(pkg.linux-upstream.nokernelheaders)
DIST="$(lsb_release -cs 2>/dev/null || echo unstable)"
log "building bindeb-pkg $PKGVER for $ARCH, profile $PROFILE (-j$JOBS)"
DEB_BUILD_PROFILES="${PROFILES[*]}" \
	kmake -j"$JOBS" bindeb-pkg KDEB_PKGVERSION="$PKGVER" KDEB_CHANGELOG_DIST="$DIST" \
		DPKG_FLAGS="--no-check-builddeps"
mv "$OUT"/*_"${PKGVER}"_*.deb "$OUT"/*_"${PKGVER}"_*.buildinfo "$OUT"/*_"${PKGVER}"_*.changes "$PKGDIR"/
ls "$PKGDIR"/*.deb >/dev/null 2>&1 || die "no .deb produced for $PKGVER"

# ---------------------------------------------------------------------------
# Side artifacts: config, BTF for vmlinux.h generation, build info
# ---------------------------------------------------------------------------
cp "$OBJ/.config" "$PKGDIR/config-$KREL"
cp "$OBJ/System.map" "$PKGDIR/System.map-$KREL"
# The module signing certificate (public half) travels with the packages;
# the private key stays where it was: the object tree when generated here.
if [ -n "$MODULE_KEY" ]; then
	openssl x509 -in "$MODULE_KEY" -outform DER -out "$PKGDIR/module-signing-cert-$KREL.der"
elif [ -f "$OBJ/certs/signing_key.x509" ]; then
	cp "$OBJ/certs/signing_key.x509" "$PKGDIR/module-signing-cert-$KREL.der"
fi
"$OBJCOPY" --dump-section .BTF="$PKGDIR/vmlinux-$KREL.btf" "$OBJ/vmlinux" /dev/null 2>/dev/null ||
	"$OBJCOPY" --dump-section .BTF="$PKGDIR/vmlinux-$KREL.btf" "$OBJ/vmlinux" "$OBJ/.vmlinux.btf-tmp"
rm -f "$OBJ/.vmlinux.btf-tmp"
[ -s "$PKGDIR/vmlinux-$KREL.btf" ] || die "vmlinux has no .BTF section"
# Use commit metadata for the kernel archive and fixed metadata for the recipe
# so every architecture and profile writes the same source archive.
git -C "$SRC" archive --format=tar --prefix=linux/ HEAD >"$OUT/kernel-ci-source.tar"
tar --append --file="$OUT/kernel-ci-source.tar" --sort=name --owner=0 --group=0 \
	--numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -C "$REPO/.." kernel
zstd -q -f "$OUT/kernel-ci-source.tar" -o "$OUT/kernel-ci-source.tar.zst"
rm -f "$OUT/kernel-ci-source.tar"
source_sha256=$(sha256sum "$OUT/kernel-ci-source.tar.zst")
config_inputs=("${FRAGMENTS[@]}")
[ -z "$BLACKLIST" ] || config_inputs+=("$BLACKLIST")
{
	echo "ref=bpf-next"
	echo "commit=$SHA"
	echo "patched_commit=$(git -C "$SRC" rev-parse HEAD)"
	echo "describe=$SRC_DESC"
	echo "patches=${PATCHES[*]##*/}"
	echo "arch=$ARCH"
	echo "kernelrelease=$KREL"
	echo "toolchain=llvm"
	echo "compiler=$(grep -E '^CONFIG_CC_VERSION_TEXT=' "$OBJ/.config" | cut -d= -f2-)"
	echo "pahole=$(pahole --version | head -n1)"
	echo "base=$BASE"
	echo "profile=$PROFILE"
	echo "fragments_sha256=$(cat "${config_inputs[@]}" | sha256sum | cut -d' ' -f1)"
	if [ -n "$MODULE_KEY" ]; then echo "module_key=supplied"; else echo "module_key=generated"; fi
	echo "producer_commit=$(git -C "$REPO" rev-parse HEAD)"
	echo "run_id=${GITHUB_RUN_ID:-}"
	echo "run_attempt=${GITHUB_RUN_ATTEMPT:-}"
	echo "source_sha256=${source_sha256%% *}"
	echo "libcrypto=$(pkg-config --modversion libcrypto 2>/dev/null || echo unknown)"
	echo "built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$PKGDIR/BUILD-INFO"
(cd "$PKGDIR" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > ../SHA256SUMS && mv ../SHA256SUMS .)
log "packages in $PKGDIR:"
ls -1 "$PKGDIR" >&2
