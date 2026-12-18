#!/usr/bin/env bash
set -euo pipefail

shirudo_task_tpm_state_dir() {
	local task_work_dir="$1"
	local vm_name="$2"
	local work_hash uid
	task_work_dir="$(realpath -e -- "$task_work_dir")"
	work_hash="$(printf '%s' "$task_work_dir" | sha256sum | cut -c1-16)"
	uid="$(id -u)"
	printf '/tmp/shirudo-lsmshield-tpm-%s-%s/%s\n' "$uid" "$work_hash" "$vm_name"
}

set_shirudo_task_tpm_state_dir() {
	local task_work_dir="$1"
	local vm_name="$2"
	local state_dir parent
	state_dir="$(shirudo_task_tpm_state_dir "$task_work_dir" "$vm_name")"
	parent="$(dirname -- "$state_dir")"
	[[ ! -L "$parent" ]] || {
		echo "refusing symlink TPM state parent: $parent" >&2
		return 1
	}
	mkdir -p -- "$parent"
	chmod 0700 -- "$parent"
	export TEST_VM_TPM_STATE_DIR="$state_dir"
}

remove_shirudo_task_tpm_state_dir() {
	local task_work_dir="$1"
	local vm_name="$2"
	local expected parent
	expected="$(shirudo_task_tpm_state_dir "$task_work_dir" "$vm_name")"
	parent="$(dirname -- "$expected")"
	[[ ! -L "$parent" && ! -L "$expected" ]] || {
		echo "refusing symlink TPM state path: $expected" >&2
		return 1
	}
	[[ "$(realpath -m -- "$expected")" == "$expected" ]] || {
		echo "refusing unexpected TPM state path: $expected" >&2
		return 1
	}
	if [[ -e "$expected" ]]; then
		rm -rf -- "$expected"
	fi
	rmdir -- "$parent" 2>/dev/null || true
}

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
	if grep -Fq 'python3 - "$work/image.img" "$work/image.verity"' "$verity_builder" &&
	   grep -Fq 'os.fsync(fd)' "$verity_builder" &&
	   grep -Fq 'os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)' "$verity_builder"; then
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

apply_shirudo_bundle_fingerprint_compat() {
	local shirudo_root="$1"
	local bundle_dir="$2"
	local helper_dir="$3"
	local run_script="$shirudo_root/testing/vm/run.sh"
	local initrd_module="$shirudo_root/tools/gen-initrd/module-setup.sh"
	local vm_script="$shirudo_root/testing/vm/run.sh"
	local fingerprint_script="$helper_dir/cert_spki_fingerprint.py"
	local fingerprint
	[[ -f "$run_script" && -f "$initrd_module" && -f "$fingerprint_script" && -s "$bundle_dir/fixtures/own.der" ]] || {
		echo "Shirudo run script or bundle certificate is missing" >&2
		return 1
	}

	# Shirudo checks for the PCR phase barrier in the generated initrd. Some
	# Ubuntu systemd/dracut combinations have the unit and pcrextend binary,
	# but only an older dracut module that looks for a removed pcrphase binary.
	# Install the current unit through Shirudo's own module in that case.
	if ! grep -Fq 'shirudo-build-compat:pcrphase-initrd' "$initrd_module"; then
		python3 - "$initrd_module" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
anchor = '''install() {
	local bin path cert conf unit trusted f

	bin=${shirudo_binary:-$(shirudo_binary_default)}'''
replacement = '''install() {
	local bin path cert conf unit trusted f

	# shirudo-build-compat:pcrphase-initrd
	if [[ -x /usr/lib/systemd/systemd-pcrextend &&
	      -s "$systemdsystemunitdir/systemd-pcrphase-initrd.service" ]]; then
		inst_binary /usr/lib/systemd/systemd-pcrextend || return 1
		inst_simple "$systemdsystemunitdir/systemd-pcrphase-initrd.service" || return 1
		$SYSTEMCTL -q --root "$initdir" enable systemd-pcrphase-initrd.service || return 1
	fi

	bin=${shirudo_binary:-$(shirudo_binary_default)}'''
if text.count(anchor) != 1:
    raise SystemExit("unexpected Shirudo initrd module install function")
path.write_text(text.replace(anchor, replacement), encoding="utf-8")
PY
	fi

	# Keep per-VM TPM state in an isolated /tmp path. Ubuntu's default swtpm
	# AppArmor profile permits /tmp but denies arbitrary task workspace paths.
	if ! grep -Fq 'TEST_VM_TPM_STATE_DIR:-' "$vm_script"; then
		python3 - "$vm_script" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old = '''RUN_DIR=""
SSH_DIR=""'''
new = '''RUN_DIR=""
TPM_STATE_DIR=""
SSH_DIR=""'''
if text.count(old) != 1:
    raise SystemExit("unexpected Shirudo run.sh state directory declarations")
text = text.replace(old, new)
old = '''	mkdir -p "$RUN_DIR/result" "$RUN_DIR/tpm"
}'''
new = '''	mkdir -p "$RUN_DIR/result"
}'''
if text.count(old) != 1:
    raise SystemExit("unexpected Shirudo run.sh VM state initialization")
text = text.replace(old, new)
old = '''allocate_run_dir
allocate_ssh_access'''
new = '''allocate_run_dir
TPM_STATE_DIR="${TEST_VM_TPM_STATE_DIR:-$RUN_DIR/tpm}"
mkdir -p "$TPM_STATE_DIR"
chmod 0700 "$TPM_STATE_DIR"
allocate_ssh_access'''
if text.count(old) != 1:
    raise SystemExit("unexpected Shirudo run.sh VM allocation sequence")
text = text.replace(old, new)
text = text.replace('"$RUN_DIR/tpm"', '"$TPM_STATE_DIR"')
text = text.replace('${RUN_DIR}/tpm,', '${TPM_STATE_DIR},')
text = text.replace('${RUN_DIR}/tpm/', '${TPM_STATE_DIR}/')
if text.count('TEST_VM_TPM_STATE_DIR:-') != 1 or '"$RUN_DIR/tpm"' in text or '${RUN_DIR}/tpm,' in text or '${RUN_DIR}/tpm/' in text:
    raise SystemExit("failed to redirect Shirudo's TPM state paths")
path.write_text(text, encoding="utf-8")
PY
	fi
	python3 - "$vm_script" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
text = text.replace('dir=${RUN_DIR}/tpm,', 'dir=${TPM_STATE_DIR},')
text = text.replace('path=tpm/swtpm-sock', 'path=${TPM_STATE_DIR}/swtpm-sock')
text = text.replace('file=${RUN_DIR}/swtpm.log,level=20', 'file=${TPM_STATE_DIR}/swtpm-daemon.log,level=20')
text = text.replace('SWTPM_SOCKET="/run/libvirt/qemu/swtpm/${VM_NAME}.sock"', 'SWTPM_SOCKET="${TPM_STATE_DIR}/swtpm-sock"')
text = text.replace('SWTPM_LOG="/var/log/swtpm/libvirt/qemu/${VM_NAME}.log"', 'SWTPM_LOG="${TPM_STATE_DIR}/swtpm-daemon.log"')
if 'dir=${RUN_DIR}/tpm,' in text:
    raise SystemExit("could not redirect Shirudo's swtpm state directory")
if 'path=tpm/swtpm-sock' in text:
    raise SystemExit("could not redirect Shirudo's swtpm control socket")
if 'file=${RUN_DIR}/swtpm.log,level=20' in text:
    raise SystemExit("could not redirect Shirudo's swtpm daemon log")
if text.count('dir=${TPM_STATE_DIR},') != 2:
    raise SystemExit("unexpected Shirudo swtpm state directory declarations")
if text.count('SWTPM_SOCKET="${TPM_STATE_DIR}/swtpm-sock"') != 1 and text.count('path=${TPM_STATE_DIR}/swtpm-sock') != 3:
    raise SystemExit("unexpected Shirudo swtpm control socket declarations")
if text.count('SWTPM_LOG="${TPM_STATE_DIR}/swtpm-daemon.log"') != 1 and text.count('file=${TPM_STATE_DIR}/swtpm-daemon.log,level=20') != 2:
    raise SystemExit("unexpected Shirudo swtpm daemon log declarations")
path.write_text(text, encoding="utf-8")
PY

	# Do not force systemd-pcrphase: Ubuntu's legacy dracut module may be
	# present while its required systemd-pcrphase executable is not.
	export TEST_VM_INITRD_MODULES="${TEST_VM_INITRD_MODULES:-base systemd systemd-initrd dracut-systemd rootfs-block fs-lib udev-rules terminfo shirudo}"

	if ! grep -Fq 'TEST_VM_BUNDLE_OWN_FINGERPRINT:-' "$run_script"; then
		python3 - "$run_script" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old = '''\tfp="$("$TEST_VM_HOST_BUNDLE/root/usr/local/bin/shirudo" bpm key fingerprint \\
\t\t"$TEST_VM_HOST_BUNDLE/fixtures/own.der" 2>/dev/null)" ||
\t\tdie "cannot fingerprint the bundle's own certificate"'''
new = '''\tfp="${TEST_VM_BUNDLE_OWN_FINGERPRINT:-}"
\tif [[ -z "$fp" ]]; then
\t\tfp="$("$TEST_VM_HOST_BUNDLE/root/usr/local/bin/shirudo" bpm key fingerprint \\
\t\t\t"$TEST_VM_HOST_BUNDLE/fixtures/own.der" 2>/dev/null)" ||
\t\t\tdie "cannot fingerprint the bundle's own certificate"
\tfi
\t[[ "$fp" =~ ^[[:xdigit:]]{64}$ ]] ||
\t\tdie "bundle certificate fingerprint is invalid"'''
if text.count(old) != 1:
    raise SystemExit("unexpected Shirudo run.sh certificate fingerprint code")
path.write_text(text.replace(old, new), encoding="utf-8")
PY
	fi

	fingerprint="$(python3 "$fingerprint_script" "$bundle_dir/fixtures/own.der")"
	[[ "$fingerprint" =~ ^[[:xdigit:]]{64}$ ]] || {
		echo "could not compute bundle certificate fingerprint" >&2
		return 1
	}
	export TEST_VM_BUNDLE_OWN_FINGERPRINT="$fingerprint"
}

apply_shirudo_task_kernel_args_compat() {
	local shirudo_root="$1"
	local run_script="$shirudo_root/testing/vm/run.sh"
	[[ -f "$run_script" ]] || {
		echo "Shirudo VM runner is missing: $run_script" >&2
		return 1
	}
	if grep -Fq 'SHIRUDO_TASK_KERNEL_EXTRA_ARGS' "$run_script"; then
		return 0
	fi
	python3 - "$run_script" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
anchor = '''\tKERNEL_LSM_ARGS+=" dm_verity.keyring_unsealed=1 initcall_debug ignore_loglevel"'''
replacement = anchor + '''
	# SHIRUDO_TASK_KERNEL_EXTRA_ARGS: append task-owned virtual-device options.
	if [[ -n "${TEST_VM_KERNEL_EXTRA_ARGS:-}" ]]; then
		KERNEL_LSM_ARGS+=" ${TEST_VM_KERNEL_EXTRA_ARGS}"
	fi'''
if text.count(anchor) != 1:
    raise SystemExit("unexpected Shirudo target kernel argument block")
path.write_text(text.replace(anchor, replacement), encoding="utf-8")
PY
	grep -Fq 'SHIRUDO_TASK_KERNEL_EXTRA_ARGS' "$run_script" || {
		echo "failed to apply task kernel argument compatibility adjustment" >&2
		return 1
	}
}
