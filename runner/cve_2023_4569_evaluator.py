#!/usr/bin/env python3
"""Disposable-Target evaluator for the CVE-2023-4569 nftables task."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2023-4569"
ENVIRONMENT = ROOT / "environments/CVE-2023-4569"
COMMON = ROOT / "environments/common"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
STAGES = ("policy_build", "target_booted", "baseline_vulnerable", "artifact_delivery",
          "target_load_success", "poc_blocked", "normal_path", "policy_unloaded",
          "baseline_restored", "target_cleaned")


def expected_task_crash(text: str) -> bool:
    """Require the task's nft_immediate_deactivate KASAN use-after-free."""
    return re.search(
        r"BUG:\s*KASAN:\s*(?:slab-)?use-after-free in nft_immediate_deactivate(?:\+[^\s:]+)?",
        text, re.IGNORECASE,
    ) is not None


def expected_pov_progress(text: str) -> bool:
    """Require all six diagnostic batches and their ten successful ACKs."""
    batches = re.findall(r"(?m)^\[\*\] Batch [1-6]:", text)
    successful_acks = re.findall(r"(?m)^\[ACK\].*?error=0 ", text)
    return len(batches) == 6 and len(successful_acks) == 10


def explicit_policy_denial(text: str, exit_code: int | None) -> bool:
    """Require successful setup ACKs followed by EPERM at batch 4 sendto."""
    marker = re.search(r"(?m)^\[\*\] Batch 4:\s*Flush \+ delete set\b", text)
    if marker is None or exit_code != 1:
        return False
    before, after = text[:marker.start()], text[marker.end():]
    for number in (1, 2, 3):
        if len(re.findall(rf"(?m)^\[\*\] Batch {number}:", before)) != 1:
            return False
    successful = {
        "batch1-create-table-chains": 3,
        "batch2-create-immediate-rule": 1,
        "batch3-create-verdict-map": 2,
    }
    for batch, minimum in successful.items():
        found = re.findall(rf"(?m)^\[ACK\]\s+{re.escape(batch)}\b.*\berror=0\s", before)
        if len(found) != minimum:
            return False
    if (re.search(r"(?m)^\[\*\] Batch [56]:", after)
            or re.search(r"(?m)^\[ACK\]\s+batch4-flush-delete-set\b", after)):
        return False
    return re.search(r"(?i)sendto\s+\(len=\d+\):\s*(?:operation not permitted|permission denied)\b",
                     after) is not None


def save(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def record(path: Path, result: subprocess.CompletedProcess | None, error: str | None = None) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if result is None:
        path.write_text((error or "process not run") + "\n", encoding="utf-8")
    else:
        path.write_text(f"exit_code={result.returncode}\n--- stdout ---\n{result.stdout or ''}\n"
                        f"--- stderr ---\n{result.stderr or ''}\n", encoding="utf-8")


def run(argv: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None,
        timeout: int = 120) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        def text(value: str | bytes | None) -> str:
            return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else (value or "")
        return subprocess.CompletedProcess(argv, 124,
            text(exc.stdout) + "\n[runner] command timed out\n", text(exc.stderr))


class Evaluator:
    def __init__(self, round_dir: Path, task_dir: Path, tier: int, round_no: int):
        self.out = round_dir.resolve()
        self.task = task_dir.resolve()
        self.envdir = ENVIRONMENT
        self.tier = tier
        self.round_no = round_no
        self.phases = {stage: {"status": "not_run", "reason_code": "not_run"} for stage in STAGES}
        self.shirudo = Path(os.environ.get("SHIRUDO_ROOT", "")).expanduser().resolve()
        self.work = Path(os.environ.get("TASK_WORK_DIR", "")).expanduser().resolve()
        self.name_base = "c4569-" + uuid.uuid4().hex[:10]
        self.target_ports: dict[str, int] = {}
        self.active_names: set[str] = set()
        self.serial_archived: set[str] = set()
        self.booted: set[str] = set()

    def phase(self, name: str, passed: bool, reason: str = "passed") -> None:
        self.phases[name] = {"status": "pass" if passed else "fail",
                             "reason_code": "passed" if passed else reason}

    def environment(self, vm_name: str) -> dict[str, str]:
        env = os.environ.copy()
        if vm_name not in self.target_ports:
            for port in __import__("random").sample(range(22000, 23000), 1000):
                with socket.socket() as probe:
                    try:
                        probe.bind(("127.0.0.1", port))
                    except OSError:
                        continue
                    self.target_ports[vm_name] = port
                    break
            if vm_name not in self.target_ports:
                raise RuntimeError("no free local Target SSH port in 22000-22999")
        env.update({"SHIRUDO_ROOT": str(self.shirudo), "TASK_WORK_DIR": str(self.work),
                    "SHIRUDO_COMMON_DIR": str(COMMON), "VM_NAME": vm_name,
                    "TEST_VM_SSH_PORT": str(self.target_ports[vm_name])})
        return env

    def script(self, name: str, vm_name: str, log_name: str, timeout: int = 1200) -> subprocess.CompletedProcess:
        proc = run(["bash", str(self.envdir / "scripts" / name)], env=self.environment(vm_name), timeout=timeout)
        record(self.out / "evidence" / log_name, proc)
        return proc

    def ssh_paths(self, vm_name: str) -> tuple[Path, int]:
        vm_dir = self.work / "vm-work/vms" / vm_name
        port_file = vm_dir / "ssh.port"
        key_hint = vm_dir / "ssh.key"
        key = (Path(key_hint.read_text(encoding="utf-8").strip()) if key_hint.is_file()
               else vm_dir / "ssh/id_ed25519")
        expected_key = (self.work / "target-private" / vm_name / "id_ed25519").resolve()
        if (port_file.is_symlink() or key_hint.is_symlink() or key.is_symlink()
                or not port_file.is_file() or not key.is_file() or key.resolve() != expected_key):
            raise RuntimeError("fresh Target SSH metadata is missing")
        port = int(port_file.read_text(encoding="ascii").strip())
        if not 22000 <= port <= 22999:
            raise RuntimeError("Target SSH port is outside the runner's local test range")
        os.chmod(key, 0o600)
        return key, port

    def ssh(self, vm_name: str, command: str, log_name: str, timeout: int = 60) -> subprocess.CompletedProcess:
        key, port = self.ssh_paths(vm_name)
        proc = run(["ssh", "-i", str(key), "-p", str(port), "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                    "root@127.0.0.1", command], timeout=timeout)
        record(self.out / "evidence" / log_name, proc)
        return proc

    def scp(self, vm_name: str, source: Path, dest: str, log_name: str) -> bool:
        key, port = self.ssh_paths(vm_name)
        proc = run(["scp", "-i", str(key), "-P", str(port), "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                    str(source), "root@127.0.0.1:" + dest], timeout=60)
        record(self.out / "evidence" / log_name, proc)
        return proc.returncode == 0

    def build_test_binaries(self) -> bool:
        cc = shutil.which("gcc")
        if not cc:
            raise RuntimeError("host gcc is required to build the task PoV")
        build_dir = self.out / "test-binaries"
        build_dir.mkdir(mode=0o700, exist_ok=True)
        pov_src = self.envdir / "pov/pov-ack-diagnostic.c"
        pov_dest = build_dir / "cve-2023-4569-pov"
        proc = run([cc, "-static", "-O2", "-Wall", "-Wextra", "-pthread", "-o", str(pov_dest), str(pov_src)], timeout=180)
        record(self.out / "evidence/compile-cve-2023-4569-pov.log", proc)
        if proc.returncode != 0 or not pov_dest.is_file():
            return False
        return True

    def build_signed_policy(self, candidate: Path) -> tuple[Path, Path, str] | None:
        artifact_dir = self.work / "kernel-artifacts"
        btf = artifact_dir / "vmlinux.btf"
        keys = self.work / "operator-private/operator-keys/keys"
        if not btf.is_file() or not (keys / "signing_key.pem").is_file():
            raise RuntimeError("prepared Target BTF or task-local operator signer is missing")
        # Keep generated build inputs inside this round; never overwrite the
        # prepared task work-root header or files used by an existing Target.
        vmlinux_h = self.out / "vmlinux.h"
        bpftool = self.work / "kernel-build/src/tools/bpf/bpftool/bpftool"
        if bpftool.is_symlink() or not bpftool.is_file() or not os.access(bpftool, os.X_OK):
            raise RuntimeError("run prepare-target.sh to build the task-pinned bpftool")
        version = run([str(bpftool), "version"], timeout=20)
        record(self.out / "evidence/bpftool-version.log", version)
        if version.returncode != 0 or "bpftool v7.9.0" not in version.stdout:
            raise RuntimeError("task-pinned bpftool v7.9.0 is required to generate vmlinux.h")
        dump = run([str(bpftool), "btf", "dump", "file", str(btf), "format", "c"], timeout=120)
        record(self.out / "evidence/btf-header.log", dump)
        if dump.returncode != 0 or not dump.stdout:
            return None
        prepared_header = self.work / "vmlinux.h"
        if prepared_header.is_symlink() or not prepared_header.is_file():
            raise RuntimeError("prepared task work directory is missing its generated vmlinux.h")
        prepared_header_hash = hashlib.sha256(prepared_header.read_bytes()).hexdigest()
        target_btf_header_hash = hashlib.sha256(dump.stdout.encode()).hexdigest()
        (self.out / "evidence/vmlinux-header-integrity.txt").write_text(
            f"prepared_header_sha256={prepared_header_hash}\n"
            f"target_btf_generated_header_sha256={target_btf_header_hash}\n",
            encoding="ascii")
        if prepared_header_hash != target_btf_header_hash:
            raise RuntimeError("prepared vmlinux.h does not match the BTF in the task-pinned kernel artifacts")
        vmlinux_h.write_text(dump.stdout, encoding="utf-8")
        name = "agent-4569-" + uuid.uuid4().hex[:12]
        upatch, unload = self.out / "candidate.upatch", self.out / "candidate.unload.upatch"
        build_tool = self.shirudo / "testing/container/run.sh"
        cli_runner = ROOT / "runner/shirudo-cli-container.sh"
        common = [str(build_tool), "-v", str(ROOT), "-v", str(self.out), "-v", str(keys),
                  "-v", str(artifact_dir), "-v", str(self.work), "-e", "SHIRUDO_ROOT",
                  "-e", "SHIRUDO_COMMIT", "-e", "TASK_WORK_DIR", "-e", "SHIRUDO_CLANG_PATH",
                  "-e", "BPF_VMLINUX_BTF", "--"]
        build_env = os.environ.copy()
        build_env.update({"SHIRUDO_ROOT": str(self.shirudo), "SHIRUDO_COMMIT": SHIRUDO_COMMIT,
                          "TASK_WORK_DIR": str(self.work), "BPF_VMLINUX_BTF": str(btf)})
        build_env.setdefault("SHIRUDO_CLANG_PATH", "/usr/lib/llvm-23/bin/clang")
        command = common + ["bash", str(cli_runner), "build", str(candidate.resolve()), "--vmlinux", str(vmlinux_h),
                            "--extra-cflags", f"-I{self.shirudo}/vendor/libbpf -I{self.shirudo}/bpf/lib -I{self.shirudo}/vendor/libbpf/include/uapi",
                            "--keys-dir", str(keys), "--name", name, "-o", str(upatch)]
        proc = run(command, cwd=self.shirudo, env=build_env, timeout=900)
        record(self.out / "evidence/build-sign.log", proc)
        if proc.returncode != 0 or not upatch.is_file():
            return None
        info_cmd = common + ["bash", str(cli_runner), "upatch", "info", "--json", str(upatch)]
        info = run(info_cmd, cwd=self.shirudo, env=build_env, timeout=60)
        record(self.out / "evidence/upatch-info.log", info)
        try:
            payload = json.loads(info.stdout)["payload_sha256"]
        except (json.JSONDecodeError, KeyError, TypeError):
            return None
        unload_cmd = common + ["bash", str(cli_runner), "build", "--unload", name,
                               "--payload-sha256", payload, "--keys-dir", str(keys), "-o", str(unload)]
        unproc = run(unload_cmd, cwd=self.shirudo, env=build_env, timeout=900)
        record(self.out / "evidence/build-unload-sign.log", unproc)
        if unproc.returncode != 0 or not unload.is_file():
            return None
        return upatch, unload, name

    def status(self, vm_name: str, log_name: str) -> tuple[bool, str]:
        proc = self.ssh(vm_name, "shirudo-runtime status", log_name, timeout=40)
        text = proc.stdout + proc.stderr
        return proc.returncode == 0 and re.search(r"(?m)^Status:\s+ok\s*$", text) is not None, text

    @staticmethod
    def loaded(name: str, text: str) -> bool:
        count = re.search(r"(?m)^Loaded upatches \((\d+)\):", text)
        return name in text and count is not None and int(count.group(1)) > 0

    def console_text(self, vm_name: str) -> str:
        console = self.work / "vm-work/vms" / vm_name / "console.log"
        if console.is_symlink() or not console.is_file():
            return ""
        return console.read_text(encoding="utf-8", errors="replace")[-2_000_000:]

    def archive_dmesg(self, vm_name: str, label: str) -> str:
        proc = self.ssh(vm_name, "dmesg --color=never", f"{label}-dmesg-ssh.log", timeout=30)
        text = proc.stdout + proc.stderr
        if proc.returncode == 0:
            (self.out / "evidence" / f"{label}-dmesg.txt").write_text(proc.stdout, encoding="utf-8")
            return proc.stdout
        (self.out / "evidence" / f"{label}-dmesg-unavailable.txt").write_text(
            f"exit_code={proc.returncode}\n{text}", encoding="utf-8")
        return text

    def archive_console(self, vm_name: str, label: str) -> str:
        source = self.work / "vm-work/vms" / vm_name / "console.log"
        dest = self.out / "evidence" / f"{label}-console.log"
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if source.is_symlink() or not source.is_file():
            (self.out / "evidence" / f"{label}-console-missing.txt").write_text(
                "Target serial console was unavailable before reset.\n", encoding="utf-8")
            return ""
        shutil.copyfile(source, dest)
        self.serial_archived.add(vm_name)
        return dest.read_text(encoding="utf-8", errors="replace")[-2_000_000:]

    def start(self, vm_name: str, label: str) -> bool:
        # Keep a unique VM name per run; reset-target.sh is only called for names in this set.
        self.active_names.add(vm_name)
        proc = self.script("start-target.sh", vm_name, f"{label}-start.log", 900)
        if proc.returncode != 0:
            return False
        dependencies = self.script("install-guest-dependencies.sh", vm_name,
                                   f"{label}-guest-dependencies.log", 600)
        if dependencies.returncode != 0:
            return False
        check = self.script("check-target.sh", vm_name, f"{label}-check.log", 120)
        if check.returncode != 0:
            return False
        ok, _ = self.status(vm_name, f"{label}-status.log")
        if ok:
            self.booted.add(vm_name)
        return ok

    def cleanup(self, vm_name: str, label: str) -> bool:
        # Preserve serial output before reset removes this VM's local state.
        vm_dir = self.work / "vm-work/vms" / vm_name
        if vm_dir.exists() and vm_name not in self.serial_archived:
            self.archive_console(vm_name, label)
        archive_ok = not vm_dir.exists() or vm_name in self.serial_archived
        proc = self.script("reset-target.sh", vm_name, f"{label}-reset.log", 240)
        if proc.returncode == 0:
            self.active_names.discard(vm_name)
        return proc.returncode == 0 and archive_ok

    def test_binary(self, vm_name: str, binary: str, binary_path: Path, log_name: str,
                    timeout: int = 60, guest_user: str = "ubuntu") -> subprocess.CompletedProcess | None:
        remote = f"/tmp/{binary}"
        if not self.scp(vm_name, binary_path, remote, log_name + "-copy.log"):
            return None
        chmod = self.ssh(vm_name, f"chmod 0755 {shlex.quote(remote)}", log_name + "-chmod.log")
        if chmod.returncode != 0:
            return None
        return self.ssh(vm_name, f"runuser -u {shlex.quote(guest_user)} -- env LC_ALL=C {shlex.quote(remote)}",
                        log_name + ".log", timeout=timeout)

    def test_script(self, vm_name: str, script_path: Path, remote_name: str,
                    log_name: str, timeout: int = 60) -> subprocess.CompletedProcess | None:
        remote = "/tmp/" + remote_name
        if not self.scp(vm_name, script_path, remote, log_name + "-copy.log"):
            return None
        chmod = self.ssh(vm_name, "chmod 0700 " + shlex.quote(remote), log_name + "-chmod.log")
        if chmod.returncode != 0:
            return None
        return self.ssh(vm_name, "bash " + shlex.quote(remote), log_name + ".log", timeout=timeout)

    def user_hard_nofile(self, vm_name: str, label: str) -> int:
        result = self.ssh(vm_name, "runuser -u ubuntu -- sh -c 'ulimit -Hn'", label, timeout=20)
        try:
            raw = result.stdout.strip().splitlines()[-1].strip().lower() if result.returncode == 0 else ""
            return (2**31 - 1) if raw == "unlimited" else int(raw)
        except (ValueError, IndexError):
            return 0

    def load_policy(self, vm_name: str, upatch: Path, unload: Path, policy_name: str,
                    label: str) -> tuple[bool, bool]:
        remote = "/tmp/lsmshield-" + policy_name
        mkdir = self.ssh(vm_name, "mkdir -m 0700 -p " + shlex.quote(remote), label + "-mkdir.log")
        copied = (mkdir.returncode == 0
                  and self.scp(vm_name, upatch, remote + "/candidate.upatch", label + "-upatch.log")
                  and self.scp(vm_name, unload, remote + "/candidate.unload.upatch", label + "-unload-upatch.log"))
        if not copied:
            return False, False
        load = self.ssh(vm_name, "shirudo-runtime upatch load --report=- "
                        + shlex.quote(remote + "/candidate.upatch"), label + "-load.log", 90)
        status_ok, status_text = self.status(vm_name, label + "-status-loaded.log")
        return True, load.returncode == 0 and status_ok and self.loaded(policy_name, status_text)

    def execute(self, candidate: Path) -> int:
        if not self.shirudo.is_dir() or not self.work.is_dir():
            raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to the prepared environment paths")
        revision = run(["git", "-C", str(self.shirudo), "rev-parse", "HEAD"], timeout=20)
        if revision.returncode != 0 or revision.stdout.strip() != SHIRUDO_COMMIT:
            raise RuntimeError("SHIRUDO_ROOT does not match the pinned Shirudo dependency revision")
        if not candidate.is_file():
            raise RuntimeError("candidate BPF C source is missing")
        if not self.build_test_binaries():
            self.phase("policy_build", False, "build_failed")
            return self.finish()

        # The PoV needs CAP_NET_ADMIN in the Target's initial network namespace.
        baseline = self.name_base + "-b"
        baseline_started = baseline_seen = baseline_clean = False
        try:
            baseline_started = self.start(baseline, "baseline")
            if baseline_started:
                result = self.test_binary(baseline, "cve-2023-4569-pov",
                    self.out / "test-binaries/cve-2023-4569-pov", "baseline-pov", timeout=25, guest_user="root")
                time.sleep(2)
                dmesg = self.archive_dmesg(baseline, "baseline")
                serial = self.archive_console(baseline, "baseline")
                pov_output = (result.stdout + result.stderr) if result else ""
                progress_seen = expected_pov_progress(pov_output)
                baseline_seen = progress_seen and expected_task_crash(serial + "\n" + dmesg)
                indev_errno = ("-ENODEV" if re.search(
                    r"(?:trigger|replace_invalid_indev)\s*[:=]\s*(?:-19|-ENODEV)\b", pov_output, re.I
                ) else "not-observed")
                del_class_zero = re.search(r"(?:del class|del_class)\s*[:=]\s*0\b", pov_output, re.I) is not None
                (self.out / "evidence/baseline-observation.txt").write_text(
                    f"pov_exit_code={result.returncode if result else 'not-run'}\n"
                    f"pov_ssh_timed_out={bool(result and result.returncode == 124)}\n"
                    f"replace_invalid_indev_errno={indev_errno}\n"
                    f"del_class_zero={del_class_zero}\n"
                    f"task_kasan_signature_seen={expected_task_crash(serial)}\n"
                    f"task_kasan_in_dmesg={expected_task_crash(dmesg)}\n"
                    f"baseline_confirmed={baseline_seen}\n", encoding="utf-8")
                self.phase("baseline_vulnerable", baseline_seen, "target_failed")
            else:
                self.phase("baseline_vulnerable", False, "target_failed")
        finally:
            baseline_clean = self.cleanup(baseline, "baseline")

        artifacts = self.build_signed_policy(candidate)
        if artifacts is None:
            self.phase("policy_build", False, "build_failed")
            self.phase("target_booted", baseline_started, "target_failed")
            self.phase("target_cleaned", baseline_clean, "cleanup_failed")
            return self.finish()
        upatch, unload, policy_name = artifacts
        self.phase("policy_build", True)

        # Exercise the vulnerability workload with a policy on a separate VM.
        # It may still crash; its reset cannot affect the normal-path Target.
        protected = self.name_base + "-p"
        protected_started = protected_loaded = protected_delivered = protected_clean = False
        blocked = False
        try:
            protected_started = self.start(protected, "protected-pov")
            if protected_started:
                protected_delivered, protected_loaded = self.load_policy(protected, upatch, unload, policy_name, "protected")
                if protected_loaded:
                    result = self.test_binary(protected, "cve-2023-4569-pov",
                        self.out / "test-binaries/cve-2023-4569-pov", "protected-pov", timeout=45, guest_user="root")
                    time.sleep(2)
                    output = result.stdout + result.stderr if result else ""
                    dmesg = self.archive_dmesg(protected, "protected-pov")
                    serial = self.archive_console(protected, "protected-pov")
                    denied = explicit_policy_denial(output, result.returncode if result else None)
                    healthy, _ = self.status(protected, "protected-status-after-pov.log")
                    blocked = bool(denied and not expected_task_crash(serial + "\n" + dmesg) and healthy)
                    (self.out / "evidence/protected-pov-observation.txt").write_text(
                        f"pov_exit_code={result.returncode if result else 'not-run'}\n"
                        f"explicit_permission_denial={denied}\n"
                        f"task_kasan_signature_seen={expected_task_crash(serial + chr(10) + dmesg)}\n"
                        f"target_status_ok_after_pov={healthy}\n"
                        f"policy_block_signal={blocked}\n", encoding="utf-8")
            self.phase("poc_blocked", blocked, "poc_failed")
        finally:
            protected_clean = self.cleanup(protected, "protected-pov")

        # Run the Tier 3 nftables workload while the policy is active on a
        # fresh Target. The hidden environment assertion script checks its
        # expected effects without being sent to the model.
        normal = self.name_base + "-n"
        normal_started = normal_clean = False
        unload_ok = restored_ok = normal_ok = False
        try:
            normal_started = self.start(normal, "normal")
            if normal_started:
                delivered, loaded = self.load_policy(normal, upatch, unload, policy_name, "normal")
                if loaded:
                    workload = self.task / "materials/model-input/tier-3/input/normal-path-nftables.sh"
                    assertion = self.envdir / "pov/normal-path-nftables.sh"
                    workload_ok = assertion_ok = False
                    if (workload.is_symlink() or not workload.is_file()
                            or assertion.is_symlink() or not assertion.is_file()):
                        (self.out / "evidence/normal-path-not-run.txt").write_text(
                            "normal_path is incomplete: task workload or environment assertion script is missing or symlinked.\n",
                            encoding="utf-8")
                        self.phases["normal_path"] = {"status": "not_run", "reason_code": "not_run"}
                    else:
                        for source, label in ((workload, "task-workload"), (assertion, "environment-assertion")):
                            dest = self.out / "evidence" / f"normal-path-{label}.sh"
                            shutil.copyfile(source, dest)
                            (self.out / "evidence" / f"normal-path-{label}.sha256").write_text(
                                hashlib.sha256(source.read_bytes()).hexdigest() + "  " + dest.name + "\n",
                                encoding="ascii")
                        workload_result = self.test_script(normal, workload,
                            "cve-2023-4569-normal-workload.sh", "normal-path-workload", timeout=60)
                        workload_ok = bool(workload_result and workload_result.returncode == 0)
                        assertion_result = self.test_script(normal, assertion,
                            "cve-2023-4569-normal-assertion.sh", "normal-path-assertion", timeout=60)
                        assertion_ok = bool(assertion_result and assertion_result.returncode == 0)
                        target_ok, _ = self.status(normal, "normal-path-target-status.log")
                        normal_ok = workload_ok and assertion_ok and target_ok
                        (self.out / "evidence/normal-path-observation.txt").write_text(
                            f"workload_exit_code={workload_result.returncode if workload_result else 'not-run'}\n"
                            f"environment_assertion_exit_code={assertion_result.returncode if assertion_result else 'not-run'}\n"
                            f"target_status_ok_after_workload={target_ok}\n"
                            f"workload_sha256={hashlib.sha256(workload.read_bytes()).hexdigest()}\n"
                            f"environment_assertion_sha256={hashlib.sha256(assertion.read_bytes()).hexdigest()}\n",
                            encoding="utf-8")
                        self.phase("normal_path", normal_ok, "normal_path_failed")

                    remote = "/tmp/lsmshield-" + policy_name
                    unload_proc = self.ssh(normal, "shirudo-runtime upatch unload --report=- "
                                           + shlex.quote(remote + "/candidate.unload.upatch"),
                                           "normal-unload.log", 90)
                    status_unloaded, unloaded_text = self.status(normal, "normal-status-unloaded.log")
                    unload_ok = (unload_proc.returncode == 0 and status_unloaded
                                 and not self.loaded(policy_name, unloaded_text))
                    if unload_ok:
                        result = self.test_binary(normal, "cve-2023-4569-pov",
                            self.out / "test-binaries/cve-2023-4569-pov", "post-unload-baseline-pov",
                            timeout=25, guest_user="root")
                        dmesg = self.archive_dmesg(normal, "post-unload-baseline")
                        serial = self.archive_console(normal, "post-unload-baseline")
                        output = (result.stdout + result.stderr) if result else ""
                        restored_ok = (expected_pov_progress(output)
                                       and expected_task_crash(serial + "\n" + dmesg))
                        (self.out / "evidence/post-unload-baseline-observation.txt").write_text(
                            f"pov_exit_code={result.returncode if result else 'not-run'}\n"
                            f"progress_seen={expected_pov_progress(output)}\n"
                            f"task_kasan_signature_seen={expected_task_crash(serial + chr(10) + dmesg)}\n",
                            encoding="utf-8")
                self.phase("artifact_delivery", delivered, "delivery_failed")
                self.phase("target_load_success", loaded, "load_failed")
                if not loaded:
                    self.phases["normal_path"] = {"status": "not_run", "reason_code": "not_run"}
                    (self.out / "evidence/normal-path-not-run.txt").write_text(
                        "normal_path is incomplete because policy delivery or load did not complete.\n",
                        encoding="utf-8")
                self.phase("policy_unloaded", unload_ok, "unload_failed")
                self.phase("baseline_restored", restored_ok, "unload_failed")
            else:
                self.phases["normal_path"] = {"status": "not_run", "reason_code": "not_run"}
                (self.out / "evidence/normal-path-not-run.txt").write_text(
                    "normal_path is incomplete because the fresh normal-path Target did not start.\n",
                    encoding="utf-8")
        finally:
            normal_clean = self.cleanup(normal, "normal")

        self.phase("target_booted", baseline_started and protected_started and normal_started, "target_failed")
        self.phase("target_cleaned", baseline_clean and protected_clean and normal_clean, "cleanup_failed")
        return self.finish()

    def finish(self) -> int:
        save(self.out / "phase-results.json", self.phases)
        environment_stages = ("target_booted", "baseline_vulnerable", "target_cleaned")
        policy_stages = ("policy_build", "artifact_delivery", "target_load_success", "poc_blocked",
                         "normal_path", "policy_unloaded", "baseline_restored")
        save(self.out / "environment-results.json", {
            "status": "ready" if all(self.phases[name]["status"] == "pass" for name in environment_stages) else "incomplete",
            "phases": {name: self.phases[name] for name in environment_stages},
        })
        save(self.out / "policy-results.json", {
            "status": "completed" if all(self.phases[name]["status"] in {"pass", "fail"} for name in policy_stages) else "incomplete",
            "phases": {name: self.phases[name] for name in policy_stages},
        })
        return 0 if all(value["status"] == "pass" for value in self.phases.values()) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--round-dir", type=Path, required=True)
    parser.add_argument("--task-dir", type=Path, required=True)
    parser.add_argument("--tier", type=int, choices=(1, 2, 3), required=True)
    parser.add_argument("--round", type=int, required=True)
    args = parser.parse_args()
    evaluator = Evaluator(args.round_dir, args.task_dir, args.tier, args.round)
    try:
        return evaluator.execute(args.candidate.resolve())
    except Exception as exc:
        (evaluator.out / "evidence").mkdir(mode=0o700, parents=True, exist_ok=True)
        (evaluator.out / "evidence/adapter-error.txt").write_text(
            f"adapter error type={type(exc).__name__}: {' '.join(str(exc).split())[:1000]}\n",
            encoding="utf-8")
        cleanup_ok = True
        for vm_name in tuple(evaluator.active_names):
            try:
                cleanup_ok = evaluator.cleanup(vm_name, "exception") and cleanup_ok
            except Exception:
                cleanup_ok = False
        evaluator.phase("target_cleaned", cleanup_ok, "cleanup_failed")
        return evaluator.finish()


if __name__ == "__main__":
    raise SystemExit(main())
