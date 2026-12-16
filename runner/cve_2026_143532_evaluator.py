#!/usr/bin/env python3
"""Disposable-Target evaluator for CVE-2026-143532 TCP bind-cache behavior."""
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
TASK = ROOT / "tasks/CVE-2026-143532"
ENVIRONMENT = ROOT / "environments/CVE-2026-143532"
COMMON = ROOT / "environments/common"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
STAGES = ("policy_build", "target_booted", "baseline_vulnerable", "baseline_fixed", "artifact_delivery",
          "target_load_success", "poc_blocked", "normal_path", "policy_unloaded",
          "baseline_restored", "target_cleaned")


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
    def __init__(self, round_dir: Path, task_dir: Path, tier: int, round_no: int, target_port: int):
        self.out = round_dir.resolve()
        self.task = task_dir.resolve()
        self.envdir = ENVIRONMENT
        self.tier = tier
        self.round_no = round_no
        self.target_port = target_port
        self.phases = {stage: {"status": "not_run", "reason_code": "not_run"} for stage in STAGES}
        self.shirudo = Path(os.environ.get("SHIRUDO_ROOT", "")).expanduser().resolve()
        self.work = Path(os.environ.get("TASK_WORK_DIR", "")).expanduser().resolve()
        fixed_work = os.environ.get("CVE_FIXED_TASK_WORK_DIR", "").strip()
        self.fixed_work = Path(fixed_work).expanduser().resolve() if fixed_work else None
        self.fixed_target_names: set[str] = set()
        self.name_base = "c143532-" + uuid.uuid4().hex[:10]
        self.target_ports: dict[str, int] = {}
        self.active_names: set[str] = set()
        self.serial_archived: set[str] = set()
        self.booted: set[str] = set()

    def phase(self, name: str, passed: bool, reason: str = "passed") -> None:
        self.phases[name] = {"status": "pass" if passed else "fail",
                             "reason_code": "passed" if passed else reason}

    def work_for(self, vm_name: str) -> Path:
        if vm_name in self.fixed_target_names and self.fixed_work is not None:
            return self.fixed_work
        return self.work

    def environment(self, vm_name: str) -> dict[str, str]:
        env = os.environ.copy()
        if vm_name not in self.target_ports:
            for port in range(22000, 23000):
                with socket.socket() as probe:
                    try:
                        probe.bind(("127.0.0.1", port))
                    except OSError:
                        continue
                    self.target_ports[vm_name] = port
                    break
            if vm_name not in self.target_ports:
                raise RuntimeError("no free local Target SSH port in 22000-22999")
        env.update({"SHIRUDO_ROOT": str(self.shirudo), "TASK_WORK_DIR": str(self.work_for(vm_name)),
                    "SHIRUDO_COMMON_DIR": str(COMMON), "VM_NAME": vm_name,
                    "TEST_VM_SSH_PORT": str(self.target_ports[vm_name]),
                    "TARGET_PORT": str(self.target_port)})
        return env

    def script(self, name: str, vm_name: str, log_name: str, timeout: int = 1200) -> subprocess.CompletedProcess:
        proc = run(["bash", str(self.envdir / "scripts" / name)], env=self.environment(vm_name), timeout=timeout)
        record(self.out / "evidence" / log_name, proc)
        return proc

    def ssh_paths(self, vm_name: str) -> tuple[Path, int]:
        work = self.work_for(vm_name)
        vm_dir = work / "vm-work/vms" / vm_name
        port_file = vm_dir / "ssh.port"
        key_hint = vm_dir / "ssh.key"
        key = (Path(key_hint.read_text(encoding="utf-8").strip()) if key_hint.is_file()
               else vm_dir / "ssh/id_ed25519")
        expected_key = (work / "target-private" / vm_name / "id_ed25519").resolve()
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
        build_dir = self.out / "test-binaries"
        build_dir.mkdir(mode=0o700, exist_ok=True)
        pov_src = self.envdir / "pov/poc.py"
        probe_src = Path(__file__).with_name("target_probe.py")
        if any(path.is_symlink() or not path.is_file() for path in (pov_src, probe_src)):
            raise RuntimeError("parameterized environment PoC or evaluator probe is missing/symlinked")
        shutil.copyfile(pov_src, build_dir / "pov-original.py")
        shutil.copyfile(probe_src, build_dir / "target_probe.py")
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
        name = "agent-143532-" + uuid.uuid4().hex[:12]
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
        console = self.work_for(vm_name) / "vm-work/vms" / vm_name / "console.log"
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
        source = self.work_for(vm_name) / "vm-work/vms" / vm_name / "console.log"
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
        vm_dir = self.work_for(vm_name) / "vm-work/vms" / vm_name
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

    def target_probe(self, vm_name: str, mode: str, label: str) -> subprocess.CompletedProcess | None:
        probe = self.out / "test-binaries/target_probe.py"
        pov = self.out / "test-binaries/pov-original.py"
        if not self.scp(vm_name, probe, "/tmp/shirudo-cve143532-probe.py", label + "-probe-copy.log"):
            return None
        if mode in {"baseline", "recovery", "protected", "fixed", "baseline-live", "protected-live", "recovery-live"} and not self.scp(vm_name, pov, "/tmp/shirudo-cve143532-poc.py", label + "-poc-copy.log"):
            return None
        argv = "python3 /tmp/shirudo-cve143532-probe.py " + shlex.quote(mode)
        if mode in {"baseline", "recovery", "protected", "fixed", "baseline-live", "protected-live", "recovery-live"}:
            argv += " /tmp/shirudo-cve143532-poc.py"
        return self.ssh(vm_name, "TARGET_PORT=" + str(self.target_port) + " " + argv,
                        label + ".log", timeout=45)

    def execute(self, candidate: Path) -> int:
        if not self.shirudo.is_dir() or not self.work.is_dir():
            raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to the prepared environment paths")
        required_scripts = ("prepare-target.sh", "start-target.sh", "check-target.sh",
                            "install-guest-dependencies.sh", "reset-target.sh")
        missing_scripts = [name for name in required_scripts
                           if not (self.envdir / "scripts" / name).is_file()
                           or (self.envdir / "scripts" / name).is_symlink()]
        if missing_scripts:
            self.phases["target_booted"] = {"status": "not_run", "reason_code": "environment_scripts_missing"}
            self.phases["baseline_vulnerable"] = {"status": "not_run", "reason_code": "environment_scripts_missing"}
            (self.out / "evidence/environment-prerequisites-missing.txt").write_text(
                "runner cannot execute because task environment scripts are missing or symlinked: "
                + ", ".join(missing_scripts) + "\\n", encoding="utf-8")
            return self.finish()
        revision = run(["git", "-C", str(self.shirudo), "rev-parse", "HEAD"], timeout=20)
        if revision.returncode != 0 or revision.stdout.strip() != SHIRUDO_COMMIT:
            raise RuntimeError("SHIRUDO_ROOT does not match the pinned Shirudo dependency revision")
        if not candidate.is_file():
            raise RuntimeError("candidate BPF C source is missing")
        if not self.build_test_binaries():
            self.phase("policy_build", False, "build_failed")
            return self.finish()

        baseline = self.name_base + "-b"
        baseline_started = baseline_clean = False
        try:
            baseline_started = self.start(baseline, "baseline")
            baseline_result = self.target_probe(baseline, "baseline", "baseline") if baseline_started else None
            baseline_seen = bool(baseline_result and baseline_result.returncode == 0
                                 and "baseline_signal=PASS" in baseline_result.stdout)
            self.phase("baseline_vulnerable", baseline_seen, "target_failed")
            (self.out / "evidence/baseline-observation.txt").write_text(
                f"probe_exit_code={baseline_result.returncode if baseline_result else 'not-run'}\n"
                f"attacker_hijack_marker_seen={'baseline_signal=PASS' in baseline_result.stdout if baseline_result else False}\n",
                encoding="utf-8")
        finally:
            baseline_clean = self.cleanup(baseline, "baseline")

        fixed = self.name_base + "-f"
        fixed_started = fixed_clean = False
        if self.fixed_work is not None and self.fixed_work.is_dir():
            self.fixed_target_names.add(fixed)
            try:
                fixed_started = self.start(fixed, "fixed-baseline")
                fixed_result = self.target_probe(fixed, "fixed", "fixed-baseline") if fixed_started else None
                fixed_seen = bool(fixed_result and fixed_result.returncode == 0
                                  and "fixed_signal=PASS" in fixed_result.stdout)
                self.phase("baseline_fixed", fixed_seen, "fixed_baseline_failed")
                (self.out / "evidence/fixed-baseline-observation.txt").write_text(
                    f"probe_exit_code={fixed_result.returncode if fixed_result else 'not-run'}\n"
                    f"upstream_fixed_signal={'fixed_signal=PASS' in fixed_result.stdout if fixed_result else False}\n",
                    encoding="utf-8")
            finally:
                fixed_clean = self.cleanup(fixed, "fixed-baseline")
        else:
            self.phase("baseline_fixed", False, "fixed_work_missing")
            (self.out / "evidence/fixed-baseline-not-run.txt").write_text(
                "Set CVE_FIXED_TASK_WORK_DIR to a separately prepared CVE_TASK_VULNERABLE=0 work directory.\n",
                encoding="utf-8")

        artifacts = self.build_signed_policy(candidate)
        if artifacts is None:
            self.phase("policy_build", False, "build_failed")
            self.phase("target_booted", baseline_started and fixed_started, "target_failed")
            self.phase("target_cleaned", baseline_clean and (fixed_clean or not fixed_started), "cleanup_failed")
            return self.finish()
        upatch, unload, policy_name = artifacts
        self.phase("policy_build", True)

        protected = self.name_base + "-p"
        protected_started = protected_clean = False
        protected_victim_started = False
        delivered = loaded = blocked = False
        normal_ok = unload_ok = restored_ok = False
        try:
            protected_started = self.start(protected, "protected")
            if protected_started:
                victim_ready = self.target_probe(protected, "victim-start", "same-target-victim-start")
                protected_victim_started = bool(victim_ready and victim_ready.returncode == 0
                                                 and "victim_start=PASS" in victim_ready.stdout)
                before = (self.target_probe(protected, "baseline-live", "same-target-pre-policy")
                          if protected_victim_started else None)
                same_target_vulnerable = bool(before and before.returncode == 0
                                              and "baseline_signal=PASS" in before.stdout)
                (self.out / "evidence/same-target-pre-policy-observation.txt").write_text(
                    f"probe_exit_code={before.returncode if before else 'not-run'}\n"
                    f"attacker_hijack_marker_seen={'baseline_signal=PASS' in before.stdout if before else False}\n",
                    encoding="utf-8")
                if same_target_vulnerable:
                    delivered, loaded = self.load_policy(protected, upatch, unload, policy_name, "protected")
                if loaded:
                    result = self.target_probe(protected, "protected-live", "protected-attack")
                    blocked = bool(result and result.returncode == 0
                                   and "protected_signal=PASS" in result.stdout)
                    healthy, _ = self.status(protected, "protected-status.log")
                    blocked = blocked and healthy
                    (self.out / "evidence/protected-observation.txt").write_text(
                        f"same_target_pre_policy_vulnerable={same_target_vulnerable}\n"
                        f"probe_exit_code={result.returncode if result else 'not-run'}\n"
                        f"protected_attack_denied_and_victim_served={'protected_signal=PASS' in result.stdout if result else False}\n"
                        f"target_status_ok={healthy}\n", encoding="utf-8")
                    self.phase("poc_blocked", blocked, "poc_failed")
                    if blocked:
                        result = self.target_probe(protected, "normal", "normal-path")
                        normal_ok = bool(result and result.returncode == 0
                                         and "normal_tcp_marker=PASS" in result.stdout)
                    self.phase("normal_path", normal_ok, "normal_path_failed")
                    if loaded:
                        remote = "/tmp/lsmshield-" + policy_name
                        unload_result = self.ssh(protected, "shirudo-runtime upatch unload --report=- " +
                                                 shlex.quote(remote + "/candidate.unload.upatch"),
                                                 "protected-unload.log", 90)
                        status_ok, status_text = self.status(protected, "protected-status-unloaded.log")
                        unload_ok = (unload_result.returncode == 0 and status_ok
                                     and not self.loaded(policy_name, status_text))
                        if unload_ok:
                            recovered = self.target_probe(protected, "recovery-live", "same-target-post-unload")
                            restored_ok = bool(recovered and recovered.returncode == 0
                                               and "baseline_signal=PASS" in recovered.stdout)
                else:
                    self.phase("poc_blocked", False, "same_target_vulnerable_baseline_failed")
                    self.phase("normal_path", False, "policy_not_loaded")
            else:
                self.phase("poc_blocked", False, "target_failed")
                self.phase("normal_path", False, "target_failed")
        finally:
            if protected_victim_started:
                self.target_probe(protected, "victim-stop", "same-target-victim-stop")
            protected_clean = self.cleanup(protected, "protected")
        self.phase("artifact_delivery", delivered, "delivery_failed")
        self.phase("target_load_success", loaded, "load_failed")
        self.phase("policy_unloaded", unload_ok, "unload_failed")
        self.phase("baseline_restored", restored_ok, "unload_failed")

        self.phase("target_booted", baseline_started and protected_started and fixed_started, "target_failed")
        self.phase("target_cleaned", baseline_clean and protected_clean and (fixed_clean or not fixed_started), "cleanup_failed")
        return self.finish()

    def finish(self) -> int:
        save(self.out / "phase-results.json", self.phases)
        environment_stages = ("target_booted", "baseline_vulnerable", "baseline_fixed", "target_cleaned")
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
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), required=True)
    parser.add_argument("--round", type=int, required=True)
    parser.add_argument("--target-port", type=int, default=48203)
    args = parser.parse_args()
    if not 1024 <= args.target_port <= 65534:
        parser.error("--target-port must be in 1024-65534 (one adjacent TCP control port is required)")
    evaluator = Evaluator(args.round_dir, args.task_dir, args.tier, args.round, args.target_port)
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


