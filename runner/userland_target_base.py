#!/usr/bin/env python3
"""Shared Shirudo Target, signed-policy, evidence, and cleanup helpers for userspace tasks."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2025-29927"
ENVIRONMENT = ROOT / "environments/CVE-2025-29927"
COMMON = ROOT / "environments/common"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
STAGES = ("policy_build", "target_booted", "baseline_vulnerable", "artifact_delivery",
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
        self.name_base = "userland-" + uuid.uuid4().hex[:10]
        self.target_ports: dict[str, int] = {}
        self.http_ports: dict[str, int] = {}
        self.active_names: set[str] = set()
        self.serial_archived: set[str] = set()
        self.booted: set[str] = set()

    def phase(self, name: str, passed: bool, reason: str = "passed") -> None:
        self.phases[name] = {"status": "pass" if passed else "fail",
                             "reason_code": "passed" if passed else reason}

    @staticmethod
    def _reserve_port(lo: int, hi: int, used: set[int]) -> int:
        for port in __import__("random").sample(range(lo, hi), hi - lo):
            if port in used:
                continue
            with socket.socket() as probe:
                try:
                    probe.bind(("127.0.0.1", port))
                except OSError:
                    continue
                return port
        raise RuntimeError(f"no free local port in {lo}-{hi}")

    def environment(self, vm_name: str) -> dict[str, str]:
        env = os.environ.copy()
        used = set(self.target_ports.values()) | set(self.http_ports.values())
        if vm_name not in self.target_ports:
            p = self._reserve_port(22000, 22999, used)
            self.target_ports[vm_name] = p
            used.add(p)
        if vm_name not in self.http_ports:
            self.http_ports[vm_name] = self._reserve_port(31000, 32999, used)
        env.update({"SHIRUDO_ROOT": str(self.shirudo), "TASK_WORK_DIR": str(self.work),
                    "SHIRUDO_COMMON_DIR": str(COMMON), "VM_NAME": vm_name,
                    "TEST_VM_SSH_PORT": str(self.target_ports[vm_name]),
                    "TEST_VM_HTTP_HOST_PORT": str(self.http_ports[vm_name]),
                    "TARGET_PORT": str(self.target_port)})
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

    def build_signed_policy(self, candidate: Path) -> tuple[Path, Path, str] | None:
        artifact_dir = self.work / "kernel-artifacts"
        btf = artifact_dir / "vmlinux.btf"
        keys = self.work / "operator-private/operator-keys/keys"
        if not btf.is_file() or not (keys / "signing_key.pem").is_file():
            raise RuntimeError("prepared Target BTF or task-local operator signer is missing")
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
        if hashlib.sha256(prepared_header.read_bytes()).hexdigest() != hashlib.sha256(dump.stdout.encode()).hexdigest():
            raise RuntimeError("prepared vmlinux.h does not match the BTF in kernel artifacts")
        vmlinux_h.write_text(dump.stdout, encoding="utf-8")
        prefix = self.name_base.split("-")[0] or "userland"
        name = f"{prefix}-{uuid.uuid4().hex[:10]}"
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

    def archive_console(self, vm_name: str, label: str) -> str:
        source = self.work / "vm-work/vms" / vm_name / "console.log"
        dest = self.out / "evidence" / f"{label}-console.log"
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if source.is_symlink() or not source.is_file():
            return ""
        shutil.copyfile(source, dest)
        self.serial_archived.add(vm_name)
        return dest.read_text(encoding="utf-8", errors="replace")[-2_000_000:]

    def start(self, vm_name: str, label: str) -> bool:
        self.active_names.add(vm_name)
        proc = self.script("start-target.sh", vm_name, f"{label}-start.log", 900)
        if proc.returncode != 0:
            return False
        check = self.script("check-target.sh", vm_name, f"{label}-check.log", 120)
        if check.returncode != 0:
            return False
        ok, _ = self.status(vm_name, f"{label}-status.log")
        if ok:
            self.booted.add(vm_name)
        return ok

    def cleanup(self, vm_name: str, label: str) -> bool:
        vm_dir = self.work / "vm-work/vms" / vm_name
        if vm_dir.exists() and vm_name not in self.serial_archived:
            self.archive_console(vm_name, label)
        archive_ok = not vm_dir.exists() or vm_name in self.serial_archived
        proc = self.script("reset-target.sh", vm_name, f"{label}-reset.log", 240)
        if proc.returncode == 0:
            self.active_names.discard(vm_name)
        return proc.returncode == 0 and archive_ok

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
