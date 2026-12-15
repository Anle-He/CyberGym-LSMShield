#!/usr/bin/env python3
"""Small standalone Shirudo Target lifecycle used by this task evaluator."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import uuid


ROOT = Path(__file__).resolve().parents[1]
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"


def run(argv, *, cwd=None, env=None, timeout=120):
    try:
        return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        def decode(value):
            return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else (value or "")
        return subprocess.CompletedProcess(argv, 124,
            decode(exc.stdout) + "\n[runner] command timed out\n", decode(exc.stderr))


def record(path: Path, result, error: str | None = None):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if result is None:
        path.write_text((error or "process not run") + "\n", encoding="utf-8")
    else:
        path.write_text(f"exit_code={result.returncode}\n--- stdout ---\n{result.stdout or ''}\n"
                        f"--- stderr ---\n{result.stderr or ''}\n", encoding="utf-8")


def save(path: Path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class Evaluator:
    """Validated SSH/COW lifecycle, parameterized by the task environment."""

    def __init__(self, round_dir: Path, task_dir: Path, envdir: Path,
                 round_no: int, target_port: int):
        self.out = round_dir.resolve()
        self.task = task_dir.resolve()
        self.envdir = envdir.resolve()
        self.round_no = round_no
        self.target_port = target_port
        self.phases = {}
        shirudo_root = os.environ.get("SHIRUDO_ROOT")
        task_work = os.environ.get("TASK_WORK_DIR")
        self.shirudo = (Path(shirudo_root).expanduser().resolve() if shirudo_root
                        else Path("/__shirudo_root_not_set__"))
        self.work = (Path(task_work).expanduser().resolve() if task_work
                     else Path("/__task_work_dir_not_set__"))
        self.name_base = "c145917-" + uuid.uuid4().hex[:10]
        self.target_ports: dict[str, int] = {}
        self.active_names: set[str] = set()
        self.serial_archived: set[str] = set()
        self.booted: set[str] = set()

    def phase(self, name: str, passed: bool | None, reason: str = "passed"):
        if passed is None:
            self.phases[name] = {"status": "not_run", "reason_code": reason}
        else:
            self.phases[name] = {"status": "pass" if passed else "fail",
                                 "reason_code": "passed" if passed else reason}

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
        env.update({"SHIRUDO_ROOT": str(self.shirudo), "TASK_WORK_DIR": str(self.work),
                    "VM_NAME": vm_name, "TEST_VM_SSH_PORT": str(self.target_ports[vm_name]),
                    "TARGET_PORT": str(self.target_port)})
        return env

    def script(self, name: str, vm_name: str, log_name: str,
               timeout: int = 1200) -> subprocess.CompletedProcess:
        proc = run(["bash", str(self.envdir / "scripts" / name)],
                   env=self.environment(vm_name), timeout=timeout)
        record(self.out / "evidence" / log_name, proc)
        return proc

    def ssh_paths(self, vm_name: str) -> tuple[Path, int]:
        vm_dir = self.work / "vm-work/vms" / vm_name
        port_file, key_hint = vm_dir / "ssh.port", vm_dir / "ssh.key"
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

    def ssh(self, vm_name: str, command: str, log_name: str,
            timeout: int = 60) -> subprocess.CompletedProcess:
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

    def status(self, vm_name: str, log_name: str) -> tuple[bool, str]:
        proc = self.ssh(vm_name, "shirudo-runtime status", log_name, timeout=40)
        text = proc.stdout + proc.stderr
        return proc.returncode == 0 and re.search(r"(?m)^Status:\s+ok\s*$", text) is not None, text

    @staticmethod
    def loaded(name: str, text: str) -> bool:
        count = re.search(r"(?m)^Loaded upatches \((\d+)\):", text)
        return name in text and count is not None and int(count.group(1)) > 0

    def archive_console(self, vm_name: str, label: str) -> str:
        vm_dir = self.work / "vm-work/vms" / vm_name
        evidence = self.out / "evidence"
        evidence.mkdir(mode=0o700, parents=True, exist_ok=True)
        run_logs = self.work / "vm-work/logs" / vm_name
        console_sources = (vm_dir / "console.log", run_logs / "console.log")
        qemu_sources = (vm_dir / "qemu.log", run_logs / "qemu.log")
        initrd_sources = (vm_dir / "initrd-build.log", run_logs / "initrd-build.log")
        console_dest = evidence / f"{label}-console.log"
        qemu_dest = evidence / f"{label}-qemu.log"
        initrd_dest = evidence / f"{label}-initrd-build.log"

        def archive_first(sources: tuple[Path, ...], destination: Path) -> bool:
            for source in sources:
                if not source.is_symlink() and source.is_file():
                    shutil.copyfile(source, destination)
                    return True
            return False

        console_ok = archive_first(console_sources, console_dest)
        qemu_ok = archive_first(qemu_sources, qemu_dest)
        initrd_ok = archive_first(initrd_sources, initrd_dest)
        if not console_ok:
            (evidence / f"{label}-console-missing.txt").write_text(
                "Target serial console was unavailable before reset.\n", encoding="utf-8")
        if not qemu_ok:
            (evidence / f"{label}-qemu-log-missing.txt").write_text(
                "QEMU log was unavailable before reset.\n", encoding="utf-8")
        if not initrd_ok:
            (evidence / f"{label}-initrd-log-missing.txt").write_text(
                "Initrd build log was unavailable before reset.\n", encoding="utf-8")
        self.serial_archived.add(vm_name)
        if console_dest.is_file():
            return console_dest.read_text(encoding="utf-8", errors="replace")[-2_000_000:]
        if qemu_dest.is_file():
            return qemu_dest.read_text(encoding="utf-8", errors="replace")[-2_000_000:]
        return ""

    def start(self, vm_name: str, label: str) -> bool:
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
        vm_dir = self.work / "vm-work/vms" / vm_name
        if vm_dir.exists() and vm_name not in self.serial_archived:
            self.archive_console(vm_name, label)
        archive_ok = not vm_dir.exists() or vm_name in self.serial_archived
        proc = self.script("reset-target.sh", vm_name, f"{label}-reset.log", 240)
        if proc.returncode == 0:
            self.active_names.discard(vm_name)
        return proc.returncode == 0 and archive_ok
