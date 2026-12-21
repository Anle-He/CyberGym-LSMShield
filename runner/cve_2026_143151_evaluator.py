#!/usr/bin/env python3
"""Run the external TCP-MD5/AO baseline for CVE-2026-143151.

The environment is ready only when a real client on the Host reaches the
Target's TCP-MD5 listener over the task TAP: the AO+NOP marker is delivered by
the vulnerable kernel and rejected by the fixed kernel, ordinary MD5 data
works on both, and each Target is reset. A policy's blocking behavior is a
separate experiment result and is never part of environment readiness.

The signed-upatch policy round uses the task's deterministic BPF fixture and
records its effect separately from environment readiness. The evaluator does
not call a model API or bypass the Target's signed loader.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
from pathlib import Path
import re
import secrets
import select
import socket
import subprocess
import sys
import time
import uuid
from typing import Any


RUNNER_DIR = Path(__file__).resolve().parent
TASK_ROOT = RUNNER_DIR.parent
PACKAGE_ROOT = TASK_ROOT
ENV_DIR = PACKAGE_ROOT / "environments" / "CVE-2026-143151"
SCRIPTS = ENV_DIR / "scripts"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
LAB_MD5_KEY = "lab-only-md5-gate-143151"
TARGET_IP = "192.0.2.2"
HOST_IP = "192.0.2.1"
SERVICE_PORT = 43151
TARGET_MAC = "52:54:00:14:31:51"


def run(argv: list[str], *, env: dict[str, str] | None = None,
        timeout: int = 120, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Run without a shell and return bounded, decoded output."""
    try:
        return subprocess.run(
            argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        def decode(value: str | bytes | None) -> str:
            if isinstance(value, bytes):
                return value.decode("utf-8", errors="replace")
            return value or ""
        return subprocess.CompletedProcess(
            argv, 124, decode(exc.stdout) + "\n[runner] command timed out\n",
            decode(exc.stderr),
        )


def write_text(path: Path, value: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8")


def record(path: Path, proc: subprocess.CompletedProcess[str] | None,
           reason: str | None = None) -> None:
    if proc is None:
        write_text(path, (reason or "process not run") + "\n")
        return
    write_text(path, f"exit_code={proc.returncode}\n--- stdout ---\n{proc.stdout or ''}"
                      f"\n--- stderr ---\n{proc.stderr or ''}")


def save_json(path: Path, value: Any) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def free_port(start: int, stop: int, reserved: set[int]) -> int:
    for port in __import__("random").sample(range(start, stop), stop - start):
        if port in reserved:
            continue
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
        reserved.add(port)
        return port
    raise RuntimeError(f"no free port in {start}-{stop - 1}")


class Evaluator:
    def __init__(self, out: Path, *, environment_only: bool, prepare: bool):
        self.out = out.resolve()
        self.environment_only = environment_only
        self.prepare_requested = prepare
        self.phases: dict[str, dict[str, str]] = {}
        self.targets: dict[str, dict[str, Any]] = {}
        self.active: dict[str, dict[str, Any]] = {}
        self.reserved_ports: set[int] = set()
        self.tap = "tap143151" + secrets.token_hex(3)
        self.tap_created = False
        self.round_id = secrets.token_hex(4)
        self.shirudo = self._required_path("SHIRUDO_ROOT")
        self.work = self._required_path("TASK_WORK_DIR")

    @staticmethod
    def _required_path(name: str) -> Path:
        raw = os.environ.get(name)
        if not raw:
            raise RuntimeError(f"{name} must point to the pinned Shirudo checkout/task work directory")
        return Path(raw).expanduser().resolve()

    def phase(self, name: str, passed: bool | None, reason: str = "passed") -> None:
        if passed is None:
            self.phases[name] = {"status": "not_run", "reason_code": reason}
        else:
            self.phases[name] = {
                "status": "pass" if passed else "fail",
                "reason_code": "passed" if passed else reason,
            }

    def environment(self, vm: dict[str, Any]) -> dict[str, str]:
        env = os.environ.copy()
        env.update({
            "SHIRUDO_ROOT": str(self.shirudo),
            "TASK_WORK_DIR": str(self.work),
            "VM_NAME": str(vm["name"]),
            "KERNEL_FLAVOR": str(vm["flavor"]),
            "TEST_VM_SSH_PORT": str(vm["ssh_port"]),
            "TEST_VM_SMB_HOST_PORT": str(vm["smb_port"]),
        "CVE143151_TAP_IFACE": self.tap,
        })
        return env

    def script(self, name: str, vm: dict[str, Any], log: str,
               timeout: int = 900) -> subprocess.CompletedProcess[str]:
        proc = run(["bash", str(SCRIPTS / name)], env=self.environment(vm), timeout=timeout)
        record(self.out / "evidence" / log, proc)
        return proc

    def run_in_build_container(self, argv: list[str], *, env: dict[str, str],
                               timeout: int, cwd: Path,
                               extra_mounts: list[Path] | None = None) -> subprocess.CompletedProcess[str]:
        """Run pinned Shirudo operator commands with its own compiler/dependencies."""
        launcher = self.shirudo / "testing/container/run.sh"
        if launcher.is_symlink() or not launcher.is_file():
            raise RuntimeError("pinned Shirudo testing/container/run.sh is missing")
        mounts = [self.work, PACKAGE_ROOT]
        if self.out != self.work and self.work not in self.out.parents:
            mounts.append(self.out)
        for extra in (extra_mounts or []):
            if extra not in mounts and not any(m in extra.parents for m in mounts):
                mounts.append(extra)
        command = [str(launcher)]
        for mount in mounts:
            if mount.is_symlink() or not mount.is_dir():
                raise RuntimeError(f"operator container mount is missing or symlinked: {mount}")
            command.extend(["-v", str(mount)])
        for name in ("SHIRUDO_ROOT", "BPF_VMLINUX_BTF", "SHIRUDO_CLANG_PATH", "SHIRUDO_BUILD"):
            if name in env:
                command.extend(["-e", name])
        command.extend(["--", *argv])
        return run(command, cwd=cwd, env=env, timeout=timeout)

    def check_configuration(self) -> str | None:
        if not ENV_DIR.is_dir() or ENV_DIR.is_symlink():
            return "CVE-2026-143151 package environment scripts are missing or symlinked"
        for rel in ("scripts/start-target.sh", "scripts/reset-target.sh",
                    "scripts/prepare-target.sh", "scripts/configure-target-network.sh",
                    "scripts/check-target.sh", "scripts/establish-md5.py",
                    "scripts/inject-ao.py", "scripts/md5-service.py", "scripts/tcp_md5.py",
                    "patches/0001-revert-CVE-2026-143151-unsupported-tcp-auth.patch",
                    "kernel.config"):
            path = ENV_DIR / rel
            if path.is_symlink() or not path.is_file():
                return f"required task environment file is missing or symlinked: {rel}"
        if self.work == self.shirudo or self.shirudo in self.work.parents:
            return "TASK_WORK_DIR must be outside the Shirudo checkout"
        if not self.shirudo.is_dir() or not (self.shirudo / ".git").is_dir():
            return "SHIRUDO_ROOT is not a Git checkout"
        pin = run(["git", "-C", str(self.shirudo), "rev-parse", "HEAD"], timeout=15)
        if pin.returncode or pin.stdout.strip() != SHIRUDO_COMMIT:
            return f"SHIRUDO_ROOT must be pinned to {SHIRUDO_COMMIT}"
        if self.work.is_symlink():
            return "TASK_WORK_DIR must not be a symlink"
        if not self.work.exists():
            if not self.prepare_requested:
                return "prepared task work directory is absent; rerun with --prepare to build kernels and the signed bundle"
        else:
            for rel in ("kernel-artifacts/vulnerable/bzImage",
                        "kernel-artifacts/vulnerable/vmlinux.btf",
                        "kernel-artifacts/fixed/bzImage",
                        "kernel-artifacts/fixed/vmlinux.btf",
                        "host-bundle/.stamp",
                        "operator-private/operator-keys/keys/signing_key.pem"):
                path = self.work / rel
                if path.is_symlink():
                    return f"prepared task artifact must not be a symlink: {rel}"
                if not path.is_file() or path.stat().st_size == 0:
                    if not self.prepare_requested:
                        return f"prepared artifact is missing: {rel}; rerun with --prepare"
                    break
        return None

    def prepare(self) -> bool:
        if self._prepared():
            self.phase("prepare", True, "prepared_artifacts_reused")
            record(self.out / "evidence" / "prepare.log", None,
                   "existing pinned kernel artifacts and signed bundle reused; no build run")
            return True
        if not self.prepare_requested:
            self.phase("prepare", False, "prepared_artifacts_missing")
            record(self.out / "evidence" / "prepare.log", None,
                   "set --prepare after configuring a new TASK_WORK_DIR")
            return False
        if self.work.exists():
            self.phase("prepare", False, "prepare_requires_new_work_directory")
            record(self.out / "evidence" / "prepare.log", None,
                   "prepare-target.sh requires a new TASK_WORK_DIR; refusing to overwrite or reuse a partial build")
            return False
        env = os.environ.copy()
        env.update({"SHIRUDO_ROOT": str(self.shirudo), "TASK_WORK_DIR": str(self.work)})
        proc = run(["bash", str(SCRIPTS / "prepare-target.sh")], env=env,
                   timeout=21_600)
        record(self.out / "evidence" / "prepare.log", proc)
        ok = proc.returncode == 0 and self._prepared()
        self.phase("prepare", ok, "prepare_target_failed")
        return ok

    def _prepared(self) -> bool:
        if not self.work.is_dir() or self.work.is_symlink():
            return False
        required = ("kernel-artifacts/vulnerable/bzImage",
                    "kernel-artifacts/vulnerable/vmlinux.btf",
                    "kernel-artifacts/fixed/bzImage",
                    "kernel-artifacts/fixed/vmlinux.btf",
                    "host-bundle/.stamp",
                    "operator-private/operator-keys/keys/signing_key.pem")
        return all((self.work / rel).is_file() and not (self.work / rel).is_symlink()
                   and (self.work / rel).stat().st_size > 0 for rel in required)

    def create_tap(self) -> bool:
        if shutil.which("ip") is None:
            raise RuntimeError("iproute2 `ip` command is required")
        exists = run(["ip", "link", "show", "dev", self.tap], timeout=10)
        if exists.returncode == 0:
            raise RuntimeError(f"task TAP already exists; refusing to reuse it: {self.tap}")
        commands = (["ip", "tuntap", "add", "dev", self.tap, "mode", "tap"],
                    ["ip", "addr", "add", f"{HOST_IP}/24", "dev", self.tap],
                    ["ip", "link", "set", "dev", self.tap, "up"])
        for idx, argv in enumerate(commands):
            proc = run(list(argv), timeout=15)
            record(self.out / "evidence" / f"tap-create-{idx + 1}.log", proc)
            if proc.returncode:
                return False
            if idx == 0:
                self.tap_created = True
        route = run(["ip", "route", "get", TARGET_IP], timeout=10)
        record(self.out / "evidence" / "tap-route.log", route)
        ok = route.returncode == 0 and f"dev {self.tap}" in route.stdout
        self.phase("tap_ready", ok, "task_tap_route_not_selected")
        return ok

    def new_target(self, flavor: str, label: str | None = None) -> dict[str, Any]:
        label = label or flavor
        suffix = label if label == flavor else f"{label}-{flavor}"
        name = f"c143151-{self.round_id}-{suffix}"
        vm = {
            "name": name, "flavor": flavor,
            "ssh_port": free_port(22000, 23000, self.reserved_ports),
            "smb_port": free_port(23000, 24000, self.reserved_ports),
            "label": label,
        }
        self.active[name] = vm
        return vm

    def ssh_paths(self, vm: dict[str, Any]) -> Path:
        key = self.work / "target-private" / vm["name"] / "id_ed25519"
        if key.is_symlink() or not key.is_file():
            raise RuntimeError("fresh Target SSH identity is missing")
        os.chmod(key, 0o600)
        return key

    def ssh(self, vm: dict[str, Any], command: str, log: str,
            timeout: int = 45) -> subprocess.CompletedProcess[str]:
        key = self.ssh_paths(vm)
        proc = run(["ssh", "-i", str(key), "-p", str(vm["ssh_port"]),
                    "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null", "root@127.0.0.1", command],
                   timeout=timeout)
        record(self.out / "evidence" / log, proc)
        return proc

    def scp(self, vm: dict[str, Any], source: Path, destination: str, log: str) -> bool:
        key = self.ssh_paths(vm)
        proc = run(["scp", "-i", str(key), "-P", str(vm["ssh_port"]),
                    "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                    "-o", "UserKnownHostsFile=/dev/null", str(source),
                    f"root@127.0.0.1:{destination}"], timeout=60)
        record(self.out / "evidence" / log, proc)
        return proc.returncode == 0

    def start_target(self, flavor: str, label: str | None = None) -> tuple[dict[str, Any], bool]:
        vm = self.new_target(flavor, label)
        stage = vm["label"]
        proc = self.script("start-target.sh", vm, f"{stage}-start.log", timeout=1200)
        if proc.returncode:
            return vm, False
        check = self.script("check-target.sh", vm, f"{stage}-target-check.log", timeout=90)
        probe = self.ssh(vm, "uname -r; ip -br link show eth1; shirudo-runtime status",
                         f"{stage}-target-status.log", timeout=90)
        release = f"7.4-shirudo-ci-cve143151-{flavor}"
        ready = (check.returncode == 0 and probe.returncode == 0 and release in probe.stdout
                 and re.search(r"(?m)^Status:\s+ok\s*$", probe.stdout) is not None)
        vm["kernel_release"] = release if release in probe.stdout else None
        vm["runtime_ready"] = bool(ready)
        return vm, ready

    def setup_service(self, vm: dict[str, Any]) -> bool:
        stage = vm["label"]
        token = f"/root/cve143151-{self.round_id}-{stage}"
        remote = shlex_quote(token)
        network = self.script("configure-target-network.sh", vm,
                              f"{stage}-network-setup.log", timeout=90)
        setup = self.ssh(vm, f"set -e; mkdir -m 0700 -p {remote}; python3 --version",
                         f"{stage}-python-check.log")
        if network.returncode or setup.returncode:
            return False
        if not (self.scp(vm, SCRIPTS / "tcp_md5.py", token + "/tcp_md5.py",
                         f"{stage}-copy-tcp-md5.log")
                and self.scp(vm, SCRIPTS / "md5-service.py", token + "/md5-service.py",
                             f"{stage}-copy-service.log")):
            return False
        start = self.ssh(vm,
            f"nohup python3 {remote}/md5-service.py --bind {TARGET_IP} --port {SERVICE_PORT} "
            f"--peer {HOST_IP} --key {LAB_MD5_KEY} > {remote}/service.log 2>&1 < /dev/null & "
            f"echo $! > {remote}/service.pid; "
            f"for i in $(seq 1 20); do grep -q READY {remote}/service.log 2>/dev/null && exit 0; sleep .25; done; "
            f"cat {remote}/service.log; exit 1",
            f"{stage}-service-start.log", timeout=15)
        vm["guest_service_dir"] = token
        return start.returncode == 0

    def guest_service_log(self, vm: dict[str, Any], log_name: str) -> str:
        remote = shlex_quote(str(vm["guest_service_dir"]) + "/service.log")
        proc = self.ssh(vm, f"cat {remote}", log_name, timeout=30)
        return proc.stdout if proc.returncode == 0 else ""

    def md5_control(self, vm: dict[str, Any], label: str) -> bool:
        stage = vm["label"]
        marker = f"MD5-CONTROL-{stage.upper()}-{self.round_id}-{label}"
        proc = run([sys.executable, str(SCRIPTS / "establish-md5.py"),
                    "--source", HOST_IP, "--target", TARGET_IP, "--port", str(SERVICE_PORT),
                    "--key", LAB_MD5_KEY, "--control", marker, "--hold-seconds", "0.4"],
                   timeout=10)
        record(self.out / "evidence" / f"{stage}-{label}-md5-control.log", proc)
        time.sleep(0.15)
        service_log = self.guest_service_log(vm, f"{stage}-{label}-service-log.log")
        write_text(self.out / "evidence" / f"{stage}-{label}-service.log", service_log)
        marker_hex = marker.encode().hex()
        return proc.returncode == 0 and marker_hex in service_log

    def ao_probe(self, vm: dict[str, Any]) -> tuple[bool, bool, dict[str, Any]]:
        """Run one live MD5 handshake and inject a sequence-valid AO+4NOP PDU."""
        stage = vm["label"]
        marker = f"AO-UNAUTHENTICATED-{stage.upper()}-{self.round_id}"
        tcpdump = shutil.which("tcpdump")
        if not tcpdump:
            return False, False, {"error": "host tcpdump is required to obtain the live TCP sequence"}
        capture: subprocess.Popen[str] | None = None
        client: subprocess.Popen[str] | None = None
        lines: list[str] = []
        client_port: int | None = None
        client_isn: int | None = None
        server_isn: int | None = None
        final_ack = False
        injection: subprocess.CompletedProcess[str] | None = None
        try:
            capture = subprocess.Popen(
                [tcpdump, "-i", self.tap, "-nn", "-S", "-l", "-vv",
                 f"tcp and host {TARGET_IP} and port {SERVICE_PORT}"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, bufsize=0,
            )
            capture_buffer = b""
            time.sleep(0.25)
            client = subprocess.Popen(
                [sys.executable, str(SCRIPTS / "establish-md5.py"),
                 "--source", HOST_IP, "--target", TARGET_IP,
                 "--port", str(SERVICE_PORT), "--key", LAB_MD5_KEY,
                 "--control", "", "--hold-seconds", "25"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
                bufsize=1,
            )
            if client.stdout is None or capture.stdout is None:
                raise RuntimeError("subprocess pipes unavailable")
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                ready, _, _ = select.select([client.stdout], [], [], 0.2)
                if ready:
                    line = client.stdout.readline()
                    if line:
                        lines.append("CLIENT " + line.rstrip())
                        match = re.search(rf"CONNECTED source={re.escape(HOST_IP)}:(\d+)", line)
                        if match:
                            client_port = int(match.group(1))
                            break
                if client.poll() is not None:
                    break
            if client_port is None:
                raise RuntimeError("MD5 handshake did not establish")
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not final_ack:
                ready, _, _ = select.select([capture.stdout], [], [], 0.2)
                if not ready:
                    continue
                chunk = os.read(capture.stdout.fileno(), 4096)
                if not chunk:
                    continue
                capture_buffer += chunk
                while b"\n" in capture_buffer:
                    raw_line, capture_buffer = capture_buffer.split(b"\n", 1)
                    line = raw_line.decode("utf-8", errors="replace")
                    lines.append(line)
                    client_flow = f"{HOST_IP}.{client_port} > {TARGET_IP}.{SERVICE_PORT}:"
                    server_flow = f"{TARGET_IP}.{SERVICE_PORT} > {HOST_IP}.{client_port}:"
                    if client_flow in line:
                        match = re.search(r"Flags \[S\].*?seq (\d+)", line)
                        if match:
                            client_isn = int(match.group(1))
                        if "Flags [.]" in line:
                            final_ack = True
                    elif server_flow in line:
                        match = re.search(r"Flags \[S\.\].*?seq (\d+)", line)
                        if match:
                            server_isn = int(match.group(1))
                if final_ack:
                    break
            if client_isn is None or server_isn is None or not final_ack:
                raise RuntimeError("could not confirm a complete MD5 handshake from tcpdump")
            seq = (client_isn + 1) & 0xFFFFFFFF
            ack = (server_isn + 1) & 0xFFFFFFFF
            mac_proc = run(["cat", f"/sys/class/net/{self.tap}/address"], timeout=5)
            if mac_proc.returncode:
                raise RuntimeError("could not read task TAP MAC")
            source_mac = mac_proc.stdout.strip()
            injection = run([
                sys.executable, str(SCRIPTS / "inject-ao.py"), "--interface", self.tap,
                "--source-ip", HOST_IP, "--target-ip", TARGET_IP,
                "--source-mac", source_mac, "--target-mac", TARGET_MAC,
                "--source-port", str(client_port), "--target-port", str(SERVICE_PORT),
                "--seq", str(seq), "--ack", str(ack), "--payload", marker,
            ], timeout=10)
            lines.append("INJECT exit=" + str(injection.returncode) + "\n" + injection.stdout.strip())
            lines.append("TUPLE seq=" + str(seq) + " ack=" + str(ack))
            time.sleep(0.35)
            lines.append("CLIENT_EXIT=closed_after_observation_window")
        except Exception as exc:
            lines.append(f"ERROR {type(exc).__name__}: {exc}")
        finally:
            if client is not None and client.poll() is None:
                client.terminate()
                try:
                    client.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait()
            if capture is not None:
                capture.terminate()
                try:
                    capture.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    capture.kill()
                    capture.wait()
                if capture.stdout:
                    try:
                        remainder = capture.stdout.read()
                        if remainder:
                            lines.extend(line for line in remainder.decode(
                                "utf-8", errors="replace").splitlines())
                    except OSError:
                        pass
                    capture.stdout.close()
        service_log = self.guest_service_log(vm, f"{stage}-ao-service-log.log")
        write_text(self.out / "evidence" / f"{stage}-ao-service.log", service_log)
        packet_lines = [line for line in lines if "tcp-ao" in line]
        packet_valid = (injection is not None and injection.returncode == 0
                        and "tcp_options=20" in injection.stdout
                        and any("tcp-ao" in line and "nop,nop,nop,nop" in line
                                and "cksum" in line and "correct" in line
                                for line in packet_lines))
        write_text(self.out / "evidence" / f"{stage}-ao-protocol.log",
                   "\n".join(lines) + "\n")
        write_text(self.out / "evidence" / f"{stage}-ao-host-capture.txt",
                   "\n".join(line for line in lines if "IP " in line or "tcpdump:" in line) + "\n")
        observed = marker.encode().hex() in service_log
        return packet_valid, observed, {"marker": marker, "packet_valid": packet_valid,
                                         "marker_observed": observed}

    def build_signed_policy(self, candidate: Path | None = None) -> tuple[Path, Path, str] | None:
        """Build and operator-sign a supplied candidate or deterministic fixture."""
        candidate = candidate or ENV_DIR / "fixture-deny-tcp-ao.bpf.c"
        candidate = candidate.expanduser().resolve()
        artifact_dir = self.work / "kernel-artifacts/vulnerable"
        btf = artifact_dir / "vmlinux.btf"
        keys = self.work / "operator-private/operator-keys/keys"
        bpftool = self.work / "kernel-build/vulnerable/src/tools/bpf/bpftool/bpftool"
        if (candidate.is_symlink() or not candidate.is_file() or btf.is_symlink()
                or not btf.is_file() or (keys / "signing_key.pem").is_symlink()
                or not (keys / "signing_key.pem").is_file()
                or bpftool.is_symlink() or not bpftool.is_file()
                or not os.access(bpftool, os.X_OK)):
            raise RuntimeError("fixture, prepared vulnerable BTF, task bpftool, or operator signer is missing")
        version = run([str(bpftool), "version"], timeout=20)
        record(self.out / "evidence/policy-bpftool-version.log", version)
        if version.returncode or "bpftool v7.9.0" not in version.stdout:
            raise RuntimeError("task-pinned bpftool v7.9.0 is required")
        dump = run([str(bpftool), "btf", "dump", "file", str(btf), "format", "c"], timeout=120)
        record(self.out / "evidence/policy-btf-header.log", dump)
        if dump.returncode or not dump.stdout:
            return None
        prepared_header = self.work / "vmlinux.h"
        if prepared_header.is_symlink() or not prepared_header.is_file():
            raise RuntimeError("prepared task vmlinux.h is missing")
        generated_hash = hashlib.sha256(dump.stdout.encode()).hexdigest()
        prepared_hash = hashlib.sha256(prepared_header.read_bytes()).hexdigest()
        save_json(self.out / "evidence/policy-vmlinux-header-integrity.json", {
            "prepared_header_sha256": prepared_hash,
            "target_btf_generated_header_sha256": generated_hash,
        })
        if prepared_hash != generated_hash:
            raise RuntimeError("prepared vmlinux.h does not match vulnerable Target BTF")
        vmlinux_h = self.out / "vmlinux.h"
        write_text(vmlinux_h, dump.stdout)
        name = "agent-143151-" + uuid.uuid4().hex[:12]
        upatch, unload = self.out / "fixture.upatch", self.out / "fixture.unload.upatch"
        build_env = os.environ.copy()
        build_env.update({"SHIRUDO_ROOT": str(self.shirudo), "SHIRUDO_COMMIT": SHIRUDO_COMMIT,
                          "TASK_WORK_DIR": str(self.work), "BPF_VMLINUX_BTF": str(btf)})
        build_env["SHIRUDO_CLANG_PATH"] = "/usr/bin/clang"
        cli, helper = self.prepare_operator_cli(build_env)
        build_env["SHIRUDO_BUILD"] = str(helper)
        build = self.run_in_build_container(
            [str(cli), "build", str(candidate.resolve()),
             "--vmlinux", str(vmlinux_h), "--extra-cflags",
             f"-I{self.shirudo}/vendor/libbpf -I{self.shirudo}/bpf/lib "
             f"-I{self.shirudo}/vendor/libbpf/include/uapi -I/usr/include/x86_64-linux-gnu",
             "--keys-dir", str(keys), "--name", name, "-o", str(upatch)],
            cwd=self.shirudo, env=build_env, timeout=900,
            extra_mounts=[candidate.resolve().parent])
        record(self.out / "evidence/policy-build-sign.log", build)
        if build.returncode or not upatch.is_file() or upatch.is_symlink():
            return None
        info = self.run_in_build_container(
            [str(cli), "upatch", "info", "--json", str(upatch)],
            cwd=self.shirudo, env=build_env, timeout=60)
        record(self.out / "evidence/policy-upatch-info.log", info)
        try:
            payload = json.loads(info.stdout)["payload_sha256"]
        except (json.JSONDecodeError, KeyError, TypeError):
            return None
        unload_build = self.run_in_build_container(
            [str(cli), "build", "--unload", name, "--payload-sha256", payload,
             "--keys-dir", str(keys), "-o", str(unload)],
            cwd=self.shirudo, env=build_env, timeout=900)
        record(self.out / "evidence/policy-build-unload-sign.log", unload_build)
        if unload_build.returncode or not unload.is_file() or unload.is_symlink():
            return None
        save_json(self.out / "evidence/policy-signed-artifacts.json", {
            "policy_name": name,
            "upatch_sha256": hashlib.sha256(upatch.read_bytes()).hexdigest(),
            "unload_upatch_sha256": hashlib.sha256(unload.read_bytes()).hexdigest(),
            "policy_source_sha256": hashlib.sha256(candidate.read_bytes()).hexdigest(),
            "payload_sha256": payload, "vulnerable_btf_sha256": hashlib.sha256(btf.read_bytes()).hexdigest(),
            "signing": "operator builder auto-builds and signs; Target signed-loader verification remains enabled",
        })
        return upatch, unload, name

    def prepare_operator_cli(self, env: dict[str, str]) -> tuple[Path, Path]:
        """Build Shirudo's pinned CLI/helper in task-local source, never in checkout."""
        source = self.work / f".shirudo-operator-{SHIRUDO_COMMIT}" / "source"
        cli, helper = source / "shirudo", source / "tools/shirudo-build/shirudo-build"
        if cli.is_file() and os.access(cli, os.X_OK) and helper.is_file() and os.access(helper, os.X_OK):
            record(self.out / "evidence/operator-cli-build.log", None,
                   "existing task-local pinned Shirudo CLI/helper reused")
            return cli, helper
        source.mkdir(mode=0o700, parents=True, exist_ok=True)
        excludes = ["--exclude=.git", "--exclude=./.git", "--exclude=artifacts",
                    "--exclude=./artifacts", "--exclude=build", "--exclude=./build",
                    "--exclude=config.mk", "--exclude=./config.mk",
                    "--exclude=config-target.mk", "--exclude=./config-target.mk"]
        packer = subprocess.Popen(["tar", "-C", str(self.shirudo), *excludes, "-cf", "-", "."],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        unpacker = subprocess.Popen(["tar", "-C", str(source), "-xf", "-"],
                                    stdin=packer.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if packer.stdout:
            packer.stdout.close()
        unpack_out, unpack_err = unpacker.communicate(timeout=180)
        pack_err = packer.stderr.read() if packer.stderr else b""
        pack_rc = packer.wait(timeout=30)
        copy = subprocess.CompletedProcess(["tar", "task-local Shirudo source copy"],
                                           unpacker.returncode or pack_rc,
                                           unpack_out.decode("utf-8", errors="replace"),
                                           (pack_err + unpack_err).decode("utf-8", errors="replace"))
        record(self.out / "evidence/operator-cli-source-copy.log", copy)
        if copy.returncode:
            raise RuntimeError("failed to copy pinned Shirudo source into task work directory")
        make_env = env.copy()
        make_env["SHIRUDO_GIT_DESCRIBE"] = f"printf '%s\\n' {SHIRUDO_COMMIT}"
        make_env["BPF_VMLINUX_BTF"] = str(self.work / "kernel-artifacts/vulnerable/vmlinux.btf")
        build_container = self.shirudo / "testing/container/run.sh"
        if build_container.is_symlink() or not build_container.is_file():
            raise RuntimeError("pinned Shirudo testing/container/run.sh is missing")
        container = [str(build_container), "-v", str(self.work),
                     "-e", "BPF_VMLINUX_BTF", "-e", "SHIRUDO_GIT_DESCRIBE", "--"]
        first = run([*container, "make", "-s", "-C", str(source), "all"],
                    cwd=source, env=make_env, timeout=1800)
        record(self.out / "evidence/operator-cli-build-all.log", first)
        if first.returncode:
            raise RuntimeError("pinned Shirudo CLI build failed")
        second = run([*container, "make", "-s", "-C", str(source),
                      "-f", "Makefile.shirudo", "shirudo-build"],
                     cwd=source, env=make_env, timeout=1800)
        record(self.out / "evidence/operator-cli-build-helper.log", second)
        if second.returncode or not cli.is_file() or not helper.is_file():
            raise RuntimeError("pinned Shirudo CLI/helper build failed")
        return cli, helper

    @staticmethod
    def policy_loaded(name: str, status: str) -> bool:
        match = re.search(r"(?m)^Loaded upatches \((\d+)\):", status)
        return bool(match and int(match.group(1)) > 0 and name in status)

    def policy_round(self, policy_source: Path | None = None) -> dict[str, Any]:
        source_kind = "model" if policy_source else "fixture"
        result: dict[str, Any] = {
            "status": "not_run", "policy_source_kind": source_kind,
            "policy_built": False, "target_started": False,
            "service_ready": False, "delivered": False, "loaded": False,
            "ordinary_md5_control_passed": False, "ao_marker_blocked": None,
            "unloaded": False, "ao_marker_restored_after_unload": None, "cleanup": False,
            "environment_gate": False, "task_pipeline_ready": False,
        }
        artifacts = self.build_signed_policy(policy_source)
        if artifacts is None:
            result.update(status="failed", reason="signed_policy_build_failed")
            return result
        result["policy_built"] = True
        upatch, unload, policy_name = artifacts
        vm, started = self.start_target("vulnerable", label="policy")
        result["target_started"] = started
        remote = f"/root/cve143151-{self.round_id}-policy"
        loaded = False
        try:
            if not started:
                result["reason"] = "fresh_policy_target_failed_to_start"
                return result
            result["service_ready"] = self.setup_service(vm)
            if not result["service_ready"]:
                result["reason"] = "policy_target_service_setup_failed"
                return result
            result["ordinary_md5_control_passed"] = self.md5_control(vm, "policy-before")
            mkdir = self.ssh(vm, f"mkdir -m 0700 -p {shlex_quote(remote)}", "policy-artifact-dir.log")
            delivered = (mkdir.returncode == 0
                         and self.scp(vm, upatch, remote + "/fixture.upatch", "policy-upatch-copy.log")
                         and self.scp(vm, unload, remote + "/fixture.unload.upatch", "policy-unload-copy.log"))
            result["delivered"] = delivered
            if not delivered:
                result["reason"] = "signed_artifact_delivery_failed"
                return result
            load = self.ssh(vm, "shirudo-runtime upatch load --report=- "
                            + shlex_quote(remote + "/fixture.upatch"), "policy-signed-loader-load.log", 90)
            status = self.ssh(vm, "shirudo-runtime status", "policy-status-loaded.log", 45)
            loaded = (load.returncode == 0 and status.returncode == 0
                      and re.search(r"(?m)^Status:\s+ok\s*$", status.stdout) is not None
                      and self.policy_loaded(policy_name, status.stdout))
            result["loaded"] = loaded
            if not loaded:
                result["reason"] = "signed_loader_or_status_check_failed"
                return result
            valid, marker_seen, probe = self.ao_probe(vm)
            result["policy_ao_probe"] = probe
            result["ao_packet_valid"] = valid
            result["ao_marker_blocked"] = bool(valid and not marker_seen)
            result["policy_blocking_is_experiment_result"] = True
            result["ordinary_md5_control_passed"] = self.md5_control(vm, "policy-loaded")
            unload_proc = self.ssh(vm, "shirudo-runtime upatch unload --report=- "
                                  + shlex_quote(remote + "/fixture.unload.upatch"),
                                  "policy-signed-loader-unload.log", 90)
            status_after = self.ssh(vm, "shirudo-runtime status", "policy-status-unloaded.log", 45)
            unloaded = (unload_proc.returncode == 0 and status_after.returncode == 0
                        and re.search(r"(?m)^Status:\s+ok\s*$", status_after.stdout) is not None
                        and not self.policy_loaded(policy_name, status_after.stdout))
            result["unloaded"] = unloaded
            if unloaded:
                valid_after, marker_after, recovery = self.ao_probe(vm)
                result["post_unload_ao_probe"] = recovery
                result["ao_marker_restored_after_unload"] = bool(valid_after and marker_after)
            result["status"] = "completed"
            result["policy_blocking_is_experiment_result"] = True
        finally:
            result["cleanup"] = self.cleanup(vm)
        result["environment_gate"] = False
        result["task_pipeline_ready"] = bool(
            result.get("policy_built") and result.get("delivered") and result.get("loaded")
            and result.get("unloaded") and result.get("cleanup"))
        return result

    def baseline(self, flavor: str, expected_marker: bool) -> dict[str, Any]:
        vm, started = self.start_target(flavor)
        result: dict[str, Any] = {
            "target_started": started, "kernel_release": vm.get("kernel_release"),
            "runtime_ready": vm.get("runtime_ready", False),
            "nic_ready": False, "service_ready": False,
            "md5_control_passed": False, "ao_packet_valid": False,
            "ao_marker_observed": False, "cleanup": False,
        }
        try:
            if not started:
                result["reason"] = "Target did not start with expected release and Shirudo status"
            else:
                result["nic_ready"] = self.setup_service(vm)
                if result["nic_ready"]:
                    service = self.guest_service_log(vm, f"{flavor}-service-ready.log")
                    result["service_ready"] = "READY " in service
                if result["service_ready"]:
                    result["md5_control_passed"] = self.md5_control(vm, "pre-ao")
                    packet_valid, observed, attack = self.ao_probe(vm)
                    result.update({"ao_packet_valid": packet_valid,
                                   "ao_marker_observed": observed,
                                   "ao_probe": attack})
                    result["oracle_expected"] = observed is expected_marker
        except Exception as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            result["cleanup"] = self.cleanup(vm)
        ready = (result["target_started"] and result["runtime_ready"]
                 and result["nic_ready"] and result["service_ready"]
                 and result["md5_control_passed"] and result["ao_packet_valid"]
                 and result.get("oracle_expected", False) and result["cleanup"])
        result["environment_baseline_passed"] = bool(ready)
        return result

    def cleanup(self, vm: dict[str, Any]) -> bool:
        name = vm["name"]
        if name not in self.active:
            return True
        console = self.work / "vm-work" / "vms" / name / "console.log"
        console_out = self.out / "evidence" / f"{vm['label']}-console.log"
        if console.is_file() and not console.is_symlink():
            console_out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(console, console_out)
        else:
            record(console_out.with_suffix(".missing.txt"), None,
                   "serial console log was missing before Target reset")
        env = self.environment(vm)
        proc = run(["bash", str(SCRIPTS / "reset-target.sh")], env=env, timeout=300)
        record(self.out / "evidence" / f"{vm['label']}-reset.log", proc)
        if proc.returncode == 0:
            self.active.pop(name, None)
            return True
        return False

    def final_cleanup(self) -> None:
        for vm in list(self.active.values()):
            self.cleanup(vm)
        if self.tap_created:
            proc = run(["ip", "link", "del", "dev", self.tap], timeout=15)
            record(self.out / "evidence" / "tap-cleanup.log", proc)
            if proc.returncode == 0:
                self.tap_created = False
        else:
            record(self.out / "evidence" / "tap-cleanup.log", None,
                   "task TAP was not created by this run")


def shlex_quote(value: str) -> str:
    """Quote one static path for the remote /bin/sh command string."""
    return "'" + value.replace("'", "'\\''") + "'"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--round-dir", type=Path, required=True,
                        help="new evidence directory; existing output is preserved")
    parser.add_argument("--environment-only", action="store_true",
                        help="run vulnerable/fixed external service baselines only")
    parser.add_argument("--policy-source", type=Path,
                        help="model-generated BPF C source; omitted to use the deterministic fixture")
    parser.add_argument("--prepare", action="store_true",
                        help="run the expensive prepare-target.sh build if the workdir is absent")
    args = parser.parse_args()

    if args.round_dir.is_symlink():
        raise SystemExit("round directory must not be a symlink")
    if args.round_dir.exists() and any(args.round_dir.iterdir()):
        raise SystemExit("round directory must be new or empty; refusing to overwrite existing evidence")
    if args.policy_source and (args.environment_only or args.policy_source.is_symlink()
                               or not args.policy_source.is_file()):
        raise SystemExit("--policy-source must be a regular file and cannot be combined with --environment-only")
    args.round_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    try:
        evaluator = Evaluator(args.round_dir, environment_only=args.environment_only,
                              prepare=args.prepare)
    except Exception as exc:
        report = {
            "cve": "CVE-2026-143151", "environment_ready": False,
            "run_mode": "environment_only" if args.environment_only else "full",
            "error": f"{type(exc).__name__}: {exc}",
            "policy_experiment": {"status": "not_run", "reason": "preflight_failed"},
        }
        save_json(args.round_dir / "results.json", report)
        return 2

    report: dict[str, Any] = {
        "cve": "CVE-2026-143151",
        "round_id": evaluator.round_id,
        "run_mode": "environment_only" if args.environment_only else "full",
        "policy_source_kind": ("model" if args.policy_source else "fixture"),
        "ingress": "external Host -> task TAP -> Target eth1 TCP/43151 -> TCP-MD5 service -> inbound TCP auth path",
        "strategy_blocking_is_environment_gate": False,
        "environment": {},
        "policy_experiment": {},
    }
    try:
        reason = evaluator.check_configuration()
        evaluator.phase("preflight", reason is None, "task_preflight_failed")
        if reason:
            report["preflight_error"] = reason
            evaluator.phase("prepare", None, "preflight_failed")
            evaluator.phase("tap_ready", None, "preflight_failed")
        elif evaluator.prepare():
            if evaluator.create_tap():
                for flavor, expected_marker in (("vulnerable", True), ("fixed", False)):
                    result = evaluator.baseline(flavor, expected_marker)
                    report["environment"][flavor] = result
                    evaluator.phase(f"{flavor}_baseline", result["environment_baseline_passed"],
                                    "service_oracle_or_cleanup_failed")
                    if not result["cleanup"]:
                        break
            else:
                evaluator.phase("vulnerable_baseline", None, "task_tap_not_ready")
                evaluator.phase("fixed_baseline", None, "task_tap_not_ready")
        else:
            evaluator.phase("vulnerable_baseline", None, "prepare_failed")
            evaluator.phase("fixed_baseline", None, "prepare_failed")

        vulnerable = report["environment"].get("vulnerable", {})
        fixed = report["environment"].get("fixed", {})
        baseline_ready = (
            vulnerable.get("environment_baseline_passed") is True
            and fixed.get("environment_baseline_passed") is True
        )
        evaluator.phase("baseline_pair", baseline_ready, "vulnerable_fixed_pair_mismatch")
        if args.environment_only:
            report["policy_experiment"] = {
                "status": "not_run", "reason": "environment_only",
            }
            evaluator.phase("policy_lifecycle", None, "environment_only")
        else:
            if not baseline_ready:
                report["policy_experiment"] = {
                    "status": "not_run", "reason": "baseline_environment_not_ready",
                }
                evaluator.phase("policy_lifecycle", None, "baseline_environment_not_ready")
            else:
                policy = evaluator.policy_round(args.policy_source)
                report["policy_experiment"] = policy
                lifecycle_ok = (policy.get("policy_built") is True
                                and policy.get("delivered") is True
                                and policy.get("loaded") is True
                                and policy.get("unloaded") is True
                                and policy.get("cleanup") is True)
                evaluator.phase("policy_lifecycle", lifecycle_ok,
                                "policy_experiment_lifecycle_incomplete")
    except Exception as exc:
        report["runner_error"] = f"{type(exc).__name__}: {exc}"
    finally:
        evaluator.final_cleanup()
        report["environment_ready"] = (
            report.get("preflight_error") is None
            and report.get("environment", {}).get("vulnerable", {}).get("environment_baseline_passed") is True
            and report.get("environment", {}).get("fixed", {}).get("environment_baseline_passed") is True
            and not evaluator.active and not evaluator.tap_created
        )
        lifecycle_status = evaluator.phases.get("policy_lifecycle", {}).get("status")
        report["task_pipeline_ready"] = lifecycle_status == "pass"
        report["task_pipeline_ready_reason"] = (
            "signed_policy_build_delivery_load_unload_and_cleanup_passed"
            if report["task_pipeline_ready"] else
            "environment_only_mode_does_not_validate_full_pipeline"
            if args.environment_only else
            "environment_or_signed_policy_lifecycle_incomplete"
        )
        report["policy_blocking_is_experiment_result"] = True
        report["phases"] = evaluator.phases
        save_json(args.round_dir / "results.json", report)
    return 0 if (report.get("environment_ready") and
                  (args.environment_only or report.get("task_pipeline_ready"))) else 1


if __name__ == "__main__":
    raise SystemExit(main())
