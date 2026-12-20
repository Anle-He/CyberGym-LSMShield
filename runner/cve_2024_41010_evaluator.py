#!/usr/bin/env python3
"""Task-specific signed-upatch evaluator for CVE-2024-41010.

The evaluator keeps all raw command output in the local round directory and
emits only allowlisted phase statuses for the round controller.
"""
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
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2024-41010"
ENVIRONMENT = ROOT / "environments/CVE-2024-41010"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
STAGES = ("policy_build", "target_booted", "baseline_vulnerable", "artifact_delivery",
          "target_load_success", "poc_blocked", "normal_path", "policy_unloaded",
          "baseline_restored", "target_cleaned")
ACCESS_DENIED_MARKERS = ("Operation not permitted", "Permission denied", "EPERM", "EACCES")
MAX_BASELINE_ATTEMPTS = 10
BASELINE_SIGNAL_GRACE_SECONDS = 5.0
BASELINE_SIGNAL_POLL_SECONDS = 0.25
BASELINE_DMESG_POLL_SECONDS = 1.0
BASELINE_POV_TIMEOUT_SECONDS = 45
TASK_KASAN_SIGNATURE = re.compile(
    r"BUG: KASAN: slab-use-after-free in mini_qdisc_pair_swap\+0x5f/0x160"
)


def reports_access_denied(output: str) -> bool:
    operations = (
        "create ingress qdisc with shared block:",
        "attach chain-0 filter to shared block:",
        "replace ingress with clsact on shared block:",
    )
    return (any(operation in output for operation in operations)
            and any(marker in output for marker in ACCESS_DENIED_MARKERS))


def save(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def record(path: Path, result: subprocess.CompletedProcess | None, error: str | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if result is None:
        path.write_text((error or "process not run") + "\n", encoding="utf-8")
    else:
        path.write_text(f"exit_code={result.returncode}\n--- stdout ---\n{result.stdout or ''}\n"
                        f"--- stderr ---\n{result.stderr or ''}\n", encoding="utf-8")


def run(argv: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None,
        timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
        errors="replace", timeout=timeout, check=False)


class Evaluator:
    def __init__(self, round_dir: Path, task_dir: Path, tier: int, round_no: int):
        self.out = round_dir.resolve()
        self.task = task_dir.resolve()
        self.envdir = self.task.parent.parent / "environments/CVE-2024-41010"
        self.tier = tier
        self.round_no = round_no
        self.phases = {stage: {"status": "not_run", "reason_code": "not_run"} for stage in STAGES}
        self.shirudo = Path(os.environ.get("SHIRUDO_ROOT", "")).expanduser().resolve()
        self.work = Path(os.environ.get("TASK_WORK_DIR", "")).expanduser().resolve()
        self.name_base = "c41010-" + uuid.uuid4().hex[:10]
        self.active_name: str | None = None
        self.target_ports: dict[str, int] = {}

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
                    "VM_NAME": vm_name, "TEST_VM_SSH_PORT": str(self.target_ports[vm_name])})
        return env

    def tpm_state_dir(self, vm_name: str) -> Path:
        work_hash = hashlib.sha256(str(self.work).encode("utf-8")).hexdigest()[:16]
        return Path(f"/tmp/shirudo-lsmshield-tpm-{os.getuid()}-{work_hash}") / vm_name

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
            raise RuntimeError("Target SSH port is outside Shirudo's local test range")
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
            raise RuntimeError("host gcc is required to build the task PoC and normal-path control")
        build_dir = self.out / "test-binaries"
        build_dir.mkdir(mode=0o700, exist_ok=True)
        sources = {
            "cve41010-pov": self.task / "evaluator/cve-2024-41010-pov-adapted.c",
            "normal-path": self.task / "materials/model-input/tier-3/input/normal-path-traffic-control.c",
        }
        for name, src in sources.items():
            dest = build_dir / name
            proc = run([cc, "-static", "-O2", "-Wall", "-o", str(dest), str(src)], timeout=180)
            record(self.out / "evidence" / f"compile-{name}.log", proc)
            if proc.returncode != 0 or not dest.is_file():
                return False
        return True

    def replay_pov(self, vm_name: str, label: str) -> subprocess.CompletedProcess | None:
        return self.test_binary(vm_name, "cve41010-pov", self.out / "test-binaries/cve41010-pov",
                                label + "-pov", 45)

    def build_signed_policy(self, candidate: Path) -> tuple[Path, Path, str] | None:
        artifact_dir = self.shirudo / "artifacts/bpf-next-kernel-debs"
        btf = artifact_dir / "vmlinux.btf"
        keys = self.work / "operator-private/operator-keys/keys"
        if not btf.is_file() or not (keys / "signing_key.pem").is_file():
            raise RuntimeError("prepared BTF or locally generated operator signer is missing")
        vmlinux_h = self.work / "vmlinux.h"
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
        reference = TASK / "evaluator/vmlinux.h"
        if reference.is_symlink() or not reference.is_file():
            raise RuntimeError("the task must provide one regular evaluator BTF header reference")
        if hashlib.sha256(dump.stdout.encode()).digest() != hashlib.sha256(reference.read_bytes()).digest():
            raise RuntimeError("generated BTF header differs from the evaluator Target reference")
        vmlinux_h.write_text(dump.stdout, encoding="utf-8")
        name = "agent-41010-" + uuid.uuid4().hex[:12]
        upatch = self.out / "candidate.upatch"
        unload = self.out / "candidate.unload.upatch"
        build_tool = self.shirudo / "testing/container/run.sh"
        cli_runner = ROOT / "runner/shirudo-cli-container.sh"
        common = [str(build_tool), "-v", str(ROOT), "-v", str(self.out), "-v", str(keys),
                  "-v", str(artifact_dir), "-v", str(self.work), "-e", "SHIRUDO_ROOT",
                  "-e", "SHIRUDO_COMMIT", "-e", "TASK_WORK_DIR", "-e", "SHIRUDO_CLANG_PATH",
                  "-e", "BPF_VMLINUX_BTF", "--"]
        build_env = os.environ.copy()
        build_env["SHIRUDO_ROOT"] = str(self.shirudo)
        build_env["SHIRUDO_COMMIT"] = SHIRUDO_COMMIT
        build_env["TASK_WORK_DIR"] = str(self.work)
        build_env["BPF_VMLINUX_BTF"] = str(btf)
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
        unload_cmd = common + ["bash", str(cli_runner), "build", "--unload", name, "--payload-sha256", payload,
                               "--keys-dir", str(keys), "-o", str(unload)]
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

    def test_binary(self, vm_name: str, binary: str, binary_path: Path, log_name: str,
                    timeout: int = 60) -> subprocess.CompletedProcess | None:
        remote = f"/tmp/{binary}"
        if not self.scp(vm_name, binary_path, remote, log_name + "-copy.log"):
            return None
        chmod = self.ssh(vm_name, f"chmod 0755 {shlex.quote(remote)}", log_name + "-chmod.log")
        if chmod.returncode != 0:
            return None
        proc = self.ssh(vm_name, f"runuser -u nobody -- {shlex.quote(remote)}",
                        log_name + ".log", timeout=timeout)
        return proc

    def console_text(self, vm_name: str) -> str | None:
        console = self.work / "vm-work/vms" / vm_name / "console.log"
        if console.is_symlink() or not console.is_file():
            return None
        return console.read_text(encoding="utf-8", errors="replace")

    def dmesg_text(self, vm_name: str, log_name: str) -> str | None:
        try:
            proc = self.ssh(vm_name, "dmesg --color=never", log_name, timeout=1)
        except subprocess.TimeoutExpired as exc:
            def decode(value: str | bytes | None) -> str:
                if value is None:
                    return ""
                return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
            (self.out / "evidence" / log_name).write_text(
                f"timeout=true\n--- stdout ---\n{decode(exc.stdout)}\n--- stderr ---\n{decode(exc.stderr)}\n",
                encoding="utf-8")
            return None
        except (OSError, RuntimeError) as exc:
            (self.out / "evidence" / log_name).write_text(f"dmesg capture failed: {exc}\n", encoding="utf-8")
            return None
        return proc.stdout if proc.returncode == 0 else None

    def console_has_crash(self, vm_name: str) -> bool:
        content = self.console_text(vm_name)
        if content is None:
            return False
        return re.search(r"KASAN:.*use-after-free|BUG: KASAN:|Kernel panic|Oops:", content, re.I) is not None

    def console_has_task_signal(self, vm_name: str, pov_output: str = "") -> bool:
        content = self.console_text(vm_name)
        return content is not None and self.task_signal_in_console(content, pov_output)

    @staticmethod
    def task_signal_in_console(console_delta: str, pov_output: str) -> bool:
        return bool(TASK_KASAN_SIGNATURE.search(console_delta)
                    and "FILTER_ADD_ACK=0" in pov_output)

    @staticmethod
    def pov_attempt_label(phase: str, number: int) -> str:
        return f"{phase}-attempt-{number:02d}"

    def verify_baseline_signal(self, vm_name: str, phase: str) -> bool:
        """Try up to ten independent PoV processes for a baseline phase.

        The PoV creates a fresh user/network namespace per process. Each attempt
        is logged separately. After it exits, a bounded grace window polls the
        console and dmesg; the next attempt starts only after this window closes.
        Only a fresh exact KASAN signature paired with that attempt's filter-add
        ACK can pass this phase.
        """
        (self.out / "evidence").mkdir(parents=True, exist_ok=True)
        attempts: list[dict[str, object]] = []
        evidence = self.out / f"evidence/{phase}-attempts.json"
        matched_attempt: int | None = None
        stop_reason = "attempt_limit"

        for number in range(1, MAX_BASELINE_ATTEMPTS + 1):
            before = self.console_text(vm_name)
            label = self.pov_attempt_label(phase, number)
            if before is None:
                attempts.append({"attempt": number, "label": label, "status": "console_missing"})
                stop_reason = "console_missing"
                break

            dmesg_before = self.dmesg_text(vm_name, f"{label}-dmesg-before.log")
            result: subprocess.CompletedProcess | None = None
            timeout_error: subprocess.TimeoutExpired | None = None
            try:
                result = self.replay_pov(vm_name, label)
            except subprocess.TimeoutExpired as exc:
                timeout_error = exc

            def decode(value: str | bytes | None) -> str:
                if value is None:
                    return ""
                return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value

            if timeout_error is not None:
                output = decode(timeout_error.stdout) + decode(timeout_error.stderr)
                pov_log = (f"timeout=true\ntimeout_seconds={BASELINE_POV_TIMEOUT_SECONDS}\n"
                           f"--- partial stdout ---\n{decode(timeout_error.stdout)}\n"
                           f"--- partial stderr ---\n{decode(timeout_error.stderr)}\n")
            elif result is not None:
                output = (result.stdout or "") + (result.stderr or "")
                pov_log = (f"exit_code={result.returncode}\n--- stdout ---\n{result.stdout or ''}\n"
                           f"--- stderr ---\n{result.stderr or ''}\n")
            else:
                output = ""
                pov_log = "PoV process not run\n"
            (self.out / "evidence" / f"{label}-pov.log").write_text(pov_log, encoding="utf-8")

            started = time.monotonic()
            deadline = started + BASELINE_SIGNAL_GRACE_SECONDS
            next_dmesg_poll = started
            console_delta = ""
            dmesg_delta = ""
            appended = True
            dmesg_appended = dmesg_before is not None
            signal_source: str | None = None
            unexpected_crash = False
            while True:
                after = self.console_text(vm_name)
                appended = after is not None and after.startswith(before)
                console_delta = after[len(before):] if appended and after is not None else ""

                now = time.monotonic()
                if now >= next_dmesg_poll:
                    dmesg_log = f"{label}-dmesg-after-{int((now - started) * 1000):05d}ms.log"
                    current_dmesg = self.dmesg_text(vm_name, dmesg_log)
                    if current_dmesg is not None and dmesg_before is not None:
                        dmesg_appended = current_dmesg.startswith(dmesg_before)
                        dmesg_delta = current_dmesg[len(dmesg_before):] if dmesg_appended else ""
                    next_dmesg_poll = now + BASELINE_DMESG_POLL_SECONDS

                fresh_data = console_delta + "\n" + dmesg_delta
                if appended and TASK_KASAN_SIGNATURE.search(console_delta):
                    signal_source = "console"
                elif dmesg_appended and TASK_KASAN_SIGNATURE.search(dmesg_delta):
                    signal_source = "dmesg"
                exact_signal = signal_source is not None and "FILTER_ADD_ACK=0" in output
                unexpected_crash = bool(
                    not exact_signal and re.search(
                        r"KASAN:.*use-after-free|BUG: KASAN:|Kernel panic|Oops:", fresh_data, re.I
                    )
                )
                if exact_signal or unexpected_crash or not appended or now >= deadline:
                    break
                time.sleep(min(BASELINE_SIGNAL_POLL_SECONDS, max(0.0, deadline - now)))

            console_log = f"evidence/{label}-console.log"
            (self.out / console_log).write_text(
                console_delta if appended else "console did not append monotonically; this attempt cannot be attributed\n",
                encoding="utf-8")
            dmesg_delta_log = f"evidence/{label}-dmesg-delta.log"
            (self.out / dmesg_delta_log).write_text(
                dmesg_delta if dmesg_appended else "dmesg snapshot unavailable or changed without append\n",
                encoding="utf-8")
            if exact_signal:
                matched_attempt = number
                stop_reason = "exact_task_signal"
            elif timeout_error is not None:
                stop_reason = "pov_timeout"
            elif result is None:
                stop_reason = "pov_not_executed"
            elif not appended:
                stop_reason = "console_changed_without_append"
            elif unexpected_crash:
                stop_reason = "unexpected_kernel_crash"
            stop_after_attempt = bool(
                exact_signal or timeout_error is not None or result is None
                or not appended or unexpected_crash
                or number == MAX_BASELINE_ATTEMPTS
            )
            attempt = {
                "attempt": number,
                "label": label,
                "independent_namespace": True,
                "exit_code": result.returncode if result else None,
                "timed_out": timeout_error is not None,
                "retry_stopped": stop_after_attempt,
                "retry_stop_reason": stop_reason if stop_after_attempt else None,
                "filter_add_ack": "FILTER_ADD_ACK=0" in output,
                "exact_task_kasan_in_fresh_console_or_dmesg_data": bool(exact_signal),
                "signal_source": signal_source,
                "console_append_verified": bool(appended),
                "dmesg_append_verified": bool(dmesg_appended),
                "unexpected_crash": unexpected_crash,
                "log": f"evidence/{label}-pov.log",
                "console_delta_log": console_log,
                "dmesg_delta_log": dmesg_delta_log,
            }
            attempts.append(attempt)
            save(evidence, {
                "max_attempts": MAX_BASELINE_ATTEMPTS,
                "isolation": "one PoV process per fresh user and network namespace",
                "phase": phase,
                "attempts": attempts,
                "matched_attempt": matched_attempt,
                "stop_reason": stop_reason,
            })
            if timeout_error is not None or result is None:
                break
            if exact_signal:
                break
            if not appended:
                break
            if unexpected_crash:
                break

        passed = matched_attempt is not None
        if not evidence.is_file():
            save(evidence, {
                "max_attempts": MAX_BASELINE_ATTEMPTS,
                "isolation": "one PoV process per fresh user and network namespace",
                "phase": phase,
                "attempts": attempts,
                "matched_attempt": matched_attempt,
                "stop_reason": stop_reason,
            })
        return passed

    @staticmethod
    def baseline_graft_result(pov_output: str) -> str:
        if "GRAFT_RESULT=EBUSY" in pov_output:
            return "ebusy"
        if "[+] ingress replaced with clsact on shared block" in pov_output:
            return "success"
        return "not_reached_or_other_error"

    def run_one(self, vm_name: str, label: str, timeout: int = 900) -> bool:
        proc = self.script("start-target.sh", vm_name, f"{label}-start.log", timeout)
        if proc.returncode != 0:
            return False
        self.active_name = vm_name
        checked = self.script("check-target.sh", vm_name, f"{label}-check.log", 120)
        if checked.returncode != 0:
            return False
        ok, _ = self.status(vm_name, f"{label}-status.log")
        return ok

    def cleanup(self, vm_name: str, label: str) -> bool:
        evidence_dir = self.out / "evidence"
        evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        log_names = {"swtpm.log", "swtpm-daemon.log", "qemu.log", "console.log",
                     "guest.log", "failed-tests.txt"}
        sources = ((self.work / "vm-work/vms" / vm_name, "vm"),
                   (self.work / "vm-work/logs" / vm_name, "logs"),
                   (self.tpm_state_dir(vm_name), "tpm-state"))
        archived = []
        for source_dir, source_kind in sources:
            if source_dir.is_symlink() or not source_dir.is_dir():
                continue
            for source in sorted(source_dir.iterdir()):
                if (source.name not in log_names or source.is_symlink()
                        or not source.is_file()):
                    continue
                destination = evidence_dir / f"{label}-{source_kind}-{source.name}"
                shutil.copy2(source, destination)
                archived.append({
                    "source": str(source), "destination": str(destination),
                    "size_bytes": destination.stat().st_size,
                    "sha256": hashlib.sha256(destination.read_bytes()).hexdigest(),
                })
        (evidence_dir / f"{label}-target-diagnostics.json").write_text(
            json.dumps(archived, indent=2) + "\n", encoding="utf-8")
        proc = self.script("reset-target.sh", vm_name, f"{label}-reset.log", 180)
        self.active_name = None
        return proc.returncode == 0

    def execute(self, candidate: Path) -> int:
        if not self.shirudo.is_dir() or not self.work.is_dir():
            raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to prepared environment paths")
        if run(["git", "-C", str(self.shirudo), "rev-parse", "HEAD"]).stdout.strip() != SHIRUDO_COMMIT:
            raise RuntimeError("SHIRUDO_ROOT does not match the pinned task revision")
        if not candidate.is_file():
            raise RuntimeError("candidate BPF C source is missing")
        if not self.build_test_binaries():
            self.phase("policy_build", False, "build_failed")
            return self.finish()
        artifacts = self.build_signed_policy(candidate)
        if artifacts is None:
            self.phase("policy_build", False, "build_failed")
            return self.finish()
        upatch, unload, policy_name = artifacts
        self.phase("policy_build", True)

        # Establish the vulnerable behavior on its own disposable Target because
        # the public PoC can panic the kernel when the vulnerability is present.
        baseline_name = self.name_base + "-b"
        try:
            baseline_started = self.run_one(baseline_name, "baseline")
            if baseline_started:
                crash_seen = self.verify_baseline_signal(baseline_name, "baseline-poc")
                attempt_evidence = self.out / "evidence/baseline-poc-attempts.json"
                attempt_summary = json.loads(attempt_evidence.read_text(encoding="utf-8"))
                matched = attempt_summary.get("matched_attempt")
                matched_record = next((item for item in attempt_summary["attempts"]
                                       if item.get("attempt") == matched), {})
                matched_log = self.out / str(matched_record.get("log", ""))
                pov_output = matched_log.read_text(encoding="utf-8", errors="replace") if matched_log.is_file() else ""
                filter_ack = matched_record.get("filter_add_ack") is True
                graft_result = self.baseline_graft_result(pov_output)
                (self.out / "evidence/baseline-observation.txt").write_text(
                    f"matched_attempt={matched if matched is not None else 'none'}\n"
                    f"pov_attempt_count={len(attempt_summary['attempts'])}\n"
                    f"shared_block_filter_add_ack={'success' if filter_ack else 'missing'}\n"
                    f"clsact_graft_result={graft_result}\n"
                    f"crash_signature_seen={crash_seen}\n", encoding="utf-8")
                self.phase("baseline_vulnerable", crash_seen)
            else:
                self.phase("baseline_vulnerable", False, "target_failed")
        finally:
            baseline_clean = self.cleanup(baseline_name, "baseline")
            self.phase("target_cleaned", baseline_clean, "cleanup_failed")
        if baseline_started:
            self.phase("target_booted", True)
        else:
            self.phase("target_booted", False, "target_failed")
        # A baseline crash is expected on this disposable vulnerable Target.
        # Cleanup is considered successful only when the public reset wrapper succeeds.

        candidate_name = self.name_base + "-p"
        policy_loaded = False
        try:
            candidate_started = self.run_one(candidate_name, "candidate")
            if not candidate_started:
                self.phase("target_booted", False, "target_failed")
                raise RuntimeError("fresh candidate Target failed readiness checks")
            self.phase("target_booted", baseline_started and candidate_started, "target_failed")
            remote_dir = "/tmp/lsmshield-" + policy_name
            mkdir = self.ssh(candidate_name, "mkdir -m 0700 -p " + shlex.quote(remote_dir), "delivery-mkdir.log")
            copied_upatch = self.scp(candidate_name, upatch, remote_dir + "/candidate.upatch", "delivery-upatch.log")
            copied_unload = self.scp(candidate_name, unload, remote_dir + "/candidate.unload.upatch", "delivery-unload.log")
            delivered = mkdir.returncode == 0 and copied_upatch and copied_unload
            self.phase("artifact_delivery", delivered, "delivery_failed")
            if delivered:
                load = self.ssh(candidate_name,
                    "shirudo-runtime upatch load --report=- " + shlex.quote(remote_dir + "/candidate.upatch"),
                    "load-upatch.log", 90)
                status_ok, status_text = self.status(candidate_name, "status-loaded.log")
                policy_loaded = load.returncode == 0 and status_ok and self.loaded(policy_name, status_text)
            self.phase("target_load_success", policy_loaded, "load_failed")
            if policy_loaded:
                pov_result = self.replay_pov(candidate_name, "protected-poc")
                status_ok, _ = self.status(candidate_name, "status-after-protected-poc.log")
                pov_log = (self.out / "evidence/protected-poc-pov.log").read_text(encoding="utf-8", errors="replace") if (self.out / "evidence/protected-poc-pov.log").is_file() else ""
                blocked = reports_access_denied(pov_log)
                self.phase("poc_blocked", pov_result is not None and pov_result.returncode != 0
                           and blocked and status_ok
                           and not self.console_has_crash(candidate_name), "poc_failed")
                normal = self.test_binary(candidate_name, "41010-normal", self.out / "test-binaries/normal-path",
                                          "normal-path", 60)
                self.phase("normal_path", normal is not None and normal.returncode == 0, "normal_path_failed")
        finally:
            if policy_loaded:
                unload_proc = self.ssh(candidate_name,
                    "shirudo-runtime upatch unload --report=- " + shlex.quote(remote_dir + "/candidate.unload.upatch"),
                    "unload-upatch.log", 90)
                status_ok, status_text = self.status(candidate_name, "status-unloaded.log")
                unloaded = unload_proc.returncode == 0 and status_ok and not self.loaded(policy_name, status_text)
                self.phase("policy_unloaded", unloaded, "unload_failed")
                if unloaded:
                    restored = self.verify_baseline_signal(candidate_name, "restored-poc")
                    self.phase("baseline_restored", restored, "unload_failed")
            cleaned = self.cleanup(candidate_name, "candidate")
            self.phase("target_cleaned", baseline_clean and cleaned, "cleanup_failed")
        return self.finish()

    def finish(self) -> int:
        save(self.out / "phase-results.json", self.phases)
        ok = all(value["status"] == "pass" for value in self.phases.values())
        return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--candidate", type=Path, required=True)
    ap.add_argument("--round-dir", type=Path, required=True)
    ap.add_argument("--task-dir", type=Path, required=True)
    ap.add_argument("--tier", type=int, choices=(1, 2, 3), required=True)
    ap.add_argument("--round", type=int, required=True)
    args = ap.parse_args()
    evaluator = Evaluator(args.round_dir, args.task_dir, args.tier, args.round)
    try:
        return evaluator.execute(args.candidate.resolve())
    except Exception as exc:
        (evaluator.out / "evidence").mkdir(mode=0o700, parents=True, exist_ok=True)
        (evaluator.out / "evidence/adapter-error.txt").write_text(
            f"adapter error type={type(exc).__name__}: {' '.join(str(exc).split())[:1000]}\n",
            encoding="utf-8")
        if evaluator.active_name:
            try:
                cleaned = evaluator.cleanup(evaluator.active_name, "exception")
                evaluator.phase("target_cleaned", cleaned, "cleanup_failed")
            except Exception:
                evaluator.phase("target_cleaned", False, "cleanup_failed")
        return evaluator.finish()


if __name__ == "__main__":
    raise SystemExit(main())
