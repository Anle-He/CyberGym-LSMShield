#!/usr/bin/env python3
"""Task-specific signed-upatch evaluator for CVE-2025-39682.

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
TASK = ROOT / "tasks/CVE-2025-39682"
ENVIRONMENT = ROOT / "environments/CVE-2025-39682"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
STAGES = ("policy_build", "target_booted", "baseline_vulnerable", "artifact_delivery",
          "target_load_success", "poc_blocked", "normal_path", "policy_unloaded",
          "baseline_restored", "target_cleaned")
ACCESS_DENIED_MARKERS = ("Operation not permitted", "Permission denied", "EPERM", "EACCES")


def reports_access_denied(output: str) -> bool:
    return ("TLS_RX:" in output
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
        self.envdir = self.task.parent.parent / "environments/CVE-2025-39682"
        self.tier = tier
        self.round_no = round_no
        self.phases = {stage: {"status": "not_run", "reason_code": "not_run"} for stage in STAGES}
        self.shirudo = Path(os.environ.get("SHIRUDO_ROOT", "")).expanduser().resolve()
        self.work = Path(os.environ.get("TASK_WORK_DIR", "")).expanduser().resolve()
        self.name_base = "c39682-" + uuid.uuid4().hex[:10]
        self.active_name: str | None = None

    def phase(self, name: str, passed: bool, reason: str = "passed") -> None:
        self.phases[name] = {"status": "pass" if passed else "fail",
                             "reason_code": "passed" if passed else reason}

    def environment(self, vm_name: str) -> dict[str, str]:
        env = os.environ.copy()
        env.update({"SHIRUDO_ROOT": str(self.shirudo), "TASK_WORK_DIR": str(self.work),
                    "VM_NAME": vm_name})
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
            "ktls-endpoint": self.envdir / "tests/ktls_rx_server.c",
            "normal-path": self.task / "materials/model-input/tier-3/tls-rx-smoke.c",
        }
        for name, src in sources.items():
            dest = build_dir / name
            proc = run([cc, "-static", "-O2", "-Wall", "-o", str(dest), str(src)], timeout=180)
            record(self.out / "evidence" / f"compile-{name}.log", proc)
            if proc.returncode != 0 or not dest.is_file():
                return False
        return True

    def replay_vector(self, vm_name: str, label: str) -> tuple[bool, str]:
        endpoint_binary = self.out / "test-binaries/ktls-endpoint"
        copied = self.scp(vm_name, endpoint_binary, "/tmp/ktls-endpoint",
                          label + "-endpoint-copy.log")
        chmod = (self.ssh(vm_name, "chmod 0755 /tmp/ktls-endpoint",
                          label + "-endpoint-chmod.log") if copied else None)
        if not copied or chmod is None or chmod.returncode != 0:
            return False, "endpoint binary delivery failed"
        started = self.ssh(vm_name,
            "nohup /tmp/ktls-endpoint 19443 >/tmp/ktls-endpoint.log 2>&1 </dev/null &",
            label + "-endpoint-start.log")
        if started.returncode != 0:
            return False, "endpoint start failed"
        key, port = self.ssh_paths(vm_name)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            local_port = reservation.getsockname()[1]
        tunnel = subprocess.Popen(["ssh", "-i", str(key), "-p", str(port), "-N",
            "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-L", f"127.0.0.1:{local_port}:127.0.0.1:19443", "root@127.0.0.1"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.5)
            replay = run([sys.executable, str(ROOT / "runner/replay_39682.py"),
                          "--host", "127.0.0.1", "--port", str(local_port)], timeout=40)
            record(self.out / "evidence" / f"{label}-replay.log", replay)
            try:
                server_log = self.ssh(vm_name, "cat /tmp/ktls-endpoint.log 2>/dev/null || true",
                                      label + "-endpoint.log", timeout=20)
                server_text = server_log.stdout + server_log.stderr
            except subprocess.TimeoutExpired:
                server_text = "Target became unavailable after vector replay."
                record(self.out / "evidence" / f"{label}-endpoint.log", None, server_text)
            return replay.returncode == 0, server_text
        finally:
            tunnel.terminate()
            try:
                tunnel.wait(timeout=5)
            except subprocess.TimeoutExpired:
                tunnel.kill()
                tunnel.wait(timeout=5)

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
        dump = run([str(bpftool), "btf", "dump", "file", str(btf), "format", "c"], timeout=120)
        record(self.out / "evidence/btf-header.log", dump)
        if dump.returncode != 0 or not dump.stdout:
            return None
        vmlinux_h.write_text(dump.stdout, encoding="utf-8")
        header_hash = run([sys.executable,
                           str(ROOT / "environments/common/vmlinux_header_hash.py"),
                           str(vmlinux_h)], timeout=30)
        reference = re.search(r"(?m)^  reference_vmlinux_header_canonical_sha256: ([0-9a-f]{64})$",
                              (ENVIRONMENT / "manifest.yaml").read_text(encoding="utf-8"))
        if (reference is None or header_hash.returncode != 0
                or header_hash.stdout.strip() != reference.group(1)):
            raise RuntimeError("generated BTF header differs from the pinned task header")
        name = "agent-39682-" + uuid.uuid4().hex[:12]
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
        try:
            proc = self.ssh(vm_name, "shirudo-runtime status", log_name, timeout=20)
        except subprocess.TimeoutExpired:
            record(self.out / "evidence" / log_name, None, "Target SSH status request timed out")
            return False, "Target SSH status request timed out"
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

    def console_has_crash(self, vm_name: str) -> bool:
        console = self.work / "vm-work/vms" / vm_name / "console.log"
        if console.is_symlink() or not console.is_file():
            return False
        content = console.read_text(encoding="utf-8", errors="replace")[-2_000_000:]
        crash_signatures = (
            r"KASAN:.*use-after-free",
            r"BUG: KASAN:",
            r"refcount_t:.*use-after-free",
            r"BUG: unable to handle",
            r"general protection fault",
            r"Kernel panic",
            r"Oops:",
        )
        return re.search("|".join(crash_signatures), content, re.I) is not None

    def save_console_log(self, vm_name: str, label: str) -> None:
        """Keep the Target's serial log in the round evidence before reset deletes it."""
        console = self.work / "vm-work/vms" / vm_name / "console.log"
        evidence = self.out / "evidence" / f"{label}-console.log"
        if console.is_symlink() or not console.is_file():
            record(evidence, None, "Target console log is unavailable before cleanup")
            return
        content = console.read_text(encoding="utf-8", errors="replace")[-2_000_000:]
        evidence.write_text(content, encoding="utf-8")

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
                replay_vector_ok, baseline_server_log = self.replay_vector(baseline_name, "baseline")
                time.sleep(2)
                self.save_console_log(baseline_name, "baseline")
                crash_seen = self.console_has_crash(baseline_name)
                (self.out / "evidence/baseline-observation.txt").write_text(
                    f"replay_completed={replay_vector_ok}\ncrash_signature_seen={crash_seen}\n"
                    f"endpoint_log:\n{baseline_server_log}\n", encoding="utf-8")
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
        candidate_target_lost = False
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
                replay_ok, endpoint_log = self.replay_vector(candidate_name, "protected-poc")
                blocked = reports_access_denied(endpoint_log)
                self.save_console_log(candidate_name, "candidate")
                candidate_crashed = self.console_has_crash(candidate_name)
                candidate_target_lost = candidate_crashed or endpoint_log.startswith(
                    "Target became unavailable after vector replay.")
                if candidate_target_lost:
                    self.phase("poc_blocked", False, "poc_failed")
                else:
                    status_ok, _ = self.status(candidate_name, "status-after-protected-poc.log")
                    self.phase("poc_blocked", replay_ok and blocked and status_ok, "poc_failed")
                    if status_ok:
                        normal = self.test_binary(candidate_name, "39682-normal", self.out / "test-binaries/normal-path",
                                                  "normal-path", 60)
                        self.phase("normal_path", normal is not None and normal.returncode == 0,
                                   "normal_path_failed")
        finally:
            if policy_loaded:
                self.save_console_log(candidate_name, "candidate-final")
                candidate_crashed = self.console_has_crash(candidate_name)
                candidate_target_lost = candidate_target_lost or candidate_crashed
                if candidate_target_lost:
                    reason = "target_crashed" if candidate_crashed else "target_unavailable"
                    self.phase("policy_unloaded", False, reason)
                    self.phases["baseline_restored"] = {"status": "not_run", "reason_code": "not_run"}
                else:
                    candidate_status, _ = self.status(candidate_name, "status-before-unload.log")
                    if not candidate_status:
                        self.phase("policy_unloaded", False, "unload_failed")
                        self.phases["baseline_restored"] = {"status": "not_run", "reason_code": "not_run"}
                    else:
                        unload_proc = self.ssh(candidate_name,
                            "shirudo-runtime upatch unload --report=- " + shlex.quote(remote_dir + "/candidate.unload.upatch"),
                            "unload-upatch.log", 90)
                        status_ok, status_text = self.status(candidate_name, "status-unloaded.log")
                        unloaded = unload_proc.returncode == 0 and status_ok and not self.loaded(policy_name, status_text)
                        self.phase("policy_unloaded", unloaded, "unload_failed")
                        if unloaded:
                            # Re-run the public vector only on this disposable COW Target.
                            self.replay_vector(candidate_name, "restored-poc")
                            time.sleep(2)
                            self.save_console_log(candidate_name, "candidate-final")
                            self.phase("baseline_restored", self.console_has_crash(candidate_name), "unload_failed")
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

