#!/usr/bin/env python3
"""Task-specific signed-upatch evaluator for CVE-2024-53141.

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
TASK = ROOT / "tasks/CVE-2024-53141"
ENVIRONMENT = ROOT / "environments/CVE-2024-53141"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
STAGES = ("policy_build", "target_booted", "baseline_vulnerable", "artifact_delivery",
          "target_load_success", "poc_blocked", "normal_path", "policy_unloaded",
          "baseline_restored", "target_cleaned")
def reports_pov_denied(output: str) -> bool:
    return "IPSET ADD DENIED errno=EPERM" in output


def expected_kasan_oob(output: str) -> bool:
    return (re.search(r"BUG: KASAN: slab-out-of-bounds in bitmap_ip_add(?:\+|\s)", output) is not None
            and re.search(r"Read of size 8 at addr", output) is not None
            and re.search(r"\bbitmap_ip_uadt\b", output) is not None)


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
    try:
        return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        def text(value: str | bytes | None) -> str:
            return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else (value or "")
        return subprocess.CompletedProcess(argv, 124,
            text(exc.stdout) + "\n[runner] command timed out\n",
            text(exc.stderr))


class Evaluator:
    def __init__(self, round_dir: Path, task_dir: Path, tier: int, round_no: int):
        self.out = round_dir.resolve()
        self.task = task_dir.resolve()
        self.envdir = self.task.parent.parent / "environments/CVE-2024-53141"
        self.tier = tier
        self.round_no = round_no
        self.phases = {stage: {"status": "not_run", "reason_code": "not_run"} for stage in STAGES}
        self.shirudo = Path(os.environ.get("SHIRUDO_ROOT", "")).expanduser().resolve()
        self.work = Path(os.environ.get("TASK_WORK_DIR", "")).expanduser().resolve()
        self.name_base = "c53141-" + uuid.uuid4().hex[:10]
        self.active_name: str | None = None
        self.target_ports: dict[str, int] = {}
        self.serial_archived: set[str] = set()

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
            "cve53141-pov": self.task / "evaluator/cve-2024-53141-pov.c",
            "normal-path": self.task / "materials/model-input/tier-3/input/normal-path-ipset.c",
        }
        for name, src in sources.items():
            dest = build_dir / name
            proc = run([cc, "-static", "-O2", "-Wall", "-o", str(dest), str(src)], timeout=180)
            record(self.out / "evidence" / f"compile-{name}.log", proc)
            if proc.returncode != 0 or not dest.is_file():
                return False
        return True

    def replay_pov(self, vm_name: str, label: str) -> subprocess.CompletedProcess | None:
        return self.test_binary(vm_name, "cve53141-pov", self.out / "test-binaries/cve53141-pov",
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
        prepared_header = self.work / "vmlinux.h"
        target_btf_header_hash = hashlib.sha256(dump.stdout.encode()).hexdigest()
        if prepared_header.is_file() and not prepared_header.is_symlink():
            prepared_header_hash = hashlib.sha256(prepared_header.read_bytes()).hexdigest()
            (self.out / "evidence/vmlinux-header-integrity.txt").write_text(
                f"prepared_header_sha256={prepared_header_hash}\n"
                f"target_btf_generated_header_sha256={target_btf_header_hash}\n",
                encoding="ascii")
            if prepared_header_hash != target_btf_header_hash:
                raise RuntimeError("prepared vmlinux.h does not match the BTF in the task-pinned kernel artifacts")
        else:
            (self.out / "evidence/vmlinux-header-integrity.txt").write_text(
                f"target_btf_generated_header_sha256={target_btf_header_hash}\n",
                encoding="ascii")
        vmlinux_h.write_text(dump.stdout, encoding="utf-8")
        name = "agent-53141-" + uuid.uuid4().hex[:12]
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

    def console_has_crash(self, vm_name: str) -> bool:
        console = self.work / "vm-work/vms" / vm_name / "console.log"
        if console.is_symlink() or not console.is_file():
            return False
        content = console.read_text(encoding="utf-8", errors="replace")[-2_000_000:]
        return re.search(r"KASAN:.*use-after-free|BUG: KASAN:|Kernel panic|Oops:", content, re.I) is not None

    def console_has_task_signal(self, vm_name: str, pov_output: str = "") -> bool:
        content = self.console_text(vm_name)
        reached_trigger = "IPSET ADD ATTEMPT" in pov_output
        return bool(expected_kasan_oob(content) and reached_trigger
                    and "IPSET CREATE ACK=0" in pov_output)

    def console_text(self, vm_name: str) -> str:
        console = self.work / "vm-work/vms" / vm_name / "console.log"
        if console.is_symlink() or not console.is_file():
            return ""
        return console.read_text(encoding="utf-8", errors="replace")[-2_000_000:]

    def archive_console(self, vm_name: str, label: str) -> str:
        """Snapshot serial output before reset removes the VM state directory."""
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

    def ensure_console_archived(self, vm_name: str, label: str) -> bool:
        if vm_name not in self.serial_archived:
            self.archive_console(vm_name, label)
        return vm_name in self.serial_archived

    def run_one(self, vm_name: str, label: str, timeout: int = 900) -> bool:
        # Mark active before startup: a failed/timeout startup may still have
        # created a VM directory that must be removed by the reset wrapper.
        self.active_name = vm_name
        proc = self.script("start-target.sh", vm_name, f"{label}-start.log", timeout)
        if proc.returncode != 0:
            return False
        checked = self.script("check-target.sh", vm_name, f"{label}-check.log", 120)
        if checked.returncode != 0:
            return False
        ok, _ = self.status(vm_name, f"{label}-status.log")
        return ok

    def cleanup(self, vm_name: str, label: str) -> bool:
        vm_dir = self.work / "vm-work/vms" / vm_name
        archive_ok = not vm_dir.exists() or self.ensure_console_archived(vm_name, label)
        proc = self.script("reset-target.sh", vm_name, f"{label}-reset.log", 180)
        cleaned = proc.returncode == 0 and archive_ok
        if cleaned:
            self.active_name = None
        return cleaned

    def execute(self, candidate: Path) -> int:
        if not self.shirudo.is_dir() or not self.work.is_dir():
            raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to prepared environment paths")
        revision = run(["git", "-C", str(self.shirudo), "rev-parse", "HEAD"], timeout=20)
        if revision.returncode != 0 or revision.stdout.strip() != SHIRUDO_COMMIT:
            raise RuntimeError("SHIRUDO_ROOT does not match the pinned Shirudo dependency revision")
        if not candidate.is_file():
            raise RuntimeError("candidate BPF C source is missing")
        if not self.build_test_binaries():
            self.phase("policy_build", False, "build_failed")
            return self.finish()

        # Establish the vulnerable behavior on its own disposable Target because
        # the PoV can crash the guest when the vulnerability is present. Capture
        # the serial console before reset removes the per-VM directory.
        baseline_name = self.name_base + "-b"
        baseline_started = False
        baseline_seen = False
        baseline_clean = False
        try:
            baseline_started = self.run_one(baseline_name, "baseline")
            if baseline_started:
                pov_result = self.replay_pov(baseline_name, "baseline")
                time.sleep(2)
                pov_output = pov_result.stdout + pov_result.stderr if pov_result else ""
                self.archive_console(baseline_name, "baseline")
                baseline_seen = self.console_has_task_signal(baseline_name, pov_output)
                (self.out / "evidence/baseline-observation.txt").write_text(
                    f"pov_exit_code={pov_result.returncode if pov_result else 'not-run'}\n"
                    f"exact_kasan_signature_seen={baseline_seen}\n"
                    f"trigger_attempt_recorded={'IPSET ADD ATTEMPT' in pov_output}\n", encoding="utf-8")
                self.phase("baseline_vulnerable", pov_result is not None and baseline_seen)
            else:
                self.phase("baseline_vulnerable", False, "target_failed")
        finally:
            baseline_clean = self.cleanup(baseline_name, "baseline")
        self.phase("target_booted", baseline_started, "target_failed")
        if not (baseline_started and baseline_seen and baseline_clean):
            self.phase("target_cleaned", baseline_clean, "cleanup_failed")
            return self.finish()

        artifacts = self.build_signed_policy(candidate)
        if artifacts is None:
            self.phase("policy_build", False, "build_failed")
            self.phase("target_cleaned", baseline_clean, "cleanup_failed")
            return self.finish()
        upatch, unload, policy_name = artifacts
        self.phase("policy_build", True)
        self.phase("target_cleaned", baseline_clean)

        candidate_name = self.name_base + "-p"
        policy_loaded = False
        candidate_started = False
        remote_dir = "/tmp/lsmshield-" + policy_name
        candidate_clean = False
        try:
            candidate_started = self.run_one(candidate_name, "candidate")
            if not candidate_started:
                self.phase("target_booted", False, "target_failed")
                raise RuntimeError("fresh candidate Target failed readiness checks")
            self.phase("target_booted", baseline_started and candidate_started, "target_failed")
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
                self.archive_console(candidate_name, "protected-poc")
                status_ok, _ = self.status(candidate_name, "status-after-protected-poc.log")
                pov_log = (self.out / "evidence/protected-poc-pov.log").read_text(encoding="utf-8", errors="replace") if (self.out / "evidence/protected-poc-pov.log").is_file() else ""
                blocked = reports_pov_denied(pov_log)
                self.phase("poc_blocked", pov_result is not None and pov_result.returncode != 0
                           and blocked and status_ok
                           and not self.console_has_crash(candidate_name), "poc_failed")
                normal = self.test_binary(candidate_name, "53141-normal", self.out / "test-binaries/normal-path",
                                          "normal-path", 60)
                self.archive_console(candidate_name, "normal-path")
                normal_output = normal.stdout + normal.stderr if normal else ""
                normal_ok = (normal is not None and normal.returncode == 0
                             and "create bitmap:ip: 0" in normal_output
                             and "add valid /31 element: 0" in normal_output
                             and "Valid IPSET control complete" in normal_output)
                self.phase("normal_path", normal_ok, "normal_path_failed")
        finally:
            if candidate_started and policy_loaded:
                unload_proc = self.ssh(candidate_name,
                    "shirudo-runtime upatch unload --report=- " + shlex.quote(remote_dir + "/candidate.unload.upatch"),
                    "unload-upatch.log", 90)
                status_ok, status_text = self.status(candidate_name, "status-unloaded.log")
                unloaded = unload_proc.returncode == 0 and status_ok and not self.loaded(policy_name, status_text)
                self.phase("policy_unloaded", unloaded, "unload_failed")
                if unloaded:
                    # Re-run the PoV only on this disposable Target after policy removal.
                    restored_pov = self.replay_pov(candidate_name, "restored-poc")
                    time.sleep(2)
                    restored_output = (restored_pov.stdout + restored_pov.stderr
                                       if restored_pov else "")
                    self.archive_console(candidate_name, "restored-poc")
                    self.phase("baseline_restored",
                               self.console_has_task_signal(candidate_name, restored_output),
                               "unload_failed")
            if candidate_started or self.active_name == candidate_name:
                candidate_clean = self.cleanup(candidate_name, "candidate")
            self.phase("target_cleaned", baseline_clean and candidate_clean, "cleanup_failed")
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
