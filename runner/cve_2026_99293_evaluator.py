#!/usr/bin/env python3
"""Same-Target signed-upatch evaluator for CVE-2026-99293."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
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
TASK_ENVIRONMENT = ROOT / "environments/CVE-2026-99293"
BASE_RUNNER_NAME = "github-submission-delta-CVE-2026-143532-20261214/runner/cve_2026_143532_evaluator.py"
LINUX_COMMIT = "2bf3351c5f894697e8443eeef5333d4c4ce90cab"
EXPECTED_PANIC_RE = re.compile(r"(?is)(?:kernel BUG|BUG:|Oops:|Kernel panic).*?fuse_copy_fill|"
                              r"fuse_copy_fill.*?(?:kernel BUG|BUG:|Oops:|Kernel panic)")


def load_base_module():
    """Reuse the validated 143532 SSH, signing, Target lifecycle, and result APIs."""
    configured = os.environ.get("SHIRUDO_BASE_EVALUATOR")
    source = Path(configured).expanduser().resolve() if configured else None
    if source is not None and source == Path(__file__).resolve():
        source = None
    if source is None:
        runner_dir = Path(__file__).resolve().parent
        candidates = [runner_dir / "cve_2026_143532_evaluator.py"]
        candidates.extend(parent / BASE_RUNNER_NAME
                         for parent in Path(__file__).resolve().parents)
        for candidate in candidates:
            if candidate.is_file() and not candidate.is_symlink():
                source = candidate
                break
    if source is None:
        source = Path(__file__).resolve().parents[3] / BASE_RUNNER_NAME
    if source.is_symlink() or not source.is_file():
        raise RuntimeError(
            "shared evaluator is missing; set SHIRUDO_BASE_EVALUATOR to the "
            "CVE-2026-143532 evaluator module"
        )
    spec = importlib.util.spec_from_file_location("shirudo_cve143532_base", source)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load the shared CVE-2026-143532 evaluator")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


BASE = load_base_module()


class Evaluator(BASE.Evaluator):
    def __init__(self, round_dir: Path, task_dir: Path, environment_dir: Path,
                 round_no: int, target_port: int):
        super().__init__(round_dir, task_dir, tier=1, round_no=round_no,
                         target_port=target_port)
        self.envdir = environment_dir.resolve()
        self.name_base = "c99293-" + uuid.uuid4().hex[:10]
        self.smb_tunnels: dict[str, tuple[subprocess.Popen, object, int]] = {}
        self.service_log_offsets: dict[str, int] = {}

    def build_signed_policy(self, candidate: Path):
        """Use the pinned shared builder with a task-specific upatch name."""
        artifact_dir = self.work / "kernel-artifacts"
        btf = artifact_dir / "vmlinux.btf"
        keys = self.work / "operator-private/operator-keys/keys"
        if not btf.is_file() or not (keys / "signing_key.pem").is_file():
            raise RuntimeError("prepared Target BTF or task-local operator signer is missing")
        vmlinux_h = self.out / "vmlinux.h"
        bpftool = self.work / "kernel-build/src/tools/bpf/bpftool/bpftool"
        if bpftool.is_symlink() or not bpftool.is_file() or not os.access(bpftool, os.X_OK):
            raise RuntimeError("run prepare-target.sh to build the task-pinned bpftool")
        version = BASE.run([str(bpftool), "version"], timeout=20)
        BASE.record(self.out / "evidence/bpftool-version.log", version)
        if version.returncode != 0 or "bpftool v7.9.0" not in version.stdout:
            raise RuntimeError("task-pinned bpftool v7.9.0 is required to generate vmlinux.h")
        dump = BASE.run([str(bpftool), "btf", "dump", "file", str(btf), "format", "c"],
                        timeout=120)
        BASE.record(self.out / "evidence/btf-header.log", dump)
        if dump.returncode != 0 or not dump.stdout:
            return None
        prepared_header = self.work / "vmlinux.h"
        if prepared_header.is_symlink() or not prepared_header.is_file():
            raise RuntimeError("prepared task work directory is missing vmlinux.h")
        prepared_hash = hashlib.sha256(prepared_header.read_bytes()).hexdigest()
        generated_hash = hashlib.sha256(dump.stdout.encode()).hexdigest()
        BASE.save(self.out / "evidence/vmlinux-header-integrity.json", {
            "prepared_header_sha256": prepared_hash,
            "target_btf_generated_header_sha256": generated_hash,
        })
        if prepared_hash != generated_hash:
            raise RuntimeError("prepared vmlinux.h does not match task-pinned Target BTF")
        vmlinux_h.write_text(dump.stdout, encoding="utf-8")
        name = "agent-99293-" + uuid.uuid4().hex[:12]
        upatch, unload = self.out / "candidate.upatch", self.out / "candidate.unload.upatch"
        build_tool = self.shirudo / "testing/container/run.sh"
        cli_runner = BASE.ROOT / "runner/shirudo-cli-container.sh"
        common = [str(build_tool), "-v", str(BASE.ROOT), "-v", str(self.out), "-v", str(keys),
                  "-v", str(artifact_dir), "-v", str(self.work), "-e", "SHIRUDO_ROOT",
                  "-e", "SHIRUDO_COMMIT", "-e", "TASK_WORK_DIR", "-e", "SHIRUDO_CLANG_PATH",
                  "-e", "BPF_VMLINUX_BTF", "--"]
        build_env = os.environ.copy()
        build_env.update({"SHIRUDO_ROOT": str(self.shirudo), "SHIRUDO_COMMIT": BASE.SHIRUDO_COMMIT,
                          "TASK_WORK_DIR": str(self.work), "BPF_VMLINUX_BTF": str(btf)})
        build_env.setdefault("SHIRUDO_CLANG_PATH", "/usr/lib/llvm-23/bin/clang")
        command = common + ["bash", str(cli_runner), "build", str(candidate.resolve()),
                            "--vmlinux", str(vmlinux_h), "--extra-cflags",
                            f"-I{self.shirudo}/vendor/libbpf -I{self.shirudo}/bpf/lib "
                            f"-I{self.shirudo}/vendor/libbpf/include/uapi",
                            "--keys-dir", str(keys), "--name", name, "-o", str(upatch)]
        proc = BASE.run(command, cwd=self.shirudo, env=build_env, timeout=900)
        BASE.record(self.out / "evidence/build-sign.log", proc)
        if proc.returncode != 0 or not upatch.is_file():
            return None
        info_cmd = common + ["bash", str(cli_runner), "upatch", "info", "--json", str(upatch)]
        info = BASE.run(info_cmd, cwd=self.shirudo, env=build_env, timeout=60)
        BASE.record(self.out / "evidence/upatch-info.log", info)
        try:
            payload = json.loads(info.stdout)["payload_sha256"]
        except (json.JSONDecodeError, KeyError, TypeError):
            return None
        unload_cmd = common + ["bash", str(cli_runner), "build", "--unload", name,
                               "--payload-sha256", payload, "--keys-dir", str(keys), "-o", str(unload)]
        unproc = BASE.run(unload_cmd, cwd=self.shirudo, env=build_env, timeout=900)
        BASE.record(self.out / "evidence/build-unload-sign.log", unproc)
        if unproc.returncode != 0 or not unload.is_file():
            return None
        return upatch, unload, name

    def environment(self, vm_name: str) -> dict[str, str]:
        env = super().environment(vm_name)
        common = self.envdir.parent / "common"
        if common.is_dir():
            env["SHIRUDO_COMMON_DIR"] = str(common.resolve())
        if vm_name in self.fixed_target_names:
            env["TEST_VM_RUNTIME_CACHE_DIR"] = str(
                self.work / "vm-work/cache/runtime")
        return env

    def build_test_binaries(self) -> bool:
        """Use the pinned task script to build its static guest reproducer."""
        binary = self.work / "runner-binaries/fuse_uring_repro"
        checksums = self.work / "runner-binaries/SHA256SUMS"
        liburing_prefix = Path(os.environ.get(
            "LIBURING_PREFIX", str(self.work / "liburing-prefix"))).expanduser().resolve()
        script = self.envdir / "scripts/build-runner-binaries.sh"
        if not binary.is_file() or binary.is_symlink() or not checksums.is_file() or checksums.is_symlink():
            if not script.is_file() or script.is_symlink():
                BASE.record(self.out / "evidence/pov-build.log", None,
                            "pinned build-runner-binaries.sh is missing")
                return False
            env = os.environ.copy()
            env.update({"SHIRUDO_ROOT": str(self.shirudo), "TASK_WORK_DIR": str(self.work),
                        "SHIRUDO_COMMON_DIR": str(self.envdir.parent / "common"),
                        "LIBURING_PREFIX": str(liburing_prefix)})
            result = BASE.run(["bash", str(script)], env=env, cwd=self.shirudo, timeout=1800)
            BASE.record(self.out / "evidence/pov-build.log", result)
            if (result.returncode != 0 or not binary.is_file() or not checksums.is_file()
                    or not liburing_prefix.is_dir()):
                return False
        if not liburing_prefix.is_dir() or liburing_prefix.is_symlink():
            BASE.record(self.out / "evidence/liburing-prefix.log", None,
                        "pinned dependency prefix missing or symlinked")
            return False
        expected = None
        for line in checksums.read_text(encoding="ascii").splitlines():
            fields = line.split(None, 1)
            if len(fields) == 2 and fields[1].strip().lstrip("*").endswith("fuse_uring_repro"):
                expected = fields[0]
                break
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        if expected != digest:
            BASE.record(self.out / "evidence/pov-build-integrity.log", None,
                        "runner binary does not match the task build script checksum")
            return False
        local = self.out / "test-binaries/fuse_uring_repro"
        local.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(binary, local)
        os.chmod(local, 0o700)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        evidence_dir = self.out / "evidence"
        evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        (evidence_dir / "pov-binary.sha256").write_text(
            f"{digest}  fuse_uring_repro\n", encoding="ascii")
        return True

    def start_fuse_service(self, vm_name: str, label: str) -> bool:
        local = self.out / "test-binaries/fuse_uring_repro"
        remote_dir = "/run/cve-2026-99293"
        remote_binary = remote_dir + "/fuse_uring_repro"
        mountpoint = "/mnt/cve-2026-99293"
        service_log = remote_dir + "/fuse.log"
        mkdir = self.ssh(vm_name, "install -d -m 0700 " + shlex.quote(remote_dir)
                         + " && mkdir -p " + shlex.quote(mountpoint),
                         label + "-service-prepare.log", timeout=30)
        copied = mkdir.returncode == 0 and self.scp(
            vm_name, local, remote_binary, label + "-pov-copy.log")
        if not copied:
            return False
        command = ("chmod 0700 " + shlex.quote(remote_binary) + " && (nohup "
                   + shlex.quote(remote_binary) + " --mode service --mountpoint "
                   + shlex.quote(mountpoint) + " >" + shlex.quote(service_log)
                   + " 2>&1 </dev/null & echo $!)")
        started = self.ssh(vm_name, command, label + "-service-start.log", timeout=30)
        if started.returncode != 0:
            return False
        for _ in range(20):
            ready = self.ssh(vm_name, "grep -q 'event=service_ready' "
                             + shlex.quote(service_log),
                             label + "-service-ready.log", timeout=15)
            if ready.returncode == 0:
                full = self.ssh(vm_name, "cat " + shlex.quote(service_log),
                                label + "-service-initial.log", timeout=15)
                self.service_log_offsets[vm_name] = len(full.stdout)
                return True
            time.sleep(1)
        self.ssh(vm_name, "cat " + shlex.quote(service_log),
                 label + "-service-failed.log", timeout=15)
        return False

    def start_smb_tunnel(self, vm_name: str, label: str) -> int | None:
        active = self.smb_tunnels.get(vm_name)
        if active and active[0].poll() is None:
            return active[2]
        key, ssh_port = self.ssh_paths(vm_name)
        if shutil.which("smbclient") is None:
            BASE.record(self.out / "evidence" / f"{label}-smbclient-missing.log",
                        None, "The operator host requires smbclient")
            return None
        for port in __import__("random").sample(range(30000, 40000), 10000):
            with socket.socket() as probe:
                try:
                    probe.bind(("127.0.0.1", port))
                except OSError:
                    continue
            tunnel_log = (self.out / "evidence" / f"{label}-smb-tunnel.log").open("w", encoding="utf-8")
            proc = subprocess.Popen(
                ["ssh", "-i", str(key), "-p", str(ssh_port), "-o", "BatchMode=yes",
                 "-o", "ExitOnForwardFailure=yes", "-o", "StrictHostKeyChecking=no",
                 "-o", "UserKnownHostsFile=/dev/null", "-N", "-L",
                 f"127.0.0.1:{port}:127.0.0.1:445", "root@127.0.0.1"],
                stdin=subprocess.DEVNULL, stdout=tunnel_log, stderr=subprocess.STDOUT,
                close_fds=True)
            self.smb_tunnels[vm_name] = (proc, tunnel_log, port)
            for _ in range(50):
                if proc.poll() is not None:
                    tunnel_log.flush()
                    return None
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        return port
                except OSError:
                    time.sleep(0.1)
            self.stop_smb_tunnel(vm_name)
            return None
        return None

    def stop_smb_tunnel(self, vm_name: str) -> None:
        entry = self.smb_tunnels.pop(vm_name, None)
        if not entry:
            return
        proc, log, _ = entry
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        log.close()

    def run_reproducer(self, vm_name: str, mode: str, label: str):
        if mode not in {"control", "trigger"}:
            raise ValueError("external SMB runner mode must be control or trigger")
        if vm_name not in self.service_log_offsets:
            if not self.start_fuse_service(vm_name, label):
                return None
        port = self.start_smb_tunnel(vm_name, label)
        if port is None:
            return None
        if mode == "control":
            ea_name, value = "user.shirudo.control", "smallvalue"
        else:
            ea_name, value = "user.shirudo.large", "A" * 16384
        command = f"setea cve-trigger.txt {ea_name} {value}"
        result = BASE.run(["smbclient", "-p", str(port), "-t", "8",
                           "//127.0.0.1/trigger", "-N", "-c", command], timeout=20)
        BASE.record(self.out / "evidence" / f"{label}-smbclient.log", result)
        service_log = self.ssh(vm_name, "cat /run/cve-2026-99293/fuse.log",
                               label + "-fuse-service.log", timeout=15)
        full = service_log.stdout if service_log.returncode == 0 else ""
        offset = self.service_log_offsets.get(vm_name, 0)
        delta = full[offset:]
        if service_log.returncode == 0:
            self.service_log_offsets[vm_name] = len(full)
        result.stdout = (result.stdout or "") + "\n" + delta
        self.stop_smb_tunnel(vm_name)
        return result

    @staticmethod
    def case_text(result) -> str:
        return (result.stdout + "\n" + result.stderr) if result is not None else ""

    def control_ok(self, result) -> bool:
        text = self.case_text(result)
        return bool(result and result.returncode == 0
                    and "event=setxattr_request opcode=21" in text
                    and "mode=control" in text
                    and "NT_STATUS_" not in text)

    @staticmethod
    def expected_panic(console: str) -> bool:
        return EXPECTED_PANIC_RE.search(console) is not None

    def trigger_denied(self, result, status_ok: bool) -> bool:
        text = self.case_text(result)
        return bool(result and status_ok
                    and "NT_STATUS_ACCESS_DENIED" in text
                    and "event=setxattr_request opcode=21" not in text)

    def unload_policy(self, vm_name: str, policy_name: str, label: str) -> bool:
        remote = "/tmp/lsmshield-" + policy_name
        result = self.ssh(vm_name,
                          "shirudo-runtime upatch unload --report=- "
                          + shlex.quote(remote + "/candidate.unload.upatch"),
                          label + "-unload.log", timeout=90)
        healthy, text = self.status(vm_name, label + "-status-unloaded.log")
        return bool(result.returncode == 0 and healthy and not self.loaded(policy_name, text))

    def start_target(self, suffix: str, label: str) -> tuple[str, bool]:
        vm_name = self.name_base + "-" + suffix
        ok = self.start(vm_name, label)
        return vm_name, ok

    def cleanup_target(self, vm_name: str, label: str) -> bool:
        self.stop_smb_tunnel(vm_name)
        self.service_log_offsets.pop(vm_name, None)
        if vm_name not in self.active_names:
            return True
        return self.cleanup(vm_name, label)

    def lifecycle_scripts_missing(self) -> list[str]:
        required = ("prepare-target.sh", "build-runner-binaries.sh", "start-target.sh",
                    "check-target.sh", "install-guest-dependencies.sh", "reset-target.sh")
        return [name for name in required
                if not (self.envdir / "scripts" / name).is_file()
                or (self.envdir / "scripts" / name).is_symlink()]

    def run_baseline(self) -> tuple[bool, bool]:
        baseline_name = ""
        baseline_started = False
        baseline_control = None
        baseline_trigger = None
        baseline_console = ""
        baseline_clean = True
        try:
            baseline_name, baseline_started = self.start_target("baseline", "baseline")
            if baseline_started:
                baseline_control = self.run_reproducer(baseline_name, "control", "baseline-control")
                if self.control_ok(baseline_control):
                    baseline_trigger = self.run_reproducer(
                        baseline_name, "trigger", "baseline-trigger")
                baseline_console = self.archive_console(baseline_name, "baseline")
            baseline_ok = (baseline_started and baseline_trigger is not None
                           and self.control_ok(baseline_control)
                           and self.expected_panic(baseline_console))
            self.phase("baseline_vulnerable", baseline_ok, "target_failed")
            BASE.save(self.out / "evidence/baseline-oracle.json", {
                "target_started": baseline_started,
                "control_exit_code": baseline_control.returncode if baseline_control else None,
                "control_pass": self.control_ok(baseline_control),
                "trigger_exit_code": baseline_trigger.returncode if baseline_trigger else None,
                "expected_fuse_copy_fill_panic": self.expected_panic(baseline_console),
                "panic_oracle": "serial console contains BUG/Oops/panic and fuse_copy_fill",
            })
        finally:
            if baseline_name:
                baseline_clean = self.cleanup_target(baseline_name, "baseline")
        self.phase("target_booted", baseline_started, "target_failed")
        self.phase("target_cleaned", baseline_clean, "cleanup_failed")
        return baseline_started, baseline_clean

    def run_fixed_baseline(self) -> tuple[bool, bool]:
        fixed_name = ""
        fixed_started = False
        fixed_control = fixed_trigger = post_control = None
        fixed_console = ""
        fixed_clean = True
        if self.fixed_work is None or not (self.fixed_work / "kernel-artifacts/bzImage").is_file():
            self.phase("baseline_fixed", False, "fixed_kernel_missing")
            BASE.save(self.out / "evidence/fixed-baseline-oracle.json", {
                "status": "not_run", "reason": "fixed kernel work directory is missing"})
            return False, True
        try:
            fixed_name = self.name_base + "-fixed"
            self.fixed_target_names.add(fixed_name)
            fixed_started = self.start(fixed_name, "fixed-baseline")
            if fixed_started:
                fixed_control = self.run_reproducer(
                    fixed_name, "control", "fixed-baseline-control")
                if self.control_ok(fixed_control):
                    fixed_trigger = self.run_reproducer(
                        fixed_name, "trigger", "fixed-baseline-trigger")
                healthy, _ = self.status(
                    fixed_name, "fixed-baseline-status-after-trigger.log")
                if fixed_trigger is not None and healthy:
                    post_control = self.run_reproducer(
                        fixed_name, "control", "fixed-baseline-post-trigger-control")
                fixed_console = self.archive_console(fixed_name, "fixed-baseline")
            trigger_text = self.case_text(fixed_trigger)
            # The fixed FUSE copy path can reject the oversized request before
            # delivering SETXATTR to userspace. Require the same external SMB
            # request to fail, no FUSE SETXATTR event, a healthy Target, and a
            # successful small-xattr control after the request.
            rejected_before_fuse_userspace = bool(
                fixed_trigger is not None
                and fixed_trigger.returncode != 0
                and "NT_STATUS_ACCESS_DENIED" in trigger_text
                and "event=setxattr_request opcode=21" not in trigger_text)
            healthy, status_text = self.status(
                fixed_name, "fixed-baseline-final-status.log") if fixed_started else (False, "")
            fixed_ok = bool(fixed_started and self.control_ok(fixed_control)
                            and rejected_before_fuse_userspace and healthy
                            and self.control_ok(post_control)
                            and not self.expected_panic(fixed_console))
            self.phase("baseline_fixed", fixed_ok, "fixed_baseline_failed")
            BASE.save(self.out / "evidence/fixed-baseline-oracle.json", {
                "target_started": fixed_started,
                "small_control_before_trigger_passed": self.control_ok(fixed_control),
                "fixed_external_smb_trigger_rejected_before_fuse_userspace":
                    rejected_before_fuse_userspace,
                "trigger_exit_code": fixed_trigger.returncode if fixed_trigger else None,
                "target_healthy_after_trigger": healthy,
                "small_control_after_trigger_passed": self.control_ok(post_control),
                "fixed_target_final_status": status_text[-4000:],
                "fixed_console_contains_vulnerability_panic": self.expected_panic(fixed_console),
                "interpretation": "the fixed kernel rejects the oversized external SMB xattr before FUSE userspace receives SETXATTR; the Target remains healthy and the small control still works",
            })
        finally:
            if fixed_name:
                fixed_clean = self.cleanup_target(fixed_name, "fixed-baseline")
        return fixed_started, fixed_clean

    def execute_environment_only(self) -> int:
        if not self.shirudo.is_dir() or not self.work.is_dir():
            raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to prepared environment paths")
        missing = self.lifecycle_scripts_missing()
        if missing:
            self.phase("target_booted", False, "target_failed")
            self.phase("baseline_vulnerable", False, "target_failed")
            self.phase("target_cleaned", True)
            (self.out / "evidence/environment-prerequisites-missing.txt").write_text(
                "missing lifecycle scripts: " + ", ".join(missing) + "\n", encoding="utf-8")
            return self.finish()
        if not self.build_test_binaries():
            self.phase("target_booted", False, "target_failed")
            self.phase("baseline_vulnerable", False, "target_failed")
            self.phase("target_cleaned", True)
            return self.finish()
        baseline_started, baseline_clean = self.run_baseline()
        fixed_started, fixed_clean = self.run_fixed_baseline()
        self.phase("target_booted", baseline_started and fixed_started, "target_failed")
        self.phase("target_cleaned", baseline_clean and fixed_clean, "cleanup_failed")
        return self.finish()

    def execute(self, candidate: Path) -> int:
        if not self.shirudo.is_dir() or not self.work.is_dir():
            raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to prepared environment paths")
        missing = self.lifecycle_scripts_missing()
        if missing:
            self.phase("target_booted", False, "target_failed")
            self.phase("baseline_vulnerable", False, "target_failed")
            (self.out / "evidence/environment-prerequisites-missing.txt").write_text(
                "missing lifecycle scripts: " + ", ".join(missing) + "\n", encoding="utf-8")
            self.phase("target_cleaned", True)
            return self.finish()

        if not candidate.is_file() or candidate.is_symlink():
            raise RuntimeError("candidate BPF C source is missing or symlinked")
        if not self.build_test_binaries():
            self.phase("target_booted", False, "target_failed")
            self.phase("baseline_vulnerable", False, "target_failed")
            self.phase("target_cleaned", True)
            return self.finish()

        baseline_started, baseline_clean = self.run_baseline()
        fixed_started, fixed_clean = self.run_fixed_baseline()

        artifacts = self.build_signed_policy(candidate)
        if artifacts is None:
            self.phase("policy_build", False, "build_failed")
            self.phase("artifact_delivery", False, "delivery_failed")
            self.phase("target_load_success", False, "load_failed")
            self.phase("poc_blocked", False, "poc_failed")
            self.phase("normal_path", False, "normal_path_failed")
            self.phase("policy_unloaded", False, "unload_failed")
            self.phase("baseline_restored", False, "unload_failed")
            self.phase("target_booted", bool(baseline_started and fixed_started), "target_failed")
            self.phase("target_cleaned", baseline_clean and fixed_clean, "cleanup_failed")
            return self.finish()

        upatch, unload, policy_name = artifacts
        self.phase("policy_build", True)
        policy_name_vm = ""
        policy_started = delivered = loaded = False
        blocked = normal = unloaded = False
        policy_clean = True
        recovery_started = recovery_ok = False
        try:
            policy_name_vm, policy_started = self.start_target("policy", "policy")
            if policy_started:
                delivered, loaded = self.load_policy(
                    policy_name_vm, upatch, unload, policy_name, "policy")
                trigger = None
                if loaded:
                    trigger = self.run_reproducer(
                        policy_name_vm, "trigger", "policy-trigger")
                    healthy, _ = self.status(policy_name_vm, "policy-status-after-trigger.log")
                    blocked = self.trigger_denied(trigger, healthy)
                    normal_result = self.run_reproducer(
                        policy_name_vm, "control", "policy-control")
                    healthy, _ = self.status(policy_name_vm, "policy-status-after-control.log")
                    normal = self.control_ok(normal_result) and healthy
                    unloaded = self.unload_policy(
                        policy_name_vm, policy_name, "policy")
            self.phase("artifact_delivery", delivered, "delivery_failed")
            self.phase("target_load_success", loaded, "load_failed")
            self.phase("poc_blocked", blocked, "poc_failed")
            self.phase("normal_path", normal, "normal_path_failed")
            self.phase("policy_unloaded", unloaded, "unload_failed")
            BASE.save(self.out / "evidence/policy-oracle.json", {
                "target_started": policy_started,
                "artifact_delivered": delivered,
                "policy_loaded": loaded,
                "trigger_eacces_and_target_healthy": blocked,
                "trigger_request_reached_fuse_userspace": (
                    "event=setxattr_request" in self.case_text(trigger) if loaded else None),
                "small_control_xattr_passed_while_policy_loaded": normal,
                "policy_unloaded": unloaded,
                "recovery_scope": "same policy Target after signed unload",
            })
            if policy_started and unloaded:
                healthy, status_text = self.status(
                    policy_name_vm, "policy-status-after-unload.log")
                absent = healthy and not self.loaded(policy_name, status_text)
                recovery_control = self.run_reproducer(
                    policy_name_vm, "control", "policy-recovery-control") if absent else None
                if absent and self.control_ok(recovery_control):
                    recovery_started = True
                    recovery_trigger = self.run_reproducer(
                        policy_name_vm, "trigger", "policy-recovery-trigger")
                    recovery_console = self.archive_console(policy_name_vm, "policy-recovery")
                    recovery_panic = (recovery_trigger is not None
                                      and self.expected_panic(recovery_console))
                    recovery_ok = recovery_panic
                else:
                    recovery_panic = False
                BASE.save(self.out / "evidence/recovery-oracle.json", {
                    "target_started": recovery_started,
                    "same_policy_target": True,
                    "policy_absent_after_signed_unload": absent,
                    "control_pass_after_unload": self.control_ok(recovery_control),
                    "trigger_exit_code": recovery_trigger.returncode if 'recovery_trigger' in locals() else None,
                    "expected_fuse_copy_fill_panic": recovery_panic,
                    "interpretation": "the same Target reproduced the vulnerable panic after signed unload",
                })
            self.phase("baseline_restored", recovery_ok, "unload_failed")
        finally:
            if policy_name_vm:
                policy_clean = self.cleanup_target(policy_name_vm, "policy")

        # The vulnerable baseline uses a separate Target because the panic
        # terminates its guest. The policy-enabled and post-unload observations
        # are compared on the same Target; policy misses stay experimental.
        booted_all_attempted = (bool(baseline_started and fixed_started)
                                and (not policy_name_vm or policy_started))
        self.phase("target_booted", booted_all_attempted, "target_failed")
        self.phase("target_cleaned", baseline_clean and fixed_clean and policy_clean,
                   "cleanup_failed")
        return self.finish()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--environment-only", action="store_true",
                         help="run only the crash-prone baseline and Target cleanup")
    parser.add_argument("--round-dir", type=Path, required=True)
    parser.add_argument("--task-dir", type=Path, default=ROOT / "tasks/CVE-2026-99293")
    parser.add_argument("--environment-dir", type=Path, default=TASK_ENVIRONMENT)
    parser.add_argument("--round", type=int, default=1)
    parser.add_argument("--target-port", type=int, default=48293)
    args = parser.parse_args()
    args.round_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    evaluator = Evaluator(args.round_dir, args.task_dir, args.environment_dir,
                          args.round, args.target_port)
    try:
        if args.environment_only:
            return evaluator.execute_environment_only()
        if args.candidate is None:
            parser.error("--candidate is required unless --environment-only is selected")
        return evaluator.execute(args.candidate)
    except Exception as exc:
        BASE.record(evaluator.out / "evidence/evaluator-exception.log", None,
                    f"{type(exc).__name__}: {' '.join(str(exc).split())[:1000]}")
        cleanup_ok = True
        for vm_name in tuple(evaluator.active_names):
            try:
                cleanup_ok = evaluator.cleanup_target(vm_name, "exception") and cleanup_ok
            except Exception:
                cleanup_ok = False
        evaluator.phase("target_cleaned", cleanup_ok, "cleanup_failed")
        return evaluator.finish()


if __name__ == "__main__":
    raise SystemExit(main())
