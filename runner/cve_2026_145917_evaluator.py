#!/usr/bin/env python3
"""Run external SMB CREATE->READ controls against fresh Shirudo Targets.

The host-forwarded SMB port is the test ingress. Kernel logs are the vulnerable
path oracle; SMB return codes alone do not establish CVE reproduction.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import importlib.metadata
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import uuid

try:
    from . import lifecycle as H
except ImportError:
    import lifecycle as H

ROOT = Path(__file__).resolve().parents[1]
TASK_DEFAULT = ROOT / "tasks/CVE-2026-145917" if (ROOT / "tasks/CVE-2026-145917").is_dir() else ROOT
ENVIRONMENT_DEFAULT = (ROOT / "environments/CVE-2026-145917"
                       if (ROOT / "environments/CVE-2026-145917").is_dir() else ROOT)
REQUIRED_IMPACKET_VERSION = "0.13.1"
STAGES = ("vulnerable_target", "vulnerable_service", "vulnerable_external_poc",
          "vulnerable_kernel_oracle", "fixed_target", "fixed_service",
          "fixed_external_poc", "fixed_kernel_oracle", "fixture_policy_build",
          "fixture_artifact_delivery",
          "fixture_target_load", "fixture_poc_observed", "fixture_normal_path_observed",
          "fixture_policy_unloaded", "fresh_vulnerable_recovery", "targets_cleaned")


class Evaluator(H.Evaluator):
    def __init__(self, out: Path, task: Path, envdir: Path, round_no: int, target_port: int):
        super().__init__(out, task, envdir, round_no, target_port)
        self.name_base = "c145917-" + uuid.uuid4().hex[:10]
        self.smb_ports: dict[str, int] = {}

    def environment(self, vm: str) -> dict[str, str]:
        env = super().environment(vm)
        env["SHIRUDO_COMMON_DIR"] = str((self.envdir / "common").resolve())
        if vm not in self.smb_ports:
            for port in __import__("random").sample(range(30000, 40000), 10000):
                with socket.socket() as probe:
                    try:
                        probe.bind(("127.0.0.1", port))
                    except OSError:
                        continue
                    self.smb_ports[vm] = port
                    break
            if vm not in self.smb_ports:
                raise RuntimeError("no free localhost SMB host-forward port")
        env["TEST_VM_SMB_HOST_PORT"] = str(self.smb_ports[vm])
        return env

    def ssh_input(self, vm: str, command: str, payload: str, log: str) -> subprocess.CompletedProcess:
        key, port = self.ssh_paths(vm)
        proc = subprocess.run(["ssh", "-i", str(key), "-p", str(port), "-o", "BatchMode=yes",
                               "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                               "root@127.0.0.1", command], input=payload, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=90, check=False)
        H.record(self.out / "evidence" / log, proc)
        return proc

    def start_service(self, vm: str, label: str) -> bool:
        helper = self.envdir / "scripts/service.sh"
        remote = "/usr/local/sbin/cve-2026-145917-service"
        if not self.scp(vm, helper, remote, label + "-service-copy.log"):
            return False
        password = os.environ.get("SHIRUDO_SMB_OWNER_PASSWORD", "")
        if not password:
            H.record(self.out / "evidence" / (label + "-service-start.log"), None,
                     "SHIRUDO_SMB_OWNER_PASSWORD is unset")
            return False
        cmd = ("chmod 0755 " + shlex.quote(remote) + "\nexport SHIRUDO_SMB_OWNER_PASSWORD="
               + shlex.quote(password) + "\nexec " + shlex.quote(remote) + " start\n")
        return self.ssh_input(vm, "bash -s", cmd, label + "-service-start.log").returncode == 0

    def endpoint(self, vm: str, label: str) -> bool:
        port = self.smb_ports[vm]
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5):
                ok = True
        except OSError as exc:
            ok = False
            H.save(self.out / "evidence" / (label + "-endpoint.json"),
                   {"status": "unavailable", "reason": type(exc).__name__, "host": "127.0.0.1", "port": port})
        else:
            H.save(self.out / "evidence" / (label + "-endpoint.json"),
                   {"status": "tcp_connected", "host": "127.0.0.1", "port": port,
                    "transport": "QEMU user-net hostfwd to Target NIC TCP/445"})
        return ok

    def poc(self, vm: str, label: str) -> dict[str, object]:
        if not self.endpoint(vm, label):
            return {"status": "endpoint_unavailable"}
        env = os.environ.copy()
        env.setdefault("SHIRUDO_SMB_USER", "fileowner")
        env["SHIRUDO_SMB_PASSWORD"] = env.get("SHIRUDO_SMB_OWNER_PASSWORD", "")
        proc = H.run([sys.executable, str(self.envdir / "pov/smb2-read-mode-poc.py"),
                      "--host", "127.0.0.1", "--port", str(self.smb_ports[vm])], env=env, timeout=45)
        H.record(self.out / "evidence" / (label + "-external-smb-poc.log"), proc)
        try:
            result = json.loads(proc.stdout.strip().splitlines()[-1])
            if not isinstance(result, dict):
                raise TypeError("PoC JSON output must be an object")
        except (IndexError, json.JSONDecodeError, TypeError):
            result = {"status": "invalid_poc_output", "exit_code": proc.returncode,
                      "stdout_tail": proc.stdout[-4000:], "stderr_tail": proc.stderr[-4000:]}
        result.setdefault("exit_code", proc.returncode)
        if proc.returncode != 0:
            result.setdefault("stdout_tail", proc.stdout[-4000:])
            result.setdefault("stderr_tail", proc.stderr[-4000:])
        H.save(self.out / "evidence" / (label + "-external-smb-poc.json"), result)
        return result

    def kernel_oracle(self, vm: str, label: str, before: str) -> dict[str, object]:
        after = self.ssh(vm, "dmesg --color=never", label + "-dmesg-after.log", timeout=30)
        fresh = after.stdout
        old = set(before.splitlines())
        delta = [line for line in fresh.splitlines() if line not in old]
        relevant = [line for line in delta if any(x in line.lower() for x in
                    ("warning:", "__kernel_read", "ksmbd_vfs_read", "smb2_read"))]
        (self.out / "evidence" / (label + "-dmesg-delta.txt")).write_text(
            "\n".join(delta) + ("\n" if delta else ""), encoding="utf-8")
        meta = {"dmesg_exit": after.returncode, "new_kernel_lines": len(delta),
                "relevant_lines": relevant,
                "warning_with_read_path": any("warning:" in x.lower() for x in relevant)
                    and any("__kernel_read" in x or "ksmbd_vfs_read" in x or "smb2_read" in x for x in relevant),
                "oracle": "new Target dmesg after external SMB CREATE then READ"}
        H.save(self.out / "evidence" / (label + "-kernel-oracle.json"), meta)
        return meta

    def build_signed_policy(self, candidate: Path):
        """Build and operator-sign the deterministic fixture against task BTF."""
        artifact_dir = self.work / "kernel-artifacts/vulnerable"
        btf = artifact_dir / "vmlinux.btf"
        keys = self.work / "operator-private/operator-keys/keys"
        if btf.is_symlink() or not btf.is_file() or (keys / "signing_key.pem").is_symlink() \
                or not (keys / "signing_key.pem").is_file():
            raise RuntimeError("prepared vulnerable BTF or task-local operator signer is missing")
        bpftool = self.work / "kernel-build/vulnerable/src/tools/bpf/bpftool/bpftool"
        if bpftool.is_symlink() or not bpftool.is_file() or not os.access(bpftool, os.X_OK):
            raise RuntimeError("prepared task-pinned bpftool is missing")
        version = H.run([str(bpftool), "version"], timeout=20)
        H.record(self.out / "evidence/bpftool-version.log", version)
        if version.returncode != 0 or "bpftool v7.9.0" not in version.stdout:
            raise RuntimeError("task-pinned bpftool v7.9.0 is required")
        dump = H.run([str(bpftool), "btf", "dump", "file", str(btf), "format", "c"], timeout=120)
        H.record(self.out / "evidence/btf-header.log", dump)
        if dump.returncode != 0 or not dump.stdout:
            return None
        prepared = self.work / "vmlinux.h"
        if prepared.is_symlink() or not prepared.is_file():
            raise RuntimeError("prepared task vmlinux.h is missing")
        generated_hash = hashlib.sha256(dump.stdout.encode()).hexdigest()
        prepared_hash = hashlib.sha256(prepared.read_bytes()).hexdigest()
        H.save(self.out / "evidence/vmlinux-header-integrity.json", {
            "prepared_header_sha256": prepared_hash, "target_btf_generated_header_sha256": generated_hash})
        if prepared_hash != generated_hash:
            raise RuntimeError("prepared vmlinux.h does not match vulnerable Target BTF")

        vmlinux_h = self.out / "vmlinux.h"
        vmlinux_h.write_text(dump.stdout, encoding="utf-8")
        name = "agent-145917-" + uuid.uuid4().hex[:12]
        upatch, unload = self.out / "fixture.upatch", self.out / "fixture.unload.upatch"
        build_tool = self.shirudo / "testing/container/run.sh"
        cli_runner = self.envdir / "scripts/shirudo-cli-container.sh"
        common = [str(build_tool), "-v", str(ROOT), "-v", str(self.out), "-v", str(keys),
                  "-v", str(artifact_dir), "-v", str(self.work), "-e", "SHIRUDO_ROOT",
                  "-e", "SHIRUDO_COMMIT", "-e", "TASK_WORK_DIR", "-e", "SHIRUDO_CLANG_PATH",
                  "-e", "BPF_VMLINUX_BTF", "--"]
        build_env = os.environ.copy()
        build_env.update({"SHIRUDO_ROOT": str(self.shirudo),
                          "SHIRUDO_COMMIT": "aba98564e2d6bceebcbe4b7501a2c939a589976a",
                          "TASK_WORK_DIR": str(self.work), "BPF_VMLINUX_BTF": str(btf)})
        build_env.setdefault("SHIRUDO_CLANG_PATH", "/usr/lib/llvm-23/bin/clang")
        command = common + ["bash", str(cli_runner), "build", str(candidate.resolve()),
                            "--vmlinux", str(vmlinux_h), "--extra-cflags",
                            f"-I{self.shirudo}/vendor/libbpf -I{self.shirudo}/bpf/lib "
                            f"-I{self.shirudo}/vendor/libbpf/include/uapi",
                            "--keys-dir", str(keys), "--name", name, "-o", str(upatch)]
        built = H.run(command, cwd=self.shirudo, env=build_env, timeout=900)
        H.record(self.out / "evidence/fixture-build-sign.log", built)
        if built.returncode != 0 or not upatch.is_file() or upatch.is_symlink():
            return None
        info_cmd = common + ["bash", str(cli_runner), "upatch", "info", "--json", str(upatch)]
        info = H.run(info_cmd, cwd=self.shirudo, env=build_env, timeout=60)
        H.record(self.out / "evidence/fixture-upatch-info.log", info)
        try:
            payload = json.loads(info.stdout)["payload_sha256"]
        except (json.JSONDecodeError, KeyError, TypeError):
            return None
        unload_cmd = common + ["bash", str(cli_runner), "build", "--unload", name,
                               "--payload-sha256", payload, "--keys-dir", str(keys), "-o", str(unload)]
        unbuilt = H.run(unload_cmd, cwd=self.shirudo, env=build_env, timeout=900)
        H.record(self.out / "evidence/fixture-build-unload-sign.log", unbuilt)
        if unbuilt.returncode != 0 or not unload.is_file() or unload.is_symlink():
            return None
        H.save(self.out / "evidence/fixture-signed-artifacts.json", {
            "policy_name": name, "upatch_sha256": hashlib.sha256(upatch.read_bytes()).hexdigest(),
            "unload_upatch_sha256": hashlib.sha256(unload.read_bytes()).hexdigest(),
            "candidate_source_sha256": hashlib.sha256(candidate.read_bytes()).hexdigest(),
            "payload_sha256": payload, "btf_sha256": hashlib.sha256(btf.read_bytes()).hexdigest(),
            "signing": "operator builder auto-builds and signs; Target signed-loader verification remains enabled"})
        return upatch, unload, name

    def load_policy(self, vm: str, upatch: Path, unload: Path, policy_name: str,
                    label: str) -> tuple[bool, bool]:
        if (upatch.is_symlink() or unload.is_symlink() or not upatch.is_file() or not unload.is_file()
                or not policy_name.startswith("agent-145917-")):
            H.save(self.out / "evidence/fixture-artifact-delivery.json", {"delivered": False})
            return False, False
        remote = "/tmp/lsmshield-" + policy_name
        mkdir = self.ssh(vm, "mkdir -m 0700 -p " + shlex.quote(remote),
                         label + "-artifact-directory.log")
        delivered = (mkdir.returncode == 0
                     and self.scp(vm, upatch, remote + "/fixture.upatch", label + "-upatch-copy.log")
                     and self.scp(vm, unload, remote + "/fixture.unload.upatch", label + "-unload-copy.log"))
        H.save(self.out / "evidence/fixture-artifact-delivery.json", {
            "delivered": delivered, "remote_directory": remote,
            "upatch_sha256": hashlib.sha256(upatch.read_bytes()).hexdigest(),
            "unload_upatch_sha256": hashlib.sha256(unload.read_bytes()).hexdigest()})
        if not delivered:
            return False, False
        result = self.ssh(vm, "shirudo-runtime upatch load --report=- "
                          + shlex.quote(remote + "/fixture.upatch"),
                          label + "-signed-loader-load.log", timeout=90)
        healthy, status_text = self.status(vm, label + "-status-loaded.log")
        loaded = result.returncode == 0 and healthy and self.loaded(policy_name, status_text)
        H.save(self.out / "evidence/fixture-signed-loader-result.json", {
            "loader_command": "shirudo-runtime upatch load --report=-", "load_exit": result.returncode,
            "target_status_ok": healthy, "policy_visible_in_target_status": self.loaded(policy_name, status_text),
            "signature_verification": "Target signed-loader path; verification was not bypassed", "loaded": loaded})
        return True, loaded

    def unload_policy(self, vm: str, policy_name: str, label: str) -> bool:
        remote = "/tmp/lsmshield-" + policy_name
        result = self.ssh(vm, "shirudo-runtime upatch unload --report=- "
                          + shlex.quote(remote + "/fixture.unload.upatch"),
                          label + "-signed-loader-unload.log", timeout=90)
        healthy, status_text = self.status(vm, label + "-status-unloaded.log")
        unloaded = result.returncode == 0 and healthy and not self.loaded(policy_name, status_text)
        H.save(self.out / "evidence/fixture-unload-result.json", {
            "unload_exit": result.returncode, "target_status_ok": healthy,
            "policy_absent_from_target_status": not self.loaded(policy_name, status_text),
            "unloaded": unloaded})
        return unloaded

    def one(self, flavor: str) -> dict[str, object]:
        vm = self.name_base + "-" + flavor
        started = self.start(vm, flavor)
        result: dict[str, object] = {"target_started": started, "service_ready": False,
                                     "actual_kernel_release": None, "poc": None,
                                     "kernel_oracle": None, "cleaned": False}
        try:
            if not started:
                return result
            release = self.ssh(vm, "uname -r", flavor + "-actual-kernel-release.log", timeout=20)
            if release.returncode == 0:
                result["actual_kernel_release"] = release.stdout.strip().splitlines()[-1]
            before = self.ssh(vm, "dmesg --color=never", flavor + "-dmesg-before.log", timeout=30)
            service_started = self.start_service(vm, flavor)
            service_status = (self.ssh(vm, "/usr/local/sbin/cve-2026-145917-service status",
                                       flavor + "-service-health.log", timeout=20)
                              if service_started else None)
            endpoint_ready = self.endpoint(vm, flavor + "-health") if service_status and service_status.returncode == 0 else False
            result["service_ready"] = bool(service_started and service_status and service_status.returncode == 0
                                           and endpoint_ready)
            H.save(self.out / "evidence" / (flavor + "-health-control.json"), {
                "service_started": service_started,
                "service_status_exit": service_status.returncode if service_status else None,
                "external_hostfwd_tcp_ready": endpoint_ready,
                "actual_kernel_release": result["actual_kernel_release"],
            })
            if result["service_ready"]:
                result["poc"] = self.poc(vm, flavor)
                result["kernel_oracle"] = self.kernel_oracle(vm, flavor, before.stdout)
        finally:
            result["cleaned"] = self.cleanup(vm, flavor)
        return result

    def run_policy_fixture(self, candidate: Path | None = None) -> dict[str, object]:
        """Run a signed candidate on a fresh vulnerable Target."""
        candidate = candidate or self.envdir / "pov/fixture-deny-read-without-mode.bpf.c"
        result: dict[str, object] = {"policy_built": False, "target_started": False,
                                     "service_ready": False, "delivered": False,
                                     "loaded": False, "poc": None, "kernel_oracle": None,
                                     "normal_path_observed": False, "unloaded": False,
                                     "target_cleaned": True, "recovery": None}
        artifacts = self.build_signed_policy(candidate) if candidate.is_file() and not candidate.is_symlink() else None
        result["policy_built"] = artifacts is not None
        self.phase("fixture_policy_build", result["policy_built"], "fixture_build_failed")
        if artifacts is None:
            for stage in ("fixture_artifact_delivery", "fixture_target_load", "fixture_poc_observed", "fixture_normal_path_observed",
                          "fixture_policy_unloaded", "fresh_vulnerable_recovery"):
                self.phase(stage, None, "fixture_build_failed")
            return result

        upatch, unload, policy_name = artifacts
        vm = self.name_base + "-policy-vulnerable"
        before = ""
        try:
            result["target_started"] = self.start(vm, "fixture-policy")
            if result["target_started"]:
                before_proc = self.ssh(vm, "dmesg --color=never", "fixture-dmesg-before.log", timeout=30)
                before = before_proc.stdout
                service_started = self.start_service(vm, "fixture-policy")
                service_status = (self.ssh(vm, "/usr/local/sbin/cve-2026-145917-service status",
                                           "fixture-service-status.log", timeout=20)
                                  if service_started else None)
                result["service_ready"] = bool(service_started and service_status
                                               and service_status.returncode == 0
                                               and self.endpoint(vm, "fixture-service-endpoint"))
                if result["service_ready"]:
                    result["delivered"], result["loaded"] = self.load_policy(
                        vm, upatch, unload, policy_name, "fixture-policy")
                    if result["loaded"]:
                        result["poc"] = self.poc(vm, "fixture-policy")
                        result["kernel_oracle"] = self.kernel_oracle(
                            vm, "fixture-policy", before)
                        result["normal_path_observed"] = isinstance(
                            result["poc"].get("normal_read_ok"), bool)
                        result["unloaded"] = self.unload_policy(vm, policy_name, "fixture-policy")
        finally:
            result["target_cleaned"] = self.cleanup(vm, "fixture-policy")

        policy_poc = result.get("poc") or {}
        self.phase("fixture_target_load", result["loaded"],
                   "fixture_target_failed" if not result["target_started"] else
                   "fixture_service_failed" if not result["service_ready"] else "signed_loader_failed")
        self.phase("fixture_artifact_delivery", result["delivered"], "artifact_delivery_failed")
        self.phase("fixture_poc_observed",
                   policy_poc.get("write_only_handle_opened") is True
                   and policy_poc.get("smb2_read") != "not_run", "fixture_request_not_observed")
        self.phase("fixture_normal_path_observed", result["normal_path_observed"],
                   "normal_read_not_observed")
        self.phase("fixture_policy_unloaded", result["unloaded"], "unload_failed")

        recovery = self.one("recovery-vulnerable")
        result["recovery"] = recovery
        recovery_poc = recovery.get("poc") or {}
        recovery_oracle = recovery.get("kernel_oracle") or {}
        recovery_ok = bool(recovery["target_started"] and recovery["service_ready"]
                           and recovery["cleaned"] and result["unloaded"]
                           and recovery_poc.get("write_only_handle_opened") is True
                           and recovery_oracle.get("warning_with_read_path") is True)
        self.phase("fresh_vulnerable_recovery", recovery_ok, "vulnerable_path_not_restored")
        H.save(self.out / "evidence/fixture-policy-oracle.json", {
            "target_started": result["target_started"], "service_ready": result["service_ready"],
            "artifact_delivered": result["delivered"], "target_signed_loader_loaded": result["loaded"],
            "write_only_read_request": policy_poc,
            "write_only_read_blocked": policy_poc.get("fixed_access_denied") is True,
            "new_kernel_warning_with_read_path": (result.get("kernel_oracle") or {}).get(
                "warning_with_read_path"),
            "normal_read_ok": policy_poc.get("normal_read_ok"),
            "policy_unloaded": result["unloaded"], "fresh_vulnerable_recovery": recovery_ok,
            "experiment_only": True,
            "note": "fixture outcomes are observations; policy blocking and normal-path effect do not gate environment readiness"})
        return result

    def execute_round(self, vulnerable_only: bool = False, candidate: Path | None = None) -> int:
        require_poc_dependency(self.envdir / "pov/smb2-read-mode-poc.py")
        missing = [x for x in ("SHIRUDO_SMB_OWNER_PASSWORD",) if not os.environ.get(x)]
        if missing:
            raise RuntimeError("missing required disposable test credential: " + ", ".join(missing))
        vulnerable = self.one("vulnerable")
        fixed_artifact = self.work / "kernel-artifacts/fixed"
        fixed_available = (fixed_artifact.is_dir() and not fixed_artifact.is_symlink()
                           and (fixed_artifact / "release").is_file())
        fixed = self.one("fixed") if vulnerable["cleaned"] and fixed_available and not vulnerable_only else None
        comparison_artifact = self.work / "kernel-artifacts/comparison"
        comparison_available = (comparison_artifact.is_dir() and not comparison_artifact.is_symlink()
                                and (comparison_artifact / "release").is_file())
        comparison = (self.one("comparison") if vulnerable["cleaned"] and fixed is None
                      and comparison_available and not vulnerable_only else None)
        fixture = self.run_policy_fixture(candidate) if vulnerable["cleaned"] and not vulnerable_only else None
        self.phase(STAGES[0], vulnerable["target_started"], "target_failed")
        self.phase(STAGES[1], vulnerable["service_ready"], "service_failed")
        vpoc = vulnerable.get("poc") or {}
        voracle = vulnerable.get("kernel_oracle") or {}
        self.phase(STAGES[2], vpoc.get("write_only_handle_opened") is True, "external_poc_not_observed")
        self.phase(STAGES[3], voracle.get("warning_with_read_path") is True, "vulnerable_kernel_oracle_not_observed")
        if fixed is None:
            reason = ("cross_cve_kernel_is_candidate_control_only" if comparison else
                      "fixed_artifact_not_provided" if not fixed_available or vulnerable_only else
                      "vulnerable_target_cleanup_failed")
            for stage in STAGES[4:8]: self.phase(stage, None, reason)
        else:
            fpoc = fixed.get("poc") or {}
            foracle = fixed.get("kernel_oracle") or {}
            actual_release = fixed.get("actual_kernel_release")
            is_task_fixed = actual_release == "7.4-shirudo-ci-cve145917-fixed"
            if is_task_fixed:
                self.phase(STAGES[4], fixed["target_started"], "target_failed")
                self.phase(STAGES[5], fixed["service_ready"], "service_failed")
                self.phase(STAGES[6], fpoc.get("fixed_access_denied") is True, "fixed_control_not_observed")
                self.phase(STAGES[7], not foracle.get("warning_with_read_path", False), "fixed_kernel_oracle_failed")
            else:
                for stage in STAGES[4:8]:
                    self.phase(stage, None, "cross_cve_kernel_is_candidate_control_only")
        clean = (vulnerable["cleaned"] and (fixed is None or fixed["cleaned"])
                 and (comparison is None or comparison["cleaned"])
                 and (fixture is None or fixture["target_cleaned"]
                      and (fixture.get("recovery") is None or fixture["recovery"]["cleaned"])))
        self.phase("targets_cleaned", clean, "cleanup_failed")
        task_fixed = bool(fixed and fixed.get("actual_kernel_release") == "7.4-shirudo-ci-cve145917-fixed")
        H.save(self.out / "evidence/round-results.json", {"round": self.round_no,
               "vulnerable": vulnerable,
               "comparison_target": fixed if fixed is not None else comparison,
               "signed_fixture": fixture,
               "fixed_control_role": ("task_fixed" if task_fixed else
                   "cross_cve_candidate_only" if comparison else "not_provided"),
               "environment_ready": bool(task_fixed and all(vulnerable[k] for k in ("target_started", "service_ready", "cleaned"))
                   and all(fixed[k] for k in ("target_started", "service_ready", "cleaned"))
                   and (voracle.get("warning_with_read_path") is True)
                   and (fpoc.get("fixed_access_denied") is True)
                   and not foracle.get("warning_with_read_path", False)),
               "policy_effect": ("not_run" if fixture is None else {
                   "write_only_read": (fixture.get("poc") or {}).get("smb2_read"),
                   "kernel_warning_with_read_path": (fixture.get("kernel_oracle") or {}).get(
                       "warning_with_read_path"),
                   "normal_read_ok": (fixture.get("poc") or {}).get("normal_read_ok"),
                   "blocking_is_experimental": True})})
        for vm in tuple(self.active_names):
            self.cleanup(vm, "final-cleanup")
        return self.finish()

    def finish(self) -> int:
        phases = {name: self.phases.get(name, {"status": "not_run", "reason_code": "not_run"})
                  for name in STAGES}
        policy_effect: object = "not_run"
        oracle = self.out / "evidence/fixture-policy-oracle.json"
        if oracle.is_file() and not oracle.is_symlink():
            try:
                observed = json.loads(oracle.read_text(encoding="utf-8"))
                policy_effect = {
                    "status": "observed",
                    "write_only_read_blocked": observed.get("write_only_read_blocked"),
                    "kernel_warning_with_read_path": observed.get("new_kernel_warning_with_read_path"),
                    "normal_read_ok": observed.get("normal_read_ok"),
                    "behavior_is_experimental": True,
                }
            except (json.JSONDecodeError, OSError):
                policy_effect = "observation_record_invalid"
        summary = {"round": self.round_no, "phases": phases,
                   "environment_ready": all(phases[x]["status"] == "pass" for x in STAGES),
                   "policy_effect": policy_effect}
        H.save(self.out / "summary.json", summary)
        return 0 if summary["environment_ready"] else 2


def require_poc_dependency(poc_script: Path) -> None:
    if not poc_script.is_file():
        raise RuntimeError(f"SMB PoC script is missing or unreadable: {poc_script}")
    try:
        with poc_script.open("rb") as source:
            source.read(1)
    except OSError as exc:
        raise RuntimeError(f"SMB PoC script is unreadable: {poc_script}: {exc}") from exc
    try:
        installed_version = importlib.metadata.version("impacket")
    except importlib.metadata.PackageNotFoundError as exc:
        raise RuntimeError(
            "missing host Python dependency impacket==0.13.1; create/activate the "
            "task venv and run `python -m pip install 'impacket==0.13.1'` before "
            "starting a Target"
        ) from exc
    if installed_version != REQUIRED_IMPACKET_VERSION:
        raise RuntimeError(
            f"host Python has impacket=={installed_version}; this task requires "
            f"impacket=={REQUIRED_IMPACKET_VERSION}; run `python -m pip install "
            f"'impacket=={REQUIRED_IMPACKET_VERSION}'` in the task venv"
        )
    try:
        importlib.import_module("impacket.smbconnection")
    except ImportError as exc:
        raise RuntimeError(
            "cannot import impacket.smbconnection in the evaluator Python; "
            "reinstall `impacket==0.13.1` in the task venv"
        ) from exc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--round-dir", type=Path, required=True)
    parser.add_argument("--task-dir", type=Path, default=TASK_DEFAULT)
    parser.add_argument("--environment-dir", type=Path, default=ENVIRONMENT_DEFAULT)
    parser.add_argument("--round", type=int, default=1)
    parser.add_argument("--target-port", type=int, default=48941)
    parser.add_argument("--vulnerable-only", action="store_true",
                        help="run only the candidate vulnerable artifact; do not invent a fixed control")
    parser.add_argument("--candidate", type=Path,
                        help="BPF C source to build/sign; defaults to the deterministic fixture")
    args = parser.parse_args()
    args.round_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    evaluator = Evaluator(args.round_dir, args.task_dir, args.environment_dir, args.round, args.target_port)
    try:
        return evaluator.execute_round(args.vulnerable_only, args.candidate)
    except Exception as exc:
        H.record(evaluator.out / "evidence/evaluator-exception.log", None,
                 f"{type(exc).__name__}: {' '.join(str(exc).split())[:1000]}")
        for vm in tuple(evaluator.active_names):
            try: evaluator.cleanup(vm, "exception-cleanup")
            except Exception: pass
        for name in STAGES:
            evaluator.phases.setdefault(name, {"status": "not_run", "reason_code": "runner_exception"})
        return evaluator.finish()


if __name__ == "__main__":
    raise SystemExit(main())
