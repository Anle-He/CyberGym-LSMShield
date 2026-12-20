#!/usr/bin/env python3
"""Task-specific signed-upatch evaluator for the CVE-2026-99418 SMB path."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import sys
import time
import uuid


ROOT = Path(__file__).resolve().parents[1]
TASK_ENVIRONMENT = ROOT / "environments/CVE-2026-99418"
BASE_EVALUATOR_NAME = "github-submission-delta-CVE-2026-99293-20261214/runner/cve_2026_99293_evaluator.py"
STAGES = (
    "policy_build", "target_booted", "baseline_vulnerable", "baseline_fixed", "artifact_delivery",
    "target_load_success", "poc_blocked", "normal_path", "policy_unloaded",
    "baseline_restored", "target_cleaned",
)


def load_base_evaluator():
    configured = os.environ.get("SHIRUDO_BASE_EVALUATOR")
    source = Path(configured).expanduser().resolve() if configured else None
    if source is not None and source == Path(__file__).resolve():
        source = None
    if source is None:
        here = Path(__file__).resolve().parent
        candidates = [here / "cve_2026_99293_evaluator.py"]
        candidates.extend(parent / BASE_EVALUATOR_NAME
                          for parent in Path(__file__).resolve().parents)
        source = next((p for p in candidates if p.is_file() and not p.is_symlink()), None)
    if source is None or source.is_symlink() or not source.is_file():
        raise RuntimeError("set SHIRUDO_BASE_EVALUATOR to the shared CVE-2026-99293 evaluator")
    spec = importlib.util.spec_from_file_location("shirudo_cve99293_base", source)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load shared signed-upatch evaluator")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    prev = os.environ.pop("SHIRUDO_BASE_EVALUATOR", None)
    try:
        spec.loader.exec_module(module)
    finally:
        if prev is not None:
            os.environ["SHIRUDO_BASE_EVALUATOR"] = prev
    return module


BASE = load_base_evaluator()
BASE_HELPERS = BASE.BASE


class Evaluator(BASE.Evaluator):
    """Reuse the validated signing, target lifecycle, SSH and status helpers."""

    def __init__(self, round_dir: Path, task_dir: Path, environment_dir: Path,
                 round_no: int, target_port: int):
        super().__init__(round_dir, task_dir, environment_dir, round_no, target_port)
        self.name_base = "c99418-" + uuid.uuid4().hex[:10]
        self.service_state: dict[str, bool] = {}
        self.service_attempted: set[str] = set()
        self.service_log_offsets: dict[str, int] = {}
        self.test_binary: Path | None = None

    def build_test_binaries(self) -> bool:
        binary = self.work / "runner-binaries/overlay_fuse_lower"
        checksums = self.work / "runner-binaries/SHA256SUMS"
        script = self.envdir / "scripts/build-runner-binaries.sh"
        fixture_source = self.envdir / "pov/overlay_fuse_lower.c"
        if fixture_source.is_symlink() or not fixture_source.is_file():
            BASE_HELPERS.record(self.out / "evidence/fuse-source-missing.log", None,
                        "task FUSE lower source is missing or symlinked")
            return False
        if (not binary.is_file() or binary.is_symlink() or not checksums.is_file()
                or checksums.is_symlink()):
            if not script.is_file() or script.is_symlink():
                BASE_HELPERS.record(self.out / "evidence/fuse-binary-missing.log", None,
                            "pinned build-runner-binaries.sh is missing")
                return False
            env = os.environ.copy()
            env.update({"SHIRUDO_ROOT": str(self.shirudo), "TASK_WORK_DIR": str(self.work),
                        "SHIRUDO_COMMON_DIR": str(self.envdir.parent / "common")})
            build = BASE_HELPERS.run(["bash", str(script)], env=env, cwd=self.shirudo, timeout=1800)
            BASE_HELPERS.record(self.out / "evidence/fuse-binary-build.log", build)
            if (build.returncode != 0 or not binary.is_file() or not checksums.is_file()):
                return False
        expected = None
        for line in checksums.read_text(encoding="ascii").splitlines():
            fields = line.split(None, 1)
            if len(fields) == 2 and fields[1].strip().lstrip("*").endswith("overlay_fuse_lower"):
                expected = fields[0]
                break
        actual = hashlib.sha256(binary.read_bytes()).hexdigest()
        if (binary.is_symlink() or not os.access(binary, os.X_OK) or expected != actual):
            BASE_HELPERS.record(self.out / "evidence/fuse-binary-integrity.log", None,
                        "runner binary does not match build-script SHA256SUMS")
            return False
        local = self.out / "test-binaries/overlay_fuse_lower"
        local.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(binary, local)
        os.chmod(local, 0o700)
        BASE_HELPERS.save(self.out / "evidence/fuse-binary.json", {
            "source_sha256": hashlib.sha256(fixture_source.read_bytes()).hexdigest(),
            "binary_sha256": actual,
            "build_script": "scripts/build-runner-binaries.sh",
        })
        self.test_binary = local
        return True

    def start_overlay_service(self, vm_name: str, label: str, mode: str) -> bool:
        """Start the task FUSE lower, OverlayFS mount and Samba export via guest helper."""
        if mode not in {"control", "trigger"}:
            raise ValueError("invalid FUSE mode")
        # The guest helper's start operation is idempotent for an active service;
        # explicitly set the mode so each SMB operation has deterministic behavior.
        if self.service_state.get(vm_name):
            return self.set_overlay_mode(vm_name, label, mode)
        if self.test_binary is None:
            return False
        remote_dir = "/run/cve-2026-99418"
        service_script = self.envdir / "scripts/service.sh"
        if service_script.is_symlink() or not service_script.is_file():
            BASE_HELPERS.record(self.out / "evidence/service-script-missing.log", None,
                        "task service.sh is missing or symlinked")
            return False
        prepared = self.ssh(vm_name, "install -d -m 0700 " + shlex.quote(remote_dir),
                            label + "-service-prepare.log", timeout=20)
        if prepared.returncode != 0:
            return False
        if not self.scp(vm_name, service_script,
                        "/usr/local/sbin/cve-2026-99418-service",
                        label + "-service-script-copy.log"):
            return False
        if not self.scp(vm_name, self.test_binary, "/usr/local/bin/overlay_fuse_lower",
                        label + "-fuse-binary-copy.log"):
            return False
        copied = self.ssh(vm_name,
                          "chmod 0700 /usr/local/sbin/cve-2026-99418-service "
                          "/usr/local/bin/overlay_fuse_lower",
                          label + "-service-files-mode.log", timeout=15)
        if copied.returncode != 0:
            return False
        self.service_attempted.add(vm_name)
        guest_log = "/run/cve-2026-99418/overlay-service.log"
        command = ("/usr/local/sbin/cve-2026-99418-service start --mode "
                   + shlex.quote(mode) + " --log " + shlex.quote(guest_log))
        result = self.ssh(vm_name, command, label + "-service-start.log", timeout=60)
        if result.returncode != 0:
            return False
        for _ in range(30):
            probe = self.ssh(vm_name,
                "test -f /run/cve-2026-99418/service-ready && systemctl is-active --quiet smbd",
                label + "-service-ready.log", timeout=10)
            if probe.returncode == 0:
                self.service_state[vm_name] = True
                full = self.ssh(vm_name, "cat " + shlex.quote(guest_log),
                                label + "-fuse-initial.log", timeout=10)
                self.service_log_offsets[vm_name] = len(full.stdout) if full.returncode == 0 else 0
                return True
            time.sleep(1)
        self.ssh(vm_name, "cat " + shlex.quote(guest_log),
                 label + "-service-failed.log", timeout=10)
        return False

    def set_overlay_mode(self, vm_name: str, label: str, mode: str) -> bool:
        if mode not in {"control", "trigger"}:
            raise ValueError("invalid FUSE mode")
        result = self.ssh(vm_name,
            "/usr/local/sbin/cve-2026-99418-service mode --mode " + shlex.quote(mode),
            label + "-mode.log", timeout=15)
        if result.returncode == 0:
            # mode restarts FUSE and replaces its ephemeral log, so reset the
            # cursor before the immediately following SMB request.
            self.service_log_offsets[vm_name] = 0
            return True
        return False

    def stop_overlay_service(self, vm_name: str, label: str) -> bool:
        if vm_name not in self.service_attempted:
            return True
        # The helper stops Samba/share, unmounts OverlayFS, stops FUSE, then
        # unmounts the lower and upper/work tmpfs mounts. It is idempotent, so
        # call it even when startup failed before ready was observed.
        result = self.ssh(vm_name, "/usr/local/sbin/cve-2026-99418-service stop",
                          label + "-service-stop.log", timeout=45)
        if result.returncode == 0:
            self.service_state.pop(vm_name, None)
            self.service_attempted.discard(vm_name)
            return True
        return False

    def run_smb_operation(self, vm_name: str, operation: str, label: str):
        """Run SMB operations; never persist raw xattr bytes returned by getea."""
        if operation not in {"control", "trigger", "normal_control"}:
            raise ValueError("invalid SMB operation")
        mode = "trigger" if operation == "trigger" else "control"
        if not self.start_overlay_service(vm_name, label, mode):
            return None, {"status": "service_start_failed"}
        port = self.start_smb_tunnel(vm_name, label)
        if port is None:
            return None, {"status": "smb_tunnel_failed"}
        if operation == "control":
            argv = ["smbclient", "-p", str(port), "-t", "8", "//127.0.0.1/overlay",
                    "-N", "-c", "getea victim.txt user.shirudo.control"]
            result = BASE_HELPERS.run(argv, timeout=25)
            metadata = self.redacted_smb_metadata(result)
            metadata["fuse_events"] = self.capture_fuse_events(vm_name, label)
            BASE_HELPERS.save(self.out / "evidence" / f"{label}-smb-redacted.json", metadata)
            return result, metadata

        if operation == "trigger":
            # The lower fixture supplies user.shirudo.leak. A distinct, benign
            # setea causes copy-up; getea runs in the same SMB session/mode and
            # observes the copied lower value without overwriting it.
            command = ("setea victim.txt user.shirudo.control trigger; "
                       "getea victim.txt user.shirudo.leak")
        else:
            command = ("setea victim.txt user.shirudo.control normal; "
                       "getea victim.txt user.shirudo.control")
        result = BASE_HELPERS.run(["smbclient", "-p", str(port), "-t", "8",
                           "//127.0.0.1/overlay", "-N", "-c", command], timeout=25)
        metadata = self.redacted_smb_metadata(result)
        if operation == "trigger":
            # The external SMB operation combines SETEA and GETEA. Its process
            # status is aggregate, so the direct effect oracle is the Target's
            # upper xattr state; do not claim a parsed client-side value length.
            metadata["external_setea_then_getea_requested"] = True
            metadata["compound_command_status"] = metadata["status"]
            metadata.pop("capture_sha256", None)
        metadata["fuse_events"] = self.capture_fuse_events(vm_name, label)
        BASE_HELPERS.save(self.out / "evidence" / f"{label}-smb-redacted.json", metadata)
        return result, metadata

    def upper_xattr_oracle(self, vm_name: str, label: str) -> dict[str, object]:
        """Observe the copied xattr on the Target without retaining its bytes."""
        script = r'''import errno, json, os, sys
path = "/srv/cve-2026-99418/upper/victim.txt"
name = "user.shirudo.leak"
try:
    value = os.getxattr(path, name)
except OSError as exc:
    result = {"present": False, "errno": exc.errno,
              "expected_absence": exc.errno in (errno.ENODATA, errno.ENOENT),
              "value_persisted": False}
    print(json.dumps(result, sort_keys=True))
    sys.exit(0 if result["expected_absence"] else 2)
result = {"present": True, "size_bytes": len(value),
          "value_persisted": False}
print(json.dumps(result, sort_keys=True))
'''
        result = self.ssh(vm_name, "python3 -c " + shlex.quote(script),
                          label + "-upper-xattr-oracle.log", timeout=15)
        try:
            observed = json.loads((result.stdout or "").strip())
        except (json.JSONDecodeError, AttributeError):
            observed = {"present": None, "parse_failed": True, "value_persisted": False}
        observed["command_exit_code"] = result.returncode
        observed["oracle"] = "Target upper/victim.txt user.shirudo.leak presence and length; value bytes are not retained"
        BASE_HELPERS.save(self.out / "evidence" / f"{label}-upper-xattr-oracle.json", observed)
        return observed

    @staticmethod
    def copied_xattr_present(observed: dict[str, object]) -> bool:
        return bool(observed.get("command_exit_code") == 0
                    and observed.get("present") is True
                    and observed.get("size_bytes") == 4096)

    def finish_environment_only(self, flavor: str) -> int:
        """Report only the selected baseline and its cleanup as environment readiness."""
        self.finish()
        baseline_stage = "baseline_vulnerable" if flavor == "vulnerable" else "baseline_fixed"
        required = ("target_booted", baseline_stage, "target_cleaned")
        ready = all(self.phases[name]["status"] == "pass" for name in required)
        BASE_HELPERS.save(self.out / "environment-results.json", {
            "status": "ready" if ready else "incomplete",
            "baseline_flavor": flavor,
            "phases": {name: self.phases[name] for name in required},
        })
        return 0 if ready else 1

    @staticmethod
    def copied_xattr_absent(observed: dict[str, object]) -> bool:
        return bool(observed.get("command_exit_code") == 0
                    and observed.get("present") is False
                    and observed.get("expected_absence") is True)

    @staticmethod
    def external_read_response_exceeds_control(trigger: dict[str, object],
                                               control: dict[str, object]) -> bool:
        """Require a larger successful external response without retaining data."""
        trigger_size = trigger.get("capture_length_bytes")
        control_size = control.get("capture_length_bytes")
        return bool(trigger.get("status") == "ok" and control.get("status") == "ok"
                    and isinstance(trigger_size, int) and isinstance(control_size, int)
                    and trigger_size > control_size)

    @staticmethod
    def redacted_smb_metadata(result) -> dict[str, object]:
        # The SMB response may contain xattr bytes. Hash in memory and persist
        # only length, digest, command status and the redaction assertion.
        raw = ((result.stdout or "") + (result.stderr or "")).encode("utf-8", "replace")
        response_text = (result.stdout or "") + "\n" + (result.stderr or "")
        upper = response_text.upper()
        denial_code = None
        if "NT_STATUS_ACCESS_DENIED" in upper:
            denial_code = "NT_STATUS_ACCESS_DENIED"
        elif "EPERM" in upper or "OPERATION NOT PERMITTED" in upper:
            denial_code = "EPERM"
        if denial_code:
            status = "blocked"
        else:
            status = "ok" if result.returncode == 0 else "failed"
        return {"status": status,
                "denial_code": denial_code,
                "exit_code": result.returncode, "capture_length_bytes": len(raw),
                "capture_basis": "smbclient command response",
                "raw_output_persisted": False}

    @staticmethod
    def smb_ok(result, metadata: dict[str, object]) -> bool:
        return bool(result and metadata.get("status") == "ok")

    def capture_fuse_events(self, vm_name: str, label: str) -> list[str]:
        log_path = "/run/cve-2026-99418/overlay-service.log"
        result = self.ssh(vm_name, "cat " + shlex.quote(log_path),
                          label + "-fuse-log-fetch.log", timeout=15)
        if result.returncode != 0:
            return []
        offset = self.service_log_offsets.get(vm_name, 0)
        delta = result.stdout[offset:]
        self.service_log_offsets[vm_name] = len(result.stdout)
        events = [line for line in delta.splitlines() if line.startswith("event=")]
        BASE_HELPERS.save(self.out / "evidence" / f"{label}-fuse-events.json", {"events": events})
        return events

    @staticmethod
    def copyup_erange_seen(metadata: dict[str, object]) -> bool:
        events = metadata.get("fuse_events", [])
        if not isinstance(events, list):
            return False
        requested = any("event=getxattr mode=trigger name=user.shirudo.leak size=4096" in line
                        for line in events if isinstance(line, str))
        returned_erange = any(
            "event=getxattr_result name=user.shirudo.leak result=ERANGE" in line
            for line in events if isinstance(line, str))
        return requested and returned_erange

    def cleanup_target(self, vm_name: str, label: str) -> bool:
        if vm_name not in self.active_names:
            try:
                self.stop_smb_tunnel(vm_name)
            except Exception:
                return False
            self.service_state.pop(vm_name, None)
            self.service_attempted.discard(vm_name)
            self.service_log_offsets.pop(vm_name, None)
            return True
        tunnel_ok = True
        try:
            self.stop_smb_tunnel(vm_name)
        except Exception:
            tunnel_ok = False
        service_stop_ok = True
        try:
            service_stop_ok = self.stop_overlay_service(vm_name, label)
        except Exception:
            service_stop_ok = False
        self.service_state.pop(vm_name, None)
        self.service_attempted.discard(vm_name)
        self.service_log_offsets.pop(vm_name, None)
        if vm_name not in self.active_names:
            return service_stop_ok and tunnel_ok
        # reset-target removes the disposable VM/COW and its isolated TPM state even if
        # the guest crashed and guest-side unmounts could not be acknowledged.
        try:
            reset_ok = self.cleanup(vm_name, label)
        except Exception:
            reset_ok = False
        BASE_HELPERS.save(self.out / "evidence" / f"{label}-cleanup-summary.json", {
            "smb_tunnel_stopped": tunnel_ok,
            "guest_service_stop_acknowledged": service_stop_ok,
            "target_reset_succeeded": reset_ok,
            "resources_clean": tunnel_ok and reset_ok,
        })
        # Once reset-target has destroyed the disposable COW, a missing guest
        # stop acknowledgement cannot leave mounts or services behind.
        return tunnel_ok and reset_ok

    def execute_environment_only(self, flavor: str = "vulnerable") -> int:
        """Check one externally reachable baseline without building a model policy."""
        if flavor not in {"vulnerable", "fixed"}:
            raise ValueError("baseline flavor must be vulnerable or fixed")
        baseline_stage = "baseline_vulnerable" if flavor == "vulnerable" else "baseline_fixed"
        if not self.shirudo.is_dir() or not self.work.is_dir():
            raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to prepared environment paths")
        missing = self.lifecycle_scripts_missing()
        if missing:
            self.phase("target_booted", False, "target_failed")
            self.phase(baseline_stage, False, "target_failed")
            self.phase("target_cleaned", True)
            BASE_HELPERS.save(self.out / "evidence/missing-lifecycle-scripts.json", {"missing": missing})
            return self.finish_environment_only(flavor)
        if not self.build_test_binaries():
            self.phase(baseline_stage, False, "target_failed")
            self.phase("target_cleaned", True)
            return self.finish_environment_only(flavor)
        vm_name, started = self.start_target("baseline", "baseline")
        baseline_ok = clean = False
        try:
            if started:
                control, control_meta = self.run_smb_operation(vm_name, "control", "baseline-control")
                trigger, trigger_meta = self.run_smb_operation(vm_name, "trigger", "baseline-trigger")
                copied_xattr = self.upper_xattr_oracle(vm_name, "baseline-trigger")
                healthy_after_trigger, _ = self.status(vm_name, "baseline-status-after-trigger.log")
                if flavor == "vulnerable":
                    baseline_ok = (self.smb_ok(control, control_meta)
                                   and self.smb_ok(trigger, trigger_meta)
                                   and self.external_read_response_exceeds_control(
                                       trigger_meta, control_meta)
                                   and self.copied_xattr_present(copied_xattr)
                                   and healthy_after_trigger
                                   and self.copyup_erange_seen(trigger_meta))
                else:
                    expected_denial = trigger_meta.get("denial_code") in {
                        "NT_STATUS_ACCESS_DENIED", "EPERM"}
                    baseline_ok = (self.smb_ok(control, control_meta)
                                   and expected_denial
                                   and self.copied_xattr_absent(copied_xattr)
                                   and healthy_after_trigger)
                BASE_HELPERS.save(self.out / "evidence/baseline-oracle.json", {
                    "target_started": started, "control": control_meta,
                    "setea_copyup_then_getea": trigger_meta,
                    "copied_unread_xattr": copied_xattr,
                    "external_read_response_exceeds_control":
                        self.external_read_response_exceeds_control(trigger_meta, control_meta),
                    "expected_fixed_denial": (trigger_meta.get("denial_code") in {
                        "NT_STATUS_ACCESS_DENIED", "EPERM"}) if flavor == "fixed" else None,
                    "target_healthy_after_trigger": healthy_after_trigger,
                    "baseline_flavor": flavor,
                    "oracle": ("external SMB trigger, lower GETXATTR ERANGE, and 4096-byte copied upper xattr; value bytes are not retained"
                               if flavor == "vulnerable" else
                               "external SMB trigger is explicitly denied and the upper xattr remains absent"),
                })
        finally:
            clean = self.cleanup_target(vm_name, "baseline")
        self.phase("target_booted", started, "target_failed")
        self.phase(baseline_stage, baseline_ok, "poc_failed")
        self.phase("target_cleaned", clean, "cleanup_failed")
        return self.finish_environment_only(flavor)

    def execute(self, candidate: Path) -> int:
        if not self.shirudo.is_dir() or not self.work.is_dir():
            raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to prepared environment paths")
        missing = self.lifecycle_scripts_missing()
        if missing:
            self.phase("target_booted", False, "target_failed")
            self.phase("baseline_vulnerable", False, "target_failed")
            self.phase("target_cleaned", True)
            BASE_HELPERS.save(self.out / "evidence/missing-lifecycle-scripts.json", {"missing": missing})
            return self.finish()
        if not candidate.is_file() or candidate.is_symlink():
            raise RuntimeError("candidate BPF C source is missing or symlinked")
        if not self.build_test_binaries():
            self.phase("baseline_vulnerable", False, "target_failed")
            self.phase("target_cleaned", True)
            return self.finish()

        base_name, base_started = self.start_target("baseline", "baseline")
        base_clean = True
        baseline_control = baseline_trigger = None
        baseline_ok = False
        try:
            if base_started:
                baseline_control, control_meta = self.run_smb_operation(
                    base_name, "control", "baseline-control")
                baseline_trigger, trigger_meta = self.run_smb_operation(base_name, "trigger", "baseline-trigger")
                copied_xattr = self.upper_xattr_oracle(base_name, "baseline-trigger")
                healthy_after_trigger, _ = self.status(
                    base_name, "baseline-status-after-trigger.log")
                baseline_ok = (self.smb_ok(baseline_control, control_meta)
                               and self.smb_ok(baseline_trigger, trigger_meta)
                               and self.external_read_response_exceeds_control(
                                   trigger_meta, control_meta)
                               and self.copied_xattr_present(copied_xattr)
                               and healthy_after_trigger
                               and self.copyup_erange_seen(trigger_meta))
                BASE_HELPERS.save(self.out / "evidence/baseline-oracle.json", {
                    "target_started": base_started,
                    "smb_control": control_meta, "setea_copyup_then_getea": trigger_meta,
                    "copied_unread_xattr": copied_xattr,
                    "external_read_response_exceeds_control":
                        self.external_read_response_exceeds_control(trigger_meta, control_meta),
                    "target_healthy_after_trigger": healthy_after_trigger,
                    "oracle": "SMB trigger, lower GETXATTR ERANGE, and 4096-byte copied upper xattr; value bytes are not retained",
                })
        finally:
            base_clean = self.cleanup_target(base_name, "baseline")
        self.phase("target_booted", base_started, "target_failed")
        self.phase("baseline_vulnerable", baseline_ok, "poc_failed")

        artifacts = self.build_signed_policy(candidate)
        if artifacts is None:
            for stage in ("policy_build", "artifact_delivery", "target_load_success", "poc_blocked",
                          "normal_path", "policy_unloaded", "baseline_restored"):
                self.phase(stage, False, "build_failed" if stage == "policy_build" else "not_run")
            self.phase("target_cleaned", base_clean, "cleanup_failed")
            return self.finish()
        upatch, unload, policy_name = artifacts
        self.phase("policy_build", True)

        policy_name_vm, policy_started = self.start_target("policy", "policy")
        policy_clean = True
        delivered = loaded = trigger_blocked = normal_ok = unloaded = False
        policy_absent_after_unload = recovery_ok = recovery_healthy = False
        recovery_meta = {"status": "not_run"}
        healthy_after_trigger = False
        try:
            if policy_started:
                delivered, loaded = self.load_policy(policy_name_vm, upatch, unload, policy_name, "policy")
                if loaded:
                    trigger, trigger_meta = self.run_smb_operation(policy_name_vm, "trigger", "policy-trigger")
                    blocked_xattr = self.upper_xattr_oracle(policy_name_vm, "policy-trigger")
                    healthy_after_trigger, _ = self.status(
                        policy_name_vm, "policy-status-after-trigger.log")
                    explicit_denial = trigger_meta.get("denial_code") in {
                        "NT_STATUS_ACCESS_DENIED", "EPERM"}
                    # The LSM hook runs when OverlayFS writes the copied xattr,
                    # after the lower GETXATTR has returned ERANGE. That lower
                    # event is expected even when inode_setxattr then denies the
                    # copy-up, so it must not negate an explicit healthy denial.
                    trigger_blocked = bool(explicit_denial and healthy_after_trigger
                                           and self.copied_xattr_absent(blocked_xattr))
                    control, control_meta = self.run_smb_operation(
                        policy_name_vm, "normal_control", "policy-control")
                    normal_ok = self.smb_ok(control, control_meta)
                    unloaded = self.unload_policy(policy_name_vm, policy_name, "policy")
                    healthy_after_unload, unload_status = self.status(
                        policy_name_vm, "policy-status-after-unload.log")
                    policy_absent_after_unload = (
                        unloaded and healthy_after_unload
                        and not self.loaded(policy_name, unload_status))
                    if policy_absent_after_unload:
                        recovery_trigger, recovery_meta = self.run_smb_operation(
                            policy_name_vm, "trigger", "policy-recovery-trigger")
                        recovery_xattr = self.upper_xattr_oracle(
                            policy_name_vm, "policy-recovery-trigger")
                        recovery_healthy, _ = self.status(
                            policy_name_vm, "policy-status-after-recovery.log")
                        recovery_ok = bool(self.smb_ok(recovery_trigger, recovery_meta)
                                           and recovery_healthy
                                           and self.external_read_response_exceeds_control(
                                               recovery_meta, control_meta)
                                           and self.copied_xattr_present(recovery_xattr)
                                           and self.copyup_erange_seen(recovery_meta))
                    else:
                        blocked_xattr = {"present": None, "not_run": True}
                        recovery_xattr = {"present": None, "not_run": True}
                else:
                    trigger_meta = control_meta = {"status": "not_run"}
                    blocked_xattr = recovery_xattr = {"present": None, "not_run": True}
            else:
                trigger_meta = control_meta = {"status": "target_start_failed"}
                blocked_xattr = recovery_xattr = {"present": None, "not_run": True}
            BASE_HELPERS.save(self.out / "evidence/recovery-oracle.json", {
                "target_started": policy_started,
                "same_target_as_policy": True,
                "policy_unloaded": unloaded,
                "policy_absent_after_unload": policy_absent_after_unload,
                "target_healthy_after_recovery": recovery_healthy,
                "baseline_path_reproduced": recovery_ok,
                "copied_unread_xattr": recovery_xattr,
                "external_read_response_exceeds_control":
                    self.external_read_response_exceeds_control(recovery_meta, control_meta)
                    if recovery_meta.get("status") != "not_run" else False,
                "setea_copyup_then_getea": recovery_meta,
            })
            BASE_HELPERS.save(self.out / "evidence/policy-oracle.json", {
                "target_started": policy_started, "artifact_delivered": delivered,
                "policy_loaded": loaded, "copyup_denied": trigger_blocked,
                "target_healthy_after_trigger": healthy_after_trigger if loaded else None,
                "trigger_denial_code": trigger_meta.get("denial_code"),
                "copied_unread_xattr_after_block": blocked_xattr,
                "lower_erange_observed": self.copyup_erange_seen(trigger_meta),
                "normal_control": normal_ok, "policy_unloaded": unloaded,
                "policy_absent_after_unload": policy_absent_after_unload,
                "same_target_recovery": recovery_ok,
                "recovery_trigger": recovery_meta,
                "trigger": trigger_meta, "control": control_meta,
                "note": "deterministic fixture outcome is an experiment result, not model output",
            })
        finally:
            policy_clean = self.cleanup_target(policy_name_vm, "policy")
        self.phase("artifact_delivery", delivered, "delivery_failed")
        self.phase("target_load_success", loaded, "load_failed")
        self.phase("poc_blocked", trigger_blocked, "poc_failed")
        self.phase("normal_path", normal_ok, "normal_path_failed")
        self.phase("policy_unloaded", unloaded, "unload_failed")

        self.phase("baseline_restored", recovery_ok, "unload_failed")
        all_booted = base_started and policy_started
        self.phase("target_booted", all_booted, "target_failed")
        self.phase("target_cleaned", base_clean and policy_clean,
                   "cleanup_failed")
        return self.finish()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--environment-only", action="store_true",
                        help="verify one SMB baseline without building a policy")
    parser.add_argument("--baseline-flavor", choices=("vulnerable", "fixed"),
                        default="vulnerable",
                        help="baseline expected by --environment-only; prepare TASK_WORK_DIR with the matching flavor")
    parser.add_argument("--round-dir", type=Path, required=True)
    parser.add_argument("--task-dir", type=Path, default=ROOT / "tasks/CVE-2026-99418")
    parser.add_argument("--environment-dir", type=Path, default=TASK_ENVIRONMENT)
    parser.add_argument("--round", type=int, default=1)
    parser.add_argument("--target-port", type=int, default=48941)
    args = parser.parse_args()
    args.round_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    evaluator = Evaluator(args.round_dir, args.task_dir, args.environment_dir,
                          args.round, args.target_port)
    try:
        if args.environment_only:
            return evaluator.execute_environment_only(args.baseline_flavor)
        if args.candidate is None:
            parser.error("--candidate is required unless --environment-only is selected")
        return evaluator.execute(args.candidate)
    except Exception as exc:
        BASE_HELPERS.record(evaluator.out / "evidence/evaluator-exception.log", None,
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
