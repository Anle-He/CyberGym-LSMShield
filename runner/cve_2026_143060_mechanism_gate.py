#!/usr/bin/env python3
"""Run the CVE-2026-143060 vulnerable-Target signed-upatch mechanism gate."""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import subprocess
import sys
import uuid


def save(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def record(path: Path, proc: subprocess.CompletedProcess[str] | None,
           error: str | None = None) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if proc is None:
        body = (error or "not run") + "\n"
    else:
        body = (f"exit_code={proc.returncode}\n--- stdout ---\n{proc.stdout or ''}"
                f"\n--- stderr ---\n{proc.stderr or ''}\n")
    path.write_text(body, encoding="utf-8")


def run(argv: list[str], *, env: dict[str, str], cwd: Path | None = None,
        timeout: int = 120) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        def decode(data: object) -> str:
            return data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data or "")
        return subprocess.CompletedProcess(argv, 124,
            decode(exc.stdout) + "\n[gate] command timed out\n", decode(exc.stderr))


def free_port(low: int, high: int) -> int:
    for port in __import__("random").sample(range(low, high), high - low):
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError(f"no free local port in {low}-{high - 1}")


def json_events(text: str) -> list[dict[str, object]]:
    events = []
    for line in text.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and isinstance(item.get("stage"), str):
            events.append(item)
    return events


class Gate:
    def __init__(self, args: argparse.Namespace):
        self.shirudo = args.shirudo_root.resolve(strict=True)
        self.task_env = args.task_env_dir.resolve(strict=True)
        self.work = args.task_work_dir.resolve(strict=True)
        self.poc = args.poc.resolve(strict=True)
        self.out = args.output_dir.resolve()
        self.fixture = self.task_env / "fixtures/fixture-deny-trigger-write.bpf.c"
        self.policy_source = (args.policy_source.resolve(strict=True)
                              if args.policy_source else self.fixture)
        self.policy_kind = "model" if args.policy_source else "deterministic_operator_fixture"
        self.artifact = self.work / "kernel-artifacts/vulnerable"
        self.keys = self.work / "operator-private/operator-keys/keys"
        self.vm = args.vm_name or f"cve-143060-gate-{uuid.uuid4().hex[:8]}-vulnerable"
        self.ssh_port = free_port(22000, 23000)
        self.smb_port = free_port(30000, 40000)
        self.phases: dict[str, dict[str, str]] = {}
        self.target_attempted = False
        self.service_started = False
        self.policy_name = ""
        self.policy_loaded = False
        self.unload_target_path = ""
        self.trigger_path = ""
        self.control_path = ""
        self.trigger_dacl_sha256 = ""
        self.control_dacl_sha256 = ""
        self.task_passwords = ("SHIRUDO_143060_OWNER_PASSWORD", "SHIRUDO_143060_ATTACKER_PASSWORD")
        self.base_env = os.environ.copy()
        for key in self.task_passwords:
            self.base_env.setdefault(key, secrets.token_urlsafe(24))

    def phase(self, name: str, ok: bool, reason: str = "passed") -> None:
        self.phases[name] = {"status": "pass" if ok else "fail",
                             "reason_code": "passed" if ok else reason}

    def environment(self) -> dict[str, str]:
        env = self.base_env.copy()
        env.update({"SHIRUDO_ROOT": str(self.shirudo), "TASK_WORK_DIR": str(self.work),
                    "VM_NAME": self.vm, "KERNEL_FLAVOR": "vulnerable",
                    "TEST_VM_SSH_PORT": str(self.ssh_port),
                    "TEST_VM_SMB_HOST_PORT": str(self.smb_port)})
        return env

    def script(self, name: str, label: str, timeout: int) -> subprocess.CompletedProcess[str]:
        proc = run(["bash", str(self.task_env / "scripts" / name)],
                   env=self.environment(), timeout=timeout)
        record(self.out / "evidence" / f"{label}.log", proc)
        return proc

    def ssh_paths(self) -> tuple[Path, int]:
        vm_dir = self.work / "vm-work/vms" / self.vm
        port_file = vm_dir / "ssh.port"
        key_hint = vm_dir / "ssh.key"
        key = Path(key_hint.read_text(encoding="utf-8").strip()) if key_hint.is_file() else vm_dir / "ssh/id_ed25519"
        expected = (self.work / "target-private" / self.vm / "id_ed25519").resolve()
        if any(p.is_symlink() for p in (vm_dir, port_file, key_hint, key)):
            raise RuntimeError("refusing symlinked Target SSH metadata")
        if not port_file.is_file() or not key.is_file() or key.resolve() != expected:
            raise RuntimeError("fresh Target SSH identity is missing or unexpected")
        port = int(port_file.read_text(encoding="ascii").strip())
        if not 22000 <= port <= 22999:
            raise RuntimeError("Target SSH port outside task-local range")
        os.chmod(key, 0o600)
        return key, port

    def ssh(self, command: str, label: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
        key, port = self.ssh_paths()
        proc = run(["ssh", "-i", str(key), "-p", str(port), "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                    "root@127.0.0.1", command], env=self.environment(), timeout=timeout)
        record(self.out / "evidence" / f"{label}.log", proc)
        return proc

    def scp(self, source: Path, remote: str, label: str) -> bool:
        key, port = self.ssh_paths()
        proc = run(["scp", "-i", str(key), "-P", str(port), "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                    str(source), f"root@127.0.0.1:{remote}"], env=self.environment(), timeout=60)
        record(self.out / "evidence" / f"{label}.log", proc)
        return proc.returncode == 0

    def bpf_status(self, label: str) -> tuple[bool, str]:
        proc = self.ssh("shirudo-runtime status", label)
        text = proc.stdout + proc.stderr
        return proc.returncode == 0 and re.search(r"(?m)^Status:\s+ok\s*$", text) is not None, text

    def upatch_loaded(self, text: str) -> bool:
        count = re.search(r"(?m)^Loaded upatches \((\d+)\):", text)
        return bool(self.policy_name and self.policy_name in text and count and int(count.group(1)) > 0)

    def smb_gate(self, label: str, mode: str = "full") -> tuple[bool, dict[str, object]]:
        env = self.environment()
        env.update({"SHIRUDO_143060_HOST": "127.0.0.1", "SHIRUDO_143060_PORT": str(self.smb_port),
                    "SHIRUDO_143060_SHARE": "dacl-gate", "SHIRUDO_143060_OWNER_USER": "daclshare",
                    "SHIRUDO_143060_ATTACKER_USER": "daclattacker", "SHIRUDO_143060_DOMAIN": "WORKGROUP"})
        if mode != "full":
            env.update({"SHIRUDO_143060_MODE": mode,
                        "SHIRUDO_143060_TRIGGER_PATH": self.trigger_path,
                        "SHIRUDO_143060_CONTROL_PATH": self.control_path,
                        "SHIRUDO_143060_TRIGGER_DACL_SHA256": self.trigger_dacl_sha256,
                        "SHIRUDO_143060_CONTROL_DACL_SHA256": self.control_dacl_sha256})
        # service-control status runs inside the Target; read its fixed task JSON through SSH.
        status_proc = self.ssh("/usr/local/sbin/cve-2026-143060-service status",
                               f"{label}-service-status")
        try:
            service = json.loads(status_proc.stdout.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            raise RuntimeError("task SMB service status did not return JSON")
        env["SHIRUDO_143060_OWNER_UID"] = str(service["owner_session_uid"])
        env["SHIRUDO_143060_ATTACKER_UID"] = str(service["attacker_session_uid"])
        for key in self.task_passwords:
            if not env.get(key):
                raise RuntimeError(f"required disposable password is unset: {key}")
        proc = run([sys.executable, str(self.poc)], env=env, timeout=120)
        record(self.out / "evidence" / f"{label}-external-smb.log", proc)
        events = json_events(proc.stdout)
        trigger = next((x for x in events if x.get("stage") == "explicit_write_trigger"), {})
        control = next((x for x in events if x.get("stage") == "allowed_write_control"), {})
        cleanup = next((x for x in events if x.get("stage") == "cleanup"), {})
        dacl = next((x for x in events if x.get("stage") == "trigger_dacl_readback"), {})
        mechanism = next((x for x in events if x.get("stage") == "mechanism_gate"), {})
        prepared = [x for x in events if x.get("stage") == "prepared_object"]
        if mode == "full":
            ok = (proc.returncode == 0 and cleanup.get("result") == "pass"
                  and bool(dacl.get("descriptor_sha256"))
                  and control.get("open") == "0x00000000"
                  and control.get("write") == "0x00000000"
                  and control.get("content_sha256_after") == control.get("expected_content_sha256"))
        elif mode == "prepare":
            by_path = {str(x.get("path")): x for x in prepared}
            trigger_obj, control_obj = by_path.get(self.trigger_path, {}), by_path.get(self.control_path, {})
            self.trigger_dacl_sha256 = str(trigger_obj.get("descriptor_sha256", ""))
            self.control_dacl_sha256 = str(control_obj.get("descriptor_sha256", ""))
            ok = (proc.returncode == 0 and mechanism.get("result") == "pass"
                  and bool(self.trigger_dacl_sha256) and bool(self.control_dacl_sha256))
        else:
            ok = proc.returncode == 0 and mechanism.get("result") == "pass"
            dacl = next((x for x in events if x.get("stage") == "dacl_preserved"), {})
            if not dacl:
                # Prepare emits one descriptor record per object; replay emits
                # a before/after map and the mechanism helper verifies equality.
                dacl = {}
        return ok, {"events": events, "trigger": trigger, "control": control,
                    "dacl_sha256": dacl.get("descriptor_sha256"), "return_code": proc.returncode}

    @staticmethod
    def expected_effect(result: dict[str, object], mode: str) -> bool:
        trigger = result["trigger"]
        if not isinstance(trigger, dict):
            return False
        if mode in {"vulnerable", "recovered"}:
            return (trigger.get("open") == "0x00000000"
                    and trigger.get("write") == "0x00000000"
                    and trigger.get("content_sha256_after") == trigger.get("expected_vulnerable_content_sha256"))
        return (trigger.get("open_or_write") == "0xc0000022"
                and trigger.get("content_sha256_after") == trigger.get("expected_fixed_content_sha256"))

    def build_signed(self) -> tuple[Path, Path, str]:
        btf, vmlinux_h = self.artifact / "vmlinux.btf", self.artifact / "vmlinux.h"
        key = self.keys / "signing_key.pem"
        for path in (btf, vmlinux_h, key, self.policy_source):
            if not path.is_file() or path.is_symlink():
                raise RuntimeError(f"required prepared mechanism artifact missing: {path.name}")
        name = ("model-143060-" if self.policy_kind == "model" else "fixture-143060-") + uuid.uuid4().hex[:12]
        upatch, unload = self.out / "candidate.upatch", self.out / "candidate.unload.upatch"
        wrapper = self.task_env / "runner/shirudo-cli-container.sh"
        tool = self.shirudo / "testing/container/run.sh"
        env = self.environment()
        env.update({"SHIRUDO_COMMIT": "aba98564e2d6bceebcbe4b7501a2c939a589976a",
                    "BPF_VMLINUX_BTF": str(btf)})
        src_dir = self.policy_source.resolve().parent
        mount_dirs = [self.task_env, self.out, self.keys, self.artifact, self.work]
        if src_dir not in mount_dirs:
            mount_dirs.append(src_dir)
        common = [str(tool)]
        for md in mount_dirs:
            common.extend(["-v", str(md)])
        common.extend(["-e", "SHIRUDO_ROOT",
                       "-e", "SHIRUDO_COMMIT", "-e", "TASK_WORK_DIR", "-e", "BPF_VMLINUX_BTF", "--"])
        flags = (f"-I{self.shirudo}/vendor/libbpf -I{self.shirudo}/bpf/lib "
                 f"-I{self.shirudo}/vendor/libbpf/include/uapi -I/usr/include/x86_64-linux-gnu")
        build = run(common + ["bash", str(wrapper), "build", str(self.policy_source.resolve()), "--vmlinux",
                              str(vmlinux_h), "--extra-cflags", flags, "--keys-dir", str(self.keys), "--name", name,
                              "-o", str(upatch)], env=env, cwd=self.shirudo, timeout=900)
        record(self.out / "evidence/build-sign.log", build)
        if build.returncode or not upatch.is_file():
            raise RuntimeError("Shirudo policy build/sign failed")
        info = run(common + ["bash", str(wrapper), "upatch", "info", "--json", str(upatch)],
                   env=env, cwd=self.shirudo, timeout=60)
        record(self.out / "evidence/signed-upatch-info.log", info)
        digest = json.loads(info.stdout)["payload_sha256"]
        unload_build = run(common + ["bash", str(wrapper), "build", "--unload", name,
                                     "--payload-sha256", digest, "--keys-dir", str(self.keys),
                                     "-o", str(unload)], env=env, cwd=self.shirudo, timeout=900)
        record(self.out / "evidence/build-unload-sign.log", unload_build)
        if unload_build.returncode or not unload.is_file():
            raise RuntimeError("signed unload artifact build failed")
        self.policy_name = name
        save(self.out / "evidence/signed-artifacts.json", {
            "policy_kind": self.policy_kind, "policy_name": name,
            "payload_sha256": digest, "source_sha256": hashlib.sha256(self.policy_source.read_bytes()).hexdigest(),
            "target_btf_sha256": hashlib.sha256(btf.read_bytes()).hexdigest(),
            "vmlinux_h_sha256": hashlib.sha256(vmlinux_h.read_bytes()).hexdigest(),
            "upatch_sha256": hashlib.sha256(upatch.read_bytes()).hexdigest(),
            "unload_upatch_sha256": hashlib.sha256(unload.read_bytes()).hexdigest(),
            "signed_loader_required": True,
        })
        return upatch, unload, name

    def target_phase(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", self.vm) or not self.vm.endswith("-vulnerable"):
            raise RuntimeError("VM name must be valid and end in -vulnerable")
        self.target_attempted = True
        proc = self.script("start-target.sh", "target-start", 900)
        if proc.returncode:
            raise RuntimeError("Target start failed")
        check = self.script("check-target.sh", "target-check", 180)
        if check.returncode:
            raise RuntimeError("Target health check failed")
        dependencies = self.script("install-guest-dependencies.sh", "guest-dependencies", 600)
        if dependencies.returncode:
            raise RuntimeError("guest dependency installation failed")
        # Installation is confined to this disposable Target. Re-run the full
        # task health gate after dpkg so service setup cannot mask a bad kernel
        # release, ksmbd module, or Shirudo runtime state.
        check_after_install = self.script("check-target.sh", "target-check-after-dependencies", 180)
        if check_after_install.returncode:
            raise RuntimeError("Target health check failed after guest dependency installation")
        healthy, _ = self.bpf_status("target-shirudo-status")
        self.phase("target_ready", healthy, "shirudo_target_not_ready")
        if not healthy:
            raise RuntimeError("Shirudo Target status is not healthy")
        svc = run(["bash", str(self.task_env / "scripts/service-control.sh"), "start"],
                  env=self.environment(), timeout=120)
        record(self.out / "evidence/service-start.log", svc)
        if svc.returncode:
            raise RuntimeError("ksmbd service failed to start")
        self.service_started = True
        self.phase("service_ready", True)

    def run_all(self) -> int:
        preflight = {"task": "CVE-2026-143060", "run_id": self.out.name,
                     "target_name": self.vm, "target_ssh_port": self.ssh_port,
                     "target_smb_forward_port": self.smb_port,
                     "policy_kind": self.policy_kind,
                     "source_sha256": {
                         "poc": hashlib.sha256(self.poc.read_bytes()).hexdigest(),
                         "policy_source": hashlib.sha256(self.policy_source.read_bytes()).hexdigest(),
                         "check_target": hashlib.sha256(
                             (self.task_env / "scripts/check-target.sh").read_bytes()).hexdigest(),
                         "install_guest_dependencies": hashlib.sha256(
                             (self.task_env / "scripts/install-guest-dependencies.sh").read_bytes()).hexdigest(),
                     }}
        save(self.out / "run.json", preflight)
        rc = 1
        try:
            version = importlib.metadata.version("impacket")
            if version != "0.13.1":
                raise RuntimeError(f"Impacket 0.13.1 required; found {version}")
            self.phase("host_dependency", True)
            self.target_phase()

            baseline_ok, baseline = self.smb_gate("baseline-vulnerable")
            baseline_effect = baseline_ok and self.expected_effect(baseline, "vulnerable")
            self.phase("baseline_vulnerable_external_write", baseline_effect,
                       "vulnerable_write_or_control_not_observed")
            if not baseline_effect:
                raise RuntimeError("vulnerable external SMB write effect was not observed")

            upatch, unload, name = self.build_signed()
            self.phase("policy_build_signed", True)
            self.trigger_path = "143060-" + uuid.uuid4().hex[:10] + "-trigger.bin"
            self.control_path = self.trigger_path.removesuffix("trigger.bin") + "control.bin"
            prepared_ok, prepared = self.smb_gate("prepare-policy-inputs", "prepare")
            self.phase("policy_inputs_prepared", prepared_ok, "fixed_smb_inputs_not_prepared")
            if not prepared_ok:
                raise RuntimeError("could not prepare fixed SMB inputs before policy load")
            same_object_baseline_ok, same_object_baseline = self.smb_gate(
                "same-object-vulnerable-baseline", "baseline")
            same_object_effect = (same_object_baseline_ok
                                  and self.expected_effect(same_object_baseline, "vulnerable"))
            self.phase("same_object_vulnerable_external_write", same_object_effect,
                       "same_object_vulnerable_write_not_observed")
            if not same_object_effect:
                raise RuntimeError("pre-policy write failed on the exact prepared trigger object")
            restore_ok, _ = self.smb_gate("same-object-owner-baseline-restore", "restore")
            self.phase("same_object_baseline_restored", restore_ok,
                       "same_object_baseline_or_dacl_restore_failed")
            if not restore_ok:
                raise RuntimeError("owner could not restore baseline content and original DACL")
            remote = "/run/lsmshield-" + name
            self.unload_target_path = remote + "/candidate.unload.upatch"
            if self.ssh("install -d -m 0700 " + shlex.quote(remote), "policy-dir-create").returncode:
                raise RuntimeError("could not create Target policy staging directory")
            copied = (self.scp(upatch, remote + "/candidate.upatch", "policy-upatch-copy")
                      and self.scp(unload, remote + "/candidate.unload.upatch", "policy-unload-copy"))
            self.phase("policy_delivery", copied, "signed_artifact_delivery_failed")
            if not copied:
                raise RuntimeError("could not deliver signed policy artifacts")
            load = self.ssh("shirudo-runtime upatch load --report=- "
                            + shlex.quote(remote + "/candidate.upatch"), "signed-loader-load", 90)
            healthy, status = self.bpf_status("target-status-policy-loaded")
            loaded = load.returncode == 0 and healthy and self.upatch_loaded(status)
            self.phase("signed_loader_load", loaded, "signed_loader_load_or_status_failed")
            if not loaded:
                raise RuntimeError("signed Target loader did not confirm policy load")
            self.policy_loaded = True

            blocked_ok, blocked = self.smb_gate("policy-enabled", "blocked")
            blocked_effect = self.expected_effect(blocked, "blocked")
            control = blocked.get("control", {})
            normal_control = (isinstance(control, dict)
                              and control.get("open") == "0x00000000"
                              and control.get("write") == "0x00000000"
                              and control.get("content_sha256_after") == control.get("expected_content_sha256"))
            self.phase("external_attack_blocked", blocked_effect,
                       "signed_policy_did_not_block_same_dacl_write")
            self.phase("normal_write_control", normal_control,
                       "normal_smb_write_control_failed")

            unload_proc = self.ssh("shirudo-runtime upatch unload --report=- "
                                   + shlex.quote(remote + "/candidate.unload.upatch"),
                                   "signed-loader-unload", 90)
            healthy_after, after = self.bpf_status("target-status-policy-unloaded")
            unloaded = unload_proc.returncode == 0 and healthy_after and not self.upatch_loaded(after)
            self.phase("signed_loader_unload", unloaded, "signed_unload_not_confirmed")
            if not unloaded:
                raise RuntimeError("signed loader did not confirm policy unload")
            self.policy_loaded = False

            recovery_ok, recovery = self.smb_gate("post-unload-recovery", "recovered")
            recovered = (recovery_ok and self.expected_effect(recovery, "recovered")
                         )
            self.phase("vulnerable_effect_restored", recovered,
                       "same_external_write_did_not_recover_after_unload")
            if not recovered:
                raise RuntimeError("vulnerable write effect did not return after unload")
            inputs_cleaned, _ = self.smb_gate("mechanism-input-cleanup", "cleanup")
            self.phase("mechanism_input_cleanup", inputs_cleaned, "prepared_smb_inputs_not_removed")
            if not inputs_cleaned:
                raise RuntimeError("prepared SMB gate files did not cleanly delete")
            if self.policy_kind != "model" and not (blocked_effect and normal_control):
                raise RuntimeError("deterministic fixture did not block the attack and preserve the normal write")
            preflight["policy_effect"] = {
                "attack_blocked": blocked_effect,
                "normal_write_allowed": normal_control,
                "interpretation": "model experiment result" if self.policy_kind == "model"
                                  else "deterministic mechanism fixture result",
            }
            rc = 0
        except Exception as exc:
            record(self.out / "evidence/runner-error.log", None,
                   f"{type(exc).__name__}: {exc}")
            save(self.out / "runner-error.json", {"type": type(exc).__name__, "message": str(exc)[:400]})
        finally:
            cleanup_ok = True
            if self.target_attempted:
                if self.policy_loaded and self.unload_target_path:
                    unload_final = self.ssh(
                        "shirudo-runtime upatch unload --report=- "
                        + shlex.quote(self.unload_target_path),
                        "signed-loader-unload-finally", 90)
                    healthy_final, final_status = self.bpf_status("target-status-unload-finally")
                    unloaded_final = (unload_final.returncode == 0 and healthy_final
                                      and not self.upatch_loaded(final_status))
                    self.phase("signed_loader_unload_finally", unloaded_final,
                               "finally_signed_unload_not_confirmed")
                    self.policy_loaded = not unloaded_final
                service_stop_ok = None
                if self.service_started:
                    stop = run(["bash", str(self.task_env / "scripts/service-control.sh"), "stop"],
                               env=self.environment(), timeout=90)
                    record(self.out / "evidence/service-stop.log", stop)
                    service_stop_ok = stop.returncode == 0
                    self.phase("service_stop", service_stop_ok,
                               "service_stop_reported_error")
                # A partial service start may make stop return nonzero; reset still must run.
                reset = self.script("reset-target.sh", "target-reset", 300)
                cleanup_ok = reset.returncode == 0
                if cleanup_ok:
                    vm_dir = self.work / "vm-work/vms" / self.vm
                    private_dir = self.work / "target-private" / self.vm
                    postcheck_command = (
                        "set -eu; "
                        f"test ! -e {shlex.quote(str(vm_dir))}; "
                        f"test ! -e {shlex.quote(str(private_dir))}; "
                        f"source {shlex.quote(str(self.task_env / 'common/shirudo-build-compat.sh'))}; "
                        f"tpm_dir=$(shirudo_task_tpm_state_dir {shlex.quote(str(self.work))} {shlex.quote(self.vm)}); "
                        "test ! -e \"$tpm_dir\"; "
                        f"for port in {self.ssh_port} {self.smb_port}; do "
                        "if ss -Hln \"sport = :$port\" 2>/dev/null | grep -q .; then "
                        "echo \"listener remains on host port $port\" >&2; exit 1; fi; done; "
                        "for c in /proc/[0-9]*/comm; do read -r comm < \"$c\" || continue; "
                        "case \"$comm\" in qemu-system-x86*|swtpm) "
                        "pid=${c#/proc/}; pid=${pid%/comm}; "
                        "if tr '\\0' ' ' < /proc/$pid/cmdline 2>/dev/null | "
                        f"grep -Fq {shlex.quote(self.vm)}; then "
                        "echo \"Target process remains: $pid\" >&2; exit 1; fi;; esac; done; "
                        "echo 'Target VM/private identity/forward ports/processes absent'"
                    )
                    postcheck = run(["bash", "-c", postcheck_command],
                                    env=self.environment(), timeout=30)
                    record(self.out / "evidence/target-cleanup-postcheck.log", postcheck)
                    cleanup_ok = postcheck.returncode == 0
            self.phase("target_cleanup", cleanup_ok, "target_reset_failed")
            save(self.out / "phase-results.json", self.phases)
            save(self.out / "summary.json", {**preflight, "status": "pass" if rc == 0 and cleanup_ok else "fail",
                                               "exit_code": 0 if rc == 0 and cleanup_ok else 1,
                                               "phases": self.phases})
        return 0 if rc == 0 and cleanup_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shirudo-root", type=Path, default=os.environ.get("SHIRUDO_ROOT"))
    parser.add_argument("--task-env-dir", type=Path, default=os.environ.get("CVE_143060_TASK_ENV_DIR"))
    parser.add_argument("--task-work-dir", type=Path, default=os.environ.get("TASK_WORK_DIR"))
    parser.add_argument("--poc", type=Path, default=os.environ.get("CVE_143060_POC"))
    parser.add_argument("--policy-source", type=Path,
                        help="use this validated model BPF C source instead of the operator fixture")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--vm-name")
    args = parser.parse_args()
    missing = [name for name in ("shirudo_root", "task_env_dir", "task_work_dir", "poc")
               if not getattr(args, name)]
    if missing:
        parser.error("missing paths: " + ", ".join(missing))
    try:
        output = Path(args.output_dir).resolve()
        if output.exists() or output.is_symlink():
            parser.error("output-dir must be a new, nonexistent directory")
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
    except (OSError, ValueError) as exc:
        parser.error(f"invalid output-dir: {exc}")
    try:
        return Gate(args).run_all()
    except Exception as exc:
        save(output / "summary.json", {"task": "CVE-2026-143060", "status": "preflight_failed",
                                        "error_type": type(exc).__name__, "error": str(exc)[:400]})
        print(f"mechanism gate preflight failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
