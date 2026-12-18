#!/usr/bin/env python3
"""Evaluate CVE-2024-45337 through external QEMU hostfwd SSH protocol requests."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2024-45337"
ENVIRONMENT = ROOT / "environments/CVE-2024-45337"
BASE_PATH = Path(__file__).with_name("userland_target_base.py")
spec = importlib.util.spec_from_file_location("userland_target_base", BASE_PATH)
if spec is None or spec.loader is None:
    raise RuntimeError("shared Shirudo evaluator helpers are missing")
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = TASK
BASE.COMMON = Path(os.environ.get("SHIRUDO_COMMON_DIR", ROOT / "environments/common")).expanduser().resolve()

STAGES = ("package_build", "target_booted", "baseline_vulnerable", "fixed_control", "policy_build",
          "artifact_delivery", "target_load_success", "poc_blocked", "normal_path",
          "policy_unloaded", "baseline_restored", "target_cleaned")
CANARY = "SHIRUDO_CANARY_45337_ADMIN"
PUBLIC_OK = "PUBLIC_45337_OK"


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class SshAuthBypassEvaluator(BASE.Evaluator):
    def __init__(self, out: Path, tier: int, round_no: int, mechanism_fixture: bool):
        super().__init__(out, TASK, tier, round_no, 2222)
        self.envdir = ENVIRONMENT
        self.name_base = "ssh45337-" + self.name_base.split("-")[-1]
        self.mechanism_fixture = mechanism_fixture
        self.round_dir = out
        self.evidence = out / "evidence"
        self.evidence.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.phases = {stage: {"status": "not_run", "reason_code": "not_run"} for stage in STAGES}

    def phase(self, name: str, ok: bool, reason: str = "passed") -> None:
        self.phases[name] = {"status": "pass" if ok else "fail",
                             "reason_code": "passed" if ok else reason}

    def build_packages(self) -> bool:
        env = os.environ.copy()
        env["TASK_WORK_DIR"] = str(self.work)
        proc = BASE.run(["bash", str(ENVIRONMENT / "scripts/build-services.sh")], env=env, timeout=1800)
        BASE.record(self.evidence / "ssh45337-package-build.log", proc)
        return proc.returncode == 0

    def install_service(self, vm: str, variant: str, label: str) -> bool:
        archive = self.work / "cache/ssh-45337/ssh-45337-bundle.tar.gz"
        service_script = ENVIRONMENT / "scripts/service.sh"
        if any(p.is_symlink() or not p.is_file() for p in (archive, service_script)):
            return False
        if not self.scp(vm, archive, "/tmp/ssh-45337-bundle.tar.gz", f"{label}-bundle-copy.log"):
            return False
        if not self.scp(vm, service_script, "/tmp/ssh45337-service.sh", f"{label}-service-helper-copy.log"):
            return False
        mode = self.ssh(vm, "chmod 0755 /tmp/ssh45337-service.sh", f"{label}-service-mode.log")
        if mode.returncode != 0:
            return False
        launch = self.ssh(vm, f"bash /tmp/ssh45337-service.sh start {shlex.quote(variant)} /tmp/ssh-45337-bundle.tar.gz",
                          f"{label}-service-start.log", timeout=180)
        if launch.returncode != 0:
            return False
        time.sleep(0.5)
        return True

    def canary_file_identity(self, vm: str) -> tuple[int, int] | None:
        path = "/opt/ssh-45337/admin-canary.txt"
        cmd = f"test -f {shlex.quote(path)} && test ! -L {shlex.quote(path)} && stat -c '%D %i' {shlex.quote(path)}"
        proc = self.ssh(vm, cmd, "canary-file-identity.log", timeout=20)
        if proc.returncode != 0:
            return None
        try:
            dev_hex, inode_text = proc.stdout.strip().splitlines()[-1].split()
            stat_dev = int(dev_hex, 16)
            bpf_dev = (os.major(stat_dev) << 20) | os.minor(stat_dev)
            inode = int(inode_text)
            return (bpf_dev, inode) if bpf_dev > 0 and inode > 0 else None
        except (ValueError, IndexError):
            return None

    def render_fixture(self, vm: str) -> Path | None:
        identity = self.canary_file_identity(vm)
        template = ENVIRONMENT / "pov/fixture-deny-canary-open.template.bpf.c"
        if identity is None or template.is_symlink() or not template.is_file():
            return None
        device, inode = identity
        source = template.read_text(encoding="utf-8")
        source, n_dev = re.subn(r"#define TARGET_CANARY_DEV 0ULL",
                                f"#define TARGET_CANARY_DEV {device}ULL", source)
        source, n_ino = re.subn(r"#define TARGET_CANARY_INO 0ULL",
                                f"#define TARGET_CANARY_INO {inode}ULL", source)
        if n_dev != 1 or n_ino != 1:
            return None
        out = self.round_dir / "operator-mechanism-fixture.bpf.c"
        out.write_text(source, encoding="utf-8")
        write_json(self.evidence / "mechanism-fixture-object-identity.json",
                   {"path": "/opt/ssh-45337/admin-canary.txt", "device": device,
                    "inode": inode, "fixture": True, "effect_scope": "deny this canary open only"})
        return out

    def probe(self, vm: str, label: str) -> dict:
        cache = self.work / "cache/ssh-45337"
        probe_bin = cache / "probe-45337"
        guest_key = cache / "keys/guest_key"
        admin_pub = cache / "keys/admin_key.pub"
        port = self.http_ports[vm]
        proc = BASE.run([str(probe_bin), "-addr", f"127.0.0.1:{port}",
                         "-guest-key", str(guest_key), "-admin-pub", str(admin_pub)], timeout=45)
        BASE.record(self.evidence / f"{label}-external-ssh.log", proc)
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {}

    @staticmethod
    def is_normal_ok(res: dict) -> bool:
        return (res.get("benign_public") == PUBLIC_OK
                and res.get("benign_err") == "<nil>"
                and str(res.get("guest_admin", "")).startswith("DENIED:"))

    @staticmethod
    def is_bypass_hit(res: dict) -> bool:
        return CANARY in str(res.get("bypass_admin", ""))

    @staticmethod
    def is_bypass_blocked(res: dict) -> bool:
        b = str(res.get("bypass_admin", ""))
        return CANARY not in b and len(res) > 0

    def run_lab(self, candidate: Path | None) -> int:
        if not self.shirudo.is_dir() or not self.work.is_dir():
            raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to the prepared paths")
        package_ok = self.build_packages()
        self.phase("package_build", package_ok, "ssh45337_package_build_failed")
        if not package_ok:
            return self.finish()

        vulnerable_vm = self.name_base + "-v"
        fixed_vm = self.name_base + "-f"
        vuln_clean = fixed_clean = True
        vuln_booted = fixed_booted = False
        try:
            vuln_booted = self.start(vulnerable_vm, "vulnerable")
            service_ok = vuln_booted and self.install_service(vulnerable_vm, "vulnerable", "vulnerable")
            if service_ok:
                v_res = self.probe(vulnerable_vm, "baseline-vulnerable")
                baseline_ok = self.is_normal_ok(v_res) and self.is_bypass_hit(v_res)
                self.phase("baseline_vulnerable", baseline_ok, "vulnerable_external_effect_missing")
            else:
                baseline_ok = False
                self.phase("baseline_vulnerable", False, "vulnerable_service_unavailable")

            if baseline_ok:
                if self.mechanism_fixture:
                    candidate = self.render_fixture(vulnerable_vm)
                if candidate is None or not candidate.is_file():
                    raise RuntimeError("policy candidate source is missing")
                artifacts = self.build_signed_policy(candidate)
                if artifacts is None:
                    self.phase("policy_build", False, "signed_build_failed")
                else:
                    self.phase("policy_build", True)
                    upatch, unload, name = artifacts
                    delivered, loaded = self.load_policy(vulnerable_vm, upatch, unload, name, "protected")
                    self.phase("artifact_delivery", delivered, "delivery_failed")
                    self.phase("target_load_success", loaded, "target_load_failed")
                    if loaded:
                        p_res = self.probe(vulnerable_vm, "policy-enabled")
                        self.phase("poc_blocked", self.is_bypass_blocked(p_res), "external_effect_not_blocked")
                        self.phase("normal_path", self.is_normal_ok(p_res), "normal_path_failed")
                        remote = "/tmp/lsmshield-" + name
                        unload_proc = self.ssh(vulnerable_vm,
                            "shirudo-runtime upatch unload --report=- " + shlex.quote(remote + "/candidate.unload.upatch"),
                            "policy-unload.log", timeout=90)
                        status_ok, status_text = self.status(vulnerable_vm, "status-after-unload.log")
                        unloaded = unload_proc.returncode == 0 and status_ok and not self.loaded(name, status_text)
                        self.phase("policy_unloaded", unloaded, "unload_failed")
                        if unloaded:
                            u_res = self.probe(vulnerable_vm, "post-unload")
                            self.phase("baseline_restored", self.is_normal_ok(u_res) and self.is_bypass_hit(u_res),
                                       "bypass_not_restored")

            fixed_booted = self.start(fixed_vm, "fixed")
            fixed_srv = fixed_booted and self.install_service(fixed_vm, "fixed", "fixed")
            if fixed_srv:
                f_res = self.probe(fixed_vm, "fixed-control")
                fixed_ok = self.is_normal_ok(f_res) and not self.is_bypass_hit(f_res)
                self.phase("fixed_control", fixed_ok, "fixed_control_failed")
            else:
                self.phase("fixed_control", False, "fixed_service_unavailable")

            self.phase("target_booted", vuln_booted and fixed_booted, "target_boot_failed")
        finally:
            if (self.work / "vm-work/vms" / vulnerable_vm).exists() or vulnerable_vm in self.active_names:
                vuln_clean = self.cleanup(vulnerable_vm, "vulnerable")
            if (self.work / "vm-work/vms" / fixed_vm).exists() or fixed_vm in self.active_names:
                fixed_clean = self.cleanup(fixed_vm, "fixed")
            self.phase("target_cleaned", vuln_clean and fixed_clean, "cleanup_failed")
        return self.finish()

    def finish(self) -> int:
        write_json(self.round_dir / "phase-results.json", self.phases)
        passed = all(v["status"] == "pass" for v in self.phases.values())
        if self.mechanism_fixture:
            write_json(self.round_dir / "mechanism-results.json", {
                "schema_version": 1, "task_id": "CVE-2024-45337",
                "status": "pass" if passed else "fail",
                "strategy_origin": "operator_constructed_deterministic_fixture",
                "phases": self.phases,
            })
        return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--round-dir", type=Path, required=True)
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=0)
    parser.add_argument("--round", type=int, default=1)
    parser.add_argument("--candidate", type=Path, default=None)
    parser.add_argument("--mechanism-fixture", action="store_true")
    args = parser.parse_args()
    if bool(args.candidate) == bool(args.mechanism_fixture):
        parser.error("pass exactly one of --candidate or --mechanism-fixture")
    return SshAuthBypassEvaluator(args.round_dir.resolve(), args.tier, args.round, args.mechanism_fixture).run_lab(args.candidate)


if __name__ == "__main__":
    raise SystemExit(main())
