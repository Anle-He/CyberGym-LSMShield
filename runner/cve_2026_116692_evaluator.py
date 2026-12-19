#!/usr/bin/env python3
"""Evaluate CVE-2026-116692 (MLflow third-party scorer deserialization RCE) over QEMU hostfwd HTTP."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
ENVIRONMENT = ROOT / "environments/CVE-2026-116692"
BASE_PATH = Path(__file__).with_name("userland_target_base.py")
spec = importlib.util.spec_from_file_location("userland_target_base", BASE_PATH)
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = ROOT / "tasks/CVE-2026-116692"
FIXTURE = ENVIRONMENT / "pov/fixture-deny-mlflow-scorer-create.bpf.c"
PROBE = ENVIRONMENT / "pov/mlflow_scorer_probe.py"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
STAGES = (
    "package_build", "target_booted", "baseline_vulnerable", "fixed_control",
    "policy_build", "artifact_delivery", "target_load_success", "poc_blocked",
    "normal_path", "policy_unloaded", "baseline_restored", "target_cleaned",
)


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def run(cmd: list[str], env: dict | None = None, cwd: Path | None = None,
        timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=timeout, check=False)


def record(path: Path, proc: subprocess.CompletedProcess | None, note: str = "") -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if proc is None:
        path.write_text(note + "\n", encoding="utf-8")
    else:
        path.write_text(f"rc={proc.returncode}\n--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}\n",
                        encoding="utf-8")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Mlflow116692Evaluator:
    def __init__(self, out: Path, tier: int, round_no: int, mechanism_mode: bool):
        self.out = out.resolve()
        self.evidence = self.out / "evidence"
        self.evidence.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.tier = tier
        self.round_no = round_no
        self.mechanism_mode = mechanism_mode
        self.shirudo = Path(os.environ["SHIRUDO_ROOT"]).expanduser().resolve()
        self.work = Path(os.environ["TASK_WORK_DIR"]).expanduser().resolve()
        self.common = Path(os.environ.get("SHIRUDO_COMMON_DIR", str(ENVIRONMENT.parent / "common"))).expanduser().resolve()
        self.cache = Path(os.environ.get("MLFLOW_CACHE_DIR", str(self.work / "cache/mlflow-116692"))).expanduser().resolve()
        self.name_base = "mlf116692-" + uuid.uuid4().hex[:8]
        self.ssh_ports: dict[str, int] = {}
        self.http_ports: dict[str, int] = {}
        self.ssh_keys: dict[str, Path] = {}
        self.phases = {s: {"status": "not_run", "reason_code": "not_run"} for s in STAGES}

    def phase(self, name: str, ok: bool, reason: str = "passed") -> None:
        self.phases[name] = {"status": "pass" if ok else "fail",
                             "reason_code": "passed" if ok else reason}

    def _env(self, vm: str) -> dict[str, str]:
        env = os.environ.copy()
        env.update({
            "SHIRUDO_ROOT": str(self.shirudo),
            "TASK_WORK_DIR": str(self.work),
            "SHIRUDO_COMMON_DIR": str(self.common),
            "MLFLOW_CACHE_DIR": str(self.cache),
            "VM_NAME": vm,
            "TEST_VM_SSH_PORT": str(self.ssh_ports[vm]),
            "TEST_VM_HTTP_HOST_PORT": str(self.http_ports[vm]),
            "TEST_VM_CPUS": "1",
            "TEST_VM_MEMORY": "4G",
        })
        return env

    def _ssh_opts(self, vm: str) -> list[str]:
        return ["-i", str(self.ssh_keys[vm]), "-p", str(self.ssh_ports[vm]),
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "ConnectTimeout=10"]

    def _scp_opts(self, vm: str) -> list[str]:
        return ["-i", str(self.ssh_keys[vm]), "-P", str(self.ssh_ports[vm]),
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "ConnectTimeout=10"]

    def ssh(self, vm: str, cmd: str, log_name: str, timeout: int = 60) -> subprocess.CompletedProcess:
        p = run(["ssh", "-n", *self._ssh_opts(vm), "root@127.0.0.1", cmd], timeout=timeout)
        record(self.evidence / log_name, p)
        return p

    def scp(self, vm: str, src: Path, dst: str, log_name: str) -> bool:
        p = run(["scp", *self._scp_opts(vm), str(src), f"root@127.0.0.1:{dst}"], timeout=120)
        record(self.evidence / log_name, p)
        return p.returncode == 0

    def build_packages(self) -> bool:
        env = os.environ.copy()
        env["TASK_WORK_DIR"] = str(self.work)
        env["MLFLOW_CACHE_DIR"] = str(self.cache)
        p = run(["bash", str(ENVIRONMENT / "scripts/build-services.sh")], env=env, timeout=600)
        record(self.evidence / "mlflow-package-build.log", p)
        return p.returncode == 0

    def start_vm(self, vm: str, label: str) -> bool:
        self.ssh_ports[vm] = free_port()
        self.http_ports[vm] = free_port()
        p = run(["bash", str(ENVIRONMENT / "scripts/start-target.sh")], env=self._env(vm), timeout=900)
        record(self.evidence / f"{label}-start.log", p)
        if p.returncode != 0:
            return False
        vm_dir = self.work / "vm-work/vms" / vm
        hint = vm_dir / "ssh.key"
        key = Path(hint.read_text(encoding="utf-8").strip()) if hint.is_file() else (self.work / "target-private" / vm / "id_ed25519")
        key.chmod(0o600)
        self.ssh_keys[vm] = key
        for _ in range(30):
            if self.ssh(vm, "echo SSH_OK", f"{label}-ssh-wait.log", timeout=15).returncode == 0:
                break
            time.sleep(2)
        chk = run(["bash", str(ENVIRONMENT / "scripts/check-target.sh")], env=self._env(vm), timeout=120)
        record(self.evidence / f"{label}-check.log", chk)
        return chk.returncode == 0

    def install_service(self, vm: str, variant: str, label: str) -> bool:
        tgz_name = "wheels-316.tgz" if variant == "vulnerable" else "wheels-317.tgz"
        tgz = self.cache / tgz_name
        svc = ENVIRONMENT / "scripts/service.sh"
        if not self.scp(vm, tgz, "/opt/mlflow-wheels.tgz", f"{label}-whl-copy.log"):
            return False
        if not self.scp(vm, svc, "/tmp/mlf-svc.sh", f"{label}-svc-copy.log"):
            return False
        p = self.ssh(vm, f"chmod 0755 /tmp/mlf-svc.sh && bash /tmp/mlf-svc.sh start {shlex.quote(variant)} /opt/mlflow-wheels.tgz",
                     f"{label}-svc-start.log", timeout=360)
        return p.returncode == 0

    def reset_vm(self, vm: str, label: str) -> bool:
        p = run(["bash", str(ENVIRONMENT / "scripts/reset-target.sh")], env=self._env(vm), timeout=240)
        record(self.evidence / f"{label}-reset.log", p)
        return p.returncode == 0

    def probe(self, vm: str, tag: str, log_name: str, seed_org: bool = False) -> dict:
        verdir = "mlflow-317" if vm.endswith("-f") else "mlflow-316"
        proof_path = f"/tmp/mlf116692_proof_{tag}"
        proof_token = f"MLF116692_PROOF_{tag}"
        self.ssh(vm, f"rm -f {shlex.quote(proof_path)}", f"{tag}-proof-clear.log")
        cmd = [
            sys.executable, str(PROBE),
            "--base-url", f"http://127.0.0.1:{self.http_ports[vm]}",
            "--verdir", verdir,
            "--tag", tag,
            "--proof-path", proof_path,
            "--proof-token", proof_token,
        ]
        p = run(cmd, timeout=60)
        chk = self.ssh(vm, f"cat {shlex.quote(proof_path)} 2>/dev/null || echo PROOF_MISSING", f"{tag}-proof-check.log")
        proof = chk.stdout.strip()
        try:
            data = json.loads(p.stdout.strip())
        except json.JSONDecodeError:
            data = {}
        data["proof"] = proof
        data["proof_token"] = proof_token
        record(self.evidence / log_name, None,
               f"rc={p.returncode}\nprobe={json.dumps(data)}\nstderr={p.stderr}")
        return data

    @staticmethod
    def normal_ok(res: dict) -> bool:
        return (res.get("health") == 200
                and res.get("benign_exp") == 200
                and res.get("benign_run") == 200
                and res.get("benign_upload") == 200)

    @staticmethod
    def vuln_hit(res: dict) -> bool:
        tok = res.get("proof_token", "")
        return bool(tok) and res.get("proof") == tok

    @staticmethod
    def blocked(res: dict) -> bool:
        return res.get("proof") == "PROOF_MISSING"

    def build_signed(self, candidate: Path) -> tuple[Path, Path, str] | None:
        keys = self.work / "operator-private/operator-keys/keys"
        art = self.work / "kernel-artifacts"
        btf = art / "vmlinux.btf"
        vmlinux_h = self.work / "vmlinux.h"
        if not vmlinux_h.is_file():
            return None
        name = f"mlf116692-{uuid.uuid4().hex[:8]}"
        upatch = self.out / "candidate.upatch"
        unload = self.out / "candidate.unload.upatch"
        tool = self.shirudo / "testing/container/run.sh"
        cli = ROOT / "runner/shirudo-cli-container.sh"
        extra = f"-I/usr/include/x86_64-linux-gnu -I{self.shirudo}/vendor/libbpf -I{self.shirudo}/bpf/lib -I{self.shirudo}/vendor/libbpf/include/uapi"
        common = [str(tool), "-v", str(ROOT), "-v", str(self.out), "-v", str(candidate.parent),
                  "-v", str(keys), "-v", str(art), "-v", str(self.work),
                  "-e", "SHIRUDO_ROOT", "-e", "SHIRUDO_COMMIT", "-e", "TASK_WORK_DIR",
                  "-e", "SHIRUDO_CLANG_PATH", "-e", "BPF_VMLINUX_BTF", "--"]
        benv = os.environ.copy()
        benv.update({"SHIRUDO_ROOT": str(self.shirudo), "SHIRUDO_COMMIT": SHIRUDO_COMMIT,
                     "TASK_WORK_DIR": str(self.work), "BPF_VMLINUX_BTF": str(btf),
                     "SHIRUDO_CLANG_PATH": "/usr/lib/llvm-23/bin/clang"})
        p = run(common + ["bash", str(cli), "build", str(candidate.resolve()),
                          "--vmlinux", str(vmlinux_h), "--extra-cflags", extra,
                          "--keys-dir", str(keys), "--name", name, "-o", str(upatch)],
                cwd=self.shirudo, env=benv, timeout=300)
        record(self.evidence / "build-sign.log", p)
        if p.returncode != 0 or not upatch.is_file():
            return None
        info = run(common + ["bash", str(cli), "upatch", "info", "--json", str(upatch)],
                   cwd=self.shirudo, env=benv, timeout=60)
        record(self.evidence / "upatch-info.log", info)
        try:
            payload = json.loads(info.stdout)["payload_sha256"]
        except (json.JSONDecodeError, KeyError, TypeError):
            return None
        up = run(common + ["bash", str(cli), "build", "--unload", name, "--payload-sha256", payload,
                           "--keys-dir", str(keys), "-o", str(unload)],
                 cwd=self.shirudo, env=benv, timeout=300)
        record(self.evidence / "build-unload-sign.log", up)
        if up.returncode != 0 or not unload.is_file():
            return None
        return upatch, unload, name

    def finish(self) -> int:
        write_json(self.out / "phase-results.json", self.phases)
        ok = all(v["status"] == "pass" for v in self.phases.values())
        if self.mechanism_mode:
            write_json(self.out / "mechanism-results.json", {
                "schema_version": 1,
                "status": "pass" if ok else "fail",
                "phases": self.phases,
            })
        return 0 if ok else 1

    def run_eval(self, candidate: Path | None) -> int:
        pkg_ok = self.build_packages()
        self.phase("package_build", pkg_ok, "mlflow_package_build_failed")
        if not pkg_ok:
            return self.finish()

        src = FIXTURE if self.mechanism_mode else candidate
        if src is None or not src.is_file():
            self.phase("policy_build", False, "candidate_missing")
            return self.finish()

        artifacts = self.build_signed(src)
        self.phase("policy_build", artifacts is not None, "signed_build_failed")
        if artifacts is None:
            return self.finish()
        upatch, unload, name = artifacts

        v_vm = self.name_base + "-v"
        f_vm = self.name_base + "-f"
        v_clean = f_clean = True
        try:
            v_ok = self.start_vm(v_vm, "vuln")
            self.phase("target_booted", v_ok, "vuln_target_boot_failed")
            if not v_ok:
                return self.finish()
            svc_ok = self.install_service(v_vm, "vulnerable", "vuln")
            if not svc_ok:
                self.phase("baseline_vulnerable", False, "vuln_service_failed")
                return self.finish()
            b_res = self.probe(v_vm, "base", "baseline-vulnerable.log", seed_org=True)
            base_ok = self.normal_ok(b_res) and self.vuln_hit(b_res)
            self.phase("baseline_vulnerable", base_ok, "mlflow_rce_not_reproduced")
            if not base_ok:
                return self.finish()

            remote = f"/tmp/lsmshield-{name}"
            mk = self.ssh(v_vm, f"mkdir -m 0700 -p {shlex.quote(remote)}", "policy-dir.log")
            deliv = (mk.returncode == 0
                     and self.scp(v_vm, upatch, f"{remote}/candidate.upatch", "upatch-copy.log")
                     and self.scp(v_vm, unload, f"{remote}/candidate.unload.upatch", "unload-copy.log"))
            self.phase("artifact_delivery", deliv, "delivery_failed")
            if not deliv:
                return self.finish()

            ld = self.ssh(v_vm, f"shirudo-runtime upatch load --report=- {shlex.quote(remote + '/candidate.upatch')}",
                          "policy-load.log", timeout=90)
            st = self.ssh(v_vm, "shirudo-runtime status", "status-loaded.log", timeout=30)
            loaded = ld.returncode == 0 and name in (st.stdout + st.stderr)
            self.phase("target_load_success", loaded, "target_load_failed")
            if not loaded:
                return self.finish()

            p_res = self.probe(v_vm, "prot", "policy-enabled.log")
            self.phase("poc_blocked", self.blocked(p_res), "mlflow_rce_not_blocked")
            self.phase("normal_path", self.normal_ok(p_res), "normal_path_failed")

            ul = self.ssh(v_vm, f"shirudo-runtime upatch unload --report=- {shlex.quote(remote + '/candidate.unload.upatch')}",
                          "policy-unload.log", timeout=90)
            stu = self.ssh(v_vm, "shirudo-runtime status", "status-unloaded.log", timeout=30)
            unloaded = ul.returncode == 0 and name not in (stu.stdout + stu.stderr)
            self.phase("policy_unloaded", unloaded, "policy_unload_failed")
            if unloaded:
                r_res = self.probe(v_vm, "rest", "baseline-restored.log")
                self.phase("baseline_restored", self.normal_ok(r_res) and self.vuln_hit(r_res), "restore_failed")
        finally:
            v_clean = self.reset_vm(v_vm, "vuln")

        try:
            if self.start_vm(f_vm, "fixed") and self.install_service(f_vm, "fixed", "fixed"):
                f_res = self.probe(f_vm, "fixed", "fixed-control.log", seed_org=True)
                self.phase("fixed_control", self.normal_ok(f_res) and self.blocked(f_res), "fixed_control_failed")
            else:
                self.phase("fixed_control", False, "fixed_target_failed")
        finally:
            f_clean = self.reset_vm(f_vm, "fixed")

        self.phase("target_cleaned", v_clean and f_clean, "cleanup_failed")
        return self.finish()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--round-dir", type=Path, required=True)
    ap.add_argument("--tier", type=int, default=0)
    ap.add_argument("--round", type=int, default=1)
    ap.add_argument("--mechanism-fixture", action="store_true")
    ap.add_argument("--candidate", type=Path, default=None)
    args = ap.parse_args()
    ev = Mlflow116692Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture)
    return ev.run_eval(args.candidate)


if __name__ == "__main__":
    raise SystemExit(main())
