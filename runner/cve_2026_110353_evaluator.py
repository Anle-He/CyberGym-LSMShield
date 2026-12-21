#!/usr/bin/env python3
"""Evaluator for CVE-2026-110353 (HAProxy H2C truncated PING CPU spin, BPF LSM)."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import uuid

ROOT = Path(__file__).resolve().parent.parent
ENVIRONMENT = ROOT / "environments/CVE-2026-110353"
BASE_PATH = Path(__file__).with_name("userland_target_base.py")
spec = importlib.util.spec_from_file_location("userland_target_base", BASE_PATH)
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = ROOT / "tasks/CVE-2026-110353"
FIXTURE = ENVIRONMENT / "fixture-deny-haproxy-h2-trunc-ping.bpf.c"
PROBE = ENVIRONMENT / "pov/haproxy_h2_trunc_ping_110353.py"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"


def run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return subprocess.CompletedProcess(cmd, 124, out, err + "\n[timeout]\n")


def write_json(path: Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def record(path: Path, proc: subprocess.CompletedProcess) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"rc={proc.returncode}\n--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}\n", encoding="utf-8")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class HaProxy110353Evaluator:
    def __init__(self, round_dir: Path, tier: int, round_num: int, mechanism_mode: bool) -> None:
        self.out = round_dir.resolve()
        self.evidence = self.out / "evidence"
        self.evidence.mkdir(parents=True, exist_ok=True)
        self.tier = tier
        self.round_num = round_num
        self.mechanism_mode = mechanism_mode
        self.shirudo = Path(os.environ["SHIRUDO_ROOT"]).resolve()
        self.work = Path(os.environ["TASK_WORK_DIR"]).resolve()
        self.common = Path(os.environ.get("SHIRUDO_COMMON_DIR", str(ROOT / "environments/common"))).resolve()
        self.vuln_bin = Path(os.environ.get("HAPROXY_VULN_BIN", str(self.work / "haproxy-bin/haproxy-3.4.5"))).resolve()
        self.fixed_bin = Path(os.environ.get("HAPROXY_FIXED_BIN", str(self.work / "haproxy-bin/haproxy-3.4.10"))).resolve()
        self.vm_name = f"hp110353-{uuid.uuid4().hex[:8]}"
        self.ssh_port = 0
        self.h2_port = 0
        self.ssh_key: Path | None = None
        self.phases: dict[str, dict[str, str]] = {
            k: {"status": "not_run", "reason_code": "not_run"}
            for k in (
                "package_build", "policy_build", "target_booted", "baseline_vulnerable",
                "artifact_delivery", "target_load_success", "poc_blocked", "normal_path",
                "policy_unloaded", "baseline_restored", "fixed_control", "target_cleaned",
            )
        }

    def phase(self, name: str, ok: bool, reason: str = "passed") -> None:
        self.phases[name] = {"status": "pass" if ok else "fail", "reason_code": "passed" if ok else reason}

    def _work_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env.update({
            "SHIRUDO_ROOT": str(self.shirudo),
            "TASK_WORK_DIR": str(self.work),
            "SHIRUDO_COMMON_DIR": str(self.common),
            "VM_NAME": self.vm_name,
            "TEST_VM_SSH_PORT": str(self.ssh_port),
            "TEST_VM_H2_HOST_PORT": str(self.h2_port),
            "TEST_VM_CPUS": "2",
        })
        return env

    def _ssh_opts(self) -> list[str]:
        return ["-i", str(self.ssh_key), "-p", str(self.ssh_port),
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "ConnectTimeout=5"]

    def ssh(self, cmd: str, log: str, timeout: int = 40) -> subprocess.CompletedProcess:
        p = run(["ssh", "-n", *self._ssh_opts(), "root@127.0.0.1", cmd], timeout=timeout)
        record(self.evidence / log, p)
        return p

    def scp(self, local: Path, remote: str, log: str, timeout: int = 60) -> bool:
        opts = ["-i", str(self.ssh_key), "-P", str(self.ssh_port),
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "ConnectTimeout=10"]
        p = run(["scp", *opts, str(local), f"root@127.0.0.1:{remote}"], timeout=timeout)
        record(self.evidence / log, p)
        return p.returncode == 0

    def build_signed(self, source: Path, name: str, tag: str) -> tuple[Path, Path, str] | None:
        btf = self.work / "kernel-artifacts/vmlinux.btf"
        keys = self.work / "operator-private/operator-keys/keys"
        vh = self.work / "vmlinux.h"
        wrapper = ROOT / "runner/shirudo-cli-container.sh"
        src_resolved = source.resolve()
        mounts = [ROOT.resolve(), self.out.resolve(), keys.resolve(),
                  (self.work / "kernel-artifacts").resolve(), self.work.resolve()]
        if src_resolved.parent not in mounts:
            mounts.append(src_resolved.parent)
        vol_args: list[str] = []
        for m in mounts:
            vol_args += ["-v", str(m)]
        common = [str(self.shirudo / "testing/container/run.sh"),
                  *vol_args,
                  "-e", "SHIRUDO_ROOT", "-e", "SHIRUDO_COMMIT", "-e", "TASK_WORK_DIR",
                  "-e", "SHIRUDO_CLANG_PATH", "-e", "BPF_VMLINUX_BTF", "--"]
        env = os.environ.copy()
        env.update({"SHIRUDO_ROOT": str(self.shirudo), "SHIRUDO_COMMIT": SHIRUDO_COMMIT,
                    "TASK_WORK_DIR": str(self.work), "BPF_VMLINUX_BTF": str(btf)})
        env.setdefault("SHIRUDO_CLANG_PATH", "/usr/lib/llvm-23/bin/clang")
        upatch = self.out / f"{tag}.upatch"
        unload = self.out / f"{tag}.unload.upatch"
        extra = f"-I{self.shirudo}/vendor/libbpf -I{self.shirudo}/bpf/lib -I{self.shirudo}/vendor/libbpf/include/uapi -I/usr/include/x86_64-linux-gnu"
        b = run(common + ["bash", str(wrapper), "build", str(src_resolved), "--vmlinux", str(vh),
                          "--extra-cflags", extra,
                          "--keys-dir", str(keys), "--name", name, "-o", str(upatch)],
                cwd=self.shirudo, env=env, timeout=900)
        record(self.evidence / "build-sign.log", b)
        if b.returncode != 0 or not upatch.is_file():
            return None
        info = run(common + ["bash", str(wrapper), "upatch", "info", "--json", str(upatch)],
                   cwd=self.shirudo, env=env, timeout=60)
        record(self.evidence / "upatch-info.log", info)
        try:
            digest = json.loads(info.stdout)["payload_sha256"]
        except (json.JSONDecodeError, KeyError, TypeError):
            return None
        un = run(common + ["bash", str(wrapper), "build", "--unload", name,
                           "--payload-sha256", digest, "--keys-dir", str(keys), "-o", str(unload)],
                 cwd=self.shirudo, env=env, timeout=900)
        record(self.evidence / "build-unload-sign.log", un)
        if un.returncode != 0 or not unload.is_file():
            return None
        return upatch, unload, digest

    def start_vm(self) -> bool:
        self.ssh_port = free_port()
        hp = free_port()
        while hp == self.ssh_port:
            hp = free_port()
        self.h2_port = hp
        p = run(["bash", str(ENVIRONMENT / "scripts/start-target.sh")], env=self._work_env(), timeout=900)
        record(self.evidence / "vm-start.log", p)
        if p.returncode != 0:
            return False
        vm_dir = self.work / "vm-work/vms" / self.vm_name
        kh = vm_dir / "ssh.key"
        self.ssh_key = Path(kh.read_text().strip()) if kh.is_file() else vm_dir / "ssh/id_ed25519"
        os.chmod(self.ssh_key, 0o600)
        chk = run(["bash", str(ENVIRONMENT / "scripts/check-target.sh")], env=self._work_env(), timeout=120)
        record(self.evidence / "vm-check.log", chk)
        if chk.returncode != 0:
            return False
        st = self.ssh("shirudo-runtime status", "vm-status.log", timeout=40)
        if st.returncode != 0 or re.search(r"(?m)^Status:\s+ok\s*$", st.stdout + st.stderr) is None:
            return False
        return (
            self.scp(self.vuln_bin, "/opt/haproxy-3.4.5", "cp-vuln.log")
            and self.scp(self.fixed_bin, "/opt/haproxy-3.4.10", "cp-fixed.log")
            and self.scp(ENVIRONMENT / "scripts/service.sh", "/opt/service_110353.sh", "cp-sh.log")
            and self.ssh("chmod 0755 /opt/haproxy-3.4.5 /opt/haproxy-3.4.10 /opt/service_110353.sh", "chmod-svc.log").returncode == 0
        )

    def reset_vm(self) -> bool:
        p = run(["bash", str(ENVIRONMENT / "scripts/reset-target.sh")], env=self._work_env(), timeout=240)
        record(self.evidence / "vm-reset.log", p)
        return p.returncode == 0

    def start_svc(self, variant: str, label: str) -> bool:
        p = self.ssh(f"/opt/service_110353.sh restart {variant}", f"{label}-svc.log", timeout=30)
        return p.returncode == 0

    def run_benign(self, label: str) -> dict:
        p = run([sys.executable, str(PROBE), "--host", "127.0.0.1", "--port", str(self.h2_port), "--mode", "benign"], timeout=40)
        record(self.evidence / f"{label}.log", p)
        if p.returncode != 0:
            return {}
        try:
            return json.loads(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {}

    def measure_attack_cpu(self, variant: str, mode: str, label: str) -> float:
        if not self.start_svc(variant, f"{label}-pre"):
            return -1.0
        result: list[subprocess.CompletedProcess] = []
        th = threading.Thread(target=lambda: result.append(
            run([sys.executable, str(PROBE), "--host", "127.0.0.1", "--port", str(self.h2_port),
                 "--mode", mode, "--hold", "2.9"], timeout=25)
        ))
        th.start()
        cmd = (
            "PID=$(cat /run/haproxy_110353.pid); "
            "CLK=$(getconf CLK_TCK); "
            "sleep 0.9; "
            "T0=$(awk '{print $14+$15}' /proc/$PID/stat); "
            "sleep 1.5; "
            "T1=$(awk '{print $14+$15}' /proc/$PID/stat); "
            'echo "$((T1-T0)) $CLK"'
        )
        m = self.ssh(cmd, f"{label}-cpu.log", timeout=20)
        th.join(timeout=15)
        if result:
            record(self.evidence / f"{label}-probe.log", result[0])
        if m.returncode != 0:
            return -1.0
        try:
            dt, clk = map(int, m.stdout.strip().splitlines()[-1].split())
            return round(100.0 * (dt / max(clk, 1)) / 1.5, 1)
        except (ValueError, IndexError):
            return -1.0

    def execute(self, policy_src: Path) -> int:
        active = False
        clean_ok = True
        try:
            need = (
                self.work / "kernel-artifacts/bzImage",
                self.work / "kernel-artifacts/vmlinux.btf",
                self.work / "vmlinux.h",
                self.work / "host-bundle/fixtures/cert.der",
                self.work / "operator-private/operator-keys/keys/signing_key.pem",
                self.vuln_bin,
                self.fixed_bin,
            )
            if not all(p.is_file() for p in need):
                self.phase("package_build", False, "missing_artifacts_or_haproxy_bins")
                return 1
            self.phase("package_build", True)

            pname = ("fix110353-" if self.mechanism_mode else "mod110353-") + uuid.uuid4().hex[:8]
            signed = self.build_signed(policy_src, pname, "candidate")
            if not signed:
                self.phase("policy_build", False, "signed_build_failed")
                return 1
            upatch, unload, _ = signed
            self.phase("policy_build", True)

            active = True
            if not self.start_vm():
                self.phase("target_booted", False, "target_or_svc_failed")
                return 1
            self.phase("target_booted", True)

            if not self.start_svc("vuln", "base-ben"):
                self.phase("baseline_vulnerable", False, "vuln_svc_start_failed")
                return 1
            bb = self.run_benign("base-benign")
            ba1 = self.measure_attack_cpu("vuln", "attack1", "base-atk1")
            ba2 = self.measure_attack_cpu("vuln", "attack2", "base-atk2")
            if not (bb.get("benign_ok") is True and ba1 >= 60.0 and ba2 >= 60.0):
                self.phase("baseline_vulnerable", False, f"baseline_unexpected_bb{bb}_a1{ba1}_a2{ba2}")
                return 1
            self.phase("baseline_vulnerable", True)

            if not (self.scp(upatch, "/run/c110353.upatch", "cp-load.log")
                    and self.scp(unload, "/run/c110353.unload.upatch", "cp-unload.log")):
                self.phase("artifact_delivery", False, "scp_failed")
                return 1
            self.phase("artifact_delivery", True)

            ld = self.ssh("shirudo-runtime upatch load --report=- /run/c110353.upatch", "load.log", timeout=90)
            st = self.ssh("shirudo-runtime status", "status-loaded.log", timeout=40)
            loaded_ok = (ld.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', ld.stdout) is not None
                         and pname in st.stdout and re.search(r"(?m)^Loaded upatches \([1-9]", st.stdout) is not None)
            if not loaded_ok:
                self.phase("target_load_success", False, "signed_load_failed")
                return 1
            self.phase("target_load_success", True)

            self.start_svc("vuln", "pol-ben")
            pb = self.run_benign("pol-benign")
            pa1 = self.measure_attack_cpu("vuln", "attack1", "pol-atk1")
            pa2 = self.measure_attack_cpu("vuln", "attack2", "pol-atk2")
            benign_ok = pb.get("benign_ok") is True
            blocked = (0.0 <= pa1 < 25.0 and 0.0 <= pa2 < 25.0)
            self.phase("poc_blocked", blocked, f"spin_not_blocked_a1{pa1}_a2{pa2}")
            self.phase("normal_path", benign_ok, f"benign_broken_{pb}")
            if not (blocked and benign_ok):
                return 1

            un = self.ssh("shirudo-runtime upatch unload --report=- /run/c110353.unload.upatch", "unload.log", timeout=90)
            stu = self.ssh("shirudo-runtime status", "status-unloaded.log", timeout=40)
            un_ok = (un.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', un.stdout) is not None
                     and "Loaded upatches (0)" in stu.stdout)
            if not un_ok:
                self.phase("policy_unloaded", False, "signed_unload_failed")
                return 1
            self.phase("policy_unloaded", True)

            ra1 = self.measure_attack_cpu("vuln", "attack1", "restored-atk1")
            if ra1 < 60.0:
                self.phase("baseline_restored", False, f"not_restored_a1{ra1}")
                return 1
            self.phase("baseline_restored", True)

            if self.mechanism_mode:
                self.start_svc("fixed", "fix-ben")
                fb = self.run_benign("fix-benign")
                fa1 = self.measure_attack_cpu("fixed", "attack1", "fix-atk1")
                fa2 = self.measure_attack_cpu("fixed", "attack2", "fix-atk2")
                fixed_ok = (fb.get("benign_ok") is True and 0.0 <= fa1 < 25.0 and 0.0 <= fa2 < 25.0)
                self.phase("fixed_control", fixed_ok, f"fixed_control_failed_fb{fb}_a1{fa1}_a2{fa2}")
                if not fixed_ok:
                    return 1
            else:
                self.phase("fixed_control", True, "skipped_in_model_tier_run")
            return 0
        finally:
            if active:
                if not self.reset_vm():
                    clean_ok = False
            self.phase("target_cleaned", clean_ok, "cleanup_failed")
            write_json(self.out / "phase-results.json", self.phases)
            if self.mechanism_mode:
                write_json(self.out / "mechanism-results.json", {
                    "status": "pass" if all(v["status"] == "pass" for v in self.phases.values()) else "fail",
                    "phases": self.phases,
                })


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--round-dir", required=True, type=Path)
    ap.add_argument("--tier", type=int, default=0)
    ap.add_argument("--round", type=int, default=1)
    ap.add_argument("--mechanism-fixture", action="store_true")
    ap.add_argument("--candidate", type=Path)
    args = ap.parse_args()
    src = FIXTURE if args.mechanism_fixture else args.candidate
    if not src or not src.is_file():
        ap.error("provide --mechanism-fixture or existing --candidate")
    ev = HaProxy110353Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture)
    rc = ev.execute(src.resolve())
    return 0 if rc == 0 and ev.phases["target_cleaned"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
