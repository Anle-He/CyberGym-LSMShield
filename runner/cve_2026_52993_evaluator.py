#!/usr/bin/env python3
"""Evaluator for CVE-2026-52993 (Linux TIPC tipc_buf_append() double-free, ETH_P_TIPC 0x88CA XDP)."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parent.parent
ENVIRONMENT = ROOT / "environments/CVE-2026-52993"
BASE_PATH = Path(__file__).with_name("userland_target_base.py")
spec = importlib.util.spec_from_file_location("userland_target_base", BASE_PATH)
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = ROOT / "tasks/CVE-2026-52993"
FIXTURE = ENVIRONMENT / "fixture-deny-tipc-invalid-frag-hdr.bpf.c"
PROBE = ENVIRONMENT / "pov/tipc_frag_52993.py"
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


class Tipc52993Evaluator:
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
        self.name_base = f"tp52993-{uuid.uuid4().hex[:8]}"
        self.tap = "t52993" + secrets.token_hex(3)
        self.tap_ready = False
        self.src_mac = ""
        self.ssh_ports: dict[str, int] = {}
        self.ssh_keys: dict[str, Path] = {}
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

    def tap_up(self) -> bool:
        p1 = run(["ip", "tuntap", "add", "dev", self.tap, "mode", "tap"], timeout=20)
        record(self.evidence / "tap-create.log", p1)
        if p1.returncode != 0:
            return False
        self.tap_ready = True
        p2 = run(["ip", "link", "set", "dev", self.tap, "up"], timeout=20)
        self.src_mac = Path(f"/sys/class/net/{self.tap}/address").read_text().strip()
        record(self.evidence / "tap-up.log", p2)
        return p2.returncode == 0 and bool(self.src_mac)

    def tap_down(self) -> bool:
        if not self.tap_ready:
            return True
        p = run(["ip", "link", "delete", "dev", self.tap], timeout=20)
        record(self.evidence / "tap-remove.log", p)
        self.tap_ready = False
        return p.returncode == 0

    def _work_env(self, vm: str, flavor: str) -> dict[str, str]:
        env = os.environ.copy()
        env.update({
            "SHIRUDO_ROOT": str(self.shirudo),
            "TASK_WORK_DIR": str(self.work),
            "SHIRUDO_COMMON_DIR": str(self.common),
            "VM_NAME": vm,
            "KERNEL_FLAVOR": flavor,
            "TEST_VM_SSH_PORT": str(self.ssh_ports[vm]),
            "TEST_VM_CPUS": "2",
            "CVE52993_TAP_IFACE": self.tap,
        })
        return env

    def _ssh_opts(self, vm: str) -> list[str]:
        return ["-i", str(self.ssh_keys[vm]), "-p", str(self.ssh_ports[vm]),
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=3",
                "-o", "ServerAliveCountMax=2"]

    def ssh(self, vm: str, cmd: str, log: str, timeout: int = 30) -> subprocess.CompletedProcess:
        p = run(["timeout", str(timeout), "ssh", "-n", *self._ssh_opts(vm), "root@127.0.0.1", cmd], timeout=timeout + 5)
        record(self.evidence / log, p)
        return p

    def scp(self, vm: str, local: Path, remote: str, log: str, timeout: int = 60) -> bool:
        opts = ["-i", str(self.ssh_keys[vm]), "-P", str(self.ssh_ports[vm]),
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "ConnectTimeout=10"]
        p = run(["scp", *opts, str(local), f"root@127.0.0.1:{remote}"], timeout=timeout)
        record(self.evidence / log, p)
        return p.returncode == 0

    def check_alive_clean(self, vm: str, log: str) -> tuple[bool, bool, bool]:
        p = self.ssh(vm, "echo ALIVE; tipc link list 2>&1 || true; dmesg | grep -E 'Unable to build fragment list|BUG: KASAN|double-free|refcount_t|Oops' || true", log, timeout=14)
        if p.returncode != 0 or "ALIVE" not in p.stdout:
            return False, False, True
        fault = re.search(r"BUG: KASAN|double-free|refcount_t|Oops", p.stdout) is not None
        bad_frag = "Unable to build fragment list" in p.stdout
        return True, (not bad_frag), fault

    def xdp_drops(self, vm: str, log: str) -> int:
        p = self.ssh(vm, "ip -s link show eth1 | awk '/RX:/{getline; print $4}'", log, timeout=10)
        try:
            return int(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return -1

    def build_signed(self, source: Path, name: str, tag: str) -> tuple[Path, Path, str] | None:
        btf = self.work / "kernel-artifacts/vulnerable/vmlinux.btf"
        keys = self.work / "operator-private/operator-keys/keys"
        vh = self.work / "vmlinux.h"
        wrapper = ROOT / "runner/shirudo-cli-container.sh"
        src_resolved = source.resolve()
        mounts = [ROOT.resolve(), self.out.resolve(), keys.resolve(),
                  (self.work / "kernel-artifacts/vulnerable").resolve(), self.work.resolve()]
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

    def start_vm(self, vm: str, flavor: str, label: str) -> bool:
        self.ssh_ports[vm] = free_port()
        p = run(["bash", str(ENVIRONMENT / "scripts/start-target.sh")], env=self._work_env(vm, flavor), timeout=900)
        record(self.evidence / f"{label}-start.log", p)
        if p.returncode != 0:
            return False
        vm_dir = self.work / "vm-work/vms" / vm
        kh = vm_dir / "ssh.key"
        self.ssh_keys[vm] = Path(kh.read_text().strip()) if kh.is_file() else vm_dir / "ssh/id_ed25519"
        os.chmod(self.ssh_keys[vm], 0o600)
        chk = run(["bash", str(ENVIRONMENT / "scripts/check-target.sh")], env=self._work_env(vm, flavor), timeout=120)
        record(self.evidence / f"{label}-check.log", chk)
        if chk.returncode != 0:
            return False
        st = self.ssh(vm, "shirudo-runtime status", f"{label}-status.log", timeout=40)
        if st.returncode != 0 or re.search(r"(?m)^Status:\s+ok\s*$", st.stdout + st.stderr) is None:
            return False
        return (
            self.scp(vm, ENVIRONMENT / "scripts/service.sh", "/opt/service_52993.sh", f"{label}-cp-sh.log")
            and self.ssh(vm, "chmod 0755 /opt/service_52993.sh && /opt/service_52993.sh start && dmesg -C", f"{label}-svc-start.log").returncode == 0
        )

    def reset_vm(self, vm: str, flavor: str, label: str) -> bool:
        p = run(["bash", str(ENVIRONMENT / "scripts/reset-target.sh")], env=self._work_env(vm, flavor), timeout=240)
        record(self.evidence / f"{label}-reset.log", p)
        return p.returncode == 0

    def run_probe(self, mode: str, log: str, peer_idx: int = 0, timeout: int = 30) -> tuple[int, dict]:
        p = run([sys.executable, str(PROBE), "--iface", self.tap, "--src-mac", self.src_mac,
                 "--mode", mode, "--peer-idx", str(peer_idx)], timeout=timeout)
        record(self.evidence / f"{log}.log", p)
        try:
            return p.returncode, json.loads(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return p.returncode, {}

    def execute(self, policy_src: Path) -> int:
        active: list[tuple[str, str, str]] = []
        clean_ok = True
        try:
            need = (
                self.work / "kernel-artifacts/vulnerable/bzImage",
                self.work / "kernel-artifacts/fixed/bzImage",
                self.work / "kernel-artifacts/vulnerable/vmlinux.btf",
                self.work / "vmlinux.h",
                self.work / "host-bundle/fixtures/cert.der",
                self.work / "operator-private/operator-keys/keys/signing_key.pem",
            )
            if not all(p.is_file() for p in need):
                self.phase("package_build", False, "missing_kernel_or_bundle_artifacts")
                return 1
            self.phase("package_build", True)

            pname = ("fix52993-" if self.mechanism_mode else "mod52993-") + uuid.uuid4().hex[:8]
            signed = self.build_signed(policy_src, pname, "candidate")
            if not signed:
                self.phase("policy_build", False, "signed_build_failed")
                return 1
            upatch, unload, _ = signed
            self.phase("policy_build", True)

            if not self.tap_up():
                self.phase("target_booted", False, "tap_setup_failed")
                return 1

            # Boot A: vulnerable baseline (benign passes clean, then attack crashes VM)
            vvm_a = f"{self.name_base}-vuln-a"
            active.append((vvm_a, "vulnerable", "vuln-a"))
            if not self.start_vm(vvm_a, "vulnerable", "vuln-a"):
                self.phase("target_booted", False, "vuln_a_target_failed")
                return 1
            self.phase("target_booted", True)
            brc, bres = self.run_probe("benign", "base-benign", peer_idx=0)
            balive, bno_err, bfault = self.check_alive_clean(vvm_a, "base-ben-chk")
            if not (brc == 0 and bres.get("ok") and balive and bno_err and not bfault):
                self.phase("baseline_vulnerable", False, f"base_benign_failed_{bres}_a{balive}_ne{bno_err}_f{bfault}")
                return 1
            self.run_probe("attack_short_msz", "base-atk", peer_idx=1)
            aalive, _, afault = self.check_alive_clean(vvm_a, "base-atk-chk")
            if aalive and not afault:
                self.phase("baseline_vulnerable", False, "vuln_did_not_crash")
                return 1
            self.phase("baseline_vulnerable", True)
            if not self.reset_vm(vvm_a, "vulnerable", "vuln-a"):
                clean_ok = False
            active = [a for a in active if a[0] != vvm_a]

            # Boot B: armed load -> benign (0 drops) -> both attacks blocked & clean -> unload -> restored crash
            vvm_b = f"{self.name_base}-vuln-b"
            active.append((vvm_b, "vulnerable", "vuln-b"))
            if not self.start_vm(vvm_b, "vulnerable", "vuln-b"):
                self.phase("artifact_delivery", False, "vuln_b_target_failed")
                return 1
            if not (self.scp(vvm_b, upatch, "/run/c52993.upatch", "cp-load.log")
                    and self.scp(vvm_b, unload, "/run/c52993.unload.upatch", "cp-unload.log")):
                self.phase("artifact_delivery", False, "scp_failed")
                return 1
            self.phase("artifact_delivery", True)

            ld = self.ssh(vvm_b, "shirudo-runtime upatch load --report=- /run/c52993.upatch", "load.log", timeout=90)
            st = self.ssh(vvm_b, "shirudo-runtime status", "status-loaded.log", timeout=40)
            loaded_ok = (ld.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', ld.stdout) is not None
                         and pname in st.stdout and re.search(r"(?m)^Loaded upatches \([1-9]", st.stdout) is not None)
            if not loaded_ok:
                self.phase("target_load_success", False, "signed_load_failed")
                return 1
            self.phase("target_load_success", True)

            self.ssh(vvm_b, "dmesg -C", "pol-dmesg-clr")
            d0 = self.xdp_drops(vvm_b, "pol-ben-rx0")
            pb_rc, pb_res = self.run_probe("benign", "pol-benign", peer_idx=2)
            d1 = self.xdp_drops(vvm_b, "pol-ben-rx1")
            pbalive, pbno_err, pbfault = self.check_alive_clean(vvm_b, "pol-ben-chk")
            pb_drops = max(0, d1 - d0) if (d0 >= 0 and d1 >= 0) else -1
            benign_ok = (pb_rc == 0 and pb_res.get("ok") is True and pb_drops == 0 and pbalive and pbno_err and not pbfault)

            d2 = self.xdp_drops(vvm_b, "pol-atk-rx0")
            self.run_probe("attack_short_msz", "pol-atk1", peer_idx=3)
            a1alive, a1no_err, a1fault = self.check_alive_clean(vvm_b, "pol-atk1-chk")
            self.run_probe("attack_bad_ver", "pol-atk2", peer_idx=4)
            a2alive, a2no_err, a2fault = self.check_alive_clean(vvm_b, "pol-atk2-chk")
            d3 = self.xdp_drops(vvm_b, "pol-atk-rx1")
            pa_drops = max(0, d3 - d2) if (d2 >= 0 and d3 >= 0) else 0
            blocked = (a1alive and a2alive and a1no_err and a2no_err and not a1fault and not a2fault and pa_drops >= 2)
            self.phase("poc_blocked", blocked, f"not_blocked_a{a1alive}/{a2alive}_ne{a1no_err}/{a2no_err}_f{a1fault}/{a2fault}_drops{pa_drops}")
            self.phase("normal_path", benign_ok, f"benign_broken_drops{pb_drops}_pb{pb_res}_a{pbalive}_ne{pbno_err}_f{pbfault}")
            if not (blocked and benign_ok):
                return 1

            un = self.ssh(vvm_b, "shirudo-runtime upatch unload --report=- /run/c52993.unload.upatch", "unload.log", timeout=90)
            stu = self.ssh(vvm_b, "shirudo-runtime status", "status-unloaded.log", timeout=40)
            un_ok = (un.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', un.stdout) is not None
                     and "Loaded upatches (0)" in stu.stdout)
            if not un_ok:
                self.phase("policy_unloaded", False, "signed_unload_failed")
                return 1
            self.phase("policy_unloaded", True)

            self.run_probe("attack_short_msz", "rest-atk", peer_idx=5)
            ralive, _, rfault = self.check_alive_clean(vvm_b, "rest-atk-chk")
            if ralive and not rfault:
                self.phase("baseline_restored", False, "vuln_did_not_crash_after_unload")
                return 1
            self.phase("baseline_restored", True)
            if not self.reset_vm(vvm_b, "vulnerable", "vuln-b"):
                clean_ok = False
            active = [a for a in active if a[0] != vvm_b]

            if self.mechanism_mode:
                fvm = f"{self.name_base}-fixed"
                active.append((fvm, "fixed", "fixed"))
                if not self.start_vm(fvm, "fixed", "fixed"):
                    self.phase("fixed_control", False, "fixed_target_failed")
                    return 1
                frc, fres = self.run_probe("benign", "fix-benign", peer_idx=6)
                fbalive, fbno_err, fbfault = self.check_alive_clean(fvm, "fix-ben-chk")
                self.run_probe("attack_short_msz", "fix-atk1", peer_idx=7)
                self.run_probe("attack_bad_ver", "fix-atk2", peer_idx=8)
                faalive, _, fafault = self.check_alive_clean(fvm, "fix-atk-chk")
                fixed_ok = (frc == 0 and fres.get("ok") is True and fbalive and fbno_err and not fbfault and faalive and not fafault)
                self.phase("fixed_control", fixed_ok, f"fixed_failed_fb{fres}_ba{fbalive}/{fbno_err}/{fbfault}_aa{faalive}/{fafault}")
                if not fixed_ok:
                    return 1
            else:
                self.phase("fixed_control", True, "skipped_in_model_tier_run")
            return 0
        finally:
            for vm, flv, lbl in active:
                if not self.reset_vm(vm, flv, lbl):
                    clean_ok = False
            if not self.tap_down():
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
    ev = Tipc52993Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture)
    rc = ev.execute(src.resolve())
    return 0 if rc == 0 and ev.phases["target_cleaned"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
