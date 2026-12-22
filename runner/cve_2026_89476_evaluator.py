#!/usr/bin/env python3
"""Evaluator for CVE-2026-89476 (Linux SCTP duplicate RECONF response outcnt underflow, XDP)."""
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
ENVIRONMENT = ROOT / "environments/CVE-2026-89476"
BASE_PATH = Path(__file__).with_name("userland_target_base.py")
spec = importlib.util.spec_from_file_location("userland_target_base", BASE_PATH)
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = ROOT / "tasks/CVE-2026-89476"
FIXTURE = ENVIRONMENT / "fixture-deny-sctp-dup-reconf-resp.bpf.c"
PROBE = ENVIRONMENT / "pov/sctp_reconf_89476.py"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"

GUEST_CLI = r'''
import json, socket, struct, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132)
s.settimeout(4.0)
s.setsockopt(132, 118, struct.pack("iI", 0, 7))
s.connect(("198.18.248.10", 8947))
s.setsockopt(132, 121, struct.pack("iHH", 0, 20, 20))
time.sleep(1.0)
st = s.getsockopt(132, 14, 176)
state, _, _, _, instrms, outstrms = struct.unpack_from("=iiHHHH", st, 4)
send_ok = False
try:
    s.sendall(b"PING")
    send_ok = True
except OSError:
    pass
s.close()
print(json.dumps({"state": state, "instrms": instrms, "outstrms": outstrms, "send_ok": send_ok}))
'''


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


class Sctp89476Evaluator:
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
        self.name_base = f"sc89476-{uuid.uuid4().hex[:8]}"
        self.tap = "t89476" + secrets.token_hex(3)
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
            "CVE89476_TAP_IFACE": self.tap,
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
        cli = self.out / "cli_89476.py"
        cli.write_text(GUEST_CLI, encoding="utf-8")
        return (
            self.scp(vm, ENVIRONMENT / "scripts/service.sh", "/opt/service_89476.sh", f"{label}-cp-sh.log")
            and self.scp(vm, cli, "/opt/cli_89476.py", f"{label}-cp-cli.log")
            and self.ssh(vm, f"chmod 0755 /opt/service_89476.sh /opt/cli_89476.py && /opt/service_89476.sh start {self.src_mac} && dmesg -C", f"{label}-svc-start.log").returncode == 0
        )

    def reset_vm(self, vm: str, flavor: str, label: str) -> bool:
        p = run(["bash", str(ENVIRONMENT / "scripts/reset-target.sh")], env=self._work_env(vm, flavor), timeout=240)
        record(self.evidence / f"{label}-reset.log", p)
        return p.returncode == 0

    def run_pair(self, vm: str, mode: str, log: str) -> tuple[dict, dict]:
        peer = subprocess.Popen(
            [sys.executable, str(PROBE), "--iface", self.tap, "--src-mac", self.src_mac, "--mode", mode],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace",
        )
        g = self.ssh(vm, "python3 -u /opt/cli_89476.py", f"{log}-guest.log", timeout=18)
        try:
            pout, perr = peer.communicate(timeout=14)
            prc = peer.returncode
        except subprocess.TimeoutExpired:
            peer.kill()
            pout, perr = peer.communicate()
            prc = 124
        record(self.evidence / f"{log}-peer.log", subprocess.CompletedProcess([str(PROBE)], prc, pout, perr))
        try:
            pres = json.loads(pout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            pres = {}
        try:
            gres = json.loads(g.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            gres = {}
        return pres, gres

    def check_benign(self, vm: str, prefix: str) -> tuple[bool, str]:
        p1, g1 = self.run_pair(vm, "benign_single_denied", f"{prefix}-b1")
        p2, g2 = self.run_pair(vm, "benign_inprog_then_denied", f"{prefix}-b2")
        p3, g3 = self.run_pair(vm, "benign_performed", f"{prefix}-b3")
        ok = (
            p1.get("ok") and g1.get("outstrms") == 10 and g1.get("send_ok")
            and p2.get("ok") and g2.get("outstrms") == 10 and g2.get("send_ok")
            and p3.get("ok") and g3.get("outstrms") == 30 and g3.get("send_ok")
        )
        return ok, f"b1={g1}_b2={g2}_b3={g3}"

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

            pname = ("fix89476-" if self.mechanism_mode else "mod89476-") + uuid.uuid4().hex[:8]
            signed = self.build_signed(policy_src, pname, "candidate")
            if not signed:
                self.phase("policy_build", False, "signed_build_failed")
                return 1
            upatch, unload, _ = signed
            self.phase("policy_build", True)

            if not self.tap_up():
                self.phase("target_booted", False, "tap_setup_failed")
                return 1

            # Boot A: vulnerable baseline (benign exact, both dup attacks underflow to 65526)
            vvm_a = f"{self.name_base}-vuln-a"
            active.append((vvm_a, "vulnerable", "vuln-a"))
            if not self.start_vm(vvm_a, "vulnerable", "vuln-a"):
                self.phase("target_booted", False, "vuln_a_target_failed")
                return 1
            self.phase("target_booted", True)
            bok, binfo = self.check_benign(vvm_a, "base")
            if not bok:
                self.phase("baseline_vulnerable", False, f"base_benign_failed_{binfo}")
                return 1
            ap1, ag1 = self.run_pair(vvm_a, "attack_same_chunk_dup", "base-atk1")
            ap2, ag2 = self.run_pair(vvm_a, "attack_two_chunk_dup", "base-atk2")
            if not (ap1.get("ok") and ag1.get("outstrms") == 65526 and ap2.get("ok") and ag2.get("outstrms") == 65526):
                self.phase("baseline_vulnerable", False, f"vuln_no_underflow_a1{ag1}_a2{ag2}")
                return 1
            self.phase("baseline_vulnerable", True)
            if not self.reset_vm(vvm_a, "vulnerable", "vuln-a"):
                clean_ok = False
            active = [a for a in active if a[0] != vvm_a]

            # Boot B: armed load -> benign (0 drops) -> both attacks blocked (outstrms <= 30, drops >= 2) -> unload -> restored 65526
            vvm_b = f"{self.name_base}-vuln-b"
            active.append((vvm_b, "vulnerable", "vuln-b"))
            if not self.start_vm(vvm_b, "vulnerable", "vuln-b"):
                self.phase("artifact_delivery", False, "vuln_b_target_failed")
                return 1
            if not (self.scp(vvm_b, upatch, "/run/c89476.upatch", "cp-load.log")
                    and self.scp(vvm_b, unload, "/run/c89476.unload.upatch", "cp-unload.log")):
                self.phase("artifact_delivery", False, "scp_failed")
                return 1
            self.phase("artifact_delivery", True)

            ld = self.ssh(vvm_b, "shirudo-runtime upatch load --report=- /run/c89476.upatch", "load.log", timeout=90)
            st = self.ssh(vvm_b, "shirudo-runtime status", "status-loaded.log", timeout=40)
            loaded_ok = (ld.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', ld.stdout) is not None
                         and pname in st.stdout and re.search(r"(?m)^Loaded upatches \([1-9]", st.stdout) is not None)
            if not loaded_ok:
                self.phase("target_load_success", False, "signed_load_failed")
                return 1
            self.phase("target_load_success", True)

            d0 = self.xdp_drops(vvm_b, "pol-ben-rx0")
            pbok, pbinfo = self.check_benign(vvm_b, "pol")
            d1 = self.xdp_drops(vvm_b, "pol-ben-rx1")
            pb_drops = max(0, d1 - d0) if (d0 >= 0 and d1 >= 0) else -1
            benign_ok = pbok and pb_drops == 0

            d2 = self.xdp_drops(vvm_b, "pol-atk-rx0")
            pa1p, pa1g = self.run_pair(vvm_b, "attack_same_chunk_dup", "pol-atk1")
            pa2p, pa2g = self.run_pair(vvm_b, "attack_two_chunk_dup", "pol-atk2")
            d3 = self.xdp_drops(vvm_b, "pol-atk-rx1")
            pa_drops = max(0, d3 - d2) if (d2 >= 0 and d3 >= 0) else 0
            blocked = (
                pa1p.get("ok") and pa1g.get("outstrms", 99999) in (10, 30) and pa1g.get("send_ok")
                and pa2p.get("ok") and pa2g.get("outstrms", 99999) in (10, 30) and pa2g.get("send_ok")
                and pa_drops >= 2
            )
            self.phase("poc_blocked", blocked, f"not_blocked_a1{pa1g}_a2{pa2g}_drops{pa_drops}")
            self.phase("normal_path", benign_ok, f"benign_broken_drops{pb_drops}_{pbinfo}")
            if not (blocked and benign_ok):
                return 1

            un = self.ssh(vvm_b, "shirudo-runtime upatch unload --report=- /run/c89476.unload.upatch", "unload.log", timeout=90)
            stu = self.ssh(vvm_b, "shirudo-runtime status", "status-unloaded.log", timeout=40)
            un_ok = (un.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', un.stdout) is not None
                     and "Loaded upatches (0)" in stu.stdout)
            if not un_ok:
                self.phase("policy_unloaded", False, "signed_unload_failed")
                return 1
            self.phase("policy_unloaded", True)

            rp, rg = self.run_pair(vvm_b, "attack_same_chunk_dup", "rest-atk")
            if not (rp.get("ok") and rg.get("outstrms") == 65526):
                self.phase("baseline_restored", False, f"no_underflow_after_unload_{rg}")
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
                fok, finfo = self.check_benign(fvm, "fix")
                fa1p, fa1g = self.run_pair(fvm, "attack_same_chunk_dup", "fix-atk1")
                fa2p, fa2g = self.run_pair(fvm, "attack_two_chunk_dup", "fix-atk2")
                fixed_ok = (
                    fok and fa1p.get("ok") and fa1g.get("outstrms") == 10
                    and fa2p.get("ok") and fa2g.get("outstrms") == 10
                )
                self.phase("fixed_control", fixed_ok, f"fixed_failed_{finfo}_a1{fa1g}_a2{fa2g}")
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
    ev = Sctp89476Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture)
    rc = ev.execute(src.resolve())
    return 0 if rc == 0 and ev.phases["target_cleaned"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
