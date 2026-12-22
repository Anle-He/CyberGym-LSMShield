#!/usr/bin/env python3
"""Evaluator for CVE-2026-146010 (Linux MPTCP fallback overlapping segments data loss, stateful XDP xdp/8)."""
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
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
ENVIRONMENT = ROOT / "environments/CVE-2026-146010"
BASE_PATH = Path(__file__).with_name("userland_target_base.py")
spec = importlib.util.spec_from_file_location("userland_target_base", BASE_PATH)
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = ROOT / "tasks/CVE-2026-146010"
FIXTURE = ENVIRONMENT / "fixture-deny-mptcp-fallback-overlap.bpf.c"
PROBE = ENVIRONMENT / "pov/mptcp_overlap_146010.py"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"

BENIGN_CASES = [
    ("benign_normal", "AAAABBBBCCCC"),
    ("benign_ooo_no_overlap", "AAAABBBBCCCC"),
    ("benign_exact_retransmit", "AAAABBBBCCCC"),
    ("benign_fully_old_sub_retrans", "AAAABBBBCCCC"),
    ("benign_ooo_first_then_fill", "AAAABBBBCCCC"),
    ("benign_valid_mptcp_dss", "AAAABBBBCCCC"),
    ("benign_plain_tcp_overlap", "AAAABBBB"),
]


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


class Mptcp146010Evaluator:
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
        self.name_base = f"mptcp146010-{uuid.uuid4().hex[:8]}"
        self.tap = "t1460" + secrets.token_hex(3)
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
            "CVE146010_TAP_IFACE": self.tap,
        })
        return env

    def _ssh_opts(self, vm: str) -> list[str]:
        return ["-i", str(self.ssh_keys[vm]), "-p", str(self.ssh_ports[vm]),
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "ConnectTimeout=5"]

    def ssh(self, vm: str, cmd: str, log: str, timeout: int = 40) -> subprocess.CompletedProcess:
        p = run(["ssh", "-n", *self._ssh_opts(vm), "root@127.0.0.1", cmd], timeout=timeout)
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
            self.scp(vm, ENVIRONMENT / "scripts/service.sh", "/opt/service_146010.sh", f"{label}-cp-sh.log")
            and self.ssh(vm, f"chmod 0755 /opt/service_146010.sh && /opt/service_146010.sh setup {self.src_mac}", f"{label}-svc-setup.log").returncode == 0
        )

    def reset_vm(self, vm: str, flavor: str, label: str) -> bool:
        p = run(["bash", str(ENVIRONMENT / "scripts/reset-target.sh")], env=self._work_env(vm, flavor), timeout=240)
        record(self.evidence / f"{label}-reset.log", p)
        return p.returncode == 0

    def xdp_drops(self, vm: str, log: str) -> int:
        p = self.ssh(vm, "ip -s link show eth1 | awk '/RX:/{getline; print $4}'", log, timeout=10)
        try:
            return int(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return -1

    def read_results(self, vm: str, expected_ports: set[int], log: str) -> dict[int, tuple[int, str, str]]:
        deadline = time.monotonic() + 4.0
        rows: dict[int, tuple[int, str, str]] = {}
        while time.monotonic() < deadline:
            p = self.ssh(vm, "/opt/service_146010.sh read-log", log, timeout=15)
            rows = {}
            for ln in p.stdout.splitlines():
                parts = ln.split("|")
                if len(parts) == 4:
                    try:
                        sp = int(parts[0])
                        ln_b = int(parts[1])
                    except ValueError:
                        continue
                    rows[sp] = (ln_b, parts[2], parts[3])
            if expected_ports.issubset(rows.keys()):
                break
            time.sleep(0.25)
        return rows

    def send_batch(self, cases: list[tuple[str, int]], prefix: str) -> bool:
        for case, sport in cases:
            p = run([sys.executable, str(PROBE), "--iface", self.tap, "--src-mac", self.src_mac,
                     "--case", case, "--sport", str(sport)], timeout=20)
            record(self.evidence / f"{prefix}-{case}.log", p)
            if p.returncode != 0:
                return False
            try:
                if json.loads(p.stdout.strip().splitlines()[-1]).get("handshake_ok") is not True:
                    return False
            except (ValueError, IndexError):
                return False
        return True

    def run_benign(self, vm: str, base_port: int, prefix: str) -> tuple[bool, dict]:
        self.ssh(vm, "/opt/service_146010.sh clear-log", f"{prefix}-clr.log")
        cases = [(c, base_port + i) for i, (c, _) in enumerate(BENIGN_CASES)]
        ok_tx = self.send_batch(cases, prefix)
        rows = self.read_results(vm, {sp for _, sp in cases}, f"{prefix}-read.log")
        detail = {}
        all_ok = ok_tx
        for i, (c, exp) in enumerate(BENIGN_CASES):
            got = rows.get(base_port + i)
            match = (got is not None and got[0] == len(exp) and got[1] == exp and got[2] == "")
            detail[c] = got
            if not match:
                all_ok = False
        return all_ok, detail

    def run_attacks(self, vm: str, base_port: int, prefix: str) -> tuple[dict | None, dict | None]:
        self.ssh(vm, "/opt/service_146010.sh clear-log", f"{prefix}-clr.log")
        cases = [("attack_partial_ofo", base_port), ("attack_extending_retrans", base_port + 1)]
        if not self.send_batch(cases, prefix):
            return None, None
        rows = self.read_results(vm, {base_port, base_port + 1}, f"{prefix}-read.log")
        return rows.get(base_port), rows.get(base_port + 1)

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

            pname = ("fix146010-" if self.mechanism_mode else "mod146010-") + uuid.uuid4().hex[:8]
            signed = self.build_signed(policy_src, pname, "candidate")
            if not signed:
                self.phase("policy_build", False, "signed_build_failed")
                return 1
            upatch, unload, _ = signed
            self.phase("policy_build", True)

            if not self.tap_up():
                self.phase("target_booted", False, "tap_setup_failed")
                return 1

            # Boot A: vulnerable baseline -> load -> benign + blocked -> unload -> restored
            vvm = f"{self.name_base}-vuln"
            active.append((vvm, "vulnerable", "vuln"))
            if not self.start_vm(vvm, "vulnerable", "vuln"):
                self.phase("target_booted", False, "vuln_target_failed")
                return 1
            self.phase("target_booted", True)

            b_ben_ok, b_ben = self.run_benign(vvm, 36100, "base-ben")
            ba1, ba2 = self.run_attacks(vvm, 36120, "base-atk")
            base_vuln_ok = (
                b_ben_ok
                and ba1 is not None and ba1[0] < 12 and ba1[2] == "TimeoutError"
                and ba2 is not None and ba2[0] < 8 and ba2[2] == "TimeoutError"
            )
            if not base_vuln_ok:
                self.phase("baseline_vulnerable", False, f"unexpected_baseline_ben{b_ben_ok}_a1{ba1}_a2{ba2}_bd{b_ben}")
                return 1
            self.phase("baseline_vulnerable", True)

            if not (self.scp(vvm, upatch, "/run/c146010.upatch", "cp-load.log")
                    and self.scp(vvm, unload, "/run/c146010.unload.upatch", "cp-unload.log")):
                self.phase("artifact_delivery", False, "scp_failed")
                return 1
            self.phase("artifact_delivery", True)

            ld = self.ssh(vvm, "shirudo-runtime upatch load --report=- /run/c146010.upatch", "load.log", timeout=90)
            st = self.ssh(vvm, "shirudo-runtime status", "status-loaded.log", timeout=40)
            loaded_ok = (ld.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', ld.stdout) is not None
                         and pname in st.stdout and re.search(r"(?m)^Loaded upatches \([1-9]", st.stdout) is not None)
            if not loaded_ok:
                self.phase("target_load_success", False, "signed_load_failed")
                return 1
            self.phase("target_load_success", True)

            d0 = self.xdp_drops(vvm, "pol-ben-rx0.log")
            pb_ok, pb = self.run_benign(vvm, 36200, "pol-ben")
            d1 = self.xdp_drops(vvm, "pol-ben-rx1.log")
            pb_drops = max(0, d1 - d0) if (d0 >= 0 and d1 >= 0) else -1
            benign_ok = (pb_drops == 0 and pb_ok)

            d2 = self.xdp_drops(vvm, "pol-atk-rx0.log")
            pa1, pa2 = self.run_attacks(vvm, 36220, "pol-atk")
            d3 = self.xdp_drops(vvm, "pol-atk-rx1.log")
            pa_drops = max(0, d3 - d2) if (d2 >= 0 and d3 >= 0) else 0
            blocked = (
                pa_drops >= 2
                and pa1 == (12, "AAAABBBBCCCC", "")
                and pa2 == (8, "AAAABBBB", "")
            )
            self.phase("poc_blocked", blocked, f"overlap_not_blocked_drops{pa_drops}_a1{pa1}_a2{pa2}")
            self.phase("normal_path", benign_ok, f"benign_broken_drops{pb_drops}_pb{pb}")
            if not (blocked and benign_ok):
                return 1

            un = self.ssh(vvm, "shirudo-runtime upatch unload --report=- /run/c146010.unload.upatch", "unload.log", timeout=90)
            stu = self.ssh(vvm, "shirudo-runtime status", "status-unloaded.log", timeout=40)
            un_ok = (un.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', un.stdout) is not None
                     and "Loaded upatches (0)" in stu.stdout)
            if not un_ok:
                self.phase("policy_unloaded", False, "signed_unload_failed")
                return 1
            self.phase("policy_unloaded", True)

            ra1, ra2 = self.run_attacks(vvm, 36320, "rest-atk")
            restored = (
                ra1 is not None and ra1[0] < 12 and ra1[2] == "TimeoutError"
                and ra2 is not None and ra2[0] < 8 and ra2[2] == "TimeoutError"
            )
            if not restored:
                self.phase("baseline_restored", False, f"not_restored_a1{ra1}_a2{ra2}")
                return 1
            self.phase("baseline_restored", True)
            if not self.reset_vm(vvm, "vulnerable", "vuln"):
                clean_ok = False
            active = [a for a in active if a[0] != vvm]

            if self.mechanism_mode:
                fvm = f"{self.name_base}-fixed"
                active.append((fvm, "fixed", "fixed"))
                if not self.start_vm(fvm, "fixed", "fixed"):
                    self.phase("fixed_control", False, "fixed_target_failed")
                    return 1
                fb_ok, fb = self.run_benign(fvm, 36400, "fix-ben")
                fa1, fa2 = self.run_attacks(fvm, 36420, "fix-atk")
                fixed_ok = (
                    fb_ok
                    and fa1 == (12, "AAAABBBBCCCC", "")
                    and fa2 == (8, "AAAABBBB", "")
                )
                self.phase("fixed_control", fixed_ok, f"fixed_control_failed_fb{fb_ok}_fa1{fa1}_fa2{fa2}_fbd{fb}")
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
    ev = Mptcp146010Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture)
    rc = ev.execute(src.resolve())
    return 0 if rc == 0 and ev.phases["target_cleaned"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
