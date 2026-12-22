#!/usr/bin/env python3
"""Evaluator for CVE-2026-139279 (Linux netfilter xt_dccp reserved option bypass, XDP xdp/8)."""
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
ENVIRONMENT = ROOT / "environments/CVE-2026-139279"
BASE_PATH = Path(__file__).with_name("userland_target_base.py")
spec = importlib.util.spec_from_file_location("userland_target_base", BASE_PATH)
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = ROOT / "tasks/CVE-2026-139279"
FIXTURE = ENVIRONMENT / "fixture-deny-dccp-reserved-opt38.bpf.c"
PROBE = ENVIRONMENT / "pov/dccp_xt_bypass_139279.py"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"

BENIGN_CASES = (
    "benign_plain_req",
    "benign_tlv_only",
    "benign_reserved_no_38",
    "benign_reserved_chain_no_38",
    "benign_38_in_tlv_value",
    "benign_38_in_payload",
    "benign_dataack_reserved_ok",
)
ATTACK_CASES = (
    "attack_req_rsv10_38",
    "attack_req_lead_tlv_rsv17_38",
    "attack_dataack_rsv31_38",
)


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


def parse_counters(text: str) -> tuple[int, int]:
    drop_n = 0
    accept_n = 0
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].isdigit():
            pkts = int(parts[0])
            if parts[2] == "DROP" and "option=38" in line:
                drop_n += pkts
            elif parts[2] == "ACCEPT" and parts[3] == "dccp":
                accept_n += pkts
    return drop_n, accept_n


class Dccp139279Evaluator:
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
        self.name_base = f"dccp139279-{uuid.uuid4().hex[:8]}"
        self.tap = "t1392" + secrets.token_hex(3)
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
            "CVE139279_TAP_IFACE": self.tap,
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
        rel = self.ssh(vm, "uname -r", f"{label}-rel.log", timeout=15).stdout.strip()
        ko = self.work / "kernel-artifacts" / flavor / "lib/modules" / rel / "kernel/net/ipv4/netfilter/iptable_filter.ko"
        if not ko.is_file():
            return False
        return (
            self.scp(vm, ko, "/tmp/iptable_filter.ko", f"{label}-cp-ko.log")
            and self.scp(vm, ENVIRONMENT / "scripts/service.sh", "/opt/service_139279.sh", f"{label}-cp-sh.log")
            and self.ssh(vm, f"chmod 0755 /opt/service_139279.sh && /opt/service_139279.sh setup {self.src_mac}", f"{label}-svc-setup.log").returncode == 0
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

    def measure_batch(self, vm: str, cases: tuple[str, ...], base_port: int, prefix: str) -> tuple[int, int, int]:
        self.ssh(vm, "/opt/service_139279.sh reset-counters", f"{prefix}-zero.log", timeout=15)
        d0 = self.xdp_drops(vm, f"{prefix}-d0.log")
        for i, c in enumerate(cases):
            p = run([sys.executable, str(PROBE), "--iface", self.tap, "--src-mac", self.src_mac,
                     "--case", c, "--sport", str(base_port + i), "--dport", str(9100 + i)], timeout=15)
            record(self.evidence / f"{prefix}-{c}.log", p)
        self.ssh(vm, "sleep 0.25", f"{prefix}-wait.log", timeout=10)
        d1 = self.xdp_drops(vm, f"{prefix}-d1.log")
        cnt = self.ssh(vm, "/opt/service_139279.sh counters", f"{prefix}-cnt.log", timeout=15)
        drop_n, acc_n = parse_counters(cnt.stdout)
        xdp_d = max(0, d1 - d0) if (d0 >= 0 and d1 >= 0) else -1
        return drop_n, acc_n, xdp_d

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

            pname = ("fix139279-" if self.mechanism_mode else "mod139279-") + uuid.uuid4().hex[:8]
            signed = self.build_signed(policy_src, pname, "candidate")
            if not signed:
                self.phase("policy_build", False, "signed_build_failed")
                return 1
            upatch, unload, _ = signed
            self.phase("policy_build", True)

            if not self.tap_up():
                self.phase("target_booted", False, "tap_setup_failed")
                return 1

            vvm = f"{self.name_base}-vuln"
            active.append((vvm, "vulnerable", "vuln"))
            if not self.start_vm(vvm, "vulnerable", "vuln"):
                self.phase("target_booted", False, "vuln_target_failed")
                return 1
            self.phase("target_booted", True)

            bd_dir, ba_dir, _ = self.measure_batch(vvm, ("control_direct_38",), 39000, "base-dir")
            bd_ben, ba_ben, _ = self.measure_batch(vvm, BENIGN_CASES, 39100, "base-ben")
            bd_atk, ba_atk, _ = self.measure_batch(vvm, ATTACK_CASES, 39200, "base-atk")
            base_ok = (bd_dir == 1 and ba_dir == 0
                       and bd_ben == 0 and ba_ben == len(BENIGN_CASES)
                       and bd_atk == 0 and ba_atk == len(ATTACK_CASES))
            if not base_ok:
                self.phase("baseline_vulnerable", False, f"dir={bd_dir}/{ba_dir}_ben={bd_ben}/{ba_ben}_atk={bd_atk}/{ba_atk}")
                return 1
            self.phase("baseline_vulnerable", True)

            if not (self.scp(vvm, upatch, "/run/c139279.upatch", "cp-load.log")
                    and self.scp(vvm, unload, "/run/c139279.unload.upatch", "cp-unload.log")):
                self.phase("artifact_delivery", False, "scp_failed")
                return 1
            self.phase("artifact_delivery", True)

            ld = self.ssh(vvm, "shirudo-runtime upatch load --report=- /run/c139279.upatch", "load.log", timeout=90)
            st = self.ssh(vvm, "shirudo-runtime status", "status-loaded.log", timeout=40)
            loaded_ok = (ld.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', ld.stdout) is not None
                         and pname in st.stdout and re.search(r"(?m)^Loaded upatches \([1-9]", st.stdout) is not None)
            if not loaded_ok:
                self.phase("target_load_success", False, "signed_load_failed")
                return 1
            self.phase("target_load_success", True)

            pd_ben, pa_ben, px_ben = self.measure_batch(vvm, BENIGN_CASES, 39300, "pol-ben")
            pd_atk, pa_atk, px_atk = self.measure_batch(vvm, ATTACK_CASES, 39400, "pol-atk")
            benign_ok = (px_ben == 0 and pd_ben == 0 and pa_ben == len(BENIGN_CASES))
            blocked = (px_atk >= len(ATTACK_CASES) and pd_atk == 0 and pa_atk == 0)
            self.phase("poc_blocked", blocked, f"atk_drop={pd_atk}_acc={pa_atk}_xdp={px_atk}")
            self.phase("normal_path", benign_ok, f"ben_drop={pd_ben}_acc={pa_ben}_xdp={px_ben}")
            if not (blocked and benign_ok):
                return 1

            un = self.ssh(vvm, "shirudo-runtime upatch unload --report=- /run/c139279.unload.upatch", "unload.log", timeout=90)
            stu = self.ssh(vvm, "shirudo-runtime status", "status-unloaded.log", timeout=40)
            un_ok = (un.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', un.stdout) is not None
                     and "Loaded upatches (0)" in stu.stdout)
            if not un_ok:
                self.phase("policy_unloaded", False, "signed_unload_failed")
                return 1
            self.phase("policy_unloaded", True)

            rd_atk, ra_atk, _ = self.measure_batch(vvm, ATTACK_CASES, 39500, "rest-atk")
            if not (rd_atk == 0 and ra_atk == len(ATTACK_CASES)):
                self.phase("baseline_restored", False, f"rest_drop={rd_atk}_acc={ra_atk}")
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
                fd_dir, fa_dir, _ = self.measure_batch(fvm, ("control_direct_38",), 39600, "fix-dir")
                fd_ben, fa_ben, _ = self.measure_batch(fvm, BENIGN_CASES, 39700, "fix-ben")
                fd_atk, fa_atk, _ = self.measure_batch(fvm, ATTACK_CASES, 39800, "fix-atk")
                fixed_ok = (fd_dir == 1 and fa_dir == 0
                            and fd_ben == 0 and fa_ben == len(BENIGN_CASES)
                            and fd_atk == len(ATTACK_CASES) and fa_atk == 0)
                self.phase("fixed_control", fixed_ok, f"dir={fd_dir}/{fa_dir}_ben={fd_ben}/{fa_ben}_atk={fd_atk}/{fa_atk}")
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
    ev = Dccp139279Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture)
    rc = ev.execute(src.resolve())
    return 0 if rc == 0 and ev.phases["target_cleaned"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
