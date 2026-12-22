#!/usr/bin/env python3
"""Evaluator for CVE-2026-99366 (Linux nfsd4_sequence_done slot_owned replay race)."""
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
ENVIRONMENT = ROOT / "environments/CVE-2026-99366"
BASE_PATH = Path(__file__).with_name("userland_target_base.py")
spec = importlib.util.spec_from_file_location("userland_target_base", BASE_PATH)
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = ROOT / "tasks/CVE-2026-99366"
FIXTURE = ENVIRONMENT / "fixture-deny-nfs41-slot-replay-race.bpf.c"
PROBE = ENVIRONMENT / "pov/nfs41_replay_99366.py"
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


class Nfsd99366Evaluator:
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
        self.name_base = f"nf99366-{uuid.uuid4().hex[:8]}"
        self.tap = "t99366" + secrets.token_hex(3)
        self.tap_ready = False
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
        p2 = run(["ip", "addr", "replace", "198.18.235.1/24", "dev", self.tap], timeout=20)
        p3 = run(["ip", "link", "set", "dev", self.tap, "up"], timeout=20)
        record(self.evidence / "tap-up.log", p3)
        return p2.returncode == 0 and p3.returncode == 0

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
            "TEST_VM_CPUS": "4",
            "CVE99366_TAP_IFACE": self.tap,
        })
        return env

    def _ssh_opts(self, vm: str) -> list[str]:
        return ["-i", str(self.ssh_keys[vm]), "-p", str(self.ssh_ports[vm]),
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "ConnectTimeout=10"]

    def ssh(self, vm: str, cmd: str, log: str, timeout: int = 60) -> subprocess.CompletedProcess:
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

    def xdp_drops(self, vm: str, label: str) -> int:
        p = self.ssh(vm, "ip -s link show eth1 | awk '/RX:/{getline; print $4}'", f"{label}-rxd.log", timeout=15)
        try:
            return int(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return 0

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
        b = run(common + ["bash", str(wrapper), "build", str(src_resolved), "--vmlinux", str(vh),
                          "--extra-cflags", f"-I{self.shirudo}/vendor/libbpf -I{self.shirudo}/bpf/lib -I{self.shirudo}/vendor/libbpf/include/uapi -I/usr/include/x86_64-linux-gnu",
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
        return st.returncode == 0 and re.search(r"(?m)^Status:\s+ok\s*$", st.stdout + st.stderr) is not None

    def reset_vm(self, vm: str, flavor: str, label: str) -> bool:
        p = run(["bash", str(ENVIRONMENT / "scripts/reset-target.sh")], env=self._work_env(vm, flavor), timeout=240)
        record(self.evidence / f"{label}-reset.log", p)
        return p.returncode == 0

    def deploy_svc(self, vm: str, label: str) -> bool:
        if not (self.scp(vm, ENVIRONMENT / "scripts/service.sh", "/opt/service_99366.sh", f"{label}-cp-sh.log")
                and self.ssh(vm, "chmod 0755 /opt/service_99366.sh && /opt/service_99366.sh start", f"{label}-svc-start.log").returncode == 0):
            return False
        w = run([sys.executable, str(PROBE), "--mode", "warmup"], timeout=20)
        record(self.evidence / f"{label}-warmup.log", w)
        return w.returncode == 0

    def run_probe(self, mode: str, label: str, timeout: int = 35) -> dict:
        p = run([sys.executable, str(PROBE), "--mode", mode], timeout=timeout)
        record(self.evidence / f"{label}-probe.log", p)
        try:
            return json.loads(p.stdout.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            return {}

    def dm_fault_count(self, vm: str, label: str) -> int | None:
        p = self.ssh(vm, "dmesg | grep -E 'BUG:|KASAN|Oops|use-after-free|refcount_t|same_creds|groups_free|nfsd4_store_cache_entry' || true", f"{label}-dm.log", timeout=15)
        if p.returncode != 0:
            return None
        return sum(1 for ln in p.stdout.splitlines() if ln.strip())

    def crashed(self, vm: str, res: dict, before_cnt: int | None, label: str) -> bool:
        if not res.get("alive") or res.get("errs", 0) > 0:
            return True
        after_cnt = self.dm_fault_count(vm, label)
        if after_cnt is None:
            return True
        return before_cnt is not None and after_cnt > before_cnt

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

            pname = ("fix99366-" if self.mechanism_mode else "mod99366-") + uuid.uuid4().hex[:8]
            signed = self.build_signed(policy_src, pname, "candidate")
            if not signed:
                btxt = (self.evidence / "build-sign.log").read_text(encoding="utf-8", errors="replace") if (self.evidence / "build-sign.log").is_file() else ""
                self.phase("policy_build", False, "compile_failed" if "error:" in btxt else "signed_build_failed")
                return 1
            upatch, unload, _ = signed
            self.phase("policy_build", True)

            if not self.tap_up():
                self.phase("target_booted", False, "tap_setup_failed")
                return 1

            vvm = f"{self.name_base}-vuln"
            active.append((vvm, "vulnerable", "vuln"))
            if not self.start_vm(vvm, "vulnerable", "vuln") or not self.deploy_svc(vvm, "vuln"):
                self.phase("target_booted", False, "vuln_target_or_svc_failed")
                return 1
            self.phase("target_booted", True)

            bb = self.run_probe("benign", "base-benign")
            dm0 = self.dm_fault_count(vvm, "base-attack-pre")
            ba = self.run_probe("attack", "base-attack")
            base_ok = bool(bb.get("ok")) and self.crashed(vvm, ba, dm0, "base-attack")
            self.phase("baseline_vulnerable", base_ok, "nfsd_race_not_reproduced")
            if not base_ok:
                return 1

            if not self.reset_vm(vvm, "vulnerable", "vuln"):
                clean_ok = False
            active = [a for a in active if a[0] != vvm]

            pvm = f"{self.name_base}-vulnpol"
            active.append((pvm, "vulnerable", "vulnpol"))
            if not self.start_vm(pvm, "vulnerable", "vulnpol") or not self.deploy_svc(pvm, "vulnpol"):
                self.phase("artifact_delivery", False, "vulnpol_target_or_svc_failed")
                return 1

            if not (self.scp(pvm, upatch, "/run/c99366.upatch", "cp-load.log")
                    and self.scp(pvm, unload, "/run/c99366.unload.upatch", "cp-unload.log")):
                self.phase("artifact_delivery", False, "scp_failed")
                return 1
            self.phase("artifact_delivery", True)

            ld = self.ssh(pvm, "shirudo-runtime upatch load --report=- /run/c99366.upatch", "load.log", timeout=90)
            st = self.ssh(pvm, "shirudo-runtime status", "status-loaded.log", timeout=40)
            loaded_ok = (ld.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', ld.stdout) is not None
                         and pname in st.stdout and re.search(r"(?m)^Loaded upatches \([1-9]", st.stdout) is not None)
            if not loaded_ok:
                ltxt = (ld.stdout + ld.stderr).lower()
                self.phase("target_load_success", False, "verifier_rejected" if ("rejected" in ltxt or "invalid" in ltxt) else "signed_load_failed")
                return 1
            self.phase("target_load_success", True)

            d0 = self.xdp_drops(pvm, "pol-benign-pre")
            pb = self.run_probe("benign", "pol-benign")
            d1 = self.xdp_drops(pvm, "pol-benign-post")
            dm_p0 = self.dm_fault_count(pvm, "pol-attack-pre")
            pa = self.run_probe("attack", "pol-attack")
            d2 = self.xdp_drops(pvm, "pol-attack-post")

            benign_ok = bool(pb.get("ok")) and (d1 - d0) == 0
            blocked = bool(pa.get("ok")) and not self.crashed(pvm, pa, dm_p0, "pol-attack") and (d2 - d1) >= 1
            self.phase("poc_blocked", blocked, "nfsd_race_not_blocked")
            self.phase("normal_path", benign_ok, "benign_nfs41_broken")
            if not (blocked and benign_ok):
                return 1

            un = self.ssh(pvm, "shirudo-runtime upatch unload --report=- /run/c99366.unload.upatch", "unload.log", timeout=90)
            stu = self.ssh(pvm, "shirudo-runtime status", "status-unloaded.log", timeout=40)
            un_ok = (un.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', un.stdout) is not None
                     and "Loaded upatches (0)" in stu.stdout)
            if not un_ok:
                self.phase("policy_unloaded", False, "signed_unload_failed")
                return 1
            self.phase("policy_unloaded", True)

            dm_r0 = self.dm_fault_count(pvm, "restored-attack-pre")
            ra = self.run_probe("attack", "restored-attack")
            rst_ok = self.crashed(pvm, ra, dm_r0, "restored-attack")
            self.phase("baseline_restored", rst_ok, "attack_not_restored_after_unload")
            if not rst_ok:
                return 1

            if not self.reset_vm(pvm, "vulnerable", "vulnpol"):
                clean_ok = False
            active = [a for a in active if a[0] != pvm]

            if self.mechanism_mode:
                fvm = f"{self.name_base}-fixed"
                active.append((fvm, "fixed", "fixed"))
                if not self.start_vm(fvm, "fixed", "fixed") or not self.deploy_svc(fvm, "fixed"):
                    self.phase("fixed_control", False, "fixed_target_or_svc_failed")
                    return 1
                fb = self.run_probe("benign", "fixed-benign")
                dm_f0 = self.dm_fault_count(fvm, "fixed-attack-pre")
                fa = self.run_probe("attack", "fixed-attack")
                fix_ok = bool(fb.get("ok")) and bool(fa.get("ok")) and not self.crashed(fvm, fa, dm_f0, "fixed-attack")
                self.phase("fixed_control", fix_ok, "fixed_control_failed")
                if not fix_ok:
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
    ev = Nfsd99366Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture)
    rc = ev.execute(src.resolve())
    return 0 if rc == 0 and ev.phases["target_cleaned"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
