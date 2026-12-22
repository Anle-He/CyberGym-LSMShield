#!/usr/bin/env python3
"""Evaluator for CVE-2026-4890 (dnsmasq 2.92 DNSSEC RRSIG rdlen underflow over TAP eth1)."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
ENVIRONMENT = ROOT / "environments/CVE-2026-4890"
BASE_PATH = Path(__file__).with_name("userland_target_base.py")
spec = importlib.util.spec_from_file_location("userland_target_base", BASE_PATH)
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = ROOT / "tasks/CVE-2026-4890"
FIXTURE = ENVIRONMENT / "fixture-deny-dnsmasq-nsec-bitmap-zero.bpf.c"
PROBE = ENVIRONMENT / "pov/dnssec_probe_4890.py"
BUILD_SVC = ENVIRONMENT / "scripts/build-services.sh"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
CRASH_MARKER = "gmp: overflow in mpz type"
BOGUS_MARKER = "validation bad-"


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
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Dnsmasq4890Evaluator:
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
        self.name_base = f"dns4890-{uuid.uuid4().hex[:8]}"
        self.tap = "t4890" + secrets.token_hex(3)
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
        p2 = run(["ip", "addr", "replace", "198.18.230.1/24", "dev", self.tap], timeout=20)
        record(self.evidence / "tap-addr.log", p2)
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

    def _work_env(self, vm: str) -> dict[str, str]:
        env = os.environ.copy()
        env.update({
            "SHIRUDO_ROOT": str(self.shirudo),
            "TASK_WORK_DIR": str(self.work),
            "SHIRUDO_COMMON_DIR": str(self.common),
            "VM_NAME": vm,
            "TEST_VM_SSH_PORT": str(self.ssh_ports[vm]),
            "CVE4890_TAP_IFACE": self.tap,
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

    def check_and_build(self) -> tuple[Path, Path] | None:
        if not (self.work / "kernel-artifacts/bzImage").is_file() or not (self.work / "host-bundle/fixtures/cert.der").is_file():
            return None
        bpftool = self.work / "kernel-build/src/tools/bpf/bpftool/bpftool"
        btf = self.work / "kernel-artifacts/vmlinux.btf"
        vh = self.work / "vmlinux.h"
        keys = self.work / "operator-private/operator-keys/keys/signing_key.pem"
        if not all(p.is_file() for p in (bpftool, btf, vh, keys)):
            return None
        ver = run([str(bpftool), "version"], timeout=20)
        if ver.returncode != 0 or "bpftool v7.9.0" not in ver.stdout:
            return None
        dump = run([str(bpftool), "btf", "dump", "file", str(btf), "format", "c"], timeout=120)
        if dump.returncode != 0 or hashlib.sha256(dump.stdout.encode()).digest() != hashlib.sha256(vh.read_bytes()).digest():
            return None
        svc_dir = self.out / "svc-build"
        cache_dir = self.work / "svc-cache/cve-2026-4890"
        cache_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        cv, cf = cache_dir / "dnsmasq_vuln", cache_dir / "dnsmasq_fixed"
        if cv.is_file() and cf.is_file():
            env.setdefault("DNSMASQ_PREBUILT_VULN", str(cv))
            env.setdefault("DNSMASQ_PREBUILT_FIXED", str(cf))
        p = run(["bash", str(BUILD_SVC), str(svc_dir)], env=env, timeout=480)
        record(self.evidence / "service-build.log", p)
        vbin, fbin = svc_dir / "dnsmasq_vuln", svc_dir / "dnsmasq_fixed"
        if p.returncode != 0 or not vbin.is_file() or not fbin.is_file():
            return None
        for src, dst in ((vbin, cv), (fbin, cf)):
            if not dst.is_file():
                tmp = dst.with_suffix(".tmp")
                tmp.write_bytes(src.read_bytes())
                tmp.chmod(0o755)
                tmp.replace(dst)
        return vbin, fbin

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

    def start_vm(self, vm: str, label: str) -> bool:
        self.ssh_ports[vm] = free_port()
        p = run(["bash", str(ENVIRONMENT / "scripts/start-target.sh")], env=self._work_env(vm), timeout=900)
        record(self.evidence / f"{label}-start.log", p)
        if p.returncode != 0:
            return False
        vm_dir = self.work / "vm-work/vms" / vm
        kh = vm_dir / "ssh.key"
        self.ssh_keys[vm] = Path(kh.read_text().strip()) if kh.is_file() else vm_dir / "ssh/id_ed25519"
        os.chmod(self.ssh_keys[vm], 0o600)
        chk = run(["bash", str(ENVIRONMENT / "scripts/check-target.sh")], env=self._work_env(vm), timeout=120)
        record(self.evidence / f"{label}-check.log", chk)
        if chk.returncode != 0:
            return False
        st = self.ssh(vm, "shirudo-runtime status", f"{label}-status.log", timeout=40)
        return st.returncode == 0 and re.search(r"(?m)^Status:\s+ok\s*$", st.stdout + st.stderr) is not None

    def reset_vm(self, vm: str, label: str) -> bool:
        p = run(["bash", str(ENVIRONMENT / "scripts/reset-target.sh")], env=self._work_env(vm), timeout=240)
        record(self.evidence / f"{label}-reset.log", p)
        return p.returncode == 0

    def deploy_svc(self, vm: str, binp: Path, label: str) -> bool:
        return (
            self.scp(vm, binp, "/opt/dnsmasq_4890", f"{label}-cp-bin.log")
            and self.scp(vm, ENVIRONMENT / "scripts/service.sh", "/opt/service_4890.sh", f"{label}-cp-sh.log")
            and self.ssh(vm, "chmod 0755 /opt/service_4890.sh && /opt/service_4890.sh start", f"{label}-svc-start.log").returncode == 0
        )

    def cpu_ticks(self, vm: str, log: str) -> int:
        p = self.ssh(vm, "/opt/service_4890.sh ticks", log, timeout=10)
        try:
            return int(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return -1

    def xdp_drops(self, vm: str, log: str) -> int:
        p = self.ssh(vm, "ip -s link show eth1 | awk '/RX:/{getline; print $4}'", log, timeout=10)
        try:
            return int(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return -1

    def probe_mode(self, vm: str, mode: str, atk_label: str, label: str) -> tuple[dict, int]:
        t0 = self.cpu_ticks(vm, f"{label}-t0.log")
        p = run([sys.executable, str(PROBE), "--mode", mode, "--attack-label", atk_label], timeout=25)
        record(self.evidence / f"{label}-probe.log", p)
        if mode != "benign":
            time.sleep(0.9)
        t1 = self.cpu_ticks(vm, f"{label}-t1.log")
        delta = (t1 - t0) if (t0 >= 0 and t1 >= t0) else -1
        try:
            obj = json.loads(p.stdout.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            obj = {}
        return obj, delta

    def execute(self, policy_src: Path) -> int:
        active: list[tuple[str, str]] = []
        clean_ok = True
        try:
            bins = self.check_and_build()
            if not bins:
                self.phase("package_build", False, "package_or_service_build_failed")
                return 1
            vbin, fbin = bins
            self.phase("package_build", True)

            pname = ("fix4890-" if self.mechanism_mode else "mod4890-") + uuid.uuid4().hex[:8]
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
            active.append((vvm, "vuln"))
            if not self.start_vm(vvm, "vuln") or not self.deploy_svc(vvm, vbin, "vuln"):
                self.phase("target_booted", False, "vuln_target_or_svc_failed")
                return 1
            self.phase("target_booted", True)

            b_ben, _ = self.probe_mode(vvm, "benign", "base0", "base-ben")
            b_a1, b_t1 = self.probe_mode(vvm, "attack1", "base1", "base-a1")
            base_ok = (bool((b_ben.get("benign") or {}).get("ok"))
                       and b_t1 >= 100 and bool((b_a1.get("attack") or {}).get("timed_out")))
            if not base_ok:
                self.phase("baseline_vulnerable", False, f"nsec_spin_not_reproduced_ticks{b_t1}_ben{b_ben}_a1{b_a1}")
                return 1
            self.phase("baseline_vulnerable", True)

            if self.ssh(vvm, "/opt/service_4890.sh start", "pre-load-restart.log").returncode != 0:
                self.phase("artifact_delivery", False, "service_restart_failed")
                return 1

            if not (self.scp(vvm, upatch, "/run/c4890.upatch", "cp-load.log")
                    and self.scp(vvm, unload, "/run/c4890.unload.upatch", "cp-unload.log")):
                self.phase("artifact_delivery", False, "scp_failed")
                return 1
            self.phase("artifact_delivery", True)

            ld = self.ssh(vvm, "shirudo-runtime upatch load --report=- /run/c4890.upatch", "load.log", timeout=90)
            st = self.ssh(vvm, "shirudo-runtime status", "status-loaded.log", timeout=40)
            loaded_ok = (ld.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', ld.stdout) is not None
                         and pname in st.stdout and re.search(r"(?m)^Loaded upatches \([1-9]", st.stdout) is not None)
            if not loaded_ok:
                self.phase("target_load_success", False, "signed_load_failed")
                return 1
            self.phase("target_load_success", True)

            d0 = self.xdp_drops(vvm, "pol-ben-d0.log")
            p_ben, _ = self.probe_mode(vvm, "benign", "pol0", "pol-ben")
            d1 = self.xdp_drops(vvm, "pol-ben-d1.log")
            pb_drops = max(0, d1 - d0) if (d0 >= 0 and d1 >= 0) else -1
            benign_ok = (bool((p_ben.get("benign") or {}).get("ok")) and pb_drops == 0)

            d2 = self.xdp_drops(vvm, "pol-atk-d0.log")
            p_a1, p_t1 = self.probe_mode(vvm, "attack1", "pol1", "pol-a1")
            p_a2, p_t2 = self.probe_mode(vvm, "attack2", "pol2", "pol-a2")
            d3 = self.xdp_drops(vvm, "pol-atk-d1.log")
            pa_drops = max(0, d3 - d2) if (d2 >= 0 and d3 >= 0) else 0
            blocked = (
                pa_drops >= 2
                and 0 <= p_t1 <= 20 and 0 <= p_t2 <= 20
                and bool((p_a1.get("attack") or {}).get("upstream_attack_replies", 0) > 0)
                and bool((p_a2.get("attack") or {}).get("upstream_attack_replies", 0) > 0)
            )
            self.phase("poc_blocked", blocked, f"nsec_spin_not_blocked_drops{pa_drops}_t1_{p_t1}_t2_{p_t2}_a1{p_a1}_a2{p_a2}")
            self.phase("normal_path", benign_ok, f"benign_dnssec_broken_drops{pb_drops}_pb{p_ben}")
            if not (blocked and benign_ok):
                return 1

            un = self.ssh(vvm, "shirudo-runtime upatch unload --report=- /run/c4890.unload.upatch", "unload.log", timeout=90)
            stu = self.ssh(vvm, "shirudo-runtime status", "status-unloaded.log", timeout=40)
            un_ok = (un.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', un.stdout) is not None
                     and "Loaded upatches (0)" in stu.stdout)
            if not un_ok:
                self.phase("policy_unloaded", False, "signed_unload_failed")
                return 1
            self.phase("policy_unloaded", True)

            r_a1, r_t1 = self.probe_mode(vvm, "attack1", "rst1", "restored")
            if not (r_t1 >= 100 and bool((r_a1.get("attack") or {}).get("timed_out"))):
                self.phase("baseline_restored", False, f"attack_not_restored_ticks{r_t1}_ra1{r_a1}")
                return 1
            self.phase("baseline_restored", True)

            if not self.reset_vm(vvm, "vuln"):
                clean_ok = False
            active = [(v, l) for v, l in active if v != vvm]

            if self.mechanism_mode:
                fvm = f"{self.name_base}-fixed"
                active.append((fvm, "fixed"))
                if not self.start_vm(fvm, "fixed") or not self.deploy_svc(fvm, fbin, "fixed"):
                    self.phase("fixed_control", False, "fixed_target_or_svc_failed")
                    return 1
                f_ben, _ = self.probe_mode(fvm, "benign", "fix0", "fixed-ben")
                f_a1, f_t1 = self.probe_mode(fvm, "attack1", "fix1", "fixed-a1")
                f_a2, f_t2 = self.probe_mode(fvm, "attack2", "fix2", "fixed-a2")
                fixed_ok = (bool((f_ben.get("benign") or {}).get("ok"))
                            and 0 <= f_t1 <= 25 and 0 <= f_t2 <= 25
                            and not (f_a1.get("attack") or {}).get("timed_out")
                            and not (f_a2.get("attack") or {}).get("timed_out"))
                self.phase("fixed_control", fixed_ok, "fixed_control_failed")
                if not fixed_ok:
                    return 1
            else:
                self.phase("fixed_control", True, "skipped_in_model_tier_run")
            return 0
        finally:
            for vm, lbl in active:
                if not self.reset_vm(vm, lbl):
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
    ev = Dnsmasq4890Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture)
    rc = ev.execute(src.resolve())
    return 0 if rc == 0 and ev.phases["target_cleaned"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
