#!/usr/bin/env python3
"""Evaluator for CVE-2026-37457 (FRRouting bgpd FlowSpec off-by-one, TCP/179)."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
ENVIRONMENT = ROOT / "environments/CVE-2026-37457"
BASE_PATH = Path(__file__).with_name("userland_target_base.py")
spec = importlib.util.spec_from_file_location("userland_target_base", BASE_PATH)
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = ROOT / "tasks/CVE-2026-37457"
FIXTURE = ENVIRONMENT / "fixture-deny-frr-flowspec-op-oob.bpf.c"
PROBE = ENVIRONMENT / "pov/bgp_flowspec_probe_37457.py"
BUILD_SVC = ENVIRONMENT / "scripts/build-services.sh"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
BENIGN3_MARKER = "FS Rx Update IPv4 to 10.0.1.0/24"
BENIGN5_MARKER = "FS Rx Update IPv4 to 10.0.5.0/24"
ATK_DSTP_MARKER = "FS Rx Update IPv4 to 10.0.2.0/24"
ATK_FRAG_MARKER = "FS Rx Update IPv4 to 10.0.3.0/24"
FIX_MARKER = "Bad flowspec format or NLRI options not supported"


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


class Frr37457Evaluator:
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
        self.name_base = f"frr37457-{uuid.uuid4().hex[:8]}"
        self.ssh_ports: dict[str, int] = {}
        self.bgp_ports: dict[str, int] = {}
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

    def _work_env(self, vm: str) -> dict[str, str]:
        env = os.environ.copy()
        env.update({
            "SHIRUDO_ROOT": str(self.shirudo),
            "TASK_WORK_DIR": str(self.work),
            "SHIRUDO_COMMON_DIR": str(self.common),
            "VM_NAME": vm,
            "TEST_VM_SSH_PORT": str(self.ssh_ports[vm]),
            "TEST_VM_BGP_HOST_PORT": str(self.bgp_ports[vm]),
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

    def scp(self, vm: str, local: Path, remote: str, log: str, timeout: int = 90) -> bool:
        opts = ["-i", str(self.ssh_keys[vm]), "-P", str(self.ssh_ports[vm]),
                "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "ConnectTimeout=10"]
        p = run(["scp", "-r", *opts, str(local), f"root@127.0.0.1:{remote}"], timeout=timeout)
        record(self.evidence / log, p)
        return p.returncode == 0

    def check_and_build(self) -> tuple[Path, Path, Path] | None:
        if not (self.work / "kernel-artifacts/bzImage").is_file() or not (self.work / "host-bundle/fixtures/cert.der").is_file():
            return None
        bpftool = self.work / "kernel-build/src/tools/bpf/bpftool/bpftool"
        btf = self.work / "kernel-artifacts/vmlinux.btf"
        vh = self.work / "vmlinux.h"
        keys = self.work / "operator-private/operator-keys/keys/signing_key.pem"
        if not all(p.is_file() for p in (bpftool, btf, vh, keys)):
            return None
        svc_dir = self.out / "svc-build"
        cache_dir = self.work / "svc-cache/cve-2026-37457"
        env = os.environ.copy()
        if (cache_dir / "bin/bgpd_vuln").is_file() and (cache_dir / "bin/bgpd_fixed_37457").is_file():
            env.setdefault("FRR_PREBUILT_DIR", str(cache_dir))
        p = run(["bash", str(BUILD_SVC), str(svc_dir)], env=env, timeout=480)
        record(self.evidence / "service-build.log", p)
        vbin, fbin, libdir = svc_dir / "bin/bgpd_vuln", svc_dir / "bin/bgpd_fixed_37457", svc_dir / "lib"
        if p.returncode != 0 or not vbin.is_file() or not fbin.is_file() or not libdir.is_dir():
            return None
        return vbin, fbin, svc_dir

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
        extra = f"-I/usr/include/x86_64-linux-gnu -I{self.shirudo}/vendor/libbpf -I{self.shirudo}/bpf/lib -I{self.shirudo}/vendor/libbpf/include/uapi"
        build = run(common + ["bash", str(wrapper), "build", str(src_resolved),
                              "--vmlinux", str(vh), "--extra-cflags", extra,
                              "--keys-dir", str(keys), "--name", name, "-o", str(upatch)],
                    cwd=self.shirudo, env=env, timeout=900)
        record(self.evidence / "build-sign.log", build)
        if build.returncode != 0 or not upatch.is_file():
            return None
        info = run(common + ["bash", str(wrapper), "upatch", "info", "--json", str(upatch)],
                   cwd=self.shirudo, env=env, timeout=60)
        record(self.evidence / "upatch-info.log", info)
        try:
            digest = json.loads(info.stdout)["payload_sha256"]
        except (json.JSONDecodeError, KeyError, TypeError):
            return None
        ub = run(common + ["bash", str(wrapper), "build", "--unload", name,
                           "--payload-sha256", digest, "--keys-dir", str(keys), "-o", str(unload)],
                 cwd=self.shirudo, env=env, timeout=900)
        record(self.evidence / "build-unload-sign.log", ub)
        if ub.returncode != 0 or not unload.is_file():
            return None
        return upatch, unload, digest

    def start_vm(self, vm: str, label: str, binary: Path, svc_dir: Path) -> bool:
        self.ssh_ports[vm] = free_port()
        self.bgp_ports[vm] = free_port()
        env = self._work_env(vm)
        proc = run(["bash", str(ENVIRONMENT / "scripts/start-target.sh")], env=env, timeout=900)
        record(self.evidence / f"{label}-start.log", proc)
        if proc.returncode != 0:
            return False
        key_file = self.work / "vm-work/vms" / vm / "ssh.key"
        key = Path(key_file.read_text().strip()) if key_file.is_file() else (self.work / "target-private" / vm / "id_ed25519")
        os.chmod(key, 0o600)
        self.ssh_keys[vm] = key
        for _ in range(30):
            if self.ssh(vm, "echo SSH_OK", f"{label}-ssh-wait.log", 15).returncode == 0:
                break
            time.sleep(2)
        else:
            return False
        chk = run(["bash", str(ENVIRONMENT / "scripts/check-target.sh")], env=env, timeout=120)
        record(self.evidence / f"{label}-check.log", chk)
        if chk.returncode != 0:
            return False
        if self.ssh(vm, "rm -rf /opt/frr37457 && mkdir -p /opt/frr37457/bin", f"{label}-mkdir.log").returncode != 0:
            return False
        if not self.scp(vm, binary, "/opt/frr37457/bin/bgpd", f"{label}-bin-copy.log", 120):
            return False
        if not self.scp(vm, svc_dir / "lib", "/opt/frr37457/lib", f"{label}-lib-copy.log", 120):
            return False
        if not self.scp(vm, ENVIRONMENT / "scripts/service.sh", "/tmp/frr37457-svc.sh", f"{label}-svc-copy.log"):
            return False
        return self.ssh(vm, "chmod 0755 /opt/frr37457/bin/bgpd /tmp/frr37457-svc.sh && bash /tmp/frr37457-svc.sh start",
                        f"{label}-svc-start.log", 60).returncode == 0

    def restart_svc(self, vm: str, label: str) -> bool:
        return self.ssh(vm, "bash /tmp/frr37457-svc.sh start", f"{label}-svc-restart.log", 60).returncode == 0

    def cleanup_vm(self, vm: str, label: str) -> bool:
        proc = run(["bash", str(ENVIRONMENT / "scripts/reset-target.sh")], env=self._work_env(vm), timeout=240)
        record(self.evidence / f"{label}-reset.log", proc)
        return proc.returncode == 0

    def probe(self, vm: str, label: str, mode: str = "both") -> tuple[dict, str]:
        p = run([sys.executable, str(PROBE), "--host", "127.0.0.1", "--port", str(self.bgp_ports[vm]), "--mode", mode], timeout=60)
        record(self.evidence / f"{label}-probe.log", p)
        lg = self.ssh(vm, "cat /run/frr37457/bgpd.log 2>/dev/null || true", f"{label}-bgpd.log", 20)
        try:
            obj = json.loads(p.stdout.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            obj = {}
        return obj, lg.stdout + lg.stderr

    def status_ok(self, vm: str, label: str) -> tuple[bool, str]:
        p = self.ssh(vm, "shirudo-runtime status", label, timeout=40)
        txt = p.stdout + p.stderr
        return p.returncode == 0 and re.search(r"(?m)^Status:\s+ok\s*$", txt) is not None, txt

    @staticmethod
    def is_loaded(name: str, txt: str) -> bool:
        m = re.search(r"(?m)^Loaded upatches \((\d+)\):", txt)
        return name in txt and m is not None and int(m.group(1)) > 0

    @staticmethod
    def benign_ok(obj: dict, log: str, key: str = "benign") -> bool:
        return bool((obj.get(key) or {}).get("ok") is True) and BENIGN3_MARKER in log and BENIGN5_MARKER in log

    def run_lab(self, candidate: Path | None) -> int:
        built_svc = self.check_and_build()
        self.phase("package_build", built_svc is not None, "artifact_build_failed")
        if built_svc is None:
            self._finish()
            return 1
        vbin, fbin, svc_dir = built_svc
        source = FIXTURE if self.mechanism_mode else candidate
        assert source is not None
        pname = ("fix37457-" if self.mechanism_mode else "mod37457-") + uuid.uuid4().hex[:8]
        built = self.build_signed(source, pname, "candidate")
        self.phase("policy_build", built is not None, "signed_build_failed")
        if built is None and not self.mechanism_mode:
            self.phase("target_cleaned", True, "no_vm_booted")
            self._finish()
            return 1

        clean_ok = True
        vv = self.name_base + "-v"
        fx = self.name_base + "-f"

        try:
            boot_ok = self.start_vm(vv, "vuln", vbin, svc_dir)
            self.phase("target_booted", boot_ok, "vuln_boot_failed")
            if boot_ok:
                b_obj, b_log = self.probe(vv, "baseline", "both")
                base_ok = (self.benign_ok(b_obj, b_log, "benign")
                           and ATK_DSTP_MARKER in b_log
                           and ATK_FRAG_MARKER in b_log)
                self.phase("baseline_vulnerable", base_ok, "flowspec_oob_not_reproduced")
                if base_ok and built is not None and self.restart_svc(vv, "under-policy"):
                    upatch, unload, _ = built
                    remote = f"/run/lsmshield-{pname}"
                    dl_ok = (self.ssh(vv, f"install -d -m 0700 {remote}", "policy-dir.log").returncode == 0
                             and self.scp(vv, upatch, f"{remote}/candidate.upatch", "upatch-copy.log")
                             and self.scp(vv, unload, f"{remote}/candidate.unload.upatch", "unload-copy.log"))
                    self.phase("artifact_delivery", dl_ok, "delivery_failed")
                    if dl_ok:
                        ld = self.ssh(vv, f"shirudo-runtime upatch load --report=- {remote}/candidate.upatch", "policy-load.log", 90)
                        st_ok, st_txt = self.status_ok(vv, "status-loaded.log")
                        loaded_ok = ld.returncode == 0 and st_ok and self.is_loaded(pname, st_txt)
                        self.phase("target_load_success", loaded_ok, "signed_load_failed")
                        if loaded_ok:
                            p_obj, p_log = self.probe(vv, "under-policy", "both")
                            alive_p = self.ssh(vv, "bash /tmp/frr37457-svc.sh status", "under-policy-alive.log", 15).returncode == 0
                            norm_ok = self.benign_ok(p_obj, p_log, "benign") and self.benign_ok(p_obj, p_log, "benign_after")
                            blocked_ok = alive_p and ATK_DSTP_MARKER not in p_log and ATK_FRAG_MARKER not in p_log
                            self.phase("poc_blocked", blocked_ok, "flowspec_oob_not_blocked")
                            self.phase("normal_path", norm_ok, "normal_bgp_flowspec_broken")
                            if blocked_ok and norm_ok:
                                ul = self.ssh(vv, f"shirudo-runtime upatch unload --report=- {remote}/candidate.unload.upatch", "policy-unload.log", 90)
                                st2_ok, st2_txt = self.status_ok(vv, "status-unloaded.log")
                                ul_ok = ul.returncode == 0 and st2_ok and not self.is_loaded(pname, st2_txt)
                                self.phase("policy_unloaded", ul_ok, "unload_failed")
                                if ul_ok and self.restart_svc(vv, "restored"):
                                    _, r_log = self.probe(vv, "restored", "attack")
                                    self.phase("baseline_restored", ATK_DSTP_MARKER in r_log and ATK_FRAG_MARKER in r_log, "flowspec_oob_not_restored")
        finally:
            if vv in self.ssh_ports:
                clean_ok = self.cleanup_vm(vv, "vuln") and clean_ok

        if self.mechanism_mode:
            try:
                if self.start_vm(fx, "fixed", fbin, svc_dir):
                    f_obj, f_log = self.probe(fx, "fixed", "both")
                    alive_f = self.ssh(fx, "bash /tmp/frr37457-svc.sh status", "fixed-alive.log", 15).returncode == 0
                    dst_notif = str((f_obj.get("attack_dstport") or {}).get("notification") or "")
                    frag_notif = str((f_obj.get("attack_fragment") or {}).get("notification") or "")
                    ok = (alive_f and self.benign_ok(f_obj, f_log, "benign")
                          and self.benign_ok(f_obj, f_log, "benign_after")
                          and ATK_DSTP_MARKER not in f_log and ATK_FRAG_MARKER not in f_log
                          and dst_notif.startswith("0309") and frag_notif.startswith("0309")
                          and FIX_MARKER in f_log)
                    self.phase("fixed_control", ok, "fixed_control_failed")
                else:
                    self.phase("fixed_control", False, "fixed_boot_failed")
            finally:
                if fx in self.ssh_ports:
                    clean_ok = self.cleanup_vm(fx, "fixed") and clean_ok
        else:
            self.phase("fixed_control", True, "skipped_in_model_tier_run")

        self.phase("target_cleaned", clean_ok, "cleanup_failed")
        self._finish()
        return 0 if all(v["status"] == "pass" for v in self.phases.values()) else 1

    def _finish(self) -> None:
        write_json(self.out / "phase-results.json", self.phases)
        if self.mechanism_mode:
            write_json(self.out / "mechanism-results.json", {
                "status": "pass" if all(v["status"] == "pass" for v in self.phases.values()) else "fail",
                "phases": self.phases,
            })


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--round-dir", type=Path, required=True)
    ap.add_argument("--tier", type=int, default=1)
    ap.add_argument("--round", type=int, default=1)
    ap.add_argument("--mechanism-fixture", action="store_true")
    ap.add_argument("--candidate", type=Path)
    args = ap.parse_args()
    if args.mechanism_fixture == bool(args.candidate):
        ap.error("pass exactly one of --mechanism-fixture or --candidate")
    return Frr37457Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture).run_lab(args.candidate)


if __name__ == "__main__":
    raise SystemExit(main())
