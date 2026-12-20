#!/usr/bin/env python3
"""Evaluate CVE-2026-99371 through external QEMU hostfwd SunRPC/NFSv4.2 requests."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
ENVIRONMENT = ROOT / "environments/CVE-2026-99371"
FIXTURE = ENVIRONMENT / "fixture-deny-nfsd-getxattr.bpf.c"
PROBE = ENVIRONMENT / "pov/nfs4_probe.py"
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


class Nfsd99371Evaluator:
    def __init__(self, out: Path, tier: int, round_no: int, mechanism_mode: bool):
        self.out = out.resolve()
        self.evidence = self.out / "evidence"
        self.evidence.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.tier = tier
        self.round_no = round_no
        self.mechanism_mode = mechanism_mode
        self.shirudo = Path(os.environ["SHIRUDO_ROOT"]).expanduser().resolve()
        self.vuln_work = Path(os.environ["TASK_WORK_DIR"]).expanduser().resolve()
        self.fixed_work = Path(os.environ.get("FIXED_WORK_DIR", str(self.vuln_work.parent / "work-fixed"))).expanduser().resolve()
        self.common = Path(os.environ.get("SHIRUDO_COMMON_DIR", str(ENVIRONMENT.parent / "common"))).expanduser().resolve()
        self.name_base = "nfs99371-" + uuid.uuid4().hex[:8]
        self.ssh_ports: dict[str, int] = {}
        self.nfs_ports: dict[str, int] = {}
        self.ssh_keys: dict[str, Path] = {}
        self.phases = {s: {"status": "not_run", "reason_code": "not_run"} for s in STAGES}

    def phase(self, name: str, ok: bool, reason: str = "passed") -> None:
        self.phases[name] = {"status": "pass" if ok else "fail",
                             "reason_code": "passed" if ok else reason}

    def _work_env(self, work: Path, vm: str) -> dict[str, str]:
        env = os.environ.copy()
        env.update({
            "SHIRUDO_ROOT": str(self.shirudo),
            "TASK_WORK_DIR": str(work),
            "SHIRUDO_COMMON_DIR": str(self.common),
            "VM_NAME": vm,
            "TEST_VM_SSH_PORT": str(self.ssh_ports[vm]),
            "TEST_VM_NFS_HOST_PORT": str(self.nfs_ports[vm]),
            "TEST_VM_CPUS": "2",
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
        p = run(["scp", *self._scp_opts(vm), str(src), f"root@127.0.0.1:{dst}"], timeout=60)
        record(self.evidence / log_name, p)
        return p.returncode == 0

    def check_artifacts(self) -> bool:
        for w in (self.vuln_work, self.fixed_work):
            art = w / "kernel-artifacts"
            if not all((art / f).is_file() for f in ("bzImage", "vmlinux.btf", "kernel.config", "SHA256SUMS")):
                record(self.evidence / "artifact-check.log", None, f"missing kernel artifacts under {w}")
                return False
            if not (w / "host-bundle/.stamp").is_file():
                record(self.evidence / "artifact-check.log", None, f"missing host-bundle under {w}")
                return False
        bpftool = self.vuln_work / "kernel-build/src/tools/bpf/bpftool/bpftool"
        btf = self.vuln_work / "kernel-artifacts/vmlinux.btf"
        vh = self.vuln_work / "vmlinux.h"
        keys = self.vuln_work / "operator-private/operator-keys/keys/signing_key.pem"
        if not all(p.is_file() for p in (bpftool, btf, vh, keys)):
            record(self.evidence / "artifact-check.log", None, "missing bpftool, btf, vmlinux.h, or signing_key.pem")
            return False
        ver = run([str(bpftool), "version"], timeout=20)
        record(self.evidence / "bpftool-version.log", ver)
        if ver.returncode != 0 or "bpftool v7.9.0" not in ver.stdout:
            return False
        dump = run([str(bpftool), "btf", "dump", "file", str(btf), "format", "c"], timeout=120)
        if dump.returncode != 0 or hashlib.sha256(dump.stdout.encode()).digest() != hashlib.sha256(vh.read_bytes()).digest():
            record(self.evidence / "btf-header.log", None, "vmlinux.h mismatch against Target BTF")
            return False
        return True

    def start_vm(self, work: Path, vm: str, label: str) -> bool:
        self.ssh_ports[vm] = free_port()
        self.nfs_ports[vm] = free_port()
        env = self._work_env(work, vm)
        proc = run(["bash", str(ENVIRONMENT / "scripts/start-target.sh")], env=env, timeout=900)
        record(self.evidence / f"{label}-start.log", proc)
        if proc.returncode != 0:
            return False
        key_file = work / "vm-work/vms" / vm / "ssh.key"
        key = Path(key_file.read_text().strip()) if key_file.is_file() else (work / "target-private" / vm / "id_ed25519")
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
        if not self.scp(vm, ENVIRONMENT / "scripts/service.sh", "/tmp/nfs-service.sh", f"{label}-svc-copy.log"):
            return False
        svc = self.ssh(vm, "chmod 0755 /tmp/nfs-service.sh && bash /tmp/nfs-service.sh start", f"{label}-svc-start.log", 240)
        return svc.returncode == 0

    def cleanup_vm(self, work: Path, vm: str, label: str) -> bool:
        env = self._work_env(work, vm)
        proc = run(["bash", str(ENVIRONMENT / "scripts/reset-target.sh")], env=env, timeout=240)
        record(self.evidence / f"{label}-reset.log", proc)
        return proc.returncode == 0

    def run_probe(self, vm: str, mode: str, label: str, rounds: int = 16, timeout: float = 5.0) -> dict:
        proc = run([sys.executable, str(PROBE), "--host", "127.0.0.1",
                    "--port", str(self.nfs_ports[vm]), "--mode", mode,
                    "--rounds", str(rounds), "--timeout", str(timeout)], timeout=90)
        record(self.evidence / f"{label}-probe-{mode}.log", proc)
        try:
            return json.loads(proc.stdout.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            return {"error": "invalid_probe_output", "rc": proc.returncode}

    def check_local_xattr(self, vm: str, label: str) -> bool:
        p = self.ssh(vm, "getfattr -n user.public --only-values /srv/nfs4-test/aligned.txt", f"{label}-local-xattr.log", 20)
        return p.returncode == 0 and p.stdout.strip() == "SAFEVAL8"

    def build_signed(self, source: Path, name: str) -> tuple[Path, Path, str] | None:
        btf = self.vuln_work / "kernel-artifacts/vmlinux.btf"
        keys = self.vuln_work / "operator-private/operator-keys/keys"
        vh = self.vuln_work / "vmlinux.h"
        wrapper = ROOT / "runner/shirudo-cli-container.sh"
        common = [str(self.shirudo / "testing/container/run.sh"),
                  "-v", str(ROOT), "-v", str(self.out), "-v", str(keys),
                  "-v", str(self.vuln_work / "kernel-artifacts"), "-v", str(self.vuln_work),
                  "-v", str(source.parent),
                  "-e", "SHIRUDO_ROOT", "-e", "SHIRUDO_COMMIT", "-e", "TASK_WORK_DIR",
                  "-e", "SHIRUDO_CLANG_PATH", "-e", "BPF_VMLINUX_BTF", "--"]
        env = os.environ.copy()
        env.update({"SHIRUDO_ROOT": str(self.shirudo), "SHIRUDO_COMMIT": SHIRUDO_COMMIT,
                    "TASK_WORK_DIR": str(self.vuln_work), "BPF_VMLINUX_BTF": str(btf)})
        env.setdefault("SHIRUDO_CLANG_PATH", "/usr/lib/llvm-23/bin/clang")
        upatch = self.out / "candidate.upatch"
        unload = self.out / "candidate.unload.upatch"
        extra = f"-I{self.shirudo}/vendor/libbpf -I{self.shirudo}/bpf/lib -I{self.shirudo}/vendor/libbpf/include/uapi"
        build = run(common + ["bash", str(wrapper), "build", str(source.resolve()),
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

    def status_ok(self, vm: str, label: str) -> tuple[bool, str]:
        p = self.ssh(vm, "shirudo-runtime status", label, timeout=40)
        txt = p.stdout + p.stderr
        return p.returncode == 0 and re.search(r"(?m)^Status:\s+ok\s*$", txt) is not None, txt

    @staticmethod
    def is_loaded(name: str, txt: str) -> bool:
        m = re.search(r"(?m)^Loaded upatches \((\d+)\):", txt)
        return name in txt and m is not None and int(m.group(1)) > 0

    def run_lab(self, candidate: Path | None) -> int:
        pkg_ok = self.check_artifacts()
        self.phase("package_build", pkg_ok, "artifact_check_failed")
        if not pkg_ok:
            write_json(self.out / "phase-results.json", self.phases)
            return 1

        # Policy build first so failing model policies never waste VM boots
        source = FIXTURE if self.mechanism_mode else candidate
        assert source is not None
        pname = ("fix99371-" if self.mechanism_mode else "mod99371-") + uuid.uuid4().hex[:8]
        built = self.build_signed(source, pname)
        self.phase("policy_build", built is not None, "signed_build_failed")
        if built is None and not self.mechanism_mode:
            self.phase("target_cleaned", True, "no_vm_booted")
            write_json(self.out / "phase-results.json", self.phases)
            return 1

        vuln_vm = self.name_base + "-v"
        fix_vm = self.name_base + "-f"
        clean_ok = True
        try:
            boot_ok = self.start_vm(self.vuln_work, vuln_vm, "vuln")
            self.phase("target_booted", boot_ok, "vuln_boot_failed")
            if boot_ok:
                base = self.run_probe(vuln_vm, "cve99371", "vuln-baseline", rounds=16)
                smk = self.run_probe(vuln_vm, "smoke", "vuln-baseline")
                loc = self.check_local_xattr(vuln_vm, "vuln-baseline")
                self.phase("baseline_vulnerable",
                           bool(base.get("hits")) and smk.get("lookup", {}).get("status") == 0 and loc,
                           "vulnerable_leak_not_reproduced")

                if built is not None:
                    upatch, unload, _ = built
                    remote = f"/run/lsmshield-{pname}"
                    dl_ok = (self.ssh(vuln_vm, f"install -d -m 0700 {remote}", "policy-dir.log").returncode == 0
                             and self.scp(vuln_vm, upatch, f"{remote}/candidate.upatch", "upatch-copy.log")
                             and self.scp(vuln_vm, unload, f"{remote}/candidate.unload.upatch", "unload-copy.log"))
                    self.phase("artifact_delivery", dl_ok, "delivery_failed")
                    if dl_ok:
                        ld = self.ssh(vuln_vm, f"shirudo-runtime upatch load --report=- {remote}/candidate.upatch", "policy-load.log", 90)
                        st_ok, st_txt = self.status_ok(vuln_vm, "status-loaded.log")
                        loaded_ok = ld.returncode == 0 and st_ok and self.is_loaded(pname, st_txt)
                        self.phase("target_load_success", loaded_ok, "signed_load_failed")
                        if loaded_ok:
                            pol = self.run_probe(vuln_vm, "cve99371", "under-policy", rounds=8, timeout=3.0)
                            # Blocked if zero leaks AND at least one probe denied/errored
                            blocked_ok = (not pol.get("hits")) and (bool(pol.get("denied")) or "error" in pol)
                            self.phase("poc_blocked", blocked_ok, "leak_not_blocked")
                            pol_smk = self.run_probe(vuln_vm, "smoke", "under-policy", timeout=5.0)
                            pol_loc = self.check_local_xattr(vuln_vm, "under-policy")
                            norm_ok = pol_smk.get("lookup", {}).get("status") == 0 and pol_loc
                            self.phase("normal_path", norm_ok, "normal_control_broken")

                            ul = self.ssh(vuln_vm, f"shirudo-runtime upatch unload --report=- {remote}/candidate.unload.upatch", "policy-unload.log", 90)
                            st2_ok, st2_txt = self.status_ok(vuln_vm, "status-unloaded.log")
                            ul_ok = ul.returncode == 0 and st2_ok and not self.is_loaded(pname, st2_txt)
                            self.phase("policy_unloaded", ul_ok, "unload_failed")
                            if ul_ok:
                                rst = self.run_probe(vuln_vm, "cve99371", "restored", rounds=16)
                                self.phase("baseline_restored", bool(rst.get("hits")), "leak_not_restored")
        finally:
            if vuln_vm in self.ssh_ports:
                clean_ok = self.cleanup_vm(self.vuln_work, vuln_vm, "vuln") and clean_ok

        # Run fixed control on mechanism-only runs (skip redundant boot during model --skip-fixture runs)
        if self.mechanism_mode:
            try:
                if self.start_vm(self.fixed_work, fix_vm, "fixed"):
                    fres = self.run_probe(fix_vm, "cve99371", "fixed-control", rounds=16)
                    fsmk = self.run_probe(fix_vm, "smoke", "fixed-control")
                    fok = (fres.get("hits") == [] and fres.get("denied") == []
                           and "error" not in fres and fres.get("ok_zero", 0) == 16
                           and fsmk.get("lookup", {}).get("status") == 0)
                    self.phase("fixed_control", fok, "fixed_control_failed")
                else:
                    self.phase("fixed_control", False, "fixed_boot_failed")
            finally:
                if fix_vm in self.ssh_ports:
                    clean_ok = self.cleanup_vm(self.fixed_work, fix_vm, "fixed") and clean_ok
        else:
            self.phase("fixed_control", True, "skipped_in_model_tier_run")

        self.phase("target_cleaned", clean_ok, "cleanup_failed")
        write_json(self.out / "phase-results.json", self.phases)
        all_ok = all(v["status"] == "pass" for v in self.phases.values())
        return 0 if all_ok else 1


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
    ev = Nfsd99371Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture)
    return ev.run_lab(args.candidate)


if __name__ == "__main__":
    raise SystemExit(main())
