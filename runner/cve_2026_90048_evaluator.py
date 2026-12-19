#!/usr/bin/env python3
"""Evaluator for CVE-2026-90048 (ntfs3 ni_create_attr_list slab-out-of-bounds write)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
ENVIRONMENT = ROOT / "environments/CVE-2026-90048"
FIXTURE = ENVIRONMENT / "fixture-deny-ntfs3-attr-list-overflow.bpf.c"
PROBE = ENVIRONMENT / "pov/ntfs_attr_probe_90048.py"
PACKER = ENVIRONMENT / "scripts/build_ntfs_img.py"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
KASAN_MARKER = "BUG: KASAN: slab-out-of-bounds in ni_create_attr_list"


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


class Ntfs90048Evaluator:
    def __init__(self, round_dir: Path, tier: int, round_num: int, mechanism_mode: bool) -> None:
        self.out = round_dir.resolve()
        self.evidence = self.out / "evidence"
        self.evidence.mkdir(parents=True, exist_ok=True)
        self.tier = tier
        self.round_num = round_num
        self.mechanism_mode = mechanism_mode
        self.shirudo = Path(os.environ["SHIRUDO_ROOT"]).resolve()
        self.vuln_work = Path(os.environ["TASK_WORK_DIR"]).resolve()
        self.fixed_work = Path(os.environ.get("FIXED_WORK_DIR", str(self.vuln_work.parent / "work-fixed-k3"))).resolve()
        self.common = Path(os.environ.get("SHIRUDO_COMMON_DIR", str(ROOT / "environments/common"))).resolve()
        self.name_base = f"ntfs90048-{uuid.uuid4().hex[:8]}"
        self.ssh_ports: dict[str, int] = {}
        self.http_ports: dict[str, int] = {}
        self.ssh_keys: dict[str, Path] = {}
        self.blank_img: Path | None = None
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

    def _work_env(self, work: Path, vm: str) -> dict[str, str]:
        env = os.environ.copy()
        env.update({
            "SHIRUDO_ROOT": str(self.shirudo),
            "TASK_WORK_DIR": str(work),
            "SHIRUDO_COMMON_DIR": str(self.common),
            "VM_NAME": vm,
            "TEST_VM_SSH_PORT": str(self.ssh_ports[vm]),
            "TEST_VM_HTTP_HOST_PORT": str(self.http_ports[vm]),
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

    def check_artifacts(self) -> bool:
        for work in (self.vuln_work, self.fixed_work):
            if not (work / "kernel-artifacts/bzImage").is_file() or not (work / "host-bundle/fixtures/cert.der").is_file():
                return False
        bpftool = self.vuln_work / "kernel-build/src/tools/bpf/bpftool/bpftool"
        btf = self.vuln_work / "kernel-artifacts/vmlinux.btf"
        vh = self.vuln_work / "vmlinux.h"
        keys = self.vuln_work / "operator-private/operator-keys/keys/signing_key.pem"
        if not all(p.is_file() for p in (bpftool, btf, vh, keys, PACKER)):
            return False
        ver = run([str(bpftool), "version"], timeout=20)
        if ver.returncode != 0 or "bpftool v7.9.0" not in ver.stdout:
            return False
        dump = run([str(bpftool), "btf", "dump", "file", str(btf), "format", "c"], timeout=120)
        if dump.returncode != 0 or hashlib.sha256(dump.stdout.encode()).digest() != hashlib.sha256(vh.read_bytes()).digest():
            return False
        mkfs = shutil.which("mkfs.ntfs")
        if mkfs:
            img = self.out / "blank_90048.img"
            img.write_bytes(b"")
            run(["truncate", "-s", "4M", str(img)], timeout=15)
            p = run([mkfs, "-F", "-q", "-f", "-c", "4096", str(img)], timeout=30)
            record(self.evidence / "mkfs-ntfs.log", p)
            if p.returncode == 0 and img.is_file():
                self.blank_img = img
        return True

    def build_signed(self, work: Path, source: Path, name: str, tag: str) -> tuple[Path, Path, str] | None:
        btf = work / "kernel-artifacts/vmlinux.btf"
        keys = work / "operator-private/operator-keys/keys"
        vh = work / "vmlinux.h"
        wrapper = ROOT / "runner/shirudo-cli-container.sh"
        common = [str(self.shirudo / "testing/container/run.sh"),
                  "-v", str(ROOT), "-v", str(self.out), "-v", str(keys),
                  "-v", str(work / "kernel-artifacts"), "-v", str(work),
                  "-v", str(source.parent),
                  "-e", "SHIRUDO_ROOT", "-e", "SHIRUDO_COMMIT", "-e", "TASK_WORK_DIR",
                  "-e", "SHIRUDO_CLANG_PATH", "-e", "BPF_VMLINUX_BTF", "--"]
        env = os.environ.copy()
        env.update({"SHIRUDO_ROOT": str(self.shirudo), "SHIRUDO_COMMIT": SHIRUDO_COMMIT,
                    "TASK_WORK_DIR": str(work), "BPF_VMLINUX_BTF": str(btf)})
        env.setdefault("SHIRUDO_CLANG_PATH", "/usr/lib/llvm-23/bin/clang")
        upatch = self.out / f"{tag}.upatch"
        unload = self.out / f"{tag}.unload.upatch"
        extra = f"-I/usr/include/x86_64-linux-gnu -I{self.shirudo}/vendor/libbpf -I{self.shirudo}/bpf/lib -I{self.shirudo}/vendor/libbpf/include/uapi"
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

    def start_vm(self, work: Path, vm: str, label: str) -> bool:
        self.ssh_ports[vm] = free_port()
        self.http_ports[vm] = free_port()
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
        if not self.scp(vm, PACKER, "/tmp/build_ntfs_img.py", f"{label}-packer-copy.log"):
            return False
        if self.blank_img is not None:
            if not self.scp(vm, self.blank_img, "/tmp/blank_90048.img", f"{label}-blank-copy.log"):
                return False
        if not self.scp(vm, ENVIRONMENT / "scripts/service.sh", "/tmp/ntfs90048-svc.sh", f"{label}-svc-copy.log"):
            return False
        return self.ssh(vm, "chmod 0755 /tmp/ntfs90048-svc.sh /tmp/build_ntfs_img.py && bash /tmp/ntfs90048-svc.sh start",
                        f"{label}-svc-start.log", 120).returncode == 0

    def cleanup_vm(self, work: Path, vm: str, label: str) -> bool:
        env = self._work_env(work, vm)
        proc = run(["bash", str(ENVIRONMENT / "scripts/reset-target.sh")], env=env, timeout=240)
        record(self.evidence / f"{label}-reset.log", proc)
        return proc.returncode == 0

    def probe(self, vm: str, label: str, mode: str = "both") -> tuple[dict, str]:
        self.ssh(vm, "dmesg -C", f"{label}-dmesg-clear.log", 20)
        base_url = f"http://127.0.0.1:{self.http_ports[vm]}"
        p = run([sys.executable, str(PROBE), "--base-url", base_url, "--mode", mode], timeout=45)
        record(self.evidence / f"{label}-probe.log", p)
        dm = self.ssh(vm, "dmesg", f"{label}-dmesg.log", 25)
        try:
            obj = json.loads(p.stdout.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            obj = {}
        return obj, dm.stdout + dm.stderr

    def status_ok(self, vm: str, label: str) -> tuple[bool, str]:
        p = self.ssh(vm, "shirudo-runtime status", label, timeout=40)
        txt = p.stdout + p.stderr
        return p.returncode == 0 and re.search(r"(?m)^Status:\s+ok\s*$", txt) is not None, txt

    @staticmethod
    def is_loaded(name: str, txt: str) -> bool:
        m = re.search(r"(?m)^Loaded upatches \((\d+)\):", txt)
        return name in txt and m is not None and int(m.group(1)) > 0

    @staticmethod
    def benign_ok(obj: dict) -> bool:
        b = obj.get("benign") or {}
        return bool(obj.get("health_ok") is True and b.get("ok") is True and b.get("status") == 200)

    def run_lab(self, candidate: Path | None) -> int:
        pkg_ok = self.check_artifacts()
        self.phase("package_build", pkg_ok, "artifact_check_failed")
        if not pkg_ok:
            self._finish()
            return 1
        source = FIXTURE if self.mechanism_mode else candidate
        assert source is not None
        pname = ("fix90048-" if self.mechanism_mode else "mod90048-") + uuid.uuid4().hex[:8]
        built = self.build_signed(self.vuln_work, source, pname, "candidate")
        self.phase("policy_build", built is not None, "signed_build_failed")
        if built is None and not self.mechanism_mode:
            self.phase("target_cleaned", True, "no_vm_booted")
            self._finish()
            return 1

        clean_ok = True
        vb = self.name_base + "-vb"
        vp = self.name_base + "-vp"
        fx = self.name_base + "-f"

        # 1. Baseline vulnerable run (fresh VM so KASAN single-shot fires)
        base_ok = False
        try:
            boot_ok = self.start_vm(self.vuln_work, vb, "vuln-base")
            self.phase("target_booted", boot_ok, "vuln_boot_failed")
            if boot_ok:
                b_obj, b_dm = self.probe(vb, "baseline", "both")
                base_ok = self.benign_ok(b_obj) and KASAN_MARKER in b_dm
                self.phase("baseline_vulnerable", base_ok, "ntfs3_oob_not_reproduced")
        finally:
            if vb in self.ssh_ports:
                clean_ok = self.cleanup_vm(self.vuln_work, vb, "vuln-base") and clean_ok

        # 2. Protected -> unload -> restored on a second fresh vulnerable VM
        if base_ok and built is not None:
            upatch, unload, _ = built
            try:
                if self.start_vm(self.vuln_work, vp, "vuln-pr"):
                    remote = f"/run/lsmshield-{pname}"
                    dl_ok = (self.ssh(vp, f"install -d -m 0700 {remote}", "policy-dir.log").returncode == 0
                             and self.scp(vp, upatch, f"{remote}/candidate.upatch", "upatch-copy.log")
                             and self.scp(vp, unload, f"{remote}/candidate.unload.upatch", "unload-copy.log"))
                    self.phase("artifact_delivery", dl_ok, "delivery_failed")
                    if dl_ok:
                        ld = self.ssh(vp, f"shirudo-runtime upatch load --report=- {remote}/candidate.upatch", "policy-load.log", 90)
                        st_ok, st_txt = self.status_ok(vp, "status-loaded.log")
                        loaded_ok = ld.returncode == 0 and st_ok and self.is_loaded(pname, st_txt)
                        self.phase("target_load_success", loaded_ok, "signed_load_failed")
                        if loaded_ok:
                            p_obj, p_dm = self.probe(vp, "under-policy", "both")
                            atk = p_obj.get("attack") or {}
                            blocked_ok = KASAN_MARKER not in p_dm and atk.get("status") == 403 and atk.get("errno") in (1, 13)
                            self.phase("poc_blocked", blocked_ok, "ntfs3_oob_not_blocked")
                            self.phase("normal_path", self.benign_ok(p_obj), "normal_ntfs_broken")
                            ul = self.ssh(vp, f"shirudo-runtime upatch unload --report=- {remote}/candidate.unload.upatch", "policy-unload.log", 90)
                            st2_ok, st2_txt = self.status_ok(vp, "status-unloaded.log")
                            ul_ok = ul.returncode == 0 and st2_ok and not self.is_loaded(pname, st2_txt)
                            self.phase("policy_unloaded", ul_ok, "unload_failed")
                            if ul_ok:
                                _, r_dm = self.probe(vp, "restored", "attack")
                                self.phase("baseline_restored", KASAN_MARKER in r_dm, "ntfs3_oob_not_restored")
            finally:
                if vp in self.ssh_ports:
                    clean_ok = self.cleanup_vm(self.vuln_work, vp, "vuln-pr") and clean_ok

        # 3. Fixed control (mechanism-only)
        if self.mechanism_mode:
            try:
                if self.start_vm(self.fixed_work, fx, "fixed"):
                    f_obj, f_dm = self.probe(fx, "fixed", "both")
                    atk_f = f_obj.get("attack") or {}
                    ok = self.benign_ok(f_obj) and KASAN_MARKER not in f_dm and atk_f.get("status") == 422
                    self.phase("fixed_control", ok, "fixed_control_failed")
                else:
                    self.phase("fixed_control", False, "fixed_boot_failed")
            finally:
                if fx in self.ssh_ports:
                    clean_ok = self.cleanup_vm(self.fixed_work, fx, "fixed") and clean_ok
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
    return Ntfs90048Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture).run_lab(args.candidate)


if __name__ == "__main__":
    raise SystemExit(main())
