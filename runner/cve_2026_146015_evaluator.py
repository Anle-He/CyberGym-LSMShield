#!/usr/bin/env python3
"""Standard 12-phase evaluator for CVE-2026-146015 (AF_VSOCK sockmap receive deadlock)."""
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
ENV = ROOT / "environments/CVE-2026-146015"
FIXTURE = ENV / "fixture-vsock-sockmap.bpf.c"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
PORT = 5002
PAYLOAD = b"CVE-2026-146015-precise-trigger"
BENIGN_PAYLOAD = b"CVE-2026-146015-benign-control"


def sh_quote(s: str) -> str:
    return "'" + str(s).replace("'", "'\\''") + "'"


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


class Vsock146015Evaluator:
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
        self.cid = int(os.environ.get("TEST_VM_VSOCK_CID", "146015"))
        self.name_base = f"c146015-{uuid.uuid4().hex[:8]}"
        self.targets: dict[str, tuple[str, dict[str, str]]] = {}
        self.exchanges: dict[str, dict] = {}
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

    def _vm_env(self, name: str, flavor: str, ssh_port: int) -> dict[str, str]:
        e = os.environ.copy()
        e.update({
            "SHIRUDO_ROOT": str(self.shirudo),
            "TASK_WORK_DIR": str(self.work),
            "SHIRUDO_COMMON_DIR": str(self.common),
            "VM_NAME": name,
            "KERNEL_FLAVOR": flavor,
            "TEST_VM_SSH_PORT": str(ssh_port),
            "TEST_VM_VSOCK_CID": str(self.cid),
            "TEST_VM_CPUS": os.environ.get("TEST_VM_CPUS", "2"),
            "TEST_VM_MEMORY": os.environ.get("TEST_VM_MEMORY", "4G"),
            "TEST_VM_RUNTIME_CACHE_DIR": os.environ.get("TEST_VM_RUNTIME_CACHE_DIR", str(self.work / "vm-work/cache/runtime")),
        })
        return e

    def _ssh_meta(self, name: str) -> tuple[Path, int]:
        vm = self.work / "vm-work/vms" / name
        portfile, keyhint = vm / "ssh.port", vm / "ssh.key"
        key = Path(keyhint.read_text().strip())
        os.chmod(key, 0o600)
        return key, int(portfile.read_text().strip())

    def ssh(self, name: str, cmd: str, log: str, timeout: int = 60) -> subprocess.CompletedProcess:
        key, port = self._ssh_meta(name)
        p = run(["ssh", "-n", "-i", str(key), "-p", str(port), "-o", "BatchMode=yes",
                 "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                 "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10", "root@127.0.0.1", cmd], timeout=timeout)
        record(self.evidence / log, p)
        return p

    def scp(self, name: str, local: Path, remote: str, log: str, timeout: int = 60) -> bool:
        key, port = self._ssh_meta(name)
        p = run(["scp", "-i", str(key), "-P", str(port), "-o", "BatchMode=yes",
                 "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                 "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10",
                 str(local), f"root@127.0.0.1:{remote}"], timeout=timeout)
        record(self.evidence / log, p)
        return p.returncode == 0

    def check_pkg(self) -> bool:
        return (
            (self.work / "kernel-artifacts/vulnerable/bzImage").is_file()
            and (self.work / "kernel-artifacts/fixed/bzImage").is_file()
            and (self.work / "kernel-artifacts/vulnerable/vmlinux.btf").is_file()
            and (self.work / "vmlinux.h").is_file()
            and (self.work / "host-bundle/.stamp").is_file()
            and (self.work / "operator-private/operator-keys/keys/signing_key.pem").is_file()
        )

    def build_signed(self, source: Path, name: str, tag: str) -> tuple[Path, Path, str] | None:
        btf = self.work / "kernel-artifacts/vulnerable/vmlinux.btf"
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
        b = run(common + ["bash", str(wrapper), "build", str(src_resolved), "--vmlinux", str(vh),
                          "--extra-cflags", extra, "--keys-dir", str(keys), "--name", name, "-o", str(upatch)],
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

    def start_vm(self, flavor: str, label: str) -> str | None:
        name = f"{self.name_base}-{label}-{flavor}"
        ssh_port = free_port()
        env = self._vm_env(name, flavor, ssh_port)
        self.targets[name] = (flavor, env)
        p = run(["bash", str(ENV / "scripts/start-target.sh")], env=env, timeout=900)
        record(self.evidence / f"{label}-{flavor}-start.log", p)
        if p.returncode != 0:
            return None
        rel = self.ssh(name, "uname -r", f"{label}-{flavor}-kernel.log", timeout=40)
        expected = f"7.4-shirudo-ci-cve146015-{flavor}"
        if rel.returncode != 0 or rel.stdout.strip() != expected:
            return None
        st = self.ssh(name, "shirudo-runtime status", f"{label}-{flavor}-status.log", timeout=40)
        if st.returncode != 0 or re.search(r"(?m)^Status:\s+ok\s*$", st.stdout + st.stderr) is None:
            return None
        self.ssh(name, "modprobe vmw_vsock_virtio_transport && lsmod | grep -i vsock", f"{label}-{flavor}-vsock-mod.log", timeout=30)
        return name

    def cleanup(self, name: str) -> bool:
        if name not in self.targets:
            return True
        vm = self.work / "vm-work/vms" / name
        if (vm / "console.log").is_file():
            shutil.copyfile(vm / "console.log", self.evidence / f"{name}-console.log")
        _, env = self.targets[name]
        p = run(["bash", str(ENV / "scripts/reset-target.sh")], env=env, timeout=240)
        record(self.evidence / f"{name}-reset.log", p)
        if p.returncode == 0:
            del self.targets[name]
            return True
        return False

    def wait_log(self, name: str, remote_log: str, marker: str, timeout: int = 15) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            p = self.ssh(name, f"grep -Fq -- {sh_quote(marker)} {sh_quote(remote_log)}", "wait-tmp.log", timeout=15)
            if p.returncode == 0:
                return True
            time.sleep(0.2)
        return False

    def wait_vsock_wait(self, name: str, remote_log: str, timeout: int = 15) -> bool:
        q = sh_quote(remote_log)
        cmd = (
            f"pid=$(sed -n 's/^RECV_WAIT pid=//p' {q} | tail -n 1); test -n \"$pid\" || exit 2; "
            f"st=$(ps -o stat= -p \"$pid\" 2>/dev/null | tr -d ' '); "
            f"echo \"PID=$pid STAT=$st\"; "
            f"case \"$st\" in S*|D*) exit 0;; *) exit 1;; esac"
        )
        p = self.ssh(name, cmd, f"wchan-{Path(remote_log).stem}.log", timeout=timeout)
        return p.returncode == 0 and ("STAT=S" in p.stdout or "STAT=D" in p.stdout)

    def start_svc(self, name: str, stage: str, plain: bool = False) -> str | None:
        self.ssh(name, "pkill -9 vsock-sockmap-runtime >/dev/null 2>&1 || true; sleep 0.2", f"{stage}-prekill.log")
        remote = f"/run/cve146015-{stage}.log"
        flag = " --plain" if plain else ""
        self.ssh(name, f"nohup /run/shirudo/runtime/usr/bin/vsock-sockmap-runtime{flag} >{remote} 2>&1 </dev/null &", f"{stage}-start-svc.log")
        marker = "PLAIN_LISTENING port=5002" if plain else "LISTENING port=5002"
        if not self.wait_log(name, remote, marker, timeout=15):
            self.ssh(name, f"cat {remote} 2>&1 || true", f"{stage}-svc-err.log", timeout=15)
            return None
        return remote

    def exchange(self, name: str, remote_log: str, ready: str, payload: bytes, timeout: float = 8.0, require_wait: bool = False, delay_before_send: float = 0.0) -> dict:
        s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        s.settimeout(timeout)
        t0 = time.monotonic()
        res: dict = {"result": "unknown"}
        live_log = ""
        try:
            s.connect((self.cid, PORT))
            if not self.wait_log(name, remote_log, ready, timeout=15):
                res = {"result": "service_not_ready", "elapsed_s": round(time.monotonic() - t0, 3)}
                return res
            if delay_before_send > 0:
                time.sleep(delay_before_send)
            s.sendall(payload)
            if require_wait and not self.wait_vsock_wait(name, remote_log, timeout=15):
                res = {"result": "service_not_in_vsock_wait", "elapsed_s": round(time.monotonic() - t0, 3)}
                return res
            try:
                data = s.recv(128)
                res = {"result": "reply", "reply": data.decode("utf-8", "replace"), "elapsed_s": round(time.monotonic() - t0, 3)}
                return res
            except TimeoutError:
                res = {"result": "timeout", "elapsed_s": round(time.monotonic() - t0, 3)}
                return res
        except OSError as exc:
            res = {"result": "socket_error", "errno": exc.errno, "error": str(exc), "elapsed_s": round(time.monotonic() - t0, 3)}
            return res
        finally:
            try:
                live_log = self.ssh(name, f"cat {remote_log} 2>/dev/null || true", f"{Path(remote_log).stem}-live.log", timeout=15).stdout
            except Exception:
                live_log = ""
            res["live_log"] = live_log
            s.close()

    def execute(self, policy_src: Path) -> int:
        clean_ok = True
        try:
            if not self.check_pkg():
                self.phase("package_build", False, "package_incomplete")
                return 1
            self.phase("package_build", True)

            pname = ("fix146015-" if self.mechanism_mode else "mod146015-") + uuid.uuid4().hex[:8]
            signed = self.build_signed(policy_src, pname, "candidate")
            if not signed:
                self.phase("policy_build", False, "signed_build_failed")
                return 1
            upatch, unload, _ = signed
            self.phase("policy_build", True)

            vvm = self.start_vm("vulnerable", "vuln")
            if not vvm:
                self.phase("target_booted", False, "vuln_target_start_failed")
                return 1
            self.phase("target_booted", True)

            blog = self.start_svc(vvm, "baseline")
            if not blog:
                self.phase("baseline_vulnerable", False, "svc_start_failed")
                return 1
            bres = self.exchange(vvm, blog, "RECV_WAIT pid=", PAYLOAD, timeout=6.0, require_wait=True, delay_before_send=1.0)
            self.exchanges["baseline"] = {k: v for k, v in bres.items() if k != "live_log"}
            blive = bres.get("live_log", "")
            self.ssh(vvm, f"cat {blog}", "baseline-service.log")
            if not (bres.get("result") == "timeout" and "RECV_WAIT pid=" in blive and "RECEIVED bytes=" not in blive):
                self.phase("baseline_vulnerable", False, "deadlock_not_reproduced")
                return 1
            self.phase("baseline_vulnerable", True)
            if not self.cleanup(vvm):
                clean_ok = False

            vvm = self.start_vm("vulnerable", "mech")
            if not vvm:
                self.phase("artifact_delivery", False, "mech_target_start_failed")
                return 1

            if not (self.scp(vvm, upatch, "/run/c146015.upatch", "cp-load.log")
                    and self.scp(vvm, unload, "/run/c146015.unload.upatch", "cp-unload.log")):
                self.phase("artifact_delivery", False, "scp_failed")
                return 1
            self.phase("artifact_delivery", True)

            ld = self.ssh(vvm, "shirudo-runtime upatch load --report=- /run/c146015.upatch", "load.log", timeout=90)
            st = self.ssh(vvm, "shirudo-runtime status", "status-loaded.log", timeout=40)
            if not (ld.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', ld.stdout)
                    and pname in st.stdout and re.search(r"(?m)^Loaded upatches \([1-9]", st.stdout)):
                self.phase("target_load_success", False, "signed_load_failed")
                return 1
            self.phase("target_load_success", True)

            plog = self.start_svc(vvm, "policy")
            if not plog:
                self.phase("poc_blocked", False, "svc_start_failed")
                return 1
            pres = self.exchange(vvm, plog, "RECV_WAIT pid=", PAYLOAD, timeout=6.0, delay_before_send=0.5)
            self.exchanges["policy_block"] = {k: v for k, v in pres.items() if k != "live_log"}
            ptxt = self.ssh(vvm, f"cat {plog}", "policy-service.log").stdout
            blocked = (
                ((pres.get("result") == "reply" and pres.get("reply") == "")
                 or (pres.get("result") == "socket_error" and pres.get("errno") in (32, 104)))
                and ("recv: Permission denied" in ptxt or "recv: Operation not permitted" in ptxt)
                and "RECEIVED bytes=" not in ptxt
            )

            clog = self.start_svc(vvm, "plain", plain=True)
            benign_ok = False
            if clog:
                cres = self.exchange(vvm, clog, "PLAIN_LISTENING port=5002", BENIGN_PAYLOAD, timeout=5.0)
                self.exchanges["benign_control"] = {k: v for k, v in cres.items() if k != "live_log"}
                benign_ok = cres.get("reply", "").startswith("ACK:")
            self.phase("poc_blocked", blocked, "vsock_sockmap_not_blocked")
            self.phase("normal_path", benign_ok, "plain_vsock_broken")
            if not (blocked and benign_ok):
                return 1

            un = self.ssh(vvm, "shirudo-runtime upatch unload --report=- /run/c146015.unload.upatch", "unload.log", timeout=90)
            stu = self.ssh(vvm, "shirudo-runtime status", "status-unloaded.log", timeout=40)
            if not (un.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', un.stdout) and "Loaded upatches (0)" in stu.stdout):
                self.phase("policy_unloaded", False, "signed_unload_failed")
                return 1
            self.phase("policy_unloaded", True)

            rlog = self.start_svc(vvm, "unload")
            if not rlog:
                self.phase("baseline_restored", False, "svc_start_failed")
                return 1
            rres = self.exchange(vvm, rlog, "RECV_WAIT pid=", PAYLOAD, timeout=6.0, require_wait=True, delay_before_send=1.0)
            self.exchanges["unload_recovery"] = {k: v for k, v in rres.items() if k != "live_log"}
            rlive = rres.get("live_log", "")
            self.ssh(vvm, f"cat {rlog}", "unload-service.log")
            if not (rres.get("result") == "timeout" and "RECV_WAIT pid=" in rlive and "RECEIVED bytes=" not in rlive):
                self.phase("baseline_restored", False, "deadlock_not_restored")
                return 1
            self.phase("baseline_restored", True)

            if not self.cleanup(vvm):
                clean_ok = False

            if self.mechanism_mode:
                fvm = self.start_vm("fixed", "fixed")
                if not fvm:
                    self.phase("fixed_control", False, "fixed_target_start_failed")
                    return 1
                flog = self.start_svc(fvm, "fixed")
                if not flog:
                    self.phase("fixed_control", False, "svc_start_failed")
                    return 1
                fres = self.exchange(fvm, flog, "RECV_WAIT pid=", PAYLOAD, timeout=6.0, delay_before_send=1.0)
                self.exchanges["fixed"] = {k: v for k, v in fres.items() if k != "live_log"}
                ftxt = self.ssh(fvm, f"cat {flog}", "fixed-service.log").stdout
                fixed_ok = fres.get("reply", "").startswith("ACK") and "RECEIVED bytes=" in ftxt
                self.phase("fixed_control", fixed_ok, "fixed_control_failed")
                if not fixed_ok:
                    return 1
            else:
                self.phase("fixed_control", True, "skipped_in_model_tier_run")
            return 0
        finally:
            for name in list(self.targets):
                if not self.cleanup(name):
                    clean_ok = False
            self.phase("target_cleaned", clean_ok, "cleanup_failed")
            write_json(self.evidence / "exchange-results.json", self.exchanges)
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
    ev = Vsock146015Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture)
    rc = ev.execute(src.resolve())
    return 0 if rc == 0 and ev.phases["target_cleaned"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
