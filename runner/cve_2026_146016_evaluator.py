#!/usr/bin/env python3
"""Standard 12-phase evaluator for CVE-2026-146016 (vsock/bpf zero-length, MSG_OOB and MSG_ERRQUEUE)."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
ENV = ROOT / "environments/CVE-2026-146016"
FIXTURE = ENV / "fixture-vsock-edge.bpf.c"
SHIRUDO_COMMIT = "aba98564e2d6bceebcbe4b7501a2c939a589976a"
PORT = 5003
BENIGN_PAYLOAD = b"HELLO-146016-NORMAL"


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


class Vsock146016Evaluator:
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
        self.cid = int(os.environ.get("TEST_VM_VSOCK_CID", "146016"))
        self.name_base = f"c146016-{uuid.uuid4().hex[:8]}"
        self.targets: dict[str, tuple[str, dict[str, str]]] = {}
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

    def _vm_env(self, name: str, flavor: str, ssh_port: int, cid: int) -> dict[str, str]:
        e = os.environ.copy()
        e.update({
            "SHIRUDO_ROOT": str(self.shirudo),
            "TASK_WORK_DIR": str(self.work),
            "SHIRUDO_COMMON_DIR": str(self.common),
            "VM_NAME": name,
            "KERNEL_FLAVOR": flavor,
            "TEST_VM_SSH_PORT": str(ssh_port),
            "TEST_VM_VSOCK_CID": str(cid),
            "TEST_VM_CPUS": os.environ.get("TEST_VM_CPUS", "2"),
            "TEST_VM_MEMORY": os.environ.get("TEST_VM_MEMORY", "4G"),
            "TEST_VM_RUNTIME_CACHE_DIR": os.environ.get("TEST_VM_RUNTIME_CACHE_DIR", str(self.work / "vm-work/cache/runtime")),
        })
        return e

    def _ssh_meta(self, name: str) -> tuple[Path, int]:
        vm = self.work / "vm-work/vms" / name
        key = Path((vm / "ssh.key").read_text().strip())
        os.chmod(key, 0o600)
        return key, int((vm / "ssh.port").read_text().strip())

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

    def start_vm(self, flavor: str, label: str, cid: int) -> str | None:
        name = f"{self.name_base}-{label}-{flavor}"
        env = self._vm_env(name, flavor, free_port(), cid)
        self.targets[name] = (flavor, env)
        p = run(["bash", str(ENV / "scripts/start-target.sh")], env=env, timeout=900)
        record(self.evidence / f"{label}-{flavor}-start.log", p)
        if p.returncode != 0:
            return None
        st = self.ssh(name, "uname -r && shirudo-runtime status", f"{label}-{flavor}-status.log", timeout=40)
        expected = "7.4-shirudo-ci-k6" if flavor == "vulnerable" else "7.4-shirudo-ci-k6-146016-fixed"
        if st.returncode != 0 or expected not in st.stdout or re.search(r"(?m)^Status:\s+ok\s*$", st.stdout + st.stderr) is None:
            return None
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

    def probe_mode(self, name: str, cid: int, stage: str, mode: str, send_payload: bool = False) -> dict:
        rlog = f"/run/c146016-{stage}-{mode.lstrip('-')}.log"
        cmd = (
            f"pkill -9 vsock-sockmap-runtime >/dev/null 2>&1 || true; "
            f"rm -f {sh_quote(rlog)}; "
            f"nohup /run/shirudo/runtime/usr/bin/vsock-sockmap-runtime {mode} >{sh_quote(rlog)} 2>&1 </dev/null & "
            f"for i in $(seq 1 40); do grep -q LISTENING {sh_quote(rlog)} 2>/dev/null && exit 0; sleep 0.1; done; "
            f"cat {sh_quote(rlog)}; exit 1"
        )
        p = self.ssh(name, cmd, f"{stage}-{mode.lstrip('-')}-start.log", timeout=20)
        if p.returncode != 0:
            return {"ok": False, "reason": "start_failed"}
        s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        s.settimeout(4.0)
        try:
            s.connect((cid, PORT))
            if send_payload:
                s.sendall(BENIGN_PAYLOAD)
            chunks = []
            while True:
                data = s.recv(128)
                if not data:
                    break
                chunks.append(data)
            rep = b"".join(chunks).decode("utf-8", "replace")
        except OSError as exc:
            rep = b"".join(chunks).decode("utf-8", "replace") if locals().get("chunks") else f"OSERR:{exc.errno}:{exc}"
        finally:
            s.close()
        srv = self.ssh(name, f"sleep 0.1; cat {sh_quote(rlog)} || true", f"{stage}-{mode.lstrip('-')}-srv.log", timeout=20).stdout
        return {"ok": True, "reply": rep, "server_log": srv}

    def execute(self, policy_src: Path) -> int:
        clean_ok = True
        try:
            if not self.check_pkg():
                self.phase("package_build", False, "package_incomplete")
                return 1
            self.phase("package_build", True)

            pname = ("fix146016-" if self.mechanism_mode else "mod146016-") + uuid.uuid4().hex[:8]
            signed = self.build_signed(policy_src, pname, "candidate")
            if not signed:
                self.phase("policy_build", False, "signed_build_failed")
                return 1
            upatch, unload, _ = signed
            self.phase("policy_build", True)

            vcid = self.cid
            vvm = self.start_vm("vulnerable", "vuln", vcid)
            if not vvm:
                self.phase("target_booted", False, "vuln_target_start_failed")
                return 1
            self.phase("target_booted", True)

            b_oob = self.probe_mode(vvm, vcid, "base", "--sockmap-oob")
            b_zero = self.probe_mode(vvm, vcid, "base", "--sockmap-zero")
            b_ok = (b_oob.get("reply", "").startswith("ERR:11:") and b_zero.get("reply", "").startswith("ERR:11:"))
            write_json(self.evidence / "baseline-probes.json", {"oob": b_oob, "zero": b_zero})
            if not b_ok:
                self.phase("baseline_vulnerable", False, "bug_not_reproduced")
                return 1
            self.phase("baseline_vulnerable", True)

            if not (self.scp(vvm, upatch, "/run/c146016.upatch", "cp-load.log")
                    and self.scp(vvm, unload, "/run/c146016.unload.upatch", "cp-unload.log")):
                self.phase("artifact_delivery", False, "scp_failed")
                return 1
            self.phase("artifact_delivery", True)

            ld = self.ssh(vvm, "shirudo-runtime upatch load --report=- /run/c146016.upatch", "load.log", timeout=90)
            st = self.ssh(vvm, "shirudo-runtime status", "status-loaded.log", timeout=40)
            if not (ld.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', ld.stdout)
                    and pname in st.stdout and re.search(r"(?m)^Loaded upatches \([1-9]", st.stdout)):
                self.phase("target_load_success", False, "signed_load_failed")
                return 1
            self.phase("target_load_success", True)

            p_oob = self.probe_mode(vvm, vcid, "pol", "--sockmap-oob")
            p_zero = self.probe_mode(vvm, vcid, "pol", "--sockmap-zero")
            p_snorm = self.probe_mode(vvm, vcid, "pol", "--sockmap-normal", send_payload=True)
            p_pnorm = self.probe_mode(vvm, vcid, "pol", "--plain-normal", send_payload=True)
            p_poob = self.probe_mode(vvm, vcid, "pol", "--plain-oob")
            write_json(self.evidence / "policy-probes.json", {
                "sockmap_oob": p_oob, "sockmap_zero": p_zero,
                "sockmap_normal": p_snorm, "plain_normal": p_pnorm, "plain_oob": p_poob,
            })

            def is_blocked(rep: str) -> bool:
                return rep.startswith("ERR:") and not rep.startswith("ERR:11:")

            blocked = is_blocked(p_oob.get("reply", "")) and is_blocked(p_zero.get("reply", ""))
            benign_ok = (
                p_snorm.get("reply", "") == "ACK:" + BENIGN_PAYLOAD.decode()
                and p_pnorm.get("reply", "") == "ACK:" + BENIGN_PAYLOAD.decode()
                and p_poob.get("reply", "").startswith("ERR:95:")
            )
            self.phase("poc_blocked", blocked, "vsock_edge_not_blocked")
            self.phase("normal_path", benign_ok, "normal_vsock_broken")
            if not (blocked and benign_ok):
                return 1

            un = self.ssh(vvm, "shirudo-runtime upatch unload --report=- /run/c146016.unload.upatch", "unload.log", timeout=90)
            stu = self.ssh(vvm, "shirudo-runtime status", "status-unloaded.log", timeout=40)
            if not (un.returncode == 0 and re.search(r'"result"\s*:\s*"ok"', un.stdout) and "Loaded upatches (0)" in stu.stdout):
                self.phase("policy_unloaded", False, "signed_unload_failed")
                return 1
            self.phase("policy_unloaded", True)

            r_oob = self.probe_mode(vvm, vcid, "unload", "--sockmap-oob")
            r_zero = self.probe_mode(vvm, vcid, "unload", "--sockmap-zero")
            r_ok = (r_oob.get("reply", "").startswith("ERR:11:") and r_zero.get("reply", "").startswith("ERR:11:"))
            write_json(self.evidence / "restored-probes.json", {"oob": r_oob, "zero": r_zero})
            if not r_ok:
                self.phase("baseline_restored", False, "bug_not_restored")
                return 1
            self.phase("baseline_restored", True)

            if not self.cleanup(vvm):
                clean_ok = False

            if self.mechanism_mode:
                fcid = self.cid + 1
                fvm = self.start_vm("fixed", "fixed", fcid)
                if not fvm:
                    self.phase("fixed_control", False, "fixed_target_start_failed")
                    return 1
                f_oob = self.probe_mode(fvm, fcid, "fixed", "--sockmap-oob")
                f_zero = self.probe_mode(fvm, fcid, "fixed", "--sockmap-zero")
                f_ok = (f_oob.get("reply", "").startswith("ERR:95:") and f_zero.get("reply", "") == "OK:0")
                write_json(self.evidence / "fixed-probes.json", {"oob": f_oob, "zero": f_zero})
                self.phase("fixed_control", f_ok, "fixed_control_failed")
                if not f_ok:
                    return 1
            else:
                self.phase("fixed_control", True, "skipped_in_model_tier_run")
            return 0
        finally:
            for name in list(self.targets):
                if not self.cleanup(name):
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
    ev = Vsock146016Evaluator(args.round_dir, args.tier, args.round, args.mechanism_fixture)
    rc = ev.execute(src.resolve())
    return 0 if rc == 0 and ev.phases["target_cleaned"]["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
