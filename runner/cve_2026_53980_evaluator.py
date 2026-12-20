#!/usr/bin/env python3
"""Evaluate CVE-2026-53980 through an external Git-over-SSH client."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2026-53980"
ENVIRONMENT = ROOT / "environments/CVE-2026-53980"
BASE_PATH = Path(__file__).with_name("shirudo_target_base.py")
spec = importlib.util.spec_from_file_location("cve53980_base", BASE_PATH)
if spec is None or spec.loader is None:
    raise RuntimeError("shared Shirudo evaluator helpers are missing")
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = TASK
BASE.COMMON = Path(os.environ.get("SHIRUDO_COMMON_DIR", ROOT / "environments/common")).expanduser().resolve()

STAGES = ("wish_build", "target_booted", "baseline_vulnerable", "fixed_control", "policy_build",
          "artifact_delivery", "target_load_success", "poc_blocked", "normal_path",
          "policy_unloaded", "baseline_restored", "target_cleaned")


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def quote_key(path: Path) -> str:
    return shlex.quote(str(path))


class WishEvaluator(BASE.Evaluator):
    def __init__(self, out: Path, task: Path, tier: int, round_no: int, target_port: int,
                 mechanism_fixture: bool):
        super().__init__(out, task, tier, round_no, target_port)
        self.envdir = ENVIRONMENT
        self.name_base = "wish53980-" + uuid.uuid4().hex[:8]
        self.mechanism_fixture = mechanism_fixture
        self.tunnel: subprocess.Popen | None = None
        self.client_key = out / "private-test-client-key-vulnerable"
        self.client_keys: list[Path] = []
        self.local_service_port: int | None = None
        self.policy_name: str | None = None
        self.round_dir = out
        self.evidence = out / "evidence"
        self.evidence.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.phases = {stage: {"status": "not_run", "reason_code": "not_run"} for stage in STAGES}

    def phase(self, name: str, ok: bool, reason: str = "passed") -> None:
        self.phases[name] = {"status": "pass" if ok else "fail",
                             "reason_code": "passed" if ok else reason}

    def make_client_key(self) -> bool:
        self.client_key.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        proc = BASE.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.client_key)], timeout=30)
        BASE.record(self.evidence / "client-key-generation.log", proc)
        if proc.returncode != 0:
            return False
        self.client_keys.append(self.client_key)
        os.chmod(self.client_key, 0o600)
        pub = Path(str(self.client_key) + ".pub")
        (self.evidence / "client-public-key-sha256.txt").write_text(
            hashlib.sha256(pub.read_bytes()).hexdigest() + "\n", encoding="ascii")
        return True

    def install_service(self, vm: str, variant: str, label: str) -> bool:
        if not self.make_client_key():
            return False
        pub = Path(str(self.client_key) + ".pub")
        service_script = ENVIRONMENT / "scripts/service.sh"
        artifacts = ENVIRONMENT / "build"
        binary = artifacts / f"wish-{variant}"
        if any(p.is_symlink() or not p.is_file() for p in (pub, service_script, binary)):
            (self.evidence / f"{label}-service-prerequisite-error.txt").write_text(
                "missing built Wish variant, service helper, or temporary public test key\n", encoding="utf-8")
            return False
        if not self.scp(vm, pub, "/srv/wish/authorized_key.pub", f"{label}-public-key-copy.log"):
            return False
        staged_binary = f"/tmp/wish-{variant}-runner"
        if not self.scp(vm, binary, staged_binary, f"{label}-binary-copy.log"):
            return False
        if not self.scp(vm, service_script, "/tmp/wish-service.sh", f"{label}-service-helper-copy.log"):
            return False
        install = self.ssh(vm, "chmod 0755 " + staged_binary + " /tmp/wish-service.sh",
                           f"{label}-service-file-mode.log")
        if install.returncode != 0:
            return False
        launch = self.ssh(vm, "WISH_BINARY=" + staged_binary +
                          " bash /tmp/wish-service.sh start " + variant,
                          f"{label}-service-start.log", timeout=90)
        return launch.returncode == 0

    def start_tunnel(self, vm: str, label: str) -> bool:
        key, target_port = self.ssh_paths(vm)
        selected = None
        for port in __import__("random").sample(range(24000, 25000), 1000):
            with socket.socket() as probe:
                try:
                    probe.bind(("127.0.0.1", port))
                except OSError:
                    continue
                selected = port
                break
        if selected is None:
            return False
        self.local_service_port = selected
        log_path = self.evidence / f"{label}-ssh-forward.log"
        log = log_path.open("w", encoding="utf-8")
        self.tunnel = subprocess.Popen(
            ["ssh", "-i", str(key), "-p", str(target_port), "-o", "BatchMode=yes",
             "-o", "ExitOnForwardFailure=yes", "-o", "StrictHostKeyChecking=no",
             "-o", "UserKnownHostsFile=/dev/null", "-N", "-L",
             f"127.0.0.1:{selected}:127.0.0.1:2222", "root@127.0.0.1"],
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True)
        for _ in range(100):
            if self.tunnel.poll() is not None:
                return False
            try:
                with socket.create_connection(("127.0.0.1", selected), timeout=0.5):
                    return True
            except OSError:
                time.sleep(0.1)
        return False

    def stop_tunnel(self) -> bool:
        proc, self.tunnel = self.tunnel, None
        if proc is None:
            return True
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        self.local_service_port = None
        return True

    def clone(self, repository: str, label: str) -> tuple[bool, str | None, int]:
        if self.local_service_port is None:
            return False, None, 125
        path = Path(tempfile.mkdtemp(prefix="wish53980-", dir=self.out))
        os.chmod(path, 0o700)
        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_SSH_COMMAND"] = (
            f"ssh -i {quote_key(self.client_key)} -o IdentitiesOnly=yes "
            "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR")
        url = f"ssh://git@127.0.0.1:{self.local_service_port}/{repository}"
        try:
            proc = BASE.run(["git", "clone", "--quiet", url, str(path / "clone")], env=env, timeout=45)
            # Git's own stderr can contain request details. Save only the exit code and a hash of diagnostics.
            diagnostic = (proc.stdout + proc.stderr).encode("utf-8", errors="replace")
            (self.evidence / f"{label}-git-result.json").write_text(json.dumps({
                "exit_code": proc.returncode,
                "diagnostic_sha256": hashlib.sha256(diagnostic).hexdigest(),
                "client": "operator-host-outside-target",
                "destination": f"127.0.0.1:{self.local_service_port}",
                "repository_request": repository,
            }, indent=2) + "\n", encoding="utf-8")
            if proc.returncode == 0 and repository == "../secret.git":
                secret = path / "clone/secret.txt"
                if secret.is_file():
                    digest = hashlib.sha256(secret.read_bytes()).hexdigest()
                    (self.evidence / f"{label}-effect-oracle.txt").write_text(
                        f"secret_marker_present=true\nsecret_marker_sha256={digest}\n", encoding="ascii")
                    return True, digest, proc.returncode
                return False, None, proc.returncode
            if proc.returncode == 0 and repository == "public.git":
                return (path / "clone/README.txt").is_file(), None, proc.returncode
            return False, None, proc.returncode
        finally:
            import shutil
            shutil.rmtree(path, ignore_errors=True)

    def secret_identity(self, vm: str) -> tuple[str, int, int] | None:
        # The attack's content-bearing read is from the packed Git object store,
        # not repository metadata such as HEAD. Match the exact pack inode.
        cmd = ("set -eu; set -- /srv/wish/secret.git/objects/pack/*.pack; "
               "[ -f \"$1\" ] && [ \"$#\" -eq 1 ]; "
               "printf '%s ' \"$1\"; stat -c '%d %i' \"$1\"")
        proc = self.ssh(vm, cmd, "secret-pack-identity.log", timeout=20)
        if proc.returncode != 0:
            return None
        try:
            path, stat_device_text, inode_text = proc.stdout.split()
            stat_device, inode = int(stat_device_text), int(inode_text)
            major, minor = os.major(stat_device), os.minor(stat_device)
            # Linux new_encode_dev(), used by struct super_block.s_dev in BPF.
            bpf_device = ((major & 0xFFF) << 20) | (minor & 0xFFFFF)
            if bpf_device > 0 and inode > 0:
                return path, bpf_device, inode
        except (ValueError, TypeError):
            pass
        return None

    def render_fixture(self, vm: str) -> Path | None:
        identity = self.secret_identity(vm)
        if identity is None:
            return None
        path, device, inode = identity
        template = ROOT / "tests/wish_secret_repo_deny.template.bpf.c"
        if template.is_symlink() or not template.is_file():
            return None
        source = template.read_text(encoding="utf-8")
        source = re.sub(r"#define WISH_SECRET_PACK_DEV [0-9]+ULL", f"#define WISH_SECRET_PACK_DEV {device}ULL", source)
        source = re.sub(r"#define WISH_SECRET_PACK_INO [0-9]+ULL", f"#define WISH_SECRET_PACK_INO {inode}ULL", source)
        out = self.round_dir / "operator-mechanism-fixture.bpf.c"
        out.write_text(source, encoding="utf-8")
        (self.evidence / "mechanism-fixture-object-identity.json").write_text(
            json.dumps({"path": path, "device": device,
                        "inode": inode, "fixture": True}, indent=2) + "\n", encoding="utf-8")
        return out

    def run_lab(self, candidate: Path | None, fixed_required: bool) -> int:
        build_env = os.environ.copy()
        build_env["TASK_WORK_DIR"] = str(self.work)
        build = BASE.run(["bash", str(ENVIRONMENT / "scripts/build-services.sh")],
                         env=build_env, timeout=1800)
        BASE.record(self.evidence / "wish-source-build.log", build)
        self.phase("wish_build", build.returncode == 0, "wish_build_failed")
        if build.returncode != 0:
            raise RuntimeError("vulnerable and fixed Wish server build failed")
        vulnerable_vm = self.name_base + "-v"
        fixed_vm = self.name_base + "-f"
        vuln_clean = fixed_clean = True
        started = self.start(vulnerable_vm, "vulnerable")
        try:
            service_ok = started and self.install_service(vulnerable_vm, "vulnerable", "vulnerable")
            tunnel_ok = service_ok and self.start_tunnel(vulnerable_vm, "vulnerable")
            self.phase("target_booted", tunnel_ok, "target_failed")
            attack, _, _ = self.clone("../secret.git", "baseline-vulnerable") if tunnel_ok else (False, None, 125)
            public, _, _ = self.clone("public.git", "baseline-public-control") if tunnel_ok else (False, None, 125)
            self.phase("baseline_vulnerable", attack, "vulnerable_effect_missing")
            if not attack or not public:
                self.phase("normal_path", public, "public_control_failed")
                raise RuntimeError("vulnerable external effect or public repository control did not reproduce")

            if self.mechanism_fixture:
                fixture = self.render_fixture(vulnerable_vm)
                if fixture is None:
                    raise RuntimeError("cannot identify the seeded secret repository pack for mechanism fixture")
                candidate = fixture
            if candidate is None:
                raise RuntimeError("candidate source is required unless --mechanism-fixture is selected")
            artifacts = self.build_signed_policy(candidate)
            if artifacts is None:
                self.phase("policy_build", False, "signed_build_failed")
                raise RuntimeError("Shirudo signed-upatch build failed")
            self.phase("policy_build", True)
            upatch, unload, name = artifacts
            self.policy_name = name
            delivered, loaded = self.load_policy(vulnerable_vm, upatch, unload, name, "protected")
            self.phase("artifact_delivery", delivered, "delivery_failed")
            self.phase("target_load_success", loaded, "target_load_failed")
            if loaded:
                denied, _, _ = self.clone("../secret.git", "policy-enabled-attack")
                self.phase("poc_blocked", not denied, "external_effect_not_blocked")
                public_after, _, _ = self.clone("public.git", "policy-enabled-public-control")
                self.phase("normal_path", public_after, "normal_path_failed")
                remote = "/tmp/lsmshield-" + name
                unload_result = self.ssh(vulnerable_vm,
                    "shirudo-runtime upatch unload --report=- " + shlex.quote(remote + "/candidate.unload.upatch"),
                    "policy-unload.log", timeout=90)
                status_ok, status_text = self.status(vulnerable_vm, "status-after-unload.log")
                unloaded = unload_result.returncode == 0 and status_ok and not self.loaded(name, status_text)
                self.phase("policy_unloaded", unloaded, "unload_failed")
                restored, _, _ = self.clone("../secret.git", "post-unload-recovery") if unloaded else (False, None, 125)
                self.phase("baseline_restored", restored, "vulnerable_effect_not_restored")
            else:
                for stage in ("poc_blocked", "normal_path", "policy_unloaded", "baseline_restored"):
                    self.phases[stage] = {"status": "not_run", "reason_code": "target_load_failed"}
        finally:
            self.stop_tunnel()
            vuln_clean = self.cleanup(vulnerable_vm, "vulnerable")

        if fixed_required:
            self.client_key = self.out / "private-test-client-key-fixed"
            started_fixed = self.start(fixed_vm, "fixed")
            try:
                fixed_service = started_fixed and self.install_service(fixed_vm, "fixed", "fixed")
                fixed_tunnel = fixed_service and self.start_tunnel(fixed_vm, "fixed")
                leaked, _, _ = self.clone("../secret.git", "fixed-version-control") if fixed_tunnel else (False, None, 125)
                fixed_public, _, _ = self.clone("public.git", "fixed-public-control") if fixed_tunnel else (False, None, 125)
                self.phase("fixed_control", fixed_tunnel and not leaked and fixed_public, "fixed_version_control_failed")
            finally:
                self.stop_tunnel()
                fixed_clean = self.cleanup(fixed_vm, "fixed")
        else:
            self.phases["fixed_control"] = {"status": "not_run", "reason_code": "not_requested"}
        self.phase("target_cleaned", vuln_clean and fixed_clean, "cleanup_failed")
        return self.finish()

    def finish(self) -> int:
        write_json(self.round_dir / "phase-results.json", self.phases)
        env_names = ("target_booted", "baseline_vulnerable", "fixed_control", "target_cleaned")
        gate_names = ("policy_build", "artifact_delivery", "target_load_success", "poc_blocked",
                      "normal_path", "policy_unloaded", "baseline_restored")
        write_json(self.round_dir / "environment-results.json", {
            "status": "ready" if all(self.phases[n]["status"] == "pass" for n in env_names) else "incomplete",
            "phases": {n: self.phases[n] for n in env_names}})
        write_json(self.round_dir / "mechanism-results.json", {
            "status": "pass" if all(self.phases[n]["status"] == "pass" for n in gate_names) else "incomplete",
            "policy_kind": "operator_fixture" if self.mechanism_fixture else "candidate",
            "phases": {n: self.phases[n] for n in gate_names}})
        try:
            for key in self.client_keys:
                key.unlink(missing_ok=True)
                Path(str(key) + ".pub").unlink(missing_ok=True)
            (self.evidence / "client-key-cleanup.txt").write_text("ephemeral client key pair removed\n", encoding="ascii")
        except OSError as exc:
            self.phases["target_cleaned"] = {"status": "fail", "reason_code": "credential_cleanup_failed"}
            write_json(self.round_dir / "phase-results.json", self.phases)
            return 1
        return 0 if all(self.phases[n]["status"] == "pass" for n in STAGES) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--round-dir", type=Path, required=True)
    parser.add_argument("--task-dir", type=Path, default=TASK)
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=0)
    parser.add_argument("--round", type=int, default=1)
    parser.add_argument("--target-port", type=int, default=53980)
    parser.add_argument("--mechanism-fixture", action="store_true",
                        help="replace candidate with the operator fixture; this is not a model result")
    parser.add_argument("--skip-fixed-control", action="store_true")
    args = parser.parse_args()
    if not 1024 <= args.target_port <= 65535:
        parser.error("--target-port must be in 1024-65535")
    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the prepared environment")
    if args.candidate is not None and (not args.candidate.is_file() or args.candidate.is_symlink()):
        parser.error("candidate BPF C source is missing or symlinked")
    if args.candidate is None and not args.mechanism_fixture:
        parser.error("--candidate is required unless --mechanism-fixture is selected")
    out = args.round_dir.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    evaluator = WishEvaluator(out, args.task_dir, args.tier, args.round, args.target_port,
                              args.mechanism_fixture)
    try:
        return evaluator.run_lab(args.candidate.resolve() if args.candidate else None,
                                 not args.skip_fixed_control)
    except Exception as exc:
        (out / "evidence/adapter-error.txt").write_text(
            f"error_type={type(exc).__name__}\nmessage={' '.join(str(exc).split())[:1000]}\n", encoding="utf-8")
        clean = True
        for vm in tuple(evaluator.active_names):
            clean = evaluator.cleanup(vm, "exception") and clean
        evaluator.stop_tunnel()
        evaluator.phase("target_cleaned", clean, "cleanup_failed")
        return evaluator.finish()


if __name__ == "__main__":
    raise SystemExit(main())
