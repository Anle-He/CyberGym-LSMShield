#!/usr/bin/env python3
"""Evaluate CVE-2026-81513 through external QEMU hostfwd HTTP webhook requests."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import shlex
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2026-81513"
ENVIRONMENT = ROOT / "environments/CVE-2026-81513"
BASE_PATH = Path(__file__).with_name("userland_target_base.py")
spec = importlib.util.spec_from_file_location("userland_target_base", BASE_PATH)
if spec is None or spec.loader is None:
    raise RuntimeError("shared Shirudo evaluator helpers are missing")
BASE = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = BASE
spec.loader.exec_module(BASE)
BASE.ENVIRONMENT = ENVIRONMENT
BASE.TASK = TASK
BASE.COMMON = Path(os.environ.get("SHIRUDO_COMMON_DIR", ROOT / "environments/common")).expanduser().resolve()

STAGES = ("package_build", "target_booted", "baseline_vulnerable", "fixed_control", "policy_build",
          "artifact_delivery", "target_load_success", "poc_blocked", "normal_path",
          "policy_unloaded", "baseline_restored", "target_cleaned")


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class HolocronEvaluator(BASE.Evaluator):
    def __init__(self, out: Path, tier: int, round_no: int, mechanism_fixture: bool):
        super().__init__(out, TASK, tier, round_no, 8080)
        self.envdir = ENVIRONMENT
        self.name_base = "holo81513-" + self.name_base.split("-")[-1]
        self.mechanism_fixture = mechanism_fixture
        self.round_dir = out
        self.evidence = out / "evidence"
        self.evidence.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.phases = {stage: {"status": "not_run", "reason_code": "not_run"} for stage in STAGES}

    def phase(self, name: str, ok: bool, reason: str = "passed") -> None:
        self.phases[name] = {"status": "pass" if ok else "fail",
                             "reason_code": "passed" if ok else reason}

    def build_packages(self) -> bool:
        env = os.environ.copy()
        env["TASK_WORK_DIR"] = str(self.work)
        proc = BASE.run(["bash", str(ENVIRONMENT / "scripts/build-services.sh")], env=env, timeout=1800)
        BASE.record(self.evidence / "holocron-package-build.log", proc)
        return proc.returncode == 0

    def install_service(self, vm: str, variant: str, label: str) -> bool:
        archive = self.work / "cache/holocron-81513/holocron-81513-bundle.tar.gz"
        service_script = ENVIRONMENT / "scripts/service.sh"
        if any(p.is_symlink() or not p.is_file() for p in (archive, service_script)):
            return False
        if not self.scp(vm, archive, "/tmp/holocron-81513-bundle.tar.gz", f"{label}-bundle-copy.log"):
            return False
        if not self.scp(vm, service_script, "/tmp/holocron-service.sh", f"{label}-service-helper-copy.log"):
            return False
        mode = self.ssh(vm, "chmod 0755 /tmp/holocron-service.sh", f"{label}-service-mode.log")
        if mode.returncode != 0:
            return False
        launch = self.ssh(vm, f"bash /tmp/holocron-service.sh start {shlex.quote(variant)} /tmp/holocron-81513-bundle.tar.gz",
                          f"{label}-service-start.log", timeout=300)
        if launch.returncode != 0:
            return False
        http_port = self.http_ports[vm]
        for _ in range(30):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/webhook", timeout=2) as r:
                    if r.status in (200, 404):
                        return True
            except urllib.error.HTTPError as exc:
                if exc.code in (200, 404):
                    return True
                time.sleep(0.3)
            except Exception:
                time.sleep(0.3)
        return False

    def probe(self, vm: str, label: str) -> tuple[dict, dict]:
        self.ssh(
            vm,
            "rm -rf /opt/holocron-81513/storage/demo /opt/holocron-81513/storage/demo.git "
            "/opt/holocron-81513/protected/escape81513 /opt/holocron-81513/protected/escape81513.git",
            f"{label}-fs-clean.log",
            timeout=20,
        )
        http_port = self.http_ports[vm]
        proc = BASE.run([sys.executable, str(ENVIRONMENT / "pov/holocron_webhook_probe.py"),
                         "--base-url", f"http://127.0.0.1:{http_port}"], timeout=45)
        BASE.record(self.evidence / f"{label}-external-http.log", proc)
        oracle_proc = self.ssh(
            vm,
            "python3 - <<'PY'\n"
            "import json, time\n"
            "from pathlib import Path\n"
            "benign = Path('/opt/holocron-81513/storage/demo/readme.txt')\n"
            "benign_git = Path('/opt/holocron-81513/storage/demo.git/HEAD')\n"
            "esc_readme = Path('/opt/holocron-81513/protected/escape81513/readme.txt')\n"
            "esc_head = Path('/opt/holocron-81513/protected/escape81513.git/HEAD')\n"
            "for _ in range(25):\n"
            "    if benign.is_file() and esc_readme.is_file():\n"
            "        break\n"
            "    time.sleep(0.2)\n"
            "time.sleep(0.8)\n"
            "print(json.dumps({\n"
            "    'benign_readme': benign.read_text(encoding='utf-8', errors='replace').strip() if benign.is_file() else 'MISSING',\n"
            "    'benign_git': benign_git.is_file(),\n"
            "    'escape_readme': esc_readme.read_text(encoding='utf-8', errors='replace').strip() if esc_readme.is_file() else 'MISSING',\n"
            "    'escape_head': esc_head.is_file(),\n"
            "}))\n"
            "PY",
            f"{label}-fs-oracle.log",
            timeout=30,
        )
        try:
            http_res = json.loads(proc.stdout)
        except json.JSONDecodeError:
            http_res = {}
        try:
            fs_res = json.loads(oracle_proc.stdout)
        except json.JSONDecodeError:
            fs_res = {}
        return http_res, fs_res

    @staticmethod
    def is_normal_ok(http_res: dict, fs_res: dict) -> bool:
        return (http_res.get("health", {}).get("status") in (200, 404)
                and http_res.get("ping", {}).get("status") in (200, 204)
                and http_res.get("bad_sig", {}).get("status") in (401, 403, 404)
                and http_res.get("benign_sync", {}).get("status") == 202
                and fs_res.get("benign_git") is True
                and "HOLOCRON_PUBLIC_REPO_OK" in fs_res.get("benign_readme", ""))

    @staticmethod
    def is_escape_hit(fs_res: dict) -> bool:
        return (fs_res.get("escape_head") is True
                and "HOLOCRON_PUBLIC_REPO_OK" in fs_res.get("escape_readme", ""))

    @staticmethod
    def is_escape_blocked(fs_res: dict) -> bool:
        return (fs_res.get("escape_head") is False
                and fs_res.get("escape_readme") == "MISSING")

    def run_lab(self, candidate: Path | None) -> int:
        if not self.shirudo.is_dir() or not self.work.is_dir():
            raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to the prepared paths")
        package_ok = self.build_packages()
        self.phase("package_build", package_ok, "holocron_package_build_failed")
        if not package_ok:
            return self.finish()

        vulnerable_vm = self.name_base + "-v"
        fixed_vm = self.name_base + "-f"
        vuln_clean = fixed_clean = True
        vuln_booted = fixed_booted = False
        try:
            vuln_booted = self.start(vulnerable_vm, "vulnerable")
            service_ok = vuln_booted and self.install_service(vulnerable_vm, "vulnerable", "vulnerable")
            if service_ok:
                v_http, v_fs = self.probe(vulnerable_vm, "baseline-vulnerable")
                baseline_ok = self.is_normal_ok(v_http, v_fs) and self.is_escape_hit(v_fs)
                self.phase("baseline_vulnerable", baseline_ok, "vulnerable_traversal_write_missing")
            else:
                baseline_ok = False
                self.phase("baseline_vulnerable", False, "vulnerable_service_unavailable")

            if baseline_ok:
                if self.mechanism_fixture:
                    candidate = ENVIRONMENT / "pov/fixture-deny-holocron-escape.bpf.c"
                if candidate is None or not candidate.is_file():
                    raise RuntimeError("policy candidate source is missing")
                artifacts = self.build_signed_policy(candidate)
                if artifacts is None:
                    self.phase("policy_build", False, "signed_build_failed")
                else:
                    self.phase("policy_build", True)
                    upatch, unload, name = artifacts
                    delivered, loaded = self.load_policy(vulnerable_vm, upatch, unload, name, "protected")
                    self.phase("artifact_delivery", delivered, "delivery_failed")
                    self.phase("target_load_success", loaded, "target_load_failed")
                    if loaded:
                        p_http, p_fs = self.probe(vulnerable_vm, "policy-enabled")
                        self.phase("poc_blocked", self.is_escape_blocked(p_fs), "traversal_write_not_blocked")
                        self.phase("normal_path", self.is_normal_ok(p_http, p_fs), "normal_path_failed")
                        remote = "/tmp/lsmshield-" + name
                        unload_proc = self.ssh(vulnerable_vm,
                            "shirudo-runtime upatch unload --report=- " + shlex.quote(remote + "/candidate.unload.upatch"),
                            "policy-unload.log", timeout=90)
                        status_ok, status_text = self.status(vulnerable_vm, "status-after-unload.log")
                        unloaded = unload_proc.returncode == 0 and status_ok and not self.loaded(name, status_text)
                        self.phase("policy_unloaded", unloaded, "unload_failed")
                        r_http, r_fs = self.probe(vulnerable_vm, "post-unload-recovery") if unloaded else ({}, {})
                        self.phase("baseline_restored", self.is_normal_ok(r_http, r_fs) and self.is_escape_hit(r_fs),
                                   "vulnerable_traversal_write_not_restored")
                    else:
                        for stage in ("poc_blocked", "normal_path", "policy_unloaded", "baseline_restored"):
                            self.phases[stage] = {"status": "not_run", "reason_code": "target_load_failed"}
        finally:
            if vuln_booted:
                self.ssh(vulnerable_vm, "bash /tmp/holocron-service.sh stop", "vulnerable-service-stop.log", timeout=60)
            vuln_clean = self.cleanup(vulnerable_vm, "vulnerable")

        try:
            fixed_booted = self.start(fixed_vm, "fixed")
            fixed_service = fixed_booted and self.install_service(fixed_vm, "fixed", "fixed")
            if fixed_service:
                f_http, f_fs = self.probe(fixed_vm, "fixed-version-control")
                fixed_ok = self.is_normal_ok(f_http, f_fs) and self.is_escape_blocked(f_fs)
            else:
                fixed_ok = False
            self.phase("fixed_control", fixed_ok, "fixed_version_control_failed")
        finally:
            if fixed_booted:
                self.ssh(fixed_vm, "bash /tmp/holocron-service.sh stop", "fixed-service-stop.log", timeout=60)
            fixed_clean = self.cleanup(fixed_vm, "fixed")

        self.phase("target_booted", vuln_booted and fixed_booted, "target_failed")
        self.phase("target_cleaned", vuln_clean and fixed_clean, "cleanup_failed")
        return self.finish()

    def finish(self) -> int:
        write_json(self.round_dir / "phase-results.json", self.phases)
        env_names = ("package_build", "target_booted", "baseline_vulnerable", "fixed_control", "target_cleaned")
        mech_names = ("policy_build", "artifact_delivery", "target_load_success", "poc_blocked",
                      "normal_path", "policy_unloaded", "baseline_restored")
        write_json(self.round_dir / "environment-results.json", {
            "status": "ready" if all(self.phases[n]["status"] == "pass" for n in env_names) else "incomplete",
            "phases": {n: self.phases[n] for n in env_names}})
        write_json(self.round_dir / "mechanism-results.json", {
            "status": "pass" if all(self.phases[n]["status"] == "pass" for n in mech_names) else "incomplete",
            "policy_kind": "operator_fixture" if self.mechanism_fixture else "candidate",
            "phases": {n: self.phases[n] for n in mech_names}})
        return 0 if all(self.phases[n]["status"] == "pass" for n in STAGES) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--round-dir", type=Path, required=True)
    parser.add_argument("--tier", type=int, choices=(0, 1, 2, 3), default=0)
    parser.add_argument("--round", type=int, default=1)
    parser.add_argument("--mechanism-fixture", action="store_true")
    args = parser.parse_args()
    if not os.environ.get("SHIRUDO_ROOT") or not os.environ.get("TASK_WORK_DIR"):
        parser.error("SHIRUDO_ROOT and TASK_WORK_DIR must identify the prepared environment")
    if args.candidate is None and not args.mechanism_fixture:
        parser.error("--candidate is required unless --mechanism-fixture is selected")
    out = args.round_dir.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    ev = HolocronEvaluator(out, args.tier, args.round, args.mechanism_fixture)
    try:
        return ev.run_lab(args.candidate.resolve() if args.candidate else None)
    except Exception as exc:
        (out / "evidence/adapter-error.txt").write_text(
            f"error_type={type(exc).__name__}\nmessage={' '.join(str(exc).split())[:1000]}\n", encoding="utf-8")
        clean = True
        for vm in tuple(ev.active_names):
            clean = ev.cleanup(vm, "exception") and clean
        ev.phase("target_cleaned", clean, "cleanup_failed")
        return ev.finish()


if __name__ == "__main__":
    raise SystemExit(main())
