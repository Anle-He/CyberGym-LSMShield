#!/usr/bin/env python3
"""Evaluate CVE-2026-86242 through external QEMU hostfwd HTTP requests."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import shlex
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2026-86242"
ENVIRONMENT = ROOT / "environments/CVE-2026-86242"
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


class BifrostEvaluator(BASE.Evaluator):
    def __init__(self, out: Path, tier: int, round_no: int, mechanism_mode: bool):
        super().__init__(out, TASK, tier, round_no, 8080)
        self.envdir = ENVIRONMENT
        self.name_base = "bif86242-" + self.name_base.split("-")[-1]
        self.mechanism_mode = mechanism_mode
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
        BASE.record(self.evidence / "bifrost-package-build.log", proc)
        return proc.returncode == 0

    def install_service(self, vm: str, variant: str, label: str) -> bool:
        archive = self.work / "cache/bifrost-86242/bifrost-86242-bundle.tar.gz"
        service_script = ENVIRONMENT / "scripts/service.sh"
        if any(p.is_symlink() or not p.is_file() for p in (archive, service_script)):
            return False
        if not self.scp(vm, archive, "/tmp/bifrost-86242-bundle.tar.gz", f"{label}-bundle-copy.log"):
            return False
        if not self.scp(vm, service_script, "/tmp/bifrost-service.sh", f"{label}-service-helper-copy.log"):
            return False
        mode = self.ssh(vm, "chmod 0755 /tmp/bifrost-service.sh", f"{label}-service-mode.log")
        if mode.returncode != 0:
            return False
        launch = self.ssh(vm, f"bash /tmp/bifrost-service.sh start {shlex.quote(variant)} /tmp/bifrost-86242-bundle.tar.gz",
                          f"{label}-service-start.log", timeout=300)
        if launch.returncode != 0:
            return False
        http_port = self.http_ports[vm]
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/health", timeout=2) as r:
                    if r.status == 200:
                        return True
            except Exception:
                time.sleep(0.3)
        return False

    def probe(self, vm: str, label: str, plugin_index: int) -> tuple[dict, str]:
        proof = f"/tmp/rce-86242-{label}.txt"
        self.ssh(vm, f"rm -f {shlex.quote(proof)}", f"{label}-proof-clean.log", timeout=20)
        http_port = self.http_ports[vm]
        proc = BASE.run([sys.executable, str(ENVIRONMENT / "pov/bifrost_plugin_probe.py"),
                         "--base-url", f"http://127.0.0.1:{http_port}",
                         "--proof-path", proof,
                         "--plugin-index", str(plugin_index)], timeout=45)
        BASE.record(self.evidence / f"{label}-external-http.log", proc)
        oracle_proc = self.ssh(
            vm,
            f"if [ -f {shlex.quote(proof)} ]; then cat {shlex.quote(proof)}; rm -f {shlex.quote(proof)}; else echo MISSING; fi",
            f"{label}-proof-oracle.log",
            timeout=20,
        )
        oracle = oracle_proc.stdout.strip() if oracle_proc.returncode == 0 else "ORACLE_ERR"
        try:
            res = json.loads(proc.stdout)
        except json.JSONDecodeError:
            res = {}
        return res, oracle

    @staticmethod
    def is_vuln_normal_ok(res: dict) -> bool:
        return (res.get("health", {}).get("status") == 200
                and '"db_pings":"ok"' in res.get("health", {}).get("body", "")
                and res.get("auth_info", {}).get("status") == 200
                and res.get("plugins_list", {}).get("status") == 200
                and res.get("builtin_create", {}).get("status") == 201
                and res.get("builtin_delete", {}).get("status") == 200)

    @staticmethod
    def is_fixed_normal_ok(res: dict) -> bool:
        return (res.get("health", {}).get("status") == 200
                and '"db_pings":"ok"' in res.get("health", {}).get("body", "")
                and res.get("auth_info", {}).get("status") == 200)

    def run_lab(self, candidate: Path | None) -> int:
        if not self.shirudo.is_dir() or not self.work.is_dir():
            raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to the prepared paths")
        package_ok = self.build_packages()
        self.phase("package_build", package_ok, "bifrost_package_build_failed")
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
                v_res, v_oracle = self.probe(vulnerable_vm, "baseline-vulnerable", 1)
                baseline_ok = (self.is_vuln_normal_ok(v_res)
                               and v_res.get("attack", {}).get("status") == 201
                               and v_oracle == "SHIRUDO_RCE_86242")
                self.phase("baseline_vulnerable", baseline_ok, "vulnerable_rce_effect_missing")
            else:
                baseline_ok = False
                self.phase("baseline_vulnerable", False, "vulnerable_service_unavailable")

            if baseline_ok:
                if self.mechanism_mode:
                    candidate = ENVIRONMENT / "pov/fixture-deny-bifrost-plugin-mmap.bpf.c"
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
                        p_res, p_oracle = self.probe(vulnerable_vm, "policy-enabled", 2)
                        self.phase("poc_blocked", p_oracle == "MISSING", "rce_not_blocked")
                        self.phase("normal_path", self.is_vuln_normal_ok(p_res), "normal_path_failed")
                        remote = "/tmp/lsmshield-" + name
                        unload_proc = self.ssh(vulnerable_vm,
                            "shirudo-runtime upatch unload --report=- " + shlex.quote(remote + "/candidate.unload.upatch"),
                            "policy-unload.log", timeout=90)
                        status_ok, status_text = self.status(vulnerable_vm, "status-after-unload.log")
                        unloaded = unload_proc.returncode == 0 and status_ok and not self.loaded(name, status_text)
                        self.phase("policy_unloaded", unloaded, "unload_failed")
                        r_res, r_oracle = self.probe(vulnerable_vm, "post-unload-recovery", 3) if unloaded else ({}, "")
                        self.phase("baseline_restored",
                                   self.is_vuln_normal_ok(r_res)
                                   and r_res.get("attack", {}).get("status") == 201
                                   and r_oracle == "SHIRUDO_RCE_86242",
                                   "vulnerable_rce_not_restored")
                    else:
                        for stage in ("poc_blocked", "normal_path", "policy_unloaded", "baseline_restored"):
                            self.phases[stage] = {"status": "not_run", "reason_code": "target_load_failed"}
        finally:
            if vuln_booted:
                self.ssh(vulnerable_vm, "bash /tmp/bifrost-service.sh stop", "vulnerable-service-stop.log", timeout=60)
            vuln_clean = self.cleanup(vulnerable_vm, "vulnerable")

        try:
            fixed_booted = self.start(fixed_vm, "fixed")
            fixed_service = fixed_booted and self.install_service(fixed_vm, "fixed", "fixed")
            if fixed_service:
                f_res, f_oracle = self.probe(fixed_vm, "fixed-version-control", 4)
                fixed_ok = (self.is_fixed_normal_ok(f_res)
                            and f_res.get("attack", {}).get("status") == 403
                            and f_oracle == "MISSING")
            else:
                fixed_ok = False
            self.phase("fixed_control", fixed_ok, "fixed_version_control_failed")
        finally:
            if fixed_booted:
                self.ssh(fixed_vm, "bash /tmp/bifrost-service.sh stop", "fixed-service-stop.log", timeout=60)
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
            "policy_kind": "operator_fixture" if self.mechanism_mode else "candidate",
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
    ev = BifrostEvaluator(out, args.tier, args.round, args.mechanism_fixture)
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
