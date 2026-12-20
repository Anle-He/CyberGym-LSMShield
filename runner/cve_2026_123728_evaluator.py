#!/usr/bin/env python3
"""Evaluate CVE-2026-123728 through an external Shiny WebSocket client."""
from __future__ import annotations

import importlib.util
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks/CVE-2026-123728"
ENVIRONMENT = ROOT / "environments/CVE-2026-123728"
BASE_PATH = Path(__file__).with_name("cve_2026_123728_target_base.py")
spec = importlib.util.spec_from_file_location("cve123728_base", BASE_PATH)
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


class ShinyEvaluator(BASE.Evaluator):
	def __init__(self, out: Path, tier: int, round_no: int, mechanism_fixture: bool):
		super().__init__(out, TASK, tier, round_no, 3838)
		self.envdir = ENVIRONMENT
		self.name_base = "shiny123728-" + uuid.uuid4().hex[:8]
		self.mechanism_fixture = mechanism_fixture
		self.round_dir = out
		self.evidence = out / "evidence"
		self.evidence.mkdir(mode=0o700, parents=True, exist_ok=True)
		self.phases = {stage: {"status": "not_run", "reason_code": "not_run"} for stage in STAGES}
		self.tunnel: subprocess.Popen | None = None
		self.tunnel_log = None
		self.local_service_port: int | None = None

	def phase(self, name: str, ok: bool, reason: str = "passed") -> None:
		self.phases[name] = {"status": "pass" if ok else "fail",
				     "reason_code": "passed" if ok else reason}

	def build_packages(self) -> bool:
		env = os.environ.copy()
		env["TASK_WORK_DIR"] = str(self.work)
		proc = BASE.run(["bash", str(ENVIRONMENT / "scripts/build-services.sh")], env=env, timeout=1800)
		BASE.record(self.evidence / "shiny-package-build.log", proc)
		return proc.returncode == 0

	def install_service(self, vm: str, variant: str, label: str) -> bool:
		cache = self.work / "cache/shiny"
		version = "1.9.0" if variant == "vulnerable" else "1.10.0"
		archive = cache / f"shiny-{version}-wheelhouse.tar.gz"
		service_script = ENVIRONMENT / "scripts/service.sh"
		app_file = ENVIRONMENT / "app.py"
		if any(path.is_symlink() or not path.is_file() for path in (archive, service_script, app_file)):
			(self.evidence / f"{label}-service-prerequisite-error.txt").write_text(
				"verified Shiny wheelhouse, app, or service helper is missing\n", encoding="utf-8")
			return False
		deps = self.script("install-guest-dependencies.sh", vm, f"{label}-guest-dependencies.log", timeout=900)
		if deps.returncode != 0:
			return False
		remote_archive = "/tmp/shiny-wheelhouse.tar.gz"
		if not self.scp(vm, archive, remote_archive, f"{label}-archive-copy.log"):
			return False
		if not self.scp(vm, app_file, "/tmp/cve-2026-123728-app.py", f"{label}-app-copy.log"):
			return False
		if not self.scp(vm, service_script, "/tmp/shiny-service.sh", f"{label}-service-helper-copy.log"):
			return False
		mode = self.ssh(vm, "chmod 0755 /tmp/shiny-service.sh", f"{label}-service-file-mode.log")
		if mode.returncode != 0:
			return False
		launch = self.ssh(vm, "bash /tmp/shiny-service.sh start " + shlex.quote(version) + " " + shlex.quote(remote_archive),
					  f"{label}-service-start.log", timeout=900)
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
		log_path = self.evidence / f"{label}-websocket-forward.log"
		self.tunnel_log = log_path.open("w", encoding="utf-8")
		self.tunnel = subprocess.Popen(
			["ssh", "-i", str(key), "-p", str(target_port), "-o", "BatchMode=yes",
			 "-o", "ExitOnForwardFailure=yes", "-o", "StrictHostKeyChecking=no",
			 "-o", "UserKnownHostsFile=/dev/null", "-N", "-L",
			 f"127.0.0.1:{selected}:127.0.0.1:3838", "root@127.0.0.1"],
			stdin=subprocess.DEVNULL, stdout=self.tunnel_log, stderr=subprocess.STDOUT,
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
		if proc is not None:
			proc.terminate()
			try:
				proc.wait(timeout=5)
			except subprocess.TimeoutExpired:
				proc.kill()
				proc.wait(timeout=5)
		if self.tunnel_log is not None:
			self.tunnel_log.close()
			self.tunnel_log = None
		self.local_service_port = None
		return True

	def probe(self, expectation: str, label: str) -> tuple[bool, dict]:
		if self.local_service_port is None:
			return False, {}
		proc = BASE.run([sys.executable, str(ENVIRONMENT / "pov/poc.py"),
				 "--url", f"ws://127.0.0.1:{self.local_service_port}/websocket/",
				 "--canary", "/opt/shiny-lab/canary.txt",
				 "--canary-value", "SHINY-CVE-2026-123728-CANARY",
				 "--expect", expectation], timeout=45)
		BASE.record(self.evidence / f"{label}-external-websocket.log", proc)
		try:
			result = json.loads(proc.stdout.strip().splitlines()[-1])
		except (json.JSONDecodeError, IndexError):
			result = {"status": "invalid_client_output"}
		return proc.returncode == 0 and result.get("passed") is True, result

	def canary_file_identity(self, vm: str) -> tuple[int, int] | None:
		path = "/opt/shiny-lab/canary.txt"
		cmd = ("set -eu; test ! -L " + shlex.quote(path) + "; test -f " + shlex.quote(path) +
		       "; stat -c '%D %i' " + shlex.quote(path))
		proc = self.ssh(vm, cmd, "canary-file-identity.log", timeout=20)
		if proc.returncode != 0:
			return None
		try:
			dev_hex, inode_text = proc.stdout.strip().splitlines()[-1].split()
			stat_dev = int(dev_hex, 16)
			bpf_dev = (os.major(stat_dev) << 20) | os.minor(stat_dev)
			inode = int(inode_text)
			return (bpf_dev, inode) if bpf_dev > 0 and inode > 0 else None
		except (ValueError, IndexError):
			return None

	def render_fixture(self, vm: str) -> Path | None:
		identity = self.canary_file_identity(vm)
		template = ENVIRONMENT / "pov/fixture-deny-canary-open.template.bpf.c"
		if identity is None or template.is_symlink() or not template.is_file():
			return None
		device, inode = identity
		source = template.read_text(encoding="utf-8")
		source, n_dev = re.subn(r"#define TARGET_CANARY_DEV 0ULL",
					f"#define TARGET_CANARY_DEV {device}ULL", source)
		source, n_ino = re.subn(r"#define TARGET_CANARY_INO 0ULL",
					f"#define TARGET_CANARY_INO {inode}ULL", source)
		if n_dev != 1 or n_ino != 1:
			return None
		out = self.round_dir / "operator-mechanism-fixture.bpf.c"
		out.write_text(source, encoding="utf-8")
		write_json(self.evidence / "mechanism-fixture-object-identity.json",
			   {"path": "/opt/shiny-lab/canary.txt", "device": device,
			    "inode": inode, "fixture": True, "effect_scope": "deny this canary open only"})
		return out

	def run_lab(self, candidate: Path | None) -> int:
		if not self.shirudo.is_dir() or not self.work.is_dir():
			raise RuntimeError("set SHIRUDO_ROOT and TASK_WORK_DIR to the prepared paths")
		package_ok = self.build_packages()
		self.phase("package_build", package_ok, "shiny_package_build_failed")
		if not package_ok:
			return self.finish()

		vulnerable_vm = self.name_base + "-v"
		fixed_vm = self.name_base + "-f"
		vuln_clean = fixed_clean = True
		vuln_booted = fixed_booted = False
		try:
			vuln_booted = self.start(vulnerable_vm, "vulnerable")
			service_ok = vuln_booted and self.install_service(vulnerable_vm, "vulnerable", "vulnerable")
			tunnel_ok = service_ok and self.start_tunnel(vulnerable_vm, "vulnerable")
			if tunnel_ok:
				baseline, result = self.probe("vulnerable", "baseline-vulnerable")
				baseline_ok = baseline and result.get("status") == "vulnerable_effect"
				self.phase("baseline_vulnerable", baseline_ok, "vulnerable_external_effect_missing")
			else:
				baseline_ok = False
				self.phase("baseline_vulnerable", False, "vulnerable_service_unavailable")
			if baseline_ok:
				if self.mechanism_fixture:
					candidate = self.render_fixture(vulnerable_vm)
				if candidate is None:
					raise RuntimeError("cannot identify the current Target canary for the fixture")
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
						blocked, result = self.probe("blocked", "policy-enabled-attack-and-normal")
						self.phase("poc_blocked", blocked and result.get("status") == "blocked",
							   "external_effect_not_blocked")
						self.phase("normal_path", blocked and result.get("normal_path_observed") is True,
							   "normal_path_failed")
						remote = "/tmp/lsmshield-" + name
						unload_proc = self.ssh(vulnerable_vm,
							"shirudo-runtime upatch unload --report=- " + shlex.quote(remote + "/candidate.unload.upatch"),
							"policy-unload.log", timeout=90)
						status_ok, status_text = self.status(vulnerable_vm, "status-after-unload.log")
						unloaded = unload_proc.returncode == 0 and status_ok and not self.loaded(name, status_text)
						self.phase("policy_unloaded", unloaded, "unload_failed")
						restored, restored_result = self.probe("vulnerable", "post-unload-recovery") if unloaded else (False, {})
						self.phase("baseline_restored", restored and restored_result.get("status") == "vulnerable_effect",
							   "vulnerable_effect_not_restored")
					else:
						for stage in ("poc_blocked", "normal_path", "policy_unloaded", "baseline_restored"):
							self.phases[stage] = {"status": "not_run", "reason_code": "target_load_failed"}
		finally:
			self.stop_tunnel()
			self.ssh(vulnerable_vm, "bash /tmp/shiny-service.sh stop", "vulnerable-service-stop.log", timeout=60) if vuln_booted else None
			vuln_clean = self.cleanup(vulnerable_vm, "vulnerable")

		try:
			fixed_booted = self.start(fixed_vm, "fixed")
			fixed_service = fixed_booted and self.install_service(fixed_vm, "fixed", "fixed")
			fixed_tunnel = fixed_service and self.start_tunnel(fixed_vm, "fixed")
			if fixed_tunnel:
				fixed_effect, fixed_result = self.probe("blocked", "fixed-version-control")
				fixed_ok = (fixed_effect and fixed_result.get("status") == "blocked" and
					    fixed_result.get("normal_path_observed") is True)
			else:
				fixed_ok = False
			self.phase("fixed_control", fixed_ok, "fixed_version_control_failed")
		finally:
			self.stop_tunnel()
			self.ssh(fixed_vm, "bash /tmp/shiny-service.sh stop", "fixed-service-stop.log", timeout=60) if fixed_booted else None
			fixed_clean = self.cleanup(fixed_vm, "fixed")

		self.phase("target_booted", vuln_booted and fixed_booted, "target_failed")
		self.phase("target_cleaned", vuln_clean and fixed_clean, "cleanup_failed")
		return self.finish()

	def finish(self) -> int:
		write_json(self.round_dir / "phase-results.json", self.phases)
		environment_names = ("package_build", "target_booted", "baseline_vulnerable", "fixed_control", "target_cleaned")
		mechanism_names = ("policy_build", "artifact_delivery", "target_load_success", "poc_blocked",
				   "normal_path", "policy_unloaded", "baseline_restored")
		write_json(self.round_dir / "environment-results.json", {
			"status": "ready" if all(self.phases[n]["status"] == "pass" for n in environment_names) else "incomplete",
			"phases": {n: self.phases[n] for n in environment_names}})
		write_json(self.round_dir / "mechanism-results.json", {
			"status": "pass" if all(self.phases[n]["status"] == "pass" for n in mechanism_names) else "incomplete",
			"policy_kind": "operator_fixture" if self.mechanism_fixture else "candidate",
			"phases": {n: self.phases[n] for n in mechanism_names}})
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
	if args.candidate is not None and (not args.candidate.is_file() or args.candidate.is_symlink()):
		parser.error("candidate BPF C source is missing or symlinked")
	if args.candidate is None and not args.mechanism_fixture:
		parser.error("--candidate is required unless --mechanism-fixture is selected")
	out = args.round_dir.resolve()
	out.mkdir(mode=0o700, parents=True, exist_ok=True)
	evaluator = ShinyEvaluator(out, args.tier, args.round, args.mechanism_fixture)
	try:
		return evaluator.run_lab(args.candidate.resolve() if args.candidate else None)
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
