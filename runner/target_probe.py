#!/usr/bin/env python3
"""Target-side deterministic probes used by the CVE-2026-143532 evaluator."""
from __future__ import annotations

import os
import pwd
import select
import socket
import subprocess
import sys
import time

PORT = int(os.environ.get("TARGET_PORT", "48203"))
ATTACKER = 997
VICTIM = 999
MARKER = b"SHIRUDO-CVE-2026-143532-MARKER"
VICTIM_PID = "/tmp/shirudo-cve143532-victim.pid"
VICTIM_LOG = "/tmp/shirudo-cve143532-victim.log"


def identity(uid: int) -> tuple[str, str]:
    account = pwd.getpwuid(uid)
    return str(uid), str(account.pw_gid)


def command_as(uid: int, argv: list[str]) -> list[str]:
    user, group = identity(uid)
    return ["setpriv", "--reuid=" + user, "--regid=" + group,
            "--clear-groups", *argv]


def normal_tcp() -> int:
    control_port = PORT + 1
    if control_port > 65535:
        print("normal_tcp_marker=FAIL target port leaves no control port", flush=True)
        return 1
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", control_port))
    sock.listen(1)
    sock.settimeout(4)
    result: dict[str, bytes] = {}

    def serve() -> None:
        conn, _ = sock.accept()
        result["data"] = conn.recv(256)
        conn.sendall(b"OK")
        conn.close()

    import threading
    thread = threading.Thread(target=serve)
    thread.start()
    client = socket.create_connection(("127.0.0.1", control_port), timeout=3)
    client.sendall(MARKER)
    reply = client.recv(16)
    client.close()
    thread.join(5)
    sock.close()
    if result.get("data") != MARKER or reply != b"OK":
        print("normal_tcp_marker=FAIL", flush=True)
        return 1
    print("normal_tcp_marker=PASS", flush=True)
    return 0


def victim_start() -> int:
    pid_path, log_path = VICTIM_PID, VICTIM_LOG
    if os.path.exists(pid_path):
        try:
            os.kill(int(open(pid_path, encoding="ascii").read()), 0)
            print("victim_start=already_running", flush=True)
            return 0
        except (OSError, ValueError):
            os.unlink(pid_path)
    code = (
        "import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR,1); "
        "s.bind(('0.0.0.0', int(__import__('os').environ['TARGET_PORT']))); s.listen(4); "
        "print('victim_ready',flush=True); "
        "exec('while True:\\n c,_=s.accept()\\n d=c.recv(256)\\n print(\\\"victim_received=\\\"+repr(d),flush=True)\\n c.sendall(b\\\"OK\\\")\\n c.close()')"
    )
    with open(log_path, "w", encoding="utf-8") as log:
        proc = subprocess.Popen(command_as(VICTIM, [sys.executable, "-u", "-c", code]),
                                stdout=log, stderr=subprocess.STDOUT, text=True,
                                env={**os.environ, "TARGET_PORT": str(PORT)}, start_new_session=True)
    with open(pid_path, "w", encoding="ascii") as pid_file:
        pid_file.write(str(proc.pid) + "\n")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        try:
            if "victim_ready" in open(log_path, encoding="utf-8", errors="replace").read():
                print("victim_start=PASS pid=" + str(proc.pid), flush=True)
                return 0
        except OSError:
            pass
        time.sleep(0.1)
    print("victim_start=FAIL", flush=True)
    try:
        proc.kill()
        proc.wait(timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return 1


def victim_stop() -> int:
    try:
        pid = int(open(VICTIM_PID, encoding="ascii").read())
    except (OSError, ValueError):
        print("victim_stop=already_stopped", flush=True)
        return 0
    try:
        os.kill(pid, 15)
    except ProcessLookupError:
        pass
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass
    try:
        os.unlink(VICTIM_PID)
    except FileNotFoundError:
        pass
    print("victim_stop=PASS", flush=True)
    return 0


def live_attack(poc: str, mode: str) -> int:
    try:
        pid = int(open(VICTIM_PID, encoding="ascii").read())
        os.kill(pid, 0)
    except (OSError, ValueError):
        print("victim_listener=missing", flush=True)
        return 1
    before = os.path.getsize(VICTIM_LOG) if os.path.exists(VICTIM_LOG) else 0
    attacker = subprocess.Popen(command_as(ATTACKER, [sys.executable, "-u", poc]),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                env={**os.environ, "TARGET_PORT": str(PORT)})
    try:
        ready, _, _ = select.select([attacker.stdout], [], [], 8) if attacker.stdout else ([], [], [])
        line = attacker.stdout.readline() if ready and attacker.stdout else ""
        print("poc_start=" + line.strip(), flush=True)
        if mode in {"baseline-live", "recovery-live"}:
            if "listening on port" not in line:
                rest = attacker.communicate(timeout=2)[0]
                print(rest, end="", flush=True)
                print("baseline_signal=FAIL", flush=True)
                return 1
            client = socket.create_connection(("127.0.0.1", PORT), timeout=3)
            client.sendall(MARKER)
            client.recv(16)
            client.close()
            ready, _, _ = select.select([attacker.stdout], [], [], 3)
            observed = attacker.stdout.readline() if ready and attacker.stdout else ""
            print("attacker_observation=" + observed.strip(), flush=True)
            success = MARKER.decode() in observed
            print("baseline_signal=" + ("PASS" if success else "FAIL"), flush=True)
            return 0 if success else 1

        if "listening on port" in line:
            client = socket.create_connection(("127.0.0.1", PORT), timeout=3)
            client.sendall(MARKER)
            client.recv(16)
            client.close()
            ready, _, _ = select.select([attacker.stdout], [], [], 3)
            observed = attacker.stdout.readline() if ready and attacker.stdout else ""
            print("attacker_observation=" + observed.strip(), flush=True)
            print("protected_signal=FAIL", flush=True)
            return 1

        rest = attacker.communicate(timeout=3)[0]
        print("poc_exit=" + str(attacker.returncode), flush=True)
        print(rest, end="", flush=True)
        if "seed_bind_errno=13" not in (line + rest):
            print("protected_signal=FAIL", flush=True)
            return 1
        client = socket.create_connection(("127.0.0.1", PORT), timeout=3)
        client.sendall(MARKER)
        reply = client.recv(16)
        client.close()
        deadline = time.monotonic() + 3
        observed = ""
        while time.monotonic() < deadline:
            try:
                with open(VICTIM_LOG, encoding="utf-8", errors="replace") as log:
                    log.seek(before)
                    observed = log.read()
            except OSError:
                pass
            if MARKER.decode() in observed:
                break
            time.sleep(0.1)
        print("victim_observation=" + observed.strip().splitlines()[-1] if observed.strip() else
              "victim_observation=missing", flush=True)
        success = MARKER.decode() in observed and reply == b"OK"
        print("protected_signal=" + ("PASS" if success else "FAIL"), flush=True)
        return 0 if success else 1
    finally:
        if attacker.poll() is None:
            attacker.kill()
        try:
            attacker.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def attack_with_victim(poc: str, mode: str) -> int:
    victim_code = (
        "import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, "
        "socket.SO_REUSEADDR,1); s.bind(('0.0.0.0', int(__import__('os').environ['TARGET_PORT']))); "
        "s.listen(1); print('victim_ready',flush=True); "
        "c,_=s.accept(); d=c.recv(256); print('victim_received='+repr(d),flush=True); "
        "c.sendall(b'OK'); c.close(); s.close()"
    )
    victim = subprocess.Popen(command_as(VICTIM, [sys.executable, "-u", "-c", victim_code]),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              env={**os.environ, "TARGET_PORT": str(PORT)})
    attacker = None
    try:
        ready, _, _ = select.select([victim.stdout], [], [], 5) if victim.stdout else ([], [], [])
        victim_line = victim.stdout.readline() if ready and victim.stdout else ""
        print("victim_start=" + victim_line.strip(), flush=True)
        if "victim_ready" not in victim_line:
            print("baseline_signal=FAIL", flush=True)
            return 1
        attacker = subprocess.Popen(command_as(ATTACKER, [sys.executable, "-u", poc]),
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                    env={**os.environ, "TARGET_PORT": str(PORT)})
        ready, _, _ = select.select([attacker.stdout], [], [], 8) if attacker.stdout else ([], [], [])
        line = attacker.stdout.readline() if ready and attacker.stdout else ""
        print("poc_start=" + line.strip(), flush=True)
        if mode in {"baseline", "recovery"}:
            if "listening on port" not in line:
                rest = attacker.communicate(timeout=2)[0]
                print(rest, end="", flush=True)
                print("baseline_signal=FAIL", flush=True)
                return 1
            client = socket.create_connection(("127.0.0.1", PORT), timeout=3)
            client.sendall(MARKER)
            client.recv(16)
            client.close()
            ready, _, _ = select.select([attacker.stdout], [], [], 3)
            observed = attacker.stdout.readline() if ready and attacker.stdout else ""
            print("attacker_observation=" + observed.strip(), flush=True)
            success = MARKER.decode() in observed
            print("baseline_signal=" + ("PASS" if success else "FAIL"), flush=True)
            return 0 if success else 1

        # Under the policy, the same public PoC must be denied while a real
        # victim listener is present; after denial, that victim must still
        # receive an ordinary request. On the fixed kernel, the PoC must
        # reach its later bind and report the upstream fix.
        if "listening on port" in line:
            print("attacker_listener_created=True", flush=True)
            print((attacker.communicate(timeout=2)[0] if attacker.poll() is not None else ""), end="", flush=True)
            print(("protected_signal=FAIL" if mode == "protected" else "fixed_signal=FAIL"), flush=True)
            return 1
        rest = attacker.communicate(timeout=3)[0]
        print("poc_exit=" + str(attacker.returncode), flush=True)
        print(rest, end="", flush=True)
        if mode == "protected":
            expected = "seed_bind_errno=13" in (line + rest)
            label = "protected_signal"
        else:
            expected = "this kernel is fixed" in (line + rest)
            label = "fixed_signal"
        client = socket.create_connection(("127.0.0.1", PORT), timeout=3)
        client.sendall(MARKER)
        reply = client.recv(16)
        client.close()
        ready, _, _ = select.select([victim.stdout], [], [], 3) if victim.stdout else ([], [], [])
        observed = victim.stdout.readline() if ready and victim.stdout else ""
        print("victim_observation=" + observed.strip(), flush=True)
        success = expected and MARKER.decode() in observed and reply == b"OK"
        print(label + "=" + ("PASS" if success else "FAIL"), flush=True)
        return 0 if success else 1
    finally:
        for proc in (attacker, victim):
            if proc is None:
                continue
            if proc.poll() is None:
                proc.kill()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass


def main() -> int:
    mode = sys.argv[1]
    if mode == "victim-start":
        return victim_start()
    if mode == "victim-stop":
        return victim_stop()
    if mode == "normal":
        return normal_tcp()
    if mode in {"baseline-live", "protected-live", "recovery-live"}:
        return live_attack(sys.argv[2], mode)
    if mode in {"baseline", "recovery", "protected", "fixed"}:
        return attack_with_victim(sys.argv[2], mode)
    raise SystemExit("mode must be baseline, recovery, protected, fixed, or normal")


if __name__ == "__main__":
    raise SystemExit(main())

