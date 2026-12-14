#!/usr/bin/env python3
"""Target-side deterministic probes used by the CVE-2026-143532 evaluator."""
from __future__ import annotations

import errno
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


def identity(uid: int) -> tuple[str, str]:
    account = pwd.getpwuid(uid)
    return str(uid), str(account.pw_gid)


def command_as(uid: int, argv: list[str]) -> list[str]:
    user, group = identity(uid)
    return ["setpriv", "--reuid=" + user, "--regid=" + group,
            "--clear-groups", *argv]


def probe_errno() -> int:
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    try:
        sock.bind(("::", PORT))
    except OSError as exc:
        print(f"reuseport_bind_errno={exc.errno} error={exc.strerror}", flush=True)
        return 0 if exc.errno == errno.EACCES else 1
    finally:
        sock.close()
    print("reuseport_bind_errno=0 expected=13", flush=True)
    return 1


def drop_to_attacker() -> None:
    if os.geteuid() == 0:
        _uid, gid = identity(ATTACKER)
        os.setgroups([])
        os.setgid(int(gid))
        os.setuid(ATTACKER)


def normal_tcp() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", PORT))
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
    client = socket.create_connection(("127.0.0.1", PORT), timeout=3)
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


def baseline_or_recovery(poc: str) -> int:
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
    if mode == "deny":
        drop_to_attacker()
        return probe_errno()
    if mode == "normal":
        return normal_tcp()
    if mode in {"baseline", "recovery"}:
        return baseline_or_recovery(sys.argv[2])
    raise SystemExit("mode must be deny, normal, baseline, or recovery")


if __name__ == "__main__":
    raise SystemExit(main())
