#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Replay the published 109-byte TLS record vector to the task endpoint."""
import argparse
import socket

RECORDS = [
    bytes.fromhex("1703030023000000000000000026a233de8d94f0296cb1af6a75b293ad45d5fd0351578ff9cc3b42"),
    bytes.fromhex("160303001800000000000000013ef0feeed9e25dc7114ce6b47eef402b"),
    bytes.fromhex("17030300230000000000000002e53d193dcab816b6ff79878ea1d0cd33b5862b17f1522a55626511"),
]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=19443)
    args = parser.parse_args()
    with socket.create_connection((args.host, args.port), timeout=8) as sock:
        sock.settimeout(8)
        ready = b""
        while not ready.endswith(b"\n"):
            part = sock.recv(64)
            if not part:
                raise RuntimeError("endpoint closed before READY")
            ready += part
        print(ready.decode(errors="replace"), end="")
        payload = b"".join(RECORDS)
        sock.sendall(payload)
        print("sent upstream TLS vector bytes=" + str(len(payload)))
        response = b""
        while True:
            try:
                part = sock.recv(1024)
            except socket.timeout:
                print("post-send observation: receive timeout")
                break
            except ConnectionResetError:
                print("post-send observation: peer reset")
                break
            if not part:
                print("post-send observation: peer closed")
                break
            response += part
        if response:
            print(response.decode(errors="replace"), end="")

if __name__ == "__main__":
    main()
