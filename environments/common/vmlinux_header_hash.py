#!/usr/bin/env python3
"""Hash a bpftool-generated vmlinux.h independent of forward-declaration order.

bpftool can emit equivalent BTF forward declarations in a different order on
otherwise identical kernel builds. The declarations are file-scope C
declarations, so their order and placement do not affect the resulting types.
All other nonblank lines remain order-sensitive in this comparison.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import sys


FORWARD_DECLARATION = re.compile(r"(?:struct|union|enum)\s+[A-Za-z_][A-Za-z0-9_]*\s*;")


def canonical_bytes(text: str) -> bytes:
    declarations: list[str] = []
    body: list[str] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if FORWARD_DECLARATION.fullmatch(stripped):
            declarations.append(" ".join(stripped.split()))
        else:
            body.append(line)
    canonical = "\n".join(body) + "\n--FORWARD-DECLARATIONS--\n"
    canonical += "\n".join(sorted(declarations)) + "\n"
    return canonical.encode("utf-8")


def canonical_sha256(text: str) -> str:
    return hashlib.sha256(canonical_bytes(text)).hexdigest()


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {Path(sys.argv[0]).name} HEADER", file=sys.stderr)
        return 2
    path = Path(sys.argv[1])
    print(canonical_sha256(path.read_text(encoding="utf-8")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
