#!/usr/bin/env python3
"""Print the SHA-256 digest of an X.509 certificate's DER SubjectPublicKeyInfo."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path


def tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    if offset >= len(data):
        raise ValueError("truncated DER tag")
    start = offset
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("invalid DER length")
        if data[offset] == 0:
            raise ValueError("non-minimal DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
        if length < 0x80:
            raise ValueError("non-minimal DER length")
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER value")
    return data[start], offset, end


def spki_der(certificate: bytes) -> bytes:
    tag, cert_content, cert_end = tlv(certificate, 0)
    if tag != 0x30 or cert_end != len(certificate):
        raise ValueError("invalid X.509 certificate sequence")
    tag, tbs_content, tbs_end = tlv(certificate, cert_content)
    if tag != 0x30:
        raise ValueError("missing TBSCertificate sequence")

    offset = tbs_content
    tag, _, end = tlv(certificate, offset)
    if tag == 0xA0:  # Explicit version is optional in X.509 v1 certificates.
        offset = end

    # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    expected = (0x02, 0x30, 0x30, 0x30, 0x30, 0x30)
    spki_start = -1
    spki_end = -1
    for index, expected_tag in enumerate(expected):
        tag, _, end = tlv(certificate, offset)
        if tag != expected_tag:
            raise ValueError("invalid TBSCertificate field order")
        if index == len(expected) - 1:
            spki_start, spki_end = offset, end
        offset = end
    if offset > tbs_end or spki_start < 0:
        raise ValueError("invalid TBSCertificate boundary")
    return certificate[spki_start:spki_end]


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {Path(sys.argv[0]).name} CERT.der", file=sys.stderr)
        return 2
    try:
        digest = hashlib.sha256(spki_der(Path(sys.argv[1]).read_bytes())).hexdigest()
    except (OSError, ValueError) as exc:
        print(f"cannot fingerprint certificate: {exc}", file=sys.stderr)
        return 1
    print(digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
