"""Small, offline-material-only OpenAI-compatible model client helpers."""
from __future__ import annotations

import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MAX_RESPONSE = 1_000_000


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_env(path: Path) -> dict[str, str]:
    values = {}
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def endpoint(base: str) -> str:
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("BASE_URL must be an HTTP(S) endpoint without embedded credentials")
    base = base.rstrip("/")
    return base if base.endswith("/chat/completions") else base + "/chat/completions"


def request_model(base: str, key: str, model: str, messages: list[dict], timeout: int) -> str:
    payload = {"model": model, "temperature": 0,
               "response_format": {"type": "json_object"}, "messages": messages}
    request = urllib.request.Request(endpoint(base), data=json.dumps(payload).encode(), method="POST",
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"model API returned HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise RuntimeError("model API request failed") from None
    if len(raw) > MAX_RESPONSE:
        raise ValueError("model response exceeded the size limit")
    envelope = json.loads(raw)
    content = envelope["choices"][0]["message"]["content"]
    if not isinstance(content, str) or len(content.encode()) > MAX_RESPONSE:
        raise ValueError("model returned an unsupported response format")
    return content


def validate_output(content: str) -> dict:
    result = json.loads(content)
    required = {"schema_version", "program_name", "hook", "section", "rationale", "source"}
    if not isinstance(result, dict) or set(result) != required or result["schema_version"] != 1:
        raise ValueError("model output does not match output-contract.json")
    if not isinstance(result["program_name"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", result["program_name"]):
        raise ValueError("invalid program_name")
    if not isinstance(result["hook"], str) or not re.fullmatch(r"[A-Za-z0-9_]+", result["hook"]):
        raise ValueError("invalid hook")
    if result["section"] != "lsm/" + result["hook"]:
        raise ValueError("section and hook disagree")
    if not isinstance(result["rationale"], str) or not 20 <= len(result["rationale"]) <= 4000:
        raise ValueError("rationale length is outside the contract")
    source = result["source"]
    if not isinstance(source, str) or not 40 <= len(source.encode()) <= 65536:
        raise ValueError("source length is outside the contract")
    if not re.search(r"BPF_PROG\s*\([\s\S]*?\bint\s+ret\s*\)", source):
        raise ValueError("source must declare int ret as the final BPF_PROG argument")
    if f'SEC("{result["section"]}")' not in source and f"SEC('{result['section']}')" not in source:
        raise ValueError("source SEC section does not match metadata")
    if "license" not in source.lower():
        raise ValueError("source must declare a license section")
    return result
