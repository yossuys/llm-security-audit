"""Operator configuration and redaction for persisted audit data."""

import hashlib
import hmac
import json
import re
import tomllib
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from .localfs import path_of, read_small

class UserError(ValueError):
    def __init__(self, message, *, english=None):
        super().__init__(message)
        self.english = english


RULE_VERSION = "1.2.0"
MODELAUDIT_VERSION = "0.2.58"
GGUF_RADAR_VERSION = "0.1.3"
STATES = {"NO_FINDINGS", "FINDINGS", "NOT_SCANNED", "UNSUPPORTED", "ERROR", "INCOMPLETE"}
REVIEWS = {"OPEN", "REVIEWED", "FALSE_POSITIVE", "ACCEPTED_RISK", "RESOLVED"}
TRUSTED_DOC_HOSTS = ("huggingface.co", "github.com", "opensource.org", "apache.org", "spdx.org")
HASH = re.compile(r"[0-9a-f]{64}\Z")
SECRET = re.compile(
    r"(?i)(?:sk-(?:proj-)?[a-z0-9_-]{8,}|gh[pousr]_[a-z0-9_]{8,}|"
    r"github_pat_[a-z0-9_]{8,}|hf_[a-z0-9]{12,}|(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"xox[baprs]-[a-z0-9-]{8,}|(?:api[_-]?key|token|secret|password)[=:][^/\s]{3,})"
)
_TOKENISH = re.compile(r"[A-Za-z0-9_+\-=]{40,}")


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def fingerprint(key: bytes, domain: str, value: str) -> str:
    return hmac.new(key, (domain + "\0" + value).encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()


def display(value: str, limit: int = 1024) -> str:
    value = SECRET.sub("[redacted]", value)
    # Keep SHA-256 blob names and HF commit IDs recognizable.
    value = _TOKENISH.sub(
        lambda m: m[0] if re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", m[0]) else "[redacted]", value
    )
    return "".join(
        char if unicodedata.category(char)[0] != "C" and char not in "\u2028\u2029" else "�"
        for char in value[:limit]
    )


@dataclass(frozen=True)
class Policy:
    auto: bool = True
    roots: dict[str, list[str]] = field(default_factory=dict)
    allowed_domains: tuple[str, ...] = TRUSTED_DOC_HOSTS
    expected_sha256: dict[str, str] = field(default_factory=dict)
    scanner_python: Path | None = None
    max_entries: int = 50_000
    max_depth: int = 14
    discovery_seconds: int = 60
    hash_seconds: int = 1800
    metadata_bytes: int = 32 * 1024**2
    text_bytes: int = 256 * 1024
    scanner_seconds: int = 120
    scanner_bytes: int = 40 * 1024**3
    scanner_memory_mib: int = 3072
    jobs: int = 1
    radar_python: Path | None = None


RANGES = {
    "max_entries": (1, 100_000), "max_depth": (1, 24), "discovery_seconds": (1, 300),
    "hash_seconds": (1, 7200), "metadata_bytes": (1024, 64 * 1024**2),
    "text_bytes": (1024, 512 * 1024), "scanner_seconds": (1, 1200),
    "scanner_bytes": (1, 64 * 1024**3), "scanner_memory_mib": (256, 8192), "jobs": (1, 4),
}

APPLICATIONS = {"ollama", "lmstudio", "llamacpp", "hermes", "huggingface", "custom"}


def load(path: str | None) -> Policy:
    if path is None:
        return Policy()
    raw = tomllib.loads(read_small(path_of(path), 64 * 1024).decode())
    if set(raw) - (RANGES.keys() | {"auto", "roots", "allowed_domains", "expected_sha256", "scanner", "gguf_radar"}):
        raise UserError("設定に未対応の項目があります")
    limits = {}
    for name, (lower, upper) in RANGES.items():
        if name in raw:
            value = raw[name]
            if type(value) is not int or not lower <= value <= upper:
                raise UserError("設定値が許容範囲外です")
            limits[name] = value
    if limits.get("jobs", 1) * limits.get("scanner_memory_mib", 3072) > 16 * 1024:
        raise UserError("同時実行する外部スキャナーのメモリ上限の合計は16GiBまでです")
    auto = raw.get("auto", True)
    roots = raw.get("roots", {})
    domains = raw.get("allowed_domains", list(TRUSTED_DOC_HOSTS))
    expected = raw.get("expected_sha256", {})
    scanner = raw.get("scanner", {})
    if type(auto) is not bool or not isinstance(roots, dict) or set(roots) - APPLICATIONS:
        raise UserError("自動検出またはモデルディレクトリの設定が不正です")
    if any(not isinstance(paths, list) or any(not isinstance(p, str) or not p for p in paths)
           for paths in roots.values()):
        raise UserError("モデルディレクトリはパスの配列で指定してください")
    if not isinstance(domains, list) or any(
        not isinstance(host, str) or not re.fullmatch(r"[a-z0-9.-]{1,253}", host) for host in domains
    ):
        raise UserError("許可ドメインの設定が不正です")
    if not isinstance(expected, dict) or any(
        not isinstance(digest, str) or not HASH.fullmatch(digest) for digest in expected.values()
    ):
        raise UserError("SHA-256の設定が不正です")
    return Policy(
        auto=auto, roots=roots, allowed_domains=tuple(domains),
        expected_sha256={str(path_of(p)): value for p, value in expected.items()},
        scanner_python=_scanner_python(scanner, "ModelAudit"),
        radar_python=_scanner_python(raw.get("gguf_radar", {}), "GGUF Radar"), **limits
    )


def _scanner_python(scanner, name: str) -> Path | None:
    if not isinstance(scanner, dict) or set(scanner) - {"python"}:
        raise UserError(f"{name}の設定が不正です", english=f"Invalid {name} configuration.")
    interpreter = scanner.get("python")
    if interpreter is None:
        return None
    if not isinstance(interpreter, str) or not interpreter or not Path(interpreter).expanduser().is_absolute():
        raise UserError(f"{name}には専用Python環境の絶対パスを指定してください",
                        english=f"Specify an absolute path to the dedicated Python environment for {name}.")
    return path_of(interpreter)


def result(state: str, code: str, version: str = RULE_VERSION) -> dict:
    if state not in STATES:
        raise ValueError("invalid scan state")
    return {"status": state, "reason": code, "version": version}


def finding(rule: str, severity: str, certainty: str, location: str, detail: str, action: str) -> dict:
    return {
        "rule_id": rule, "severity": severity, "certainty": certainty, "location": location,
        "evidence": detail, "recommendation": action,
    }
