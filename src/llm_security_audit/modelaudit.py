"""ModelAudit integration and the shared macOS external-scanner boundary."""

import hashlib
import json
import os
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from time import monotonic

from .localfs import LimitError, check_time, path_of, read_small
from .policy import MODELAUDIT_VERSION, Policy, finding, result

SANDBOX = Path("/usr/bin/sandbox-exec")
MAX_OUTPUT = 2 * 1024**2
CHUNK = 1024**2
STARTUP_FAILURES = {
    12: "scanner_version_mismatch",
    13: "scanner_provenance_or_dependencies_mismatch",
    14: "scanner_static_mode_unavailable",
    15: "scanner_resource_limit_unavailable",
}

# -I -S prevents the normal site startup, including execution of .pth files.
RESOURCE_BOOTSTRAP = """
import sys, resource
memory, seconds = sys.argv[1:3]
budget = int(memory)

def macos_address_space():
    import ctypes
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    # MACH_TASK_BASIC_INFO starts with the 64-bit virtual_size field.
    info = (ctypes.c_uint64 * 8)()
    count = ctypes.c_uint(ctypes.sizeof(info) // ctypes.sizeof(ctypes.c_uint))
    self_task = ctypes.c_uint.in_dll(lib, "mach_task_self_")
    if lib.task_info(self_task, 20, ctypes.byref(info), ctypes.byref(count)) or count.value < 2 or not info[0]:
        raise OSError("cannot measure initial address space")
    return info[0]

def apply_limit(kind, ceiling):
    resource.setrlimit(kind, (ceiling, ceiling))
    if resource.getrlimit(kind) != (ceiling, ceiling):
        raise ValueError("resource limit not applied")

for kind, ceiling in (
    (resource.RLIMIT_AS, budget), (resource.RLIMIT_CPU, int(seconds)),
    (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0),
):
    try:
        apply_limit(kind, ceiling)
    except (OSError, ValueError):
        if kind != resource.RLIMIT_AS or sys.platform != "darwin":
            raise SystemExit(15)
        try:
            # A loader's reserved mappings can exceed the entire scan budget.
            # Use a hard ceiling on baseline + additional scan address space.
            apply_limit(kind, macos_address_space() + ceiling)
        except (OSError, ValueError):
            raise SystemExit(15)
"""

PACKAGE_BOOTSTRAP = """
site, spec_json, mode, *arguments = sys.argv[3:]
sys.path.append(site)
import json
from importlib.metadata import PackageNotFoundError, distribution
spec = json.loads(spec_json)
try:
    package = distribution(spec["package"])
    if package.version != spec["version"]:
        raise SystemExit(12)
    if spec["commit"]:
        origin = json.loads(package.read_text("direct_url.json") or "{}")
        info = origin.get("vcs_info") if isinstance(origin, dict) else None
        if not isinstance(info, dict) or info.get("vcs") != "git" or info.get("commit_id") != spec["commit"]:
            raise SystemExit(13)
    for dependency, expected in spec["dependencies"].items():
        if distribution(dependency).version != expected:
            raise SystemExit(13)
except PackageNotFoundError:
    raise SystemExit(12)
"""

ISOLATION_PROBE = """
if mode == "probe":
    import socket
    import errno
    import mmap
    with mmap.mmap(-1, mmap.PAGESIZE):
        pass
    try:
        with mmap.mmap(-1, budget + 1024**2):
            raise SystemExit(15)
    except OSError as exc:
        if exc.errno != errno.ENOMEM:
            raise SystemExit(15)
    def must_be_denied(action):
        try:
            action()
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM):
                return
            raise
        raise RuntimeError("isolation probe failed")
    def bind():
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
    def connect():
        with socket.socket() as sock:
            sock.settimeout(1)
            sock.connect(("127.0.0.1", 1))
    def read_outside():
        with open(arguments[0], "rb") as source:
            source.read(1)
    def write_inside():
        with open(arguments[1], "wb"):
            pass
    must_be_denied(bind)
    must_be_denied(connect)
    must_be_denied(read_outside)
    must_be_denied(write_inside)
    print("isolated")
    raise SystemExit(0)
"""
BOOTSTRAP = RESOURCE_BOOTSTRAP + PACKAGE_BOOTSTRAP + ISOLATION_PROBE + '\nsys.argv = [spec["package"], *arguments]\n'


def _limited_process(args: list[str], cwd: Path, deadline: float, stop=None, *, env_overrides=None) -> tuple[int, bytes]:
    env = {
        "PATH": "/usr/bin:/bin", "HOME": str(cwd), "TMPDIR": str(cwd),
        "LC_ALL": "C", "PROMPTFOO_DISABLE_TELEMETRY": "1", "NO_ANALYTICS": "1",
        "HF_HUB_OFFLINE": "1", "HF_HUB_DISABLE_TELEMETRY": "1",
        "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1", "VECLIB_MAXIMUM_THREADS": "1",
    }
    if env_overrides:
        env.update(env_overrides)
    child = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        with child.stdout as stream, selectors.DefaultSelector() as selector:
            selector.register(stream, selectors.EVENT_READ)
            data = bytearray()
            while True:
                timeout = deadline - monotonic()
                if stop is not None and stop.is_set():
                    raise InterruptedError
                if timeout <= 0:
                    raise subprocess.TimeoutExpired("external scanner", 0)
                if not selector.select(min(timeout, 0.25)):
                    continue
                chunk = os.read(stream.fileno(), 65536)
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > MAX_OUTPUT:
                    raise LimitError("scanner output limit")
        while child.poll() is None:
            if stop is not None and stop.is_set():
                raise InterruptedError
            timeout = deadline - monotonic()
            if timeout <= 0:
                raise subprocess.TimeoutExpired("external scanner", 0)
            try:
                child.wait(timeout=min(timeout, 0.25))
            except subprocess.TimeoutExpired:
                continue
        return child.returncode, bytes(data)
    finally:
        if child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()


def _sandbox_profile(directory: Path, interpreter: Path, runtime: Path, site: Path | None = None) -> str:
    literal = json.dumps
    paths = [runtime, Path("/System/Library"), Path("/usr/lib"), Path("/usr/share/zoneinfo")]
    if site is not None:
        paths.insert(1, site)
    libraries = " ".join(f"(subpath {literal(str(p))})" for p in paths)
    readable = f"(subpath {literal(str(directory))}) {libraries}"
    return ('(version 1) (deny default) (import "dyld-support.sb") '
            "(deny network*) (deny process-fork) (deny file-write*) "
            f"(allow process-exec (literal {literal(str(interpreter))})) "
            "(allow file-read-metadata) (allow sysctl-read) "
            f"(allow file-read-data {readable} (literal \"/dev/null\") (literal \"/dev/urandom\")) "
            f"(allow file-map-executable {libraries})")


def _interpret(code: int, output: bytes) -> tuple[dict, list[dict]]:
    try:
        data = json.loads(output)
        issues = data["issues"]
        count = data["files_scanned"]
        if not isinstance(issues, list) or type(count) is not int or count < 0 or len(issues) > 4096:
            raise ValueError("scanner output")
    except (ValueError, TypeError, KeyError, RecursionError):
        return result("ERROR", "scanner_output_invalid", MODELAUDIT_VERSION), []
    findings = []
    for index, issue in enumerate(issues[:256], 1):
        if not isinstance(issue, dict):
            return result("ERROR", "scanner_output_invalid", MODELAUDIT_VERSION), []
        severity = issue.get("severity")
        if not isinstance(severity, str) or severity not in {"critical", "warning", "info", "debug", "error"}:
            return result("ERROR", "scanner_output_invalid", MODELAUDIT_VERSION), []
        if severity == "debug":
            continue
        rule = issue.get("rule_code")
        if not isinstance(rule, str) or not re.fullmatch(r"[A-Z][0-9]{2,5}", rule):
            rule = "INDICATOR"
        findings.append(finding(
            f"MODELAUDIT_{rule}", {"critical": "CRITICAL", "warning": "MEDIUM", "info": "INFO", "error": "HIGH"}[severity],
            "SUSPECTED", f"scanner issue {index}", "ModelAuditが検出事項を報告",
            "ルールIDと対象ファイルをローカルで確認してください",
        ))
        details = issue.get("details")
        if isinstance(details, dict):
            if (rule == "S902" and type(details.get("trailing_bytes")) is int and
                    details["trailing_bytes"] > 0) or (rule == "S908" and details.get("embedded_format") == "zip"):
                findings[-1]["correlation_category"] = "gguf_trailing"
            elif isinstance(details.get("pattern_type"), str) and isinstance(details.get("template_location"), str):
                findings[-1]["correlation_category"] = "gguf_template_ssti"
    if data.get("has_errors"):
        state, reason = "ERROR", "scanner_reported_error"
    elif len(issues) > 256 or _incomplete(data):
        state, reason = "INCOMPLETE", "scanner_coverage_limit"
    elif count == 0:
        state, reason = "UNSUPPORTED", "scanner_no_recognized_files"
    elif code not in {0, 1} or (code == 1 and not findings):
        state, reason = "ERROR", "scanner_exit_failure"
    else:
        state, reason = ("FINDINGS" if findings else "NO_FINDINGS"), "completed"
    return result(state, reason, MODELAUDIT_VERSION), findings


def _incomplete(data: dict) -> bool:
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if (node.get("analysis_incomplete") or node.get("coverage_incomplete") or node.get("incomplete_coverage")
                    or node.get("scan_outcome") in ("inconclusive", "partial", "unsupported", "skipped")
                    or node.get("operational_error")):
                return True
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return False


class IsolatedScanner:
    def __init__(self, policy: Policy, state: Path, forbidden: list[Path], python: Path | None, *,
                 deadline: float = float("inf")):
        self.policy = policy
        self.state = state
        self.deadline = deadline
        self.interpreter: Path | None = None
        self.site: Path | None = None
        self.runtime: Path | None = None
        self.stop = None
        self.reason = "scanner_not_configured"
        self.runtime_signature = ""
        if python is None:
            return
        if sys.platform != "darwin" or not SANDBOX.is_file():
            self.reason = "isolation_unavailable"
            return
        try:
            check_time(deadline)
            self._prepare(python, forbidden)
            with tempfile.TemporaryDirectory(prefix="probe-", dir=state) as name:
                probe = Path(name)
                with tempfile.NamedTemporaryFile(dir=state) as outside:
                    outside.write(b"x")
                    outside.flush()
                    args = self.command(probe, "probe", outside.name, str(probe / "denied"))
                    probe_deadline = min(deadline, monotonic() + min(10, policy.scanner_seconds))
                    check_time(probe_deadline)
                    code, data = _limited_process(args, probe, probe_deadline)
            if code in STARTUP_FAILURES and not data:
                self.reason = STARTUP_FAILURES[code]
            elif code or data.strip() != b"isolated":
                self.reason = "isolation_unavailable"
            else:
                self.reason = "ready"
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            self.reason = "isolation_unavailable"

    def _prepare(self, python: Path, forbidden: list[Path]):
        venv = python.parent.parent
        if python.parent.name != "bin" or not venv.is_dir():
            raise ValueError("dedicated venv required")
        config = dict(line.split(" = ", 1) for line in
                      read_small(venv / "pyvenv.cfg", 8192).decode().splitlines() if " = " in line)
        version = re.match(r"(3\.(?:12|13|14))(?:\.|$)", config.get("version_info", config.get("version", "")))
        if config.get("include-system-site-packages") != "false" or not version:
            raise ValueError("unsupported Python environment")
        base = path_of(config["home"]).resolve(strict=True).parent
        executable = python.resolve(strict=True)
        site = (venv / "lib" / ("python" + version[1]) / "site-packages").resolve(strict=True)
        if not site.is_relative_to(venv) or not executable.is_relative_to(base):
            raise ValueError("unrecognized venv layout")
        for permitted in (base, site):
            if len(permitted.parts) <= 3 or any(
                p.is_relative_to(permitted) or permitted.is_relative_to(p) for p in forbidden
            ):
                raise ValueError("scanner runtime overlaps scan target")
        # Reject code imported from user-controlled model/state directories.
        dependency_ids = []
        with os.scandir(site) as packages:
            for entry in packages:
                check_time(self.deadline)
                if entry.name.endswith(".dist-info"):
                    meta = entry.stat(follow_symlinks=False)
                    dependency_ids.append([entry.name, meta.st_ino, meta.st_mtime_ns, meta.st_ctime_ns])
        self.runtime_signature = hashlib.sha256(
            json.dumps([str(executable), str(site), sorted(dependency_ids)]).encode()
        ).hexdigest()
        self.interpreter, self.site, self.runtime = executable, site, base

    @property
    def cache_key(self):
        return [self.reason, self.runtime_signature, self.package, self.version, self.commit, "offline-v5"]

    def command(self, cwd: Path, mode: str, *arguments: str) -> list[str]:
        profile = _sandbox_profile(cwd, self.interpreter, self.runtime, self.site)
        spec = json.dumps({
            "package": self.package, "version": self.version,
            "commit": self.commit, "dependencies": self.dependencies,
        })
        return [
            str(SANDBOX), "-p", profile, str(self.interpreter), "-I", "-S", "-B", "-c", BOOTSTRAP + self.entry,
            str(self.policy.scanner_memory_mib * 1024**2), str(self.policy.scanner_seconds),
            str(self.site), spec, mode, *arguments,
        ]

    def scan_file(self, stream, size: int, digest: str, filename: str) -> tuple[dict, list[dict]]:
        if self.reason != "ready":
            return result("NOT_SCANNED", self.reason, self.version), []
        if size > self.policy.scanner_bytes:
            return result("INCOMPLETE", "staging_size_limit", self.version), []
        deadline = min(self.deadline, monotonic() + self.policy.scanner_seconds)
        try:
            check_time(deadline)
            if shutil.disk_usage(self.state).free < size + 64 * 1024**2:
                return result("INCOMPLETE", "staging_size_limit", self.version), []
            with tempfile.TemporaryDirectory(prefix="scan-", dir=self.state) as name:
                folder = Path(name)
                target = folder / filename
                stream.seek(0)
                staged_hash = hashlib.sha256()
                remaining = size
                with target.open("xb") as stage:
                    while remaining:
                        check_time(deadline)
                        if self.stop is not None and self.stop.is_set():
                            raise InterruptedError
                        block = stream.read(min(CHUNK, remaining))
                        if not block:
                            break
                        remaining -= len(block)
                        staged_hash.update(block)
                        stage.write(block)
                if remaining or staged_hash.hexdigest() != digest or stream.read(1):
                    return result("ERROR", "changed_before_staging", self.version), []
                target.chmod(0o400)
                args = self.command(folder, "scan", *self.scan_arguments(target, size))
                check_time(deadline)
                code, output = _limited_process(args, folder, deadline, self.stop)
                if code in STARTUP_FAILURES and not output:
                    return {**result("NOT_SCANNED", STARTUP_FAILURES[code], self.version), "exit_code": code}, []
                return self.project_result(code, output, target, size)
        except subprocess.TimeoutExpired:
            return result("INCOMPLETE", "scanner_timeout", self.version), []
        except LimitError:
            return result("INCOMPLETE", "scanner_resource_limit", self.version), []
        except (OSError, ValueError, subprocess.SubprocessError):
            return result("ERROR", "scanner_execution_error", self.version), []


class ExternalScanner(IsolatedScanner):
    package = "modelaudit"
    version = MODELAUDIT_VERSION
    commit = ""
    dependencies = {}
    # The pinned release enables a dynamic render probe by default. This
    # guard also applies to scanner instances created by the GGUF parser itself.
    entry = """
from modelaudit.scanners import jinja2_template_scanner
if type(getattr(jinja2_template_scanner, "HAS_JINJA2_SANDBOX", None)) is not bool:
    raise SystemExit(14)
jinja2_template_scanner.HAS_JINJA2_SANDBOX = False
from modelaudit.__main__ import _run
_run()
"""

    def __init__(self, policy: Policy, state: Path, forbidden: list[Path], *, deadline: float = float("inf")):
        super().__init__(policy, state, forbidden, policy.scanner_python, deadline=deadline)

    def scan(self, stream, size: int, digest: str, suffix: str | None,
             *, conventional_name: str = "") -> tuple[dict, list[dict]]:
        if suffix is None:
            return result("UNSUPPORTED", "no_scanner_for_format", self.version), []
        filename = conventional_name if conventional_name in {
            "config.json", "tokenizer_config.json", "generation_config.json", "model.safetensors.index.json",
        } else "model" + suffix
        return self.scan_file(stream, size, digest, filename)

    def scan_arguments(self, target, size):
        return (
            "scan", "--format", "json", "--no-cache", "--no-triage", "--quiet",
            "--max-size", f"{max(1, (size + 1024**2 - 1) // 1024**2)}MB",
            "--timeout", str(self.policy.scanner_seconds), "--", str(target),
        )

    def project_result(self, code, output, target, size):
        return _interpret(code, output)
