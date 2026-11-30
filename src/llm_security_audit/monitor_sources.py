"""Read-only macOS process, socket and file metadata collectors."""

import ipaddress
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
from collections import defaultdict, deque
from dataclasses import dataclass, replace
from pathlib import Path
from time import monotonic

from .localfs import DIR, LimitError, check_time, directory
from .policy import display

PS = "/bin/ps"
LSOF = "/usr/sbin/lsof"
MAX_CENSUS = 8192
MAX_PROCESSES = 128
MAX_SOCKETS = 1024
MAX_FILE_ENTRIES = 512
MAX_DEPTH = 5
OUTPUT_CAP = 2 * 1024**2
PS_FIELDS = ("-o", "pid=", "-o", "ppid=", "-o", "lstart=", "-o", "ucomm=")
START_TIME = re.compile(r"\w{3} \w{3} \d{1,2} \d{2}:\d{2}:\d{2} \d{4}\Z")
TCP_STATES = {"ESTABLISHED", "SYN_SENT", "SYN_RECEIVED", "CLOSE_WAIT", "FIN_WAIT_1", "FIN_WAIT_2",
              "FIN_WAIT1", "FIN_WAIT2", "LAST_ACK", "CLOSING", "TIME_WAIT", "CLOSED"}
PROCESS_ROLES = {"inference", "harness", "python", "browser", "other"}
WATCH_KINDS = {"files", "config", "skill", "hook", "memory", "model_metadata"}


@dataclass(frozen=True)
class Process:
    pid: int
    ppid: int
    started: str
    name: str
    role: str = "other"
    root_pid: int = 0

    def identity(self):
        return self.pid, self.started

    def summary(self):
        return {"pid": self.pid, "parent_pid": self.ppid, "started": self.started,
                "process_name": self.name, "role": self.role, "root_pid": self.root_pid}


@dataclass(frozen=True)
class Socket:
    process: Process
    protocol: str
    local_address: str
    local_port: int
    peer_address: str
    peer_port: int
    peer_scope: str
    state: str | None

    def identity(self):
        return (self.process.identity(), self.protocol, self.local_address, self.local_port,
                self.peer_address, self.peer_port)

    def summary(self):
        return {**self.process.summary(), "protocol": self.protocol, "local_address": self.local_address,
                "local_port": self.local_port, "peer_address": self.peer_address, "peer_port": self.peer_port,
                "peer_scope": self.peer_scope, "socket_state": self.state}


@dataclass(frozen=True)
class FileObservation:
    kind: str
    relative_name: str
    attributes: tuple[int, ...]

    def summary(self):
        return {"category": self.kind, "relative_name": display(self.relative_name, 240)}


@dataclass(frozen=True)
class Observation:
    rows: dict
    issues: tuple[str, ...] = ()
    target_missing: bool = False

    @property
    def complete(self):
        return not self.issues


def capture(args, timeout=4):
    """Run a fixed system utility without a shell, bounding both output streams."""
    child = subprocess.Popen(args, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    deadline = monotonic() + timeout
    streams = [bytearray(), bytearray()]
    try:
        with child.stdout, child.stderr, selectors.DefaultSelector() as channel:
            channel.register(child.stdout, selectors.EVENT_READ, 0)
            channel.register(child.stderr, selectors.EVENT_READ, 1)
            while channel.get_map():
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(args[0], timeout)
                for event, _ in channel.select(remaining):
                    chunk = os.read(event.fd, 65536)
                    if chunk:
                        streams[event.data].extend(chunk)
                        if sum(len(data) for data in streams) > OUTPUT_CAP:
                            raise LimitError("tool output limit")
                    else:
                        channel.unregister(event.fileobj)
        return child.wait(timeout=max(0, deadline - monotonic())), *(bytes(data) for data in streams)
    finally:
        if child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()


def _role(name):
    name = name.casefold()
    if re.match(r"(?:ollama|lm studio|lmstudio|llama(?:-server|-cli|\.cpp)?|llama-server)(?:$|[ ._-])", name):
        return "inference"
    if name.startswith(("hermes", "openclaw", "claude", "codex")):
        return "harness"
    if name.startswith(("python", "pypy")):
        return "python"
    if name.startswith(("google chrome", "chrome", "chromium", "firefox", "safari", "webkit", "com.apple.webkit",
                        "microsoft edge", "brave", "msedge")):
        return "browser"
    return "other"


def parse_ps(raw):
    rows = {}
    issues = set()
    for index, line in enumerate(raw.decode("utf-8", errors="replace").splitlines()):
        if index >= MAX_CENSUS:
            issues.add("process_census_limit")
            break
        fields = line.split(maxsplit=7)
        if len(fields) < 8 or not fields[0].isdigit() or not fields[1].isdigit():
            issues.add("invalid_process_record")
            continue
        pid, parent = map(int, fields[:2])
        started = " ".join(fields[2:7])
        if not START_TIME.fullmatch(started) or pid in rows:
            issues.add("invalid_process_record")
            continue
        if pid > 0:
            name = display(fields[7].rsplit("/", 1)[-1], 80)
            rows[pid] = Process(pid, parent, started, name, _role(name))
    return Observation(rows, tuple(sorted(issues)))


class ProcessScope:
    def __init__(self, roots):
        self.roots = roots
        self.anchors = {}

    def select(self, census):
        if not self.roots:
            return Observation({})
        if not census.complete:
            return Observation({}, census.issues)
        issues = set()
        children = defaultdict(list)
        rows = {}
        for process in census.rows.values():
            children[process.ppid].append(process.pid)
        queue = deque()
        for pid, role in sorted(self.roots.items()):
            current = census.rows.get(pid)
            if pid not in self.anchors:
                self.anchors[pid] = current.identity() if current else None
            if current is None:
                issues.add("process_root_not_observed")
            elif current.identity() != self.anchors[pid]:
                issues.add("process_root_identity_changed")
            else:
                queue.append((pid, pid, role))
        while queue:
            pid, root, role = queue.popleft()
            if pid in rows:
                continue
            if len(rows) >= MAX_PROCESSES:
                issues.add("process_scope_limit")
                break
            process = census.rows[pid]
            rows[pid] = replace(process, root_pid=root, role=role if role != "auto" else process.role)
            queue.extend((child, root, "auto") for child in sorted(children[pid])
                         if child not in self.roots)
        return Observation(rows, tuple(sorted(issues)))


def _endpoint(value):
    host, separator, port_text = value.rpartition(":")
    if not separator or not port_text.isascii() or not port_text.isdigit() or len(port_text) > 5:
        raise ValueError("unknown port")
    port = int(port_text)
    if not 0 <= port <= 65535:
        raise ValueError("invalid port")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    address = ipaddress.ip_address(host.split("%", 1)[0])
    return address, port


def _peer_scope(address):
    if address.is_loopback:
        return "loopback"
    if address.is_global:
        return "public"
    if address.is_link_local:
        return "link_local"
    return "private_or_reserved"


def parse_lsof(raw, processes):
    """Project peer endpoints from NUL-terminated lsof field output."""
    rows, issues = {}, set()
    process = None
    fields = None

    def finish():
        if process is None or fields is None:
            return
        name = fields.get(b"n", b"")
        if b"->" not in name:
            return
        try:
            if len(name) > 256:
                raise ValueError
            protocol = fields[b"P"].decode("ascii").lower()
            if protocol not in {"tcp", "udp"}:
                raise ValueError
            local, peer = name.decode("ascii").split("->")
            local_addr, local_port = _endpoint(local)
            peer_addr, peer_port = _endpoint(peer)
        except (UnicodeError, KeyError, ValueError):
            issues.add("unresolved_peer_endpoint")
            return
        tcp_state = fields.get(b"T", b"").decode("ascii", errors="ignore")
        entry = Socket(process, protocol, str(local_addr), local_port, str(peer_addr), peer_port,
                       _peer_scope(peer_addr), tcp_state if tcp_state in TCP_STATES else None)
        if len(rows) >= MAX_SOCKETS and entry.identity() not in rows:
            issues.add("socket_limit")
        else:
            rows[entry.identity()] = entry

    for field in raw.split(b"\0"):
        field = field.lstrip(b"\n")
        if not field:
            continue
        tag, value = field[:1], field[1:]
        if tag == b"p":
            finish()
            valid = value.isdigit() and len(value) <= 10
            if not valid:
                issues.add("invalid_socket_record")
            process = processes.get(int(value)) if valid else None
            fields = None
        elif tag == b"f":
            finish()
            fields = {}
        elif fields is not None and tag in {b"n", b"P"}:
            fields[tag] = value
        elif fields is not None and tag == b"T" and value.startswith(b"ST="):
            fields[tag] = value[3:]
        elif tag not in {b"n", b"P", b"T"}:
            issues.add("invalid_socket_record")
    finish()
    return Observation(rows, tuple(sorted(issues)))


def _invoke(args, source):
    try:
        return capture(args), ()
    except subprocess.TimeoutExpired:
        return None, (source + "_timeout",)
    except LimitError:
        return None, (source + "_output_limit",)
    except OSError:
        return None, (source + "_unavailable",)


def _ps(args, *, selected=False):
    result, issues = _invoke(args, "process")
    if result is None:
        return Observation({}, issues)
    code, raw, warnings = result
    if code == 1 and not raw.strip() and not warnings.strip() and selected:
        return Observation({})
    if code or warnings:
        return Observation({}, ("process_observation_failed",))
    return parse_ps(raw)


def observe_processes(scope):
    if not scope.roots:
        return Observation({})
    return scope.select(_ps((PS, "-ax", *PS_FIELDS)))


def observe_sockets(observed):
    if not observed.rows:
        return Observation({}, ("socket_process_scope_incomplete",) if observed.issues else ())
    pids = ",".join(str(pid) for pid in sorted(observed.rows))
    result, issues = _invoke((LSOF, "-nP", "-a", "-p", pids, "-i", "-S", "2", "-F0pfPnT"), "socket")
    if result is None:
        return Observation({}, issues)
    code, raw, warnings = result
    errors = set()
    if not observed.complete:
        errors.add("socket_process_scope_incomplete")
    if warnings or code not in {0, 1} or (code == 1 and raw.strip()):
        errors.add("socket_observation_partial")
    confirmed = _ps((PS, "-p", pids, *PS_FIELDS), selected=True)
    if not confirmed.complete:
        return Observation({}, tuple(sorted(errors | {"socket_process_identity_unverified"})))
    unchanged = {pid: proc for pid, proc in observed.rows.items() if pid in confirmed.rows
                 and proc.identity() == confirmed.rows[pid].identity()}
    if set(unchanged) != set(observed.rows):
        errors.add("socket_process_identity_changed")
    sockets = parse_lsof(raw, unchanged)
    return Observation(sockets.rows, tuple(sorted(errors | set(sockets.issues))))


def _file_info(kind, relative, info):
    return FileObservation(kind, str(relative), (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                                                 info.st_ctime_ns, stat.S_IMODE(info.st_mode)))


def observe_files(kind: str, path: Path):
    rows, issues = {}, set()
    deadline = monotonic() + 4
    entries = MAX_FILE_ENTRIES

    def visit(fd, prefix, depth, device):
        nonlocal entries
        opening = os.fstat(fd)
        if opening.st_dev != device:
            issues.add("filesystem_boundary")
            return
        with os.scandir(fd) as children:
            for item in children:
                check_time(deadline)
                if entries <= 0:
                    raise LimitError("file entry limit")
                entries -= 1
                relative = prefix / item.name
                try:
                    info = os.stat(item.name, dir_fd=fd, follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode) and info.st_dev == device:
                        rows[str(relative)] = _file_info(kind, relative, info)
                    elif stat.S_ISLNK(info.st_mode):
                        issues.add("symbolic_link_skipped")
                    elif stat.S_ISDIR(info.st_mode):
                        if depth >= MAX_DEPTH:
                            issues.add("file_depth_limit")
                            continue
                        child_fd = os.open(item.name, DIR, dir_fd=fd)
                        try:
                            identity = os.fstat(child_fd)
                            if (identity.st_dev, identity.st_ino) != (info.st_dev, info.st_ino):
                                issues.add("file_tree_changed")
                            else:
                                visit(child_fd, relative, depth + 1, device)
                        finally:
                            os.close(child_fd)
                    else:
                        issues.add("file_type_skipped")
                except OSError:
                    issues.add("file_tree_unavailable")
        end = os.fstat(fd)
        if (opening.st_mtime_ns, opening.st_ctime_ns) != (end.st_mtime_ns, end.st_ctime_ns):
            issues.add("file_tree_changed")

    try:
        with directory(path.parent) as parent:
            try:
                info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return Observation({}, target_missing=True)
            if stat.S_ISREG(info.st_mode):
                rows[path.name] = _file_info(kind, path.name, info)
            elif stat.S_ISDIR(info.st_mode):
                fd = os.open(path.name, DIR, dir_fd=parent)
                try:
                    identity = os.fstat(fd)
                    if (identity.st_dev, identity.st_ino) != (info.st_dev, info.st_ino):
                        issues.add("file_tree_changed")
                    else:
                        visit(fd, Path(), 0, info.st_dev)
                    current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                    if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                        issues.add("file_tree_changed")
                finally:
                    os.close(fd)
            elif stat.S_ISLNK(info.st_mode):
                issues.add("symbolic_link_skipped")
            else:
                issues.add("file_type_skipped")
    except FileNotFoundError:
        issues.add("watch_target_not_observed")
    except OSError:
        issues.add("watch_unavailable")
    except LimitError:
        issues.add("file_observation_limit")
    return Observation(rows, tuple(sorted(issues)))


class MacCollector:
    def __init__(self, roots, watches):
        self.scope = ProcessScope(roots)
        self.watches = watches

    def collect(self, sequence):
        if sys.platform == "darwin":
            processes = observe_processes(self.scope)
            sockets = observe_sockets(processes)
        else:
            unavailable = Observation({}, ("macos_process_tools_unavailable",)) if self.scope.roots else Observation({})
            processes = sockets = unavailable
        return processes, sockets, [observe_files(kind, path) for kind, path in self.watches]
