"""Read untrusted files through directory descriptors without following links."""

import os
import stat
from contextlib import contextmanager
from pathlib import Path
from time import monotonic

DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


class LimitError(ValueError):
    pass


class ChangedError(OSError):
    pass


def path_of(value: str | Path) -> Path:
    path = Path(os.path.abspath(Path(value).expanduser()))
    # These system-owned aliases are built into macOS, including TMPDIR under /var.
    if os.uname().sysname == "Darwin" and len(path.parts) > 1 and path.parts[1] in {"tmp", "var"}:
        alias = Path("/") / path.parts[1]
        if alias.is_symlink() and os.readlink(alias) in {
            f"private/{alias.name}", f"/private/{alias.name}",
        }:
            path = Path("/private") / path.relative_to("/")
    return path


@contextmanager
def directory(path: Path):
    fd = os.open("/", DIR)
    try:
        for part in path.parts[1:]:
            child = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def read_file(path: Path):
    with directory(path.parent) as parent:
        # Check before opening to avoid touching devices, then check the opened descriptor.
        if not stat.S_ISREG(os.stat(path.name, dir_fd=parent, follow_symlinks=False).st_mode):
            raise OSError("not a regular file")
        fd = os.open(path.name, FILE, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        yield stream, info


def identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def verify_file(path: Path, stream, original: os.stat_result) -> None:
    with directory(path.parent) as parent:
        current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
    if identity(current) != identity(original) or identity(os.fstat(stream.fileno())) != identity(original):
        raise ChangedError("file changed")


def read_small(path: Path, limit: int) -> bytes:
    with read_file(path) as (stream, original):
        if original.st_size > limit:
            raise LimitError("file exceeds limit")
        data = stream.read(limit + 1)
        verify_file(path, stream, original)
        if len(data) > limit:
            raise LimitError("file exceeds limit")
        return data


def check_time(deadline: float) -> None:
    if monotonic() >= deadline:
        raise LimitError("time limit")
