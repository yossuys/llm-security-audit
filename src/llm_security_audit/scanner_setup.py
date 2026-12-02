"""Build and verify dedicated scanner environments from offline inputs."""

import hashlib
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from .audit import inspect
from .discovery import Artifact
from .gguf_radar import COMMIT, RadarScanner
from .localfs import LimitError, check_time, directory, path_of, read_small
from .modelaudit import SANDBOX, ExternalScanner, _limited_process
from .policy import Policy, UserError, display

LOCKS = {
    "modelaudit-requirements-macos-arm64.txt": "863752709ec79fceae3eea948a010e866f8d9246efa84060ce357fad3985a5ec",
    "gguf-radar-requirements.txt": "d4e6fa6c1630d9484485ca8405df61eda57ac4179d6fce070d7fdc34bc1f87f5",
    "gguf-radar-build-requirements.txt": "722e2475b5ad31db96d3f37632a9913c96a00dfe9a6e65bab9ba3f0a10cbec8f",
}
ENGINE_LOCKS = {
    "modelaudit": ("modelaudit-requirements-macos-arm64.txt",),
    "gguf-radar": ("gguf-radar-requirements.txt", "gguf-radar-build-requirements.txt"),
}
BUILDER_ENV = {
    "PIP_CONFIG_FILE": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_COUNT": "1",
    "GIT_CONFIG_KEY_0": "core.hooksPath",
    "GIT_CONFIG_VALUE_0": os.devnull,
    "GIT_ALLOW_PROTOCOL": "file",
    "GIT_TERMINAL_PROMPT": "0",
    "PYTHONDONTWRITEBYTECODE": "1",
}


def _lock(name):
    checkout = Path(__file__).resolve().parents[2] / "config" / name
    installed = path_of(sys.prefix) / "share/llm-security-audit" / name
    try:
        data = read_small(checkout, 64 * 1024)
    except FileNotFoundError:
        data = read_small(installed, 64 * 1024)
    if hashlib.sha256(data).hexdigest() != LOCKS[name]:
        raise UserError("依存関係のロックファイルが同梱のSHA-256と一致しません")
    return data


def _builder(destination, work):
    writable = json.dumps(str(destination), ensure_ascii=False)
    profile = ('(version 1) (allow default) (deny network*) '
               f'(deny file-write* (require-not (require-any (subpath {writable}) (literal "/dev/null"))))')
    deadline = monotonic() + 600

    def run(args, stage, stage_en):
        try:
            check_time(deadline)
            status, output = _limited_process([str(SANDBOX), "-p", profile, *map(str, args)], work, deadline,
                                              env_overrides=BUILDER_ENV)
        except (OSError, LimitError, subprocess.SubprocessError) as error:
            raise UserError(f"{stage}を完了できませんでした。macOS隔離とローカル資材を確認してください",
                            english=f"Could not complete {stage_en}. Check macOS isolation and the local setup files.") from error
        if status:
            raise UserError(f"{stage}に失敗しました。macOS隔離とローカル資材を確認してください",
                            english=f"Failed during {stage_en}. Check macOS isolation and the local setup files.")
        return output

    return run


def _radar_mirror(run, source, work):
    mirror = work / "radar"
    run(["/usr/bin/git", "clone", "--no-local", "--no-checkout", "--no-tags", "--depth=1", "--template=",
         "--", source.as_uri(), mirror], "GGUF Radarのローカルコピー", "the local GGUF Radar clone")
    git = ["/usr/bin/git", "-C", mirror]
    head = run([*git, "rev-parse", "--verify", "HEAD"], "GGUF Radarのコミット確認", "GGUF Radar commit verification")
    if head.strip() != COMMIT.encode("ascii"):
        raise UserError("GGUF RadarのローカルGitリポジトリが固定コミットを指していません")
    run([*git, "fsck", "--strict", "--no-reflogs", "--no-dangling", COMMIT], "GGUF RadarのGitハッシュ照合", "GGUF Radar Git object verification")
    return mirror


def _smoke_check(installed, work):
    fixture = work / "synthetic.gguf"
    header = struct.pack("<4sIQQQ6sIQIQ", b"GGUF", 3, 1, 0, 6, b"weight", 1, 1, 0, 0)
    payload = header + bytes(-len(header) % 32) + struct.pack("<f", 0)
    fixture.write_bytes(payload)
    policy = Policy(auto=False, scanner_python=installed.get("modelaudit"), radar_python=installed.get("gguf-radar"))
    scanner = ExternalScanner(policy, work, [fixture])
    radar = RadarScanner(policy, work, [fixture]) if policy.radar_python else None
    scanners = {"modelaudit": scanner, "gguf-radar": radar}
    for name in installed:
        if scanners[name].reason != "ready":
            reason = scanners[name].reason
            raise UserError(f"{name}の固定版・macOS隔離の確認に失敗しました（{reason}）",
                            english=f"Could not verify the pinned {name} version and macOS isolation ({reason}).")
    checked = inspect(Artifact(fixture, fixture), policy, scanner, bytes(32), None, True, lambda *_: None, radar=radar)
    if checked["sha256"] != hashlib.sha256(payload).hexdigest() or fixture.read_bytes() != payload:
        raise UserError("合成GGUFのSHA-256または内容の確認に失敗しました")
    result = {}
    for name in installed:
        engine = scanners[name]
        check = checked["checks"].get(name.replace("-", "_"), {})
        if check.get("status") != "NO_FINDINGS":
            raise UserError(f"{name}の合成GGUF検証に失敗しました", english=f"The {name} synthetic GGUF check failed.")
        result[name] = {"version": engine.version, "commit": engine.commit or None,
                        "isolation_verified": True, "synthetic_check": check["status"]}
    return result


def _require_platform():
    os_version = platform.mac_ver()[0].split(".")[0]
    if (sys.platform != "darwin" or not os_version.isdecimal() or int(os_version) < 14
            or platform.machine() != "arm64" or sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12)
            or not SANDBOX.is_file()):
        raise UserError("セットアップにはApple SiliconのmacOS 14以降とCPython 3.12、sandbox-execが必要です")


def setup(engines, wheelhouses, dest, radar_source):
    _require_platform()
    if len(engines) != len(set(engines)) or ("gguf-radar" in engines) != bool(radar_source):
        raise UserError("スキャナーの重複指定を避け、GGUF Radarを選んだときだけ --radar-source を指定してください")
    destination = path_of(dest)
    wheels = [path_of(path) for path in wheelhouses]
    source = path_of(radar_source) if radar_source else None
    inputs = wheels + ([source] if source is not None else [])
    for path in inputs:
        if destination.is_relative_to(path) or path.is_relative_to(destination):
            raise UserError("導入先はローカル資材のディレクトリから分離してください")
        with directory(path):
            pass
    if not destination.name or display(str(destination), 4096) != str(destination):
        raise UserError("表示できる通常のパスを導入先に指定してください")
    verified_locks = {name: _lock(name) for engine in engines for name in ENGINE_LOCKS[engine]}

    with directory(destination.parent) as parent:
        try:
            os.mkdir(destination.name, mode=0o700, dir_fd=parent)
        except FileExistsError as error:
            raise UserError("導入先には存在しないディレクトリを指定してください") from error
        created = os.stat(destination.name, dir_fd=parent, follow_symlinks=False)
        try:
            with TemporaryDirectory(prefix=".setup-", dir=destination) as folder:
                work = Path(folder)
                run = _builder(destination, work)
                mirror = _radar_mirror(run, source, work) if source else None
                for name, data in verified_locks.items():
                    (work / name).write_bytes(data)
                links = [arg for wheelhouse in wheels for arg in ("--find-links", wheelhouse.as_uri())]
                installed = {}
                for engine in engines:
                    environment = destination / engine
                    python = environment / "bin/python"
                    run([sys.executable, "-I", "-B", "-m", "venv", environment], f"{engine}の専用venv作成",
                        f"creation of the dedicated {engine} virtual environment")
                    pip = [python, "-I", "-B", "-m", "pip", "--isolated", "--no-input", "--disable-pip-version-check"]
                    install = [*pip, "install", "--no-index", "--no-cache-dir", "--no-deps", "--no-compile"]
                    requirements = [arg for name in ENGINE_LOCKS[engine] for arg in ("-r", work / name)]
                    run([*install, "--only-binary=:all:", "--require-hashes", *links, *requirements],
                        f"{engine}の固定wheel導入（SHA-256照合）", f"{engine} wheel installation with SHA-256 verification")
                    if engine == "gguf-radar":
                        run([*install, "--no-build-isolation", f"gguf-radar @ git+{mirror.as_uri()}@{COMMIT}"],
                            "GGUF Radarの固定コミット導入", "installation from the pinned GGUF Radar commit")
                    run([*pip, "check"], f"{engine}の依存関係確認", f"{engine} dependency verification")
                    installed[engine] = python
                checks = _smoke_check(installed, work)
            config = destination / "scanners.toml"
            sections = {"modelaudit": "scanner", "gguf-radar": "gguf_radar"}
            content = "auto = false\n" + "".join(
                f"\n[{sections[name]}]\npython = {json.dumps(str(python), ensure_ascii=False)}\n"
                for name, python in installed.items()
            )
            with open(config, "x", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o600)) as output:
                output.write(content)
        except BaseException:
            try:
                current = os.stat(destination.name, dir_fd=parent, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == (created.st_dev, created.st_ino):
                    shutil.rmtree(destination.name, dir_fd=parent)
            except FileNotFoundError:
                pass
            raise
    return {"config": str(config), "wheel_hashes_verified": True, "engines": checks}
