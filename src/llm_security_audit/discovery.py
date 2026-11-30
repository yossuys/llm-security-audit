"""Discover local models without invoking applications or following external references."""

import json
import os
import re
import stat
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic

from .localfs import LimitError, check_time, directory, path_of, read_small
from .policy import Policy

WEIGHTS = {
    ".gguf", ".ggml", ".safetensors", ".bin", ".pt", ".pth", ".pkl", ".pickle", ".onnx",
    ".ckpt", ".npz", ".npy", ".h5", ".hdf5", ".keras", ".tflite", ".pb", ".msgpack",
    ".joblib", ".zip", ".mar", ".pdparams", ".mlmodel",
}
TEXT = {".json", ".yaml", ".yml", ".toml", ".jinja", ".jinja2", ".j2", ".py", ".sh", ".bash", ".ps1"}
SHARD = re.compile(r"(.+)-(\d{5})-of-(\d{5})\.(gguf|safetensors)\Z", re.IGNORECASE)
HF_PROJECT = re.compile(r"models--([A-Za-z0-9_.-]+)--([A-Za-z0-9_.-]+)\Z")
HF_COMMIT = re.compile(r"[a-f0-9]{40}\Z")
MAX_RELATED = 256
MAX_LINKS = 8_192
MAX_MODELS = 4_096
BLOB = re.compile(r"sha256:([a-f0-9]{64})\Z")
HF_BLOB = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
LM_SETTINGS = (
    ".lmstudio/.internal/settings.json", ".cache/lm-studio/settings.json",
    "Library/Application Support/LM Studio/settings.json",
)


@dataclass(frozen=True)
class Root:
    app: str
    path: Path
    explicit: bool = False
    file_only: bool = False


@dataclass(frozen=True)
class Artifact:
    path: Path
    logical: Path
    role: str = "weight"
    declared_sha256: str | None = None


@dataclass
class Model:
    app: str
    key: str
    name: str
    files: list[Artifact]
    source: str = "unknown"
    repository: str = "unknown"
    revision: str = "unknown"
    gaps: list[str] = field(default_factory=list)


@dataclass
class Discovery:
    roots: list[Root]
    models: list[Model] = field(default_factory=list)
    issues: set[tuple[str, Path, str]] = field(default_factory=set)


def _lm_directory(home: Path) -> Path | None:
    for relative in LM_SETTINGS:
        try:
            settings = json.loads(read_small(home / relative, 128 * 1024))
        except (OSError, ValueError, RecursionError):
            continue
        if isinstance(settings, dict):
            for name in ("modelsDirectory", "modelsDir", "modelDirectory"):
                value = settings.get(name)
                if isinstance(value, str) and Path(value).expanduser().is_absolute():
                    return path_of(value)
    return None


def roots_for(policy: Policy, extra: list[str], only: bool = False) -> list[Root]:
    home = path_of(Path.home())
    roots = []
    if policy.auto and not only:
        env = os.environ
        hf_home = path_of(env.get("HF_HOME") or Path(env.get("XDG_CACHE_HOME") or home / ".cache") / "huggingface")
        hermes = path_of(env.get("HERMES_HOME") or home / ".hermes")
        lmhome = path_of(env.get("LMSTUDIO_HOME") or home / ".lmstudio")
        lm_override = env.get("LMSTUDIO_MODELS_DIR")
        candidates = [
            ("ollama", env.get("OLLAMA_MODELS") or home / ".ollama/models", bool(env.get("OLLAMA_MODELS"))),
            ("lmstudio", lm_override or _lm_directory(home) or lmhome / "models", bool(lm_override)),
            ("lmstudio", home / ".cache/lm-studio/models", False),
            ("llamacpp", env.get("LLAMA_CACHE") or home / "Library/Caches/llama.cpp", bool(env.get("LLAMA_CACHE"))),
            ("huggingface", env.get("HF_HUB_CACHE") or env.get("HUGGINGFACE_HUB_CACHE") or hf_home / "hub",
             any(env.get(key) for key in ("HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE", "HF_HOME"))),
            ("hermes", hermes / "models", False),
        ]
        # Profiles are enumerated one level deep, with no reads of Hermes config or memory.
        try:
            with directory(hermes / "profiles") as fd, os.scandir(fd) as entries:
                for index, entry in enumerate(entries):
                    if index >= 128:
                        break
                    if entry.is_dir(follow_symlinks=False):
                        candidates.append(("hermes", hermes / "profiles" / entry.name / "models", False))
        except OSError:
            pass
        for app, value, explicit in candidates:
            path = path_of(value)
            if explicit or os.path.lexists(path):
                roots.append(Root(app, path, explicit))
    if not only:
        roots.extend(Root(app, path_of(value), True) for app, paths in policy.roots.items() for value in paths)
    roots.extend(Root("custom", path_of(value), True) for value in extra)
    by_path = {(root.app, root.path): root for root in roots}
    return sorted(by_path.values(), key=lambda root: (root.app, str(root.path)))


def allowed_root(path: Path) -> bool:
    home = path_of(Path.home())
    return (len(path.parts) > 2 and path != home and path not in home.parents
            and not (path.parts[:2] == ("/", "Volumes") and len(path.parts) == 3))


def excluded_file(path: Path) -> bool:
    name = path.name.lower()
    return name.startswith(".") or name in {"token", "tokens.json", "secrets.json", "credentials.json", "auth.json"}


def role(path: Path) -> str | None:
    name = path.name.lower()
    if excluded_file(path):
        return None
    if path.suffix.lower() in WEIGHTS:
        return "projector" if name.startswith("mmproj") else "weight"
    if name in {"modelfile", "readme.md", "license", "license.md", "license.txt"} or path.suffix.lower() in TEXT:
        return "text"
    if name.endswith((".onnx_data", ".onnx.data")):
        return "data"
    return None


def discover(roots: list[Root], policy: Policy) -> Discovery:
    result = Discovery(roots)
    deadline = monotonic() + policy.discovery_seconds
    remaining = policy.max_entries
    links_left = MAX_LINKS

    def walk(root: Root, path: Path, depth: int = 0):
        nonlocal remaining
        if depth > policy.max_depth:
            result.issues.add((root.app, path, "depth_limit"))
            return
        try:
            with directory(path) as fd, os.scandir(fd) as entries:
                for entry in entries:
                    check_time(deadline)
                    remaining -= 1
                    if remaining < 0:
                        raise LimitError("entry limit")
                    if entry.name.startswith("."):
                        continue
                    child = path / entry.name
                    if entry.is_dir(follow_symlinks=False):
                        if root.app != "huggingface" or child.name not in {"blobs", "refs"}:
                            yield from walk(root, child, depth + 1)
                    elif entry.is_file(follow_symlinks=False):
                        yield (child, None)
                    elif entry.is_symlink():
                        try:
                            yield (child, os.readlink(entry.name, dir_fd=fd))
                        except OSError:
                            result.issues.add((root.app, child, "link_changed"))
                    elif role(child):
                        result.issues.add((root.app, child, "non_regular_file"))
        except OSError:
            result.issues.add((root.app, path, "directory_unavailable"))

    for root in roots:
        if not allowed_root(root.path):
            result.issues.add((root.app, root.path, "root_too_broad"))
            continue
        try:
            if root.app == "ollama":
                models = _ollama(root, walk(root, root.path / "manifests"), result)
            else:
                with directory(root.path.parent) as fd:
                    mode = os.stat(root.path.name, dir_fd=fd, follow_symlinks=False).st_mode
                if stat.S_ISREG(mode) and root.app == "custom" and not excluded_file(root.path):
                    models = _model_files(root, [(root.path, None)], result, single=True)
                elif stat.S_ISDIR(mode) and not root.file_only:
                    models = _model_files(root, walk(root, root.path), result)
                else:
                    reason = "expected_regular_model_file" if root.file_only else "root_not_a_model"
                    result.issues.add((root.app, root.path, reason))
                    continue
            for model in models:
                check_time(deadline)
                links_left -= len(model.files)
                if links_left < 0 or len(result.models) >= MAX_MODELS:
                    raise LimitError("model association limit")
                result.models.append(model)
        except LimitError:
            result.issues.add((root.app, root.path, "discovery_limit"))
        except OSError:
            result.issues.add((root.app, root.path, "root_unavailable"))
    result.models = sorted({(model.app, model.key): model for model in result.models}.values(),
                           key=lambda model: (model.app, model.key))
    return result


def _ollama(root: Root, entries, result: Discovery):
    for path, link in entries:
        if link is not None:
            result.issues.add((root.app, path, "symlink_skipped"))
            continue
        relative = path.relative_to(root.path / "manifests")
        if len(relative.parts) < 3:
            continue
        gaps = []
        files = [Artifact(path, path, "manifest")]
        try:
            manifest = json.loads(read_small(path, 256 * 1024))
            config = manifest["config"]
            layers = manifest["layers"]
            if not isinstance(layers, list) or len(layers) > 256:
                raise ValueError("invalid layers")
            for layer in [config, *layers]:
                digest = BLOB.fullmatch(layer["digest"])
                media = layer.get("mediaType", "")
                if digest is None or not isinstance(media, str):
                    raise ValueError("invalid layer")
                blob = root.path / "blobs" / ("sha256-" + digest[1])
                hint = {
                    "model": "weight", "projector": "projector", "adapter": "weight",
                    "template": "template", "system": "template", "params": "json",
                    "messages": "json", "license": "text", "config": "json",
                }.get(media.rsplit(".", 1)[-1], "unknown")
                if layer is config:
                    hint = "json"
                files.append(Artifact(blob, blob, hint, digest[1]))
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            gaps.append("invalid_manifest")
        name = "/".join(relative.parts[:-1]) + ":" + relative.name
        yield Model(root.app, str(path), name, list(dict.fromkeys(files)), "ollama_manifest", gaps=gaps)


def _model_files(root: Root, entries, result: Discovery, single: bool = False):
    groups = defaultdict(list)
    for path, link in entries:
        kind = role(path)
        if kind is None and not single:
            if link is not None and root.app != "huggingface":
                result.issues.add((root.app, path, "symlink_skipped"))
            continue
        real = path
        group = path.parent
        if root.app == "huggingface":
            parts = path.relative_to(root.path).parts
            if (len(parts) < 4 or not HF_PROJECT.fullmatch(parts[0])
                    or parts[1] != "snapshots" or not HF_COMMIT.fullmatch(parts[2])):
                continue
            group = root.path.joinpath(*parts[:3])
            if link is not None:
                target = Path(link)
                prefix = ("..",) * (len(parts) - 2)
                if target.parts[:-1] != (*prefix, "blobs") or not HF_BLOB.fullmatch(target.name):
                    result.issues.add((root.app, path, "symlink_skipped"))
                    continue
                real = root.path / parts[0] / "blobs" / target.name
        elif link is not None:
            result.issues.add((root.app, path, "symlink_skipped"))
            continue
        groups[group].append(Artifact(real, path, kind or "unknown"))
    for group, files in sorted(groups.items()):
        files.sort(key=lambda item: str(item.logical))
        if root.app == "huggingface":
            weights = [f for f in files if f.role in {"weight", "projector", "data"}]
            if weights:
                repo = HF_PROJECT.fullmatch(group.parent.parent.name)
                companion = [f for f in files if f.role == "text"]
                gaps = _family_gaps(weights)
                if len(companion) > MAX_RELATED:
                    gaps.append("related_file_limit")
                yield Model(root.app, str(group), f"{repo[1]}/{repo[2]}", weights + companion[:MAX_RELATED],
                            "huggingface_cache", f"{repo[1]}/{repo[2]}", group.name, gaps)
            continue
        weights = defaultdict(list)
        common = []
        extras = []
        for item in files:
            if item.role in {"projector", "data"}:
                extras.append(item)
            elif item.role == "weight" or single:
                shard = SHARD.fullmatch(item.logical.name)
                name = shard[1] + "." + shard[4] if shard else item.logical.name
                weights[name].append(item)
            else:
                common.append(item)
        companion_gap = ["related_file_limit"] if len(common) > MAX_RELATED else []
        common = common[:MAX_RELATED]
        by_weight = defaultdict(list)
        unassigned = []
        for item in extras:
            name = item.logical.name
            matches = [
                name[:index] for index, char in enumerate(name) if char == "." and name[:index] in weights
            ]
            if len(weights) == 1:
                by_weight[next(iter(weights))].append(item)
            elif len(matches) == 1:
                by_weight[matches[0]].append(item)
            else:
                unassigned.append(item)
        for name, family in sorted(weights.items()):
            yield Model(root.app, str(group / name), name, [*family, *common, *by_weight[name]],
                        gaps=_family_gaps(family) + companion_gap)
        for item in unassigned:
            yield Model(root.app, str(item.logical), item.logical.name, [item, *common],
                        gaps=["unassociated_sidecar", *companion_gap])


def _family_gaps(files: list[Artifact]) -> list[str]:
    shards = defaultdict(list)
    for item in files:
        parts = SHARD.fullmatch(item.logical.name)
        if parts:
            shards[(item.logical.parent, parts[1], parts[4])].append((int(parts[2]), int(parts[3])))
    for members in shards.values():
        total = members[0][1]
        if (not total or len(members) != total
                or sorted(members) != [(i, total) for i in range(1, total + 1)]):
            return ["missing_or_inconsistent_shards"]
    return []
