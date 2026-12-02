"""Run bounded inspections on a stable model file descriptor."""

import hashlib
from concurrent.futures import Future
from threading import Lock
from time import monotonic

from .discovery import Artifact
from .formats import (EXT, TEXT_FORMATS, FormatError, UnsupportedFormat, gguf_metadata, identify,
                      safetensors_metadata, scanner_suffix)
from .gguf_radar import RadarScanner
from .inspection import Inspector
from .localfs import ChangedError, LimitError, check_time, identity, read_file, verify_file
from .modelaudit import CHUNK, ExternalScanner
from .policy import Policy, canonical, fingerprint, result

TEXT_KINDS = {"JSON", "TOML", "YAML", "TEMPLATE", "TEXT", "PYTHON"}


def empty(status: str, reason: str) -> dict:
    return {
        "kind": "unknown", "stat": None, "sha256": None, "metadata": {}, "metadata_id": None,
        "templates": {}, "references": [], "checks": {"internal": result(status, reason)},
        "findings": [],
    }


def file_hash(stream, size: int, deadline: float, progress) -> str:
    digest = hashlib.sha256()
    total = 0
    while total < size:
        check_time(deadline)
        data = stream.read(min(CHUNK, size - total))
        if not data:
            raise ChangedError("incomplete hash")
        digest.update(data)
        total += len(data)
        progress(total, size)
    if stream.read(1):
        raise ChangedError("file grew")
    return digest.hexdigest()


class HashPool:
    """Hash each unchanged device/inode only once per run, even with parallel workers."""

    def __init__(self):
        self.lock = Lock()
        self.entries: dict[tuple, Future] = {}

    def get(self, stat, calculate):
        key = tuple(stat)
        with self.lock:
            future = self.entries.get(key)
            owner = future is None
            if owner:
                self.entries[key] = future = Future()
        if owner:
            try:
                future.set_result(calculate())
            except BaseException as error:
                future.set_exception(error)
                with self.lock:
                    self.entries.pop(key, None)
                raise
        return future.result()


def probe(artifact: Artifact) -> dict:
    try:
        with read_file(artifact.path) as (stream, info):
            kind = identify(stream, artifact.logical, artifact.role, info.st_size)
            verify_file(artifact.path, stream, info)
            return {**empty("NOT_SCANNED", "not_run"), "kind": kind, "stat": identity(info)}
    except OSError:
        return empty("ERROR", "file_unavailable")


def inspect(artifact: Artifact, policy: Policy, scanner: ExternalScanner, key: bytes, cached: dict | None,
            full_hash: bool, progress, hashes: HashPool | None = None, radar: RadarScanner | None = None, *,
            observed: dict | None = None, deadline: float = float("inf")) -> dict:
    start = monotonic()
    try:
        check_time(deadline)
        with read_file(artifact.path) as (stream, info):
            file_stat = list(identity(info))
            if observed is not None and file_stat != observed["stat"]:
                raise ChangedError("file changed since observation")
            if observed is None and not full_hash and cached and cached["stat"] == file_stat and all(
                check["status"] not in {"NOT_SCANNED", "ERROR", "INCOMPLETE"}
                for check in cached["checks"].values()
            ):
                verify_file(artifact.path, stream, info)
                return {**cached, "cached": True, "elapsed_seconds": round(monotonic() - start, 4)}
            kind = identify(stream, artifact.logical, artifact.role, info.st_size)
            previous_digest = cached.get("sha256") if cached and cached["stat"] == file_stat else None
            def calculate():
                return file_hash(stream, info.st_size, min(deadline, monotonic() + policy.hash_seconds), progress)

            if observed is not None:
                digest = observed["sha256"]
            elif previous_digest and not full_hash:
                digest = previous_digest
            else:
                digest = hashes.get(file_stat, calculate) if hashes is not None else calculate()
            verify_file(artifact.path, stream, info)
            layout = {}
            local, observations = _internal(stream, artifact, kind, info.st_size, policy, key, layout,
                                            min(deadline, monotonic() + 8))
            suffix = scanner_suffix(artifact.logical, kind)
            if suffix is None and (kind in TEXT_KINDS or artifact.role == "data"):
                external, indicators = None, []
            else:
                external, indicators = scanner.scan(
                    stream, info.st_size, digest, suffix,
                    conventional_name=artifact.logical.name.lower() if kind == "JSON" else "",
                )
            if radar:
                radar_check, radar_findings = radar.scan(stream, info.st_size, digest, kind, local["status"], layout)
            verify_file(artifact.path, stream, info)
            if external and external["status"] in {"NO_FINDINGS", "FINDINGS"} and kind == "ONNX_CANDIDATE":
                kind = "ONNX"
            output = {
                "kind": kind, "stat": file_stat, "sha256": digest,
                "checks": {"internal": local}, **observations, "cached": False,
                "elapsed_seconds": round(monotonic() - start, 4),
            }
            if external:
                output["checks"]["modelaudit"] = external
                output["findings"] += [{"engine": "modelaudit", **item} for item in indicators]
            if radar:
                output["checks"]["gguf_radar"] = radar_check
                output["findings"] += [{"engine": "gguf_radar", **item} for item in radar_findings]
            return output
    except LimitError:
        return empty("INCOMPLETE", "run_budget" if observed is not None else "hash_limit")
    except ChangedError:
        return empty("ERROR", "file_changed")
    except PermissionError:
        return empty("ERROR", "file_permission_denied")
    except OSError:
        return empty("ERROR", "file_unavailable")


def _internal(stream, artifact: Artifact, kind: str, size: int, policy: Policy, key: bytes, layout, deadline):
    inspector = Inspector(key, policy.allowed_domains, deadline, 1024**2)
    fields = {}
    metadata_id = None
    state, reason = "NO_FINDINGS", "completed"
    extension = artifact.logical.suffix.lower()
    expected = EXT.get(extension) or TEXT_FORMATS.get(extension)
    equivalent = ((expected, kind) in {("ONNX", "ONNX_CANDIDATE"), ("PYTORCH", "PICKLE"), ("PYTORCH", "ZIP")})
    if expected is not None and expected != kind and not equivalent and kind != "unknown":
        inspector.add("FORMAT_MISMATCH", "MEDIUM", "header", "拡張子とファイルの内容シグネチャが一致しない",
                      "配布形式とファイルの出所を確認してください", "CONFIRMED")
    try:
        check_time(deadline)
        if kind == "GGUF":
            values, omitted, tensor_elements = gguf_metadata(stream, size, policy.metadata_bytes, deadline, layout=layout)
            fields = inspector.gguf(values)
            fields["tensor_elements"] = tensor_elements or "unknown"
            if fields["parameters"] == "unknown" and tensor_elements:
                fields["parameters"] = tensor_elements
            for mapping in ("name", "author"):
                value = values.get("general." + mapping)
                if isinstance(value, str) and value:
                    fields[mapping + "_fingerprint"] = fingerprint(key, "gguf-" + mapping, value)
            metadata_id = fingerprint(key, "metadata", canonical(values))
            if omitted:
                state, reason = "INCOMPLETE", "metadata_value_limit"
        elif kind == "SAFETENSORS":
            fields = safetensors_metadata(stream, size, min(8 * 1024**2, policy.metadata_bytes))
            values = fields.pop("metadata")
            inspector.structured(values, "Safetensors")
            metadata_id = fingerprint(key, "metadata", canonical(values))
        elif kind in TEXT_KINDS:
            if size > policy.text_bytes:
                raise LimitError("text limit")
            stream.seek(0)
            raw = stream.read(policy.text_bytes + 1)
            if len(raw) != size:
                raise ChangedError("text changed")
            text = raw.decode("utf-8-sig")
            fields = inspector.text(text, kind, artifact.logical.name, artifact.role)
            metadata_id = fingerprint(key, "metadata", text)
        elif artifact.role == "data":
            state, reason = "UNSUPPORTED", "data_sidecar_hashed_only"
        elif kind == "unknown" and expected in {"GGUF", "SAFETENSORS", "GGML"}:
            state, reason = "ERROR", "format_header_invalid"
        else:
            state, reason = "UNSUPPORTED", "no_internal_parser"
    except UnsupportedFormat:
        state, reason = "UNSUPPORTED", "format_version_unsupported"
    except LimitError:
        state, reason = "INCOMPLETE", "content_budget_exceeded"
    except (FormatError, ValueError, SyntaxError, RecursionError, OverflowError):
        state, reason = "ERROR", "invalid_structure"
    if inspector.limited and state == "NO_FINDINGS":
        state, reason = "INCOMPLETE", "evidence_budget_exceeded"
    findings = [{"engine": "internal", **item} for item in inspector.findings.values()]
    if findings and state == "NO_FINDINGS":
        state = "FINDINGS"
    return result(state, reason), {
        "metadata": fields, "metadata_id": metadata_id, "templates": inspector.templates,
        "references": sorted(inspector.references.values(), key=lambda x: (x["id"], x["location"])),
        "findings": findings,
    }

