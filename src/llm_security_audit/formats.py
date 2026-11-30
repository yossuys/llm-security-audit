"""Content signatures and bounded model header inspection."""

import json
import math
import struct
from collections import Counter
from pathlib import Path

from .localfs import LimitError, check_time

EXT = {
    ".gguf": "GGUF", ".ggml": "GGML", ".safetensors": "SAFETENSORS", ".pkl": "PICKLE",
    ".pickle": "PICKLE", ".pt": "PYTORCH", ".pth": "PYTORCH", ".ckpt": "PYTORCH",
    ".onnx": "ONNX", ".zip": "ZIP", ".mar": "ZIP", ".npy": "NUMPY", ".npz": "ZIP",
    ".h5": "HDF5", ".hdf5": "HDF5", ".keras": "ZIP",
}
SCANNER_SUFFIX = {
    "GGUF": ".gguf", "GGML": ".ggml", "SAFETENSORS": ".safetensors", "PICKLE": ".pkl",
    "PYTORCH": ".pt", "ONNX_CANDIDATE": ".onnx", "ZIP": ".zip",
    "NUMPY": ".npy", "HDF5": ".h5", "JSON": ".json", "YAML": ".yaml",
    "TOML": ".toml", "PYTHON": ".py",
}
OTHER_SUFFIXES = {
    ".npz", ".keras", ".mar", ".pb", ".tflite", ".msgpack", ".joblib", ".pdparams", ".mlmodel",
}
TEXT_FORMATS = {
    ".json": "JSON", ".toml": "TOML", ".yaml": "YAML", ".yml": "YAML", ".py": "PYTHON",
    ".jinja": "TEMPLATE", ".j2": "TEMPLATE", ".jinja2": "TEMPLATE",
}
ARCHITECTURES = {
    "llama", "mistral", "mixtral", "qwen", "qwen2", "qwen2moe", "qwen3", "qwen3moe",
    "qwen3next", "qwen3vl", "qwen3vlmoe", "gemma", "gemma2", "gemma3", "gemma3n",
    "gpt2", "gptneox", "gptj", "t5", "bert", "clip", "phi2", "phi3", "phi4",
    "falcon", "deepseek", "deepseek2", "deepseek3", "gpt-oss", "mamba", "starcoder",
    "starcoder2", "rwkv6", "bloom", "olmo", "olmo2", "command-r", "smollm3",
}
QUANT = {
    0: "F32", 1: "F16", 2: "Q4_0", 3: "Q4_1", 7: "Q8_0", 8: "Q5_0", 9: "Q5_1",
    10: "Q2_K", 11: "Q3_K_S", 12: "Q3_K_M", 13: "Q3_K_L", 14: "Q4_K_S",
    15: "Q4_K_M", 16: "Q5_K_S", 17: "Q5_K_M", 18: "Q6_K", 19: "IQ2_XXS",
    20: "IQ2_XS", 24: "IQ3_XXS", 25: "IQ1_S", 26: "IQ4_NL", 27: "IQ3_S",
    28: "IQ3_M", 29: "IQ2_S", 30: "IQ2_M", 31: "IQ4_XS", 32: "IQ1_M", 33: "BF16",
}
SCALARS = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?", 10: "Q", 11: "q", 12: "d"}


class FormatError(ValueError):
    pass


class UnsupportedFormat(ValueError):
    pass


def identify(stream, logical: Path, role: str, size: int) -> str:
    stream.seek(0)
    head = stream.read(256)
    stream.seek(0)
    if head.startswith(b"GGUF"):
        return "GGUF"
    if head[:4] in (b"ggml", b"ggmf", b"ggjt", b"lmgg", b"fmgg", b"tjgg",
                   b"GGML", b"GGMF", b"GGJT", b"GGLA", b"GGSA"):
        return "GGML"
    if head.startswith(b"PK\x03\x04"):
        if logical.suffix.lower() in {".pt", ".pth", ".bin", ".ckpt"}:
            first_name_size = int.from_bytes(head[26:28], "little")
            if head[30:30 + first_name_size].endswith(b"data.pkl"):
                return "PYTORCH"
        return "ZIP"
    if head.startswith((b"PK\x05\x06", b"PK\x07\x08")):
        return "ZIP"
    if len(head) >= 3 and head[0] == 0x80 and head[1] in range(2, 6):
        return "PICKLE"
    if head.startswith(b"\x93NUMPY"):
        return "NUMPY"
    if head.startswith(b"\x89HDF\r\n\x1a\n"):
        return "HDF5"
    if len(head) >= 9 and head[8:9] == b"{" and 2 <= int.from_bytes(head[:8], "little") <= size - 8:
        return "SAFETENSORS"
    if role in {"text", "manifest", "json", "template"}:
        if b"\0" in head:
            return "unknown"
        fallback = {"manifest": "JSON", "json": "JSON", "template": "TEMPLATE"}.get(role, "TEXT")
        return TEXT_FORMATS.get(logical.suffix.lower(), fallback)
    if logical.suffix.lower() == ".onnx" and len(head) > 2 and head[0] == 8:
        return "ONNX_CANDIDATE"
    return "unknown"


def scanner_suffix(logical: Path, kind: str) -> str | None:
    suffix = logical.suffix.lower()
    if kind == "unknown":
        if suffix in OTHER_SUFFIXES or suffix in {".bin", ".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".onnx"}:
            return suffix
        return None
    if kind == "ZIP" and suffix in {".npz", ".keras", ".mar", ".pt", ".pth", ".ckpt", ".bin"}:
        return suffix
    return SCANNER_SUFFIX.get(kind)


class Header:
    """Only the delimited GGUF metadata is read. Tensor information and tensor data stay unopened."""

    def __init__(self, stream, size: int, cap: int, deadline: float):
        self.stream = stream
        self.size = size
        self.cap = cap
        self.deadline = deadline
        self.order = "<"
        self.values = 0
        self.omitted = False

    def take(self, count: int, *, skip: bool = False) -> bytes:
        check_time(self.deadline)
        end = self.stream.tell() + count
        if end > self.cap:
            raise LimitError("metadata limit")
        if end > self.size:
            raise FormatError("truncated metadata")
        if skip:
            self.stream.seek(end)
            return b""
        data = self.stream.read(count)
        if len(data) != count:
            raise FormatError("truncated metadata")
        return data

    def number(self, kind: str):
        return struct.unpack(self.order + kind, self.take(struct.calcsize(kind)))[0]

    def string(self, maximum: int, skip: bool = False) -> str:
        size = self.number("Q")
        if skip or size > maximum:
            self.omitted |= not skip
            self.take(size, skip=True)
            return ""
        return self.take(size).decode("utf-8")

    def value(self, kind: int, skip: bool, depth: int = 0):
        if depth > 4 or self.values >= 1_200_000:
            raise LimitError("metadata complexity limit")
        self.values += 1
        if kind == 8:
            return self.string(64 * 1024, skip)
        if kind in SCALARS:
            fmt = SCALARS[kind]
            if skip:
                self.take(struct.calcsize(fmt), skip=True)
                return None
            if kind == 7:
                raw = self.number("B")
                if raw not in {0, 1}:
                    raise FormatError("invalid boolean")
                return bool(raw)
            value = self.number(fmt)
            return value if not isinstance(value, float) or math.isfinite(value) else None
        if kind != 9:
            raise FormatError("invalid type")
        element, count = self.number("I"), self.number("Q")
        if element not in SCALARS and element not in {8, 9}:
            raise FormatError("invalid array type")
        if count > 1_000_000:
            raise LimitError("array limit")
        if (skip or count > 2048) and element in SCALARS:
            if not skip:
                self.omitted = True
            self.take(struct.calcsize(SCALARS[element]) * count, skip=True)
            return None
        if not skip and count > 2048:
            self.omitted = True
            skip = True
        collected = []
        for _ in range(count):
            value = self.value(element, skip, depth + 1)
            if not skip:
                collected.append(value)
        return None if skip else collected


def gguf_metadata(stream, size: int, cap: int, deadline: float, *,
                  layout: dict | None = None) -> tuple[dict, bool, int | None]:
    stream.seek(0)
    reader = Header(stream, size, cap, deadline)
    if reader.take(4) != b"GGUF":
        raise FormatError("invalid magic")
    version = reader.take(4)
    little = int.from_bytes(version, "little")
    if little not in {2, 3}:
        if int.from_bytes(version, "big") != 3:
            raise UnsupportedFormat("GGUF version")
        reader.order = ">"
    tensors, entries = reader.number("Q"), reader.number("Q")
    if tensors > 1_000_000 or entries > 4096:
        raise LimitError("entry limit")
    values = {}
    for _ in range(entries):
        key = reader.string(1024)
        if not key or key in values:
            raise FormatError("invalid or duplicate key")
        kind = reader.number("I")
        # Vocabulary and tokenizer lookup tables are never retained or string-matched.
        skip = key.startswith("tokenizer.ggml.") and kind == 9
        values[key] = reader.value(kind, skip)
    parameters = 0
    type_counts = Counter()
    last_offset = -1
    alignment = values.get("general.alignment", 32)
    if type(alignment) is not int or alignment < 1 or alignment > 1024**2 or alignment & (alignment - 1):
        raise FormatError("invalid alignment")
    for _ in range(tensors):
        reader.string(1024, skip=True)
        dims = reader.number("I")
        if not 1 <= dims <= 4:
            raise FormatError("invalid tensor rank")
        shape = [reader.number("Q") for _ in range(dims)]
        if any(d == 0 or d > 2**48 for d in shape):
            raise FormatError("invalid tensor shape")
        parameters += math.prod(shape)
        if parameters > 2**63 - 1:
            raise FormatError("invalid tensor count")
        tensor_type = reader.number("I")
        type_counts[str(tensor_type) if tensor_type <= 255 else "other"] += 1
        offset = reader.number("Q")
        if offset % alignment:
            raise FormatError("invalid tensor offset")
        last_offset = max(last_offset, offset)
    if tensors and (reader.stream.tell() + alignment - 1) // alignment * alignment + last_offset >= size:
        raise FormatError("tensor offset outside file")
    if layout is not None:
        layout.update(byte_order="little" if reader.order == "<" else "big",
                      declared_tensor_count=tensors, tensor_type_counts=dict(type_counts))
    return values, reader.omitted, parameters or None


def safetensors_metadata(stream, size: int, cap: int) -> dict:
    stream.seek(0)
    length = int.from_bytes(stream.read(8), "little")
    if length < 2 or length > size - 8:
        raise FormatError("invalid header length")
    if length > cap:
        raise LimitError("header limit")
    data = stream.read(length)
    if len(data) != length:
        raise FormatError("truncated header")
    header = json.loads(data, object_pairs_hook=unique_object)
    if not isinstance(header, dict) or not header or len(header) > 50_000:
        raise FormatError("invalid tensor list")
    metadata = header.pop("__metadata__", {})
    if not isinstance(metadata, dict) or any(not isinstance(value, str) for value in metadata.values()):
        raise FormatError("invalid metadata")
    end = size - 8 - length
    spans = []
    parameters = 0
    widths = set()
    byte_widths = {"F64": 8, "F32": 4, "F16": 2, "BF16": 2, "I8": 1, "U8": 1, "BOOL": 1,
                   "I16": 2, "U16": 2, "I32": 4, "U32": 4, "I64": 8, "U64": 8}
    for entry in header.values():
        if not isinstance(entry, dict):
            raise FormatError("invalid tensor")
        offsets, shape, dtype = entry.get("data_offsets"), entry.get("shape"), entry.get("dtype")
        if (not isinstance(offsets, list) or len(offsets) != 2
                or any(type(x) is not int for x in offsets) or not 0 <= offsets[0] <= offsets[1] <= end
                or not isinstance(shape, list) or len(shape) > 16
                or any(type(dim) is not int or not 0 <= dim <= 2**48 for dim in shape)
                or not isinstance(dtype, str)):
            raise FormatError("invalid tensor layout")
        spans.append(tuple(offsets))
        elements = math.prod(shape)
        if dtype in byte_widths and elements * byte_widths[dtype] != offsets[1] - offsets[0]:
            raise FormatError("invalid tensor byte length")
        parameters += elements
        widths.add(dtype if dtype in {"F64", "F32", "F16", "BF16", "I8", "U8"} else "unknown")
    cursor = 0
    for start, stop in sorted(spans):
        if start != cursor:
            raise FormatError("noncontiguous data")
        cursor = stop
    if cursor != end or parameters > 2**63 - 1:
        raise FormatError("invalid data size")
    return {"metadata": metadata, "parameters": parameters if header else "unknown",
            "quantization": next(iter(widths)) if len(widths) == 1 else "unknown"}


def unique_object(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise FormatError("duplicate JSON field")
        output[key] = value
    return output
