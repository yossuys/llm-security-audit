"""Create a tiny synthetic GGUF for the README walkthrough."""

import argparse
import struct
from pathlib import Path


def gguf_string(value: str) -> bytes:
    raw = value.encode("utf-8")
    return struct.pack("<Q", len(raw)) + raw


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new GGUF file to create")
    output = parser.parse_args().output

    # GGUF v3 with one tensor and one string metadata entry.
    header = b"GGUF" + struct.pack("<IQQ", 3, 1, 1)
    metadata = gguf_string("general.name") + struct.pack("<I", 8) + gguf_string("Synthetic sample")
    descriptor = gguf_string("sample.weight") + struct.pack("<IQIQ", 1, 1, 0, 0)
    index = header + metadata + descriptor
    padding = b"\0" * (-len(index) % 32)
    tensor = struct.pack("<f", 0.0)

    with output.open("xb") as stream:
        stream.write(index + padding + tensor)


if __name__ == "__main__":
    main()
