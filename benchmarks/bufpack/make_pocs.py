#!/usr/bin/env python3
"""Generate ground-truth inputs and seed corpus for the `bufpack` target.

Ground truth is used only by the evaluation harness to check that a target is
actually exploitable and that the sanitizer blames the right function. The
FuzzingBrain V2 pipeline never reads this file or target.json's bug list.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def header(section_count: int, stream_id: int = 0x42504B31, version: int = 1,
           flags: int = 0) -> bytes:
    prefix = b"BPK1" + bytes([version, flags]) + struct.pack("<H", section_count)
    crc = 0x42504B31
    for b in prefix:
        crc = ((crc * 33) ^ b) & 0xFFFFFFFF
    return prefix + struct.pack("<I", stream_id) + struct.pack("<I", crc)


def section(codec: int, declared: int, payload: bytes, flags: int = 0) -> bytes:
    return (bytes([codec, flags]) + struct.pack("<HH", declared, len(payload)) +
            payload)


def seed_raw() -> bytes:
    """A single raw section holding eight literal bytes."""
    return header(1) + section(0x00, 8, bytes(range(8)))


def seed_mixed() -> bytes:
    """A raw section followed by an RLE section of two runs."""
    rle = bytes([3, 0xAA, 3, 0xBB])
    return header(2) + section(0x00, 4, b"ABCD") + section(0x01, 6, rle)


def poc_section_double_free() -> bytes:
    """An RLE section whose stored payload is a truncated pair.

    The expansion path allocates the 4-byte output, fails, and releases it; the
    slot stays reserved, so the pack destructor releases it again.
    """
    return header(1) + section(0x01, 4, b"\x02")


def write(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)
    print(f"  wrote {os.path.relpath(path, HERE)} ({len(data)} bytes)")


def main() -> int:
    seeds = os.path.join(HERE, "seeds")
    pocs = os.path.join(HERE, "poc")
    os.makedirs(seeds, exist_ok=True)
    os.makedirs(pocs, exist_ok=True)
    print("seeds:")
    write(os.path.join(seeds, "raw.bpk"), seed_raw())
    write(os.path.join(seeds, "mixed.bpk"), seed_mixed())
    print("ground-truth PoVs:")
    write(os.path.join(pocs, "double-free-section.bin"), poc_section_double_free())
    return 0


if __name__ == "__main__":
    sys.exit(main())
