#!/usr/bin/env python3
"""Generate ground-truth inputs and seed corpus for the `chunkimg` target.

Ground truth is used only by the evaluation harness to check that a target is
actually exploitable and that the sanitizer blames the right function. The
FuzzingBrain V2 pipeline never reads this file or target.json's bug list.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def header(chunk_count: int, version: int = 1, flags: int = 0) -> bytes:
    prefix = b"CIMG" + bytes([version, flags]) + struct.pack("<H", chunk_count)
    crc = 0
    for b in prefix:
        crc = (crc * 31 + b) & 0xFFFFFFFF
    return prefix + struct.pack("<I", crc)


def chunk(ctype: bytes, flags: int, payload: bytes) -> bytes:
    return ctype + struct.pack("<H", len(payload)) + bytes([flags]) + payload


def seed_minimal() -> bytes:
    """A well-formed 1x1 image with one data chunk."""
    return header(1) + chunk(b"D", 0, bytes([0x11, 0x22, 0x33]))


def seed_palette() -> bytes:
    pal = bytes(range(0, 48))
    return header(2) + chunk(b"P", 0, pal) + chunk(b"D", 0, bytes([1, 2, 3, 4]))


def poc_palette_overflow() -> bytes:
    """start=250, declared=20 -> writes palette entries 250..269 (array is 256)."""
    start, declared = 250, 20
    payload = struct.pack("<HH", start, declared) + bytes([0xAA] * (declared * 3))
    return header(1) + chunk(b"P", 0x80, payload)


def poc_name_overflow() -> bytes:
    """meta name_len=200 lands in the 32-byte stack buffer."""
    name = b"N" * 200
    payload = struct.pack("<HHH", 4, 4, len(name)) + name
    return header(1) + chunk(b"M", 0, payload)


def poc_int_overflow() -> bytes:
    """width*height overflows signed int; UBSan's -fsanitize=signed-integer-overflow."""
    payload = struct.pack("<HHH", 0xFFFF, 0xFFFF, 4) + b"meta"
    return header(1) + chunk(b"M", 0, payload)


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
    write(os.path.join(seeds, "minimal.cimg"), seed_minimal())
    write(os.path.join(seeds, "palette.cimg"), seed_palette())
    print("ground-truth PoVs:")
    write(os.path.join(pocs, "heap-palette-window.bin"), poc_palette_overflow())
    write(os.path.join(pocs, "stack-name-copy.bin"), poc_name_overflow())
    write(os.path.join(pocs, "int-dim-overflow.bin"), poc_int_overflow())
    return 0


if __name__ == "__main__":
    sys.exit(main())
