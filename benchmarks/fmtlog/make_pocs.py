#!/usr/bin/env python3
"""Generate ground-truth inputs and seed corpus for the `fmtlog` target.

Ground truth is used only by the evaluation harness to check that a target is
actually exploitable and that the sanitizer blames the right function. The
FuzzingBrain V2 pipeline never reads this file or target.json's bug list.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def header(event_count: int, version: int = 1, flags: int = 0) -> bytes:
    prefix = b"FLOG" + bytes([version, flags]) + struct.pack("<H", event_count)
    crc = 0x464C4F47
    for b in prefix:
        crc = ((crc * 33) ^ b) & 0xFFFFFFFF
    return prefix + struct.pack("<I", crc)


def levels(entries) -> bytes:
    out = bytes([len(entries)])
    for level_id, name in entries:
        out += bytes([level_id, len(name)]) + name
    return out


def profile(entries, tmpl: bytes, line_cap: int) -> bytes:
    return (levels(entries) + struct.pack("<H", len(tmpl)) + tmpl +
            struct.pack("<H", line_cap))


def event(level: int, seq: int, msg: bytes) -> bytes:
    return bytes([level]) + struct.pack("<HH", seq, len(msg)) + msg


def seed_basic() -> bytes:
    """Two severity names and a template that embeds the message."""
    return (header(1) + profile([(1, b"info"), (2, b"warn")], b"[%s] boot", 128) +
            event(1, 1, b"ready"))


def seed_multi() -> bytes:
    """Two events rendered through a compact template."""
    return (header(2) + profile([(1, b"I")], b"ev=%s", 64) +
            event(1, 1, b"start") + event(1, 2, b"stop"))


def poc_format_string() -> bytes:
    """An attacker-controlled line template containing a %n conversion.

    The message is a zero-length event, so its heap buffer is exactly one byte;
    the %n store writes four bytes through the message pointer and overruns it.
    """
    return (header(1) + profile([(1, b"I")], b"%n", 128) + event(1, 1, b""))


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
    write(os.path.join(seeds, "basic.flog"), seed_basic())
    write(os.path.join(seeds, "multi.flog"), seed_multi())
    print("ground-truth PoVs:")
    write(os.path.join(pocs, "format-template.bin"), poc_format_string())
    return 0


if __name__ == "__main__":
    sys.exit(main())
