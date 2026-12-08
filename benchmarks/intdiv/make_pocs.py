#!/usr/bin/env python3
"""Generate ground-truth inputs and seed corpus for the `intdiv` target.

Ground truth is used only by the evaluation harness to check that a target is
actually exploitable and that the sanitizer blames the right function. The
FuzzingBrain V2 pipeline never reads this file or target.json's bug list.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def header(sample_count: int, version: int = 1, flags: int = 0) -> bytes:
    prefix = b"RTCL" + bytes([version, flags]) + struct.pack("<H", sample_count)
    crc = 0x5254434C
    for b in prefix:
        crc = ((crc * 33) ^ b) & 0xFFFFFFFF
    return prefix + struct.pack("<I", crc)


def sample(nbytes: int, duration_ms: int) -> bytes:
    return struct.pack("<II", nbytes, duration_ms)


def seed_steady() -> bytes:
    """Three samples with a non-zero total duration."""
    return header(3) + sample(4096, 1000) + sample(8192, 2000) + sample(1024, 500)


def seed_burst() -> bytes:
    """One large instantaneous sample next to a timed one."""
    return header(2) + sample(65536, 0) + sample(32768, 250)


def poc_zero_window() -> bytes:
    """A single sample whose duration is zero.

    The per-sample validation accepts zero durations, so the window's total
    duration stays at zero and the rate calculation divides by it.
    """
    return header(1) + sample(1024, 0)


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
    write(os.path.join(seeds, "steady.rtcl"), seed_steady())
    write(os.path.join(seeds, "burst.rtcl"), seed_burst())
    print("ground-truth PoVs:")
    write(os.path.join(pocs, "div-zero-window.bin"), poc_zero_window())
    return 0


if __name__ == "__main__":
    sys.exit(main())
