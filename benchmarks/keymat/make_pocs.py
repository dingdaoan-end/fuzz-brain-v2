#!/usr/bin/env python3
"""Generate ground-truth inputs and seed corpus for the `keymat` target.

Ground truth is used only by the evaluation harness to check that a target is
actually exploitable and that the sanitizer blames the right function. The
FuzzingBrain V2 pipeline never reads this file or target.json's bug list.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def header(record_count: int, store_id: int = 0x4B4D0001, version: int = 1,
           flags: int = 0) -> bytes:
    prefix = b"KMAT" + bytes([version, flags]) + struct.pack("<H", record_count)
    crc = 0x4B4D4154
    for b in prefix:
        crc = ((crc * 33) ^ b) & 0xFFFFFFFF
    return prefix + struct.pack("<I", store_id) + struct.pack("<I", crc)


def record(rtype: int, payload: bytes) -> bytes:
    return bytes([rtype, 0]) + struct.pack("<H", len(payload)) + payload


def seed_basic() -> bytes:
    """A store with one key and a two-round derivation."""
    key = struct.pack("<IH", 0x1001, 8) + bytes(range(8))
    derive = struct.pack("<IB", 0x1001, 2)
    return header(2) + record(0x01, key) + record(0x04, derive)


def seed_alias() -> bytes:
    """A key aliased under a second id, then derived through the alias."""
    key = struct.pack("<IH", 0x2001, 6) + bytes([0xAA] * 6)
    alias = struct.pack("<II", 0x2001, 0x2002)
    derive = struct.pack("<IB", 0x2002, 1)
    return header(3) + record(0x01, key) + record(0x02, alias) + record(0x04, derive)


def poc_alias_uaf() -> bytes:
    """Alias a key, wipe the source, then derive through the alias.

    The alias shares the source blob without taking a reference, so the wipe
    releases the 8-byte material and the derivation reads freed heap.
    """
    key = struct.pack("<IH", 0x1001, 8) + bytes(range(1, 9))
    alias = struct.pack("<II", 0x1001, 0x2002)
    wipe = struct.pack("<I", 0x1001)
    derive = struct.pack("<IB", 0x2002, 1)
    return (header(4) + record(0x01, key) + record(0x02, alias) +
            record(0x03, wipe) + record(0x04, derive))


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
    write(os.path.join(seeds, "basic.kmat"), seed_basic())
    write(os.path.join(seeds, "alias.kmat"), seed_alias())
    print("ground-truth PoVs:")
    write(os.path.join(pocs, "heap-alias-uaf.bin"), poc_alias_uaf())
    return 0


if __name__ == "__main__":
    sys.exit(main())
