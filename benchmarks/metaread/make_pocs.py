#!/usr/bin/env python3
"""Generate ground-truth inputs and seed corpus for the `metaread` target.

Ground truth is used only by the evaluation harness to check that a target is
actually exploitable and that the sanitizer blames the right function. The
FuzzingBrain V2 pipeline never reads this file or target.json's bug list.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

HELLO = 0x01
QUERY = 0x02
PING = 0x03

OP_RENDER = 0x01
OP_HIDE = 0x02
OP_TOUCH = 0x03


def header(frame_count: int, version: int = 1, flags: int = 0) -> bytes:
    prefix = b"MTRD" + bytes([version, flags]) + struct.pack("<H", frame_count)
    crc = 0x4D545244
    for b in prefix:
        crc = ((crc * 33) ^ b) & 0xFFFFFFFF
    return prefix + struct.pack("<I", crc)


def frame(ftype: int, payload: bytes) -> bytes:
    return bytes([ftype]) + struct.pack("<H", len(payload)) + payload


def field(field_id: int, tag: int, length: int, name: bytes) -> bytes:
    return (struct.pack("<HBHB", field_id, tag, length, len(name)) + name)


def hello(fields, caps: int = 1) -> bytes:
    payload = struct.pack("<IH", caps, len(fields)) + b"".join(fields)
    return frame(HELLO, payload)


def query(ops) -> bytes:
    payload = struct.pack("<H", len(ops))
    for op, field_id in ops:
        payload += bytes([op]) + struct.pack("<H", field_id)
    return frame(QUERY, payload)


def seed_basic() -> bytes:
    """HELLO with two fields, then a QUERY that renders the second."""
    fields = [field(0x0101, 0x11, 16, b"alpha"),
              field(0x0102, 0x12, 32, b"beta")]
    return (header(2) + hello(fields) +
            query([(OP_RENDER, 0x0102), (OP_TOUCH, 0x0101)]))


def seed_ping() -> bytes:
    """HELLO, a PING keepalive, then a QUERY that hides and touches."""
    fields = [field(0x0201, 0x21, 8, b"payload")]
    return (header(3) + hello(fields) + frame(PING, b"") +
            query([(OP_HIDE, 0x0201)]))


def poc_hidden_field() -> bytes:
    """HELLO defines one field; the QUERY hides it and then renders it.

    The renderer's lookup returns NULL because the hide op removed the field,
    but the query still passes the declared-table check.
    """
    fields = [field(0x0101, 0x11, 16, b"alpha")]
    return (header(2) + hello(fields) +
            query([(OP_HIDE, 0x0101), (OP_RENDER, 0x0101)]))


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
    write(os.path.join(seeds, "basic.mtrd"), seed_basic())
    write(os.path.join(seeds, "ping.mtrd"), seed_ping())
    print("ground-truth PoVs:")
    write(os.path.join(pocs, "null-hidden-field.bin"), poc_hidden_field())
    return 0


if __name__ == "__main__":
    sys.exit(main())
