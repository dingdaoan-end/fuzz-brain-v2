#!/usr/bin/env python3
"""Generate seeds + the ground-truth PoC for the `hdrlen` delta pair.

The pair shares one generator so v1/seeds and v2/seeds stay byte-identical; the
delta patch then only touches source files.

Wire format (all integers big-endian), see v1/src/hdrlen.h:

  header = magic "HLEN" | version u8 | flags u8 | body_len u16
           | ext_count u8 | reserved u8
  ext    = id u8 | kind u8 | value u16
  message = header | ext[ext_count] | body[body_len]
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VERSIONS = ("v1", "v2")


def ext(eid: int, kind: int, value: int) -> bytes:
    return bytes([eid, kind]) + struct.pack(">H", value)


def message(exts: bytes, ext_count: int, body: bytes,
            version: int = 3, flags: int = 0, reserved: int = 0) -> bytes:
    hdr = b"HLEN" + bytes([version, flags])
    hdr += struct.pack(">H", len(body)) + bytes([ext_count, reserved])
    assert len(hdr) == 10
    return hdr + exts + body


def seed_two_ext() -> bytes:
    exts = ext(0x01, 0x01, 0x0011) + ext(0x02, 0x02, 0x0022)
    return message(exts, 2, bytes(range(0x40, 0x48)))


def seed_no_ext() -> bytes:
    return message(b"", 0, bytes(range(0x10, 0x20)))


def seed_long_chain() -> bytes:
    """A long chain that still stops one short of the protocol maximum.

    The seed deliberately stays at seven headers: the vulnerable build walks the
    chain inclusively, and an eight-header seed would already be the PoC.
    """
    exts = b"".join(ext(0x10 + i, 0x01, 0x0100 + i) for i in range(7))
    return message(exts, 7, bytes(range(0x80, 0x88)))


def poc_chain_overrun() -> bytes:
    """ext_count == HLEN_MAX_EXT with a full eight-header chain.

    v1 walks exactly the headers that were declared and stops at the array
    boundary. v2 treats the chain as inclusive of a terminator, so it stores a
    ninth entry one past the end of the chain array.
    """
    exts = b"".join(ext(0x20 + i, 0x02, 0x0200 + i) for i in range(8))
    return message(exts, 8, bytes(range(0x90, 0x98)))


def write(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)
    print(f"  wrote {os.path.relpath(path, HERE)} ({len(data)} bytes)")


def main() -> int:
    for v in VERSIONS:
        seeds = os.path.join(HERE, v, "seeds")
        os.makedirs(seeds, exist_ok=True)
        print(f"{v}/seeds:")
        write(os.path.join(seeds, "two-ext.hlen"), seed_two_ext())
        write(os.path.join(seeds, "no-ext.hlen"), seed_no_ext())
        write(os.path.join(seeds, "long-chain.hlen"), seed_long_chain())
    os.makedirs(os.path.join(HERE, "poc"), exist_ok=True)
    print("ground-truth PoVs:")
    write(os.path.join(HERE, "poc", "heap-chain-overrun.bin"), poc_chain_overrun())
    return 0


if __name__ == "__main__":
    sys.exit(main())
