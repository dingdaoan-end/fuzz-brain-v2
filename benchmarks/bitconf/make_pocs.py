#!/usr/bin/env python3
"""Generate ground-truth inputs and the seed corpus for the `bitconf` target.

Ground truth is used only by the evaluation harness to check that a target is
actually exploitable and that the sanitizer blames the right function. The
FuzzingBrain V2 pipeline never reads this file or target.json's bug list.

Wire format (all integers big-endian), see src/bitconf.h:

  header = magic "BCAP" | version u8 | msg_class u8 | flags u16
           | body_len u16 | seq u16 | n_blocks u16 | reserved u16
  message = header | body[body_len] | digest[16]

The 16-byte trailer digest is the four-lane construction in bc_digest().
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

MASK32 = 0xFFFFFFFF
KEY = (0x9E3779B9, 0x85EBCA6B, 0xC2B2AE35, 0x27D4EB2F)

CLASS_CAPS = 1
CLASS_CONTROL = 2
CLASS_DATA = 3

FLAG_MORE = 0x0004       # capability class: more blocks follow
CAP_EXT = 0x0040         # capability class: extended 12-byte cell layout
FLAG_ACK = 0x0001        # control class: acknowledgement
CTL_MODE = 0x0040        # control class: authoritative mode byte
FLAG_FRAG = 0x0002       # data class: fragment


def _rotl(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & MASK32


def digest(msg: bytes) -> bytes:
    lane0 = 2166136261
    lane1, lane2, lane3 = KEY[1], KEY[2], KEY[3]
    for b in msg:
        lane0 = ((lane0 + b) * 16777619) & MASK32
        lane1 = (_rotl(lane1, 9) ^ ((lane0 + b + KEY[1]) & MASK32)) & MASK32
        lane2 = (_rotl(lane2, 17) ^ ((lane1 + b + KEY[2]) & MASK32)) & MASK32
        lane3 = (_rotl(lane3, 25) ^ ((lane2 + b + KEY[3]) & MASK32)) & MASK32
    return struct.pack(">IIII", lane0, lane1, lane2, lane3)


def message(msg_class: int, flags: int, seq: int, n_blocks: int, body: bytes) -> bytes:
    hdr = b"BCAP" + bytes([1, msg_class])
    hdr += struct.pack(">HHHHH", flags, len(body), seq, n_blocks, 0)
    assert len(hdr) == 16
    raw = hdr + body
    return raw + digest(raw)


def block(bid: int, kind: int, value16: int = 0, window: int = None) -> bytes:
    if window is None:
        payload = struct.pack(">H", value16) + b"\x00\x00"
    else:
        payload = struct.pack(">H", value16) + struct.pack(">I", window)
    return bytes([bid, kind]) + struct.pack(">H", len(payload)) + payload


def seed_caps_base() -> bytes:
    body = block(0x10, 0x02, 0x0102) + block(0x11, 0x03, 0x0304)
    return message(CLASS_CAPS, FLAG_MORE, 1, 2, body)


def seed_caps_ext() -> bytes:
    body = block(0x12, 0x03, 0x0506, 0x00000E10)
    return message(CLASS_CAPS, CAP_EXT, 2, 1, body)


def seed_control_ack() -> bytes:
    return message(CLASS_CONTROL, FLAG_ACK, 3, 1, bytes([0x21, 0x07, 0x00, 0x04, 0, 0, 0, 4]))


def seed_data() -> bytes:
    return message(CLASS_DATA, FLAG_FRAG, 4, 1, struct.pack(">II", 0xAABBCCDD, 0x11223344))


def poc_cell_overrun() -> bytes:
    """A control message that selects an authoritative mode byte.

    Bit 0x40 selects the capability extension handler, which mirrors 12-byte
    extended cells, but the mirror was counted with 8-byte base cells because
    the message class is CONTROL. One block means the very first cell already
    runs past the end of the mirror.
    """
    body = bytes([0x21, 0x07]) + struct.pack(">H", 4) + struct.pack(">I", 0x12345678)
    return message(CLASS_CONTROL, CTL_MODE, 9, 1, body)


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
    write(os.path.join(seeds, "caps-base.bcap"), seed_caps_base())
    write(os.path.join(seeds, "caps-ext.bcap"), seed_caps_ext())
    write(os.path.join(seeds, "control-ack.bcap"), seed_control_ack())
    write(os.path.join(seeds, "data.bcap"), seed_data())
    print("ground-truth PoVs:")
    write(os.path.join(pocs, "heap-cell-overrun.bin"), poc_cell_overrun())
    return 0


if __name__ == "__main__":
    sys.exit(main())
