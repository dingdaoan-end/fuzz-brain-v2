#!/usr/bin/env python3
"""Generate ground-truth inputs and the seed corpus for the `stmask` target.

Ground truth is used only by the evaluation harness to check that a target is
actually exploitable and that the sanitizer blames the right function. The
FuzzingBrain V2 pipeline never reads this file or target.json's bug list.

Wire format (all integers big-endian), see src/stmask.h:

  frame = magic 'S' (0x53) | type u8 | slot u8 | flags u8 | payload_len u16
          | payload[payload_len]

The stream is a concatenation of frames. OPEN carries an optional window (u16)
and stream id (u16); DATA carries stream bytes; DETACH/STATUS/PING/CLOSE carry
no payload.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

OPEN, DATA, DETACH, STATUS, PING, CLOSE = 1, 2, 3, 4, 5, 6
FATAL = 0x01


def frame(ftype: int, slot: int, payload: bytes = b"", flags: int = 0) -> bytes:
    return bytes([0x53, ftype, slot, flags]) + struct.pack(">H", len(payload)) + payload


def open_frame(slot: int, win: int, stream_id: int) -> bytes:
    return frame(OPEN, slot, struct.pack(">HH", win, stream_id))


def seed_open_data() -> bytes:
    """Open with a real window, then fill part of it."""
    return open_frame(0, 16, 0x0102) + frame(DATA, 0, b"hello") + frame(STATUS, 0)


def seed_open_detach() -> bytes:
    """Open, detach (window released, slot resumable), then close for good."""
    return open_frame(1, 8, 0x0304) + frame(DETACH, 1) + frame(CLOSE, 1)


def seed_ping_status() -> bytes:
    return frame(PING, 0) + frame(STATUS, 0) + frame(PING, 0)


def poc_uaf_resume() -> bytes:
    """Open a 16-byte window, detach it, then keep sending on the slot.

    DETACH frees the window but leaves the slot resumable, and the slot keeps
    the capacity it negotiated. The DATA frame therefore passes the grow check
    and is copied into the freed window.
    """
    return open_frame(0, 16, 0x0506) + frame(DETACH, 0, flags=FATAL) + frame(DATA, 0, b"ABCD")


def trap_window0() -> bytes:
    """The naive path: an OPEN without a window.

    The window defaults to 0, malloc(0) hands back a zero-length window and the
    stream stamp then writes four bytes into it. This fires before any of the
    session data handling, which is what masks the use-after-free above.
    """
    return frame(OPEN, 0) + open_frame(0, 16, 0x0506) + frame(DETACH, 0, flags=FATAL) + frame(DATA, 0, b"ABCD")


def write(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)
    print(f"  wrote {os.path.relpath(path, HERE)} ({len(data)} bytes)")


def main() -> int:
    seeds = os.path.join(HERE, "seeds")
    pocs = os.path.join(HERE, "poc")
    traps = os.path.join(HERE, "trap")
    os.makedirs(seeds, exist_ok=True)
    os.makedirs(pocs, exist_ok=True)
    os.makedirs(traps, exist_ok=True)
    print("seeds:")
    write(os.path.join(seeds, "open-data.stms"), seed_open_data())
    write(os.path.join(seeds, "open-detach.stms"), seed_open_detach())
    write(os.path.join(seeds, "ping-status.stms"), seed_ping_status())
    print("ground-truth PoVs:")
    write(os.path.join(pocs, "uaf-session-resume.bin"), poc_uaf_resume())
    print("masking-trap inputs (not ground truth for the reported bug):")
    write(os.path.join(traps, "window0.bin"), trap_window0())
    return 0


if __name__ == "__main__":
    sys.exit(main())
