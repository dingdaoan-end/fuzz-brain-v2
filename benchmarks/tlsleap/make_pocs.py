#!/usr/bin/env python3
"""Generate ground-truth inputs and the seed corpus for the `tlsleap` target.

Ground truth is used only by the evaluation harness to check that a target is
actually exploitable and that the sanitizer blames the right function. The
FuzzingBrain V2 pipeline never reads this file or target.json's bug list.

Wire format (all integers big-endian), see src/tlsleap.h:

  frame  = magic "TLSP" | version u8 | msg_type u8 | flags u8 | reserved u8
           | payload_len u16 | sequence u16 | leap_epoch u32 | drift_ppb i32
           | payload[payload_len]
  record = bank u8 | era_hint u8 | delta_code u8 | rec_flags u8 | tstamp u32
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

MSG_SYNC = 1
MSG_STATUS = 2
MSG_BULK = 3

FLAG_HAS_LEAP = 0x01
REC_CRITICAL = 0x01

DELTA_UP = 0


def frame(msg_type: int, flags: int, seq: int, epoch: int, drift: int, payload: bytes) -> bytes:
    hdr = b"TLSP" + bytes([2, msg_type, flags, 0])
    hdr += struct.pack(">HH", len(payload), seq)
    hdr += struct.pack(">I", epoch) + struct.pack(">i", drift)
    assert len(hdr) == 20
    return hdr + payload


def record(bank: int, era_hint: int, delta_code: int, rec_flags: int, tstamp: int) -> bytes:
    return bytes([bank, era_hint, delta_code, rec_flags]) + struct.pack(">I", tstamp)


def seed_sync_base() -> bytes:
    """Earliest applied step, era 0, straight smear: the boring happy path."""
    return frame(MSG_SYNC, FLAG_HAS_LEAP, 1, 78796800, 120,
                 record(0, 0, DELTA_UP, REC_CRITICAL, 78796800))


def seed_sync_era4() -> bytes:
    """2015 step: era 4 is the highest era this build's slot bank covers."""
    return frame(MSG_SYNC, FLAG_HAS_LEAP, 2, 1435708800, -40,
                 record(0, 4, DELTA_UP, REC_CRITICAL, 1435708800))


def seed_status() -> bytes:
    return frame(MSG_STATUS, 0, 3, 0, 12, struct.pack(">HHI", 0x1200, 0x0e10, 1435708800))


def seed_bulk() -> bytes:
    return frame(MSG_BULK, 0, 4, 0, 0, struct.pack(">II", 0x01020304, 0x05060708))


def poc_slot_era5() -> bytes:
    """2017 step, era 5: era * 3 + bank = 15, one past the 15-slot bank.

    Every field has to line up: the epoch must be an applied table entry, the
    record must claim the same era, the direction code must be STEP_UP and the
    stamp must be the leap second itself.
    """
    return frame(MSG_SYNC, FLAG_HAS_LEAP, 7, 1483228800, 5,
                 record(0, 5, DELTA_UP, REC_CRITICAL, 1483228800))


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
    write(os.path.join(seeds, "sync-base.tlsp"), seed_sync_base())
    write(os.path.join(seeds, "sync-era4.tlsp"), seed_sync_era4())
    write(os.path.join(seeds, "status.tlsp"), seed_status())
    write(os.path.join(seeds, "bulk.tlsp"), seed_bulk())
    print("ground-truth PoVs:")
    write(os.path.join(pocs, "heap-slot-era5.bin"), poc_slot_era5())
    return 0


if __name__ == "__main__":
    sys.exit(main())
