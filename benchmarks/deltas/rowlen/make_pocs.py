#!/usr/bin/env python3
"""Generate seeds + the ground-truth PoC for the `rowlen` delta pair.

The pair shares one generator so v1/seeds and v2/seeds stay byte-identical; the
delta patch then only touches source files.

Wire format (all integers big-endian), see v1/src/rowlen.h:

  header = magic "RLEN" | version u8 | bpp u8 | width u16 | height u16
           | row_len u8 (0 = derive) | flags u8
  image  = header | rows[height * stride]   (stride = row_len or width * bpp)
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VERSIONS = ("v1", "v2")


def image(width: int, height: int, bpp: int, row_len: int, rows: bytes,
          version: int = 1, flags: int = 0) -> bytes:
    hdr = b"RLEN" + bytes([version, bpp])
    hdr += struct.pack(">HH", width, height) + bytes([row_len, flags])
    assert len(hdr) == 12
    return hdr + rows


def seed_packed() -> bytes:
    return image(4, 4, 1, 4, bytes(range(16)))


def seed_derived() -> bytes:
    return image(4, 2, 1, 0, bytes(range(8)))


def seed_wide() -> bytes:
    return image(8, 3, 2, 16, bytes(range(0, 96, 2)))


def poc_padded_stride() -> bytes:
    """row_len = width * bpp + 3 (the maximum encoder padding).

    The raster is still sized as width * bpp * height, so the padded stride
    walks off the end of the last-but-one row. v1 rejects the declared stride
    before any row is copied; v2 accepts it and overruns the raster.
    """
    return image(4, 4, 1, 7, bytes(range(28)))


def write(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)
    print(f"  wrote {os.path.relpath(path, HERE)} ({len(data)} bytes)")


def main() -> int:
    for v in VERSIONS:
        seeds = os.path.join(HERE, v, "seeds")
        os.makedirs(seeds, exist_ok=True)
        print(f"{v}/seeds:")
        write(os.path.join(seeds, "packed.rlen"), seed_packed())
        write(os.path.join(seeds, "derived.rlen"), seed_derived())
        write(os.path.join(seeds, "wide.rlen"), seed_wide())
    os.makedirs(os.path.join(HERE, "poc"), exist_ok=True)
    print("ground-truth PoVs:")
    write(os.path.join(HERE, "poc", "heap-row-stride.bin"), poc_padded_stride())
    return 0


if __name__ == "__main__":
    sys.exit(main())
