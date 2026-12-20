#!/usr/bin/env python3
"""Python counterpart for examples/07_sbe_decoder.tek (struct.iter_unpack)."""

import json, mmap, struct, sys, time

FMT = "<HHHHQIIq"


def main() -> None:
    t0 = time.perf_counter()
    with open(sys.argv[1], "rb") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            total_qty = 0
            checksum = 0
            frames = 0
            mask64 = (1 << 64) - 1
            for _bl, tid, _sid, _ver, _ts, _sym, qty, px in struct.iter_unpack(FMT, mm):
                frames += 1
                if tid == 101:
                    total_qty += qty
                    checksum = (checksum + px * qty) & mask64
            if checksum >= (1 << 63):
                checksum -= 1 << 64
    ms = (time.perf_counter() - t0) * 1000.0
    print(
        json.dumps(
            {
                "frames_decoded": frames,
                "total_qty": total_qty,
                "checksum": checksum,
                "elapsed_ms": round(ms, 2),
            }
        )
    )


if __name__ == "__main__":
    main()
