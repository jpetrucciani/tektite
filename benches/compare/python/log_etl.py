#!/usr/bin/env python3
"""Python (Polars) counterpart for examples/08_log_etl.tek (.jsonl.zst -> Parquet)."""

import json, sys, time
import polars as pl


def main() -> None:
    inp, outp, min_status, rx = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    t0 = time.perf_counter()
    df = pl.read_ndjson(inp)
    df = df.filter(
        (pl.col("status") >= min_status) & pl.col("endpoint").str.contains(rx)
    )
    matched = df.height
    agg = df.group_by("endpoint").agg(
        [
            pl.len().alias("req_count"),
            pl.col("latency_us").mean().alias("avg_latency_us"),
            (pl.col("status") >= 500).sum().alias("error_5xx"),
        ]
    )
    agg.write_parquet(outp, compression="zstd")
    ms = (time.perf_counter() - t0) * 1000.0
    print(
        json.dumps(
            {
                "lines_matched": matched,
                "endpoints": agg.height,
                "elapsed_ms": round(ms, 2),
            }
        )
    )


if __name__ == "__main__":
    main()
