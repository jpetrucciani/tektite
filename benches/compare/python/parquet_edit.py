#!/usr/bin/env python3
"""Python (Polars) counterpart for examples/05_parquet_edit.tek."""

import argparse, json, time
import polars as pl


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--input", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--min-px", type=float, default=0.0)
    p.add_argument("--px-mult", type=float, default=1.0)
    p.add_argument("--qty-add", type=int, default=0)
    p.add_argument("--rename-from", default="")
    p.add_argument("--rename-to", default="")
    p.add_argument("--compression", default="zstd")
    args = p.parse_args()

    t0 = time.perf_counter()
    df = pl.read_parquet(args.input)
    rows_in = df.height
    if args.min_px > 0.0:
        df = df.filter(pl.col("px") >= args.min_px)
    exprs = []
    if args.px_mult != 1.0:
        exprs.append((pl.col("px") * args.px_mult).alias("px"))
    if args.qty_add > 0:
        exprs.append((pl.col("qty") + args.qty_add).cast(pl.UInt32).alias("qty"))
    if args.rename_from and args.rename_to:
        exprs.append(
            pl.when(pl.col("symbol") == args.rename_from)
            .then(pl.lit(args.rename_to))
            .otherwise(pl.col("symbol"))
            .alias("symbol")
        )
    if exprs:
        df = df.with_columns(exprs)
    df.write_parquet(args.output, compression=args.compression)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(
        json.dumps(
            {
                "rows_in": rows_in,
                "rows_out": df.height,
                "elapsed_ms": round(elapsed_ms, 2),
            }
        )
    )


if __name__ == "__main__":
    main()
