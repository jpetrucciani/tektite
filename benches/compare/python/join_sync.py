#!/usr/bin/env python3
"""Python (Polars + sqlite3) counterpart for examples/10_sqlite_parquet_join.tek."""

import json, sqlite3, sys, time
import polars as pl


def main() -> None:
    trades_pq, db_path, out_pq = sys.argv[1], sys.argv[2], sys.argv[3]
    t0 = time.perf_counter()
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL;")
    rows = conn.execute("SELECT symbol, sector FROM symbols").fetchall()
    dim_df = pl.DataFrame(
        {"symbol": [r[0] for r in rows], "sector": [r[1] for r in rows]}
    )

    fact_df = pl.read_parquet(trades_pq, columns=["symbol", "px", "qty"])
    joined = (
        fact_df.join(dim_df, on="symbol", how="inner")
        .with_columns((pl.col("px") * pl.col("qty").cast(pl.Float64)).alias("notional"))
        .group_by("sector")
        .agg(
            [
                pl.col("qty").cast(pl.UInt64).sum().alias("total_qty"),
                pl.col("notional").sum().alias("total_notional"),
                pl.len().alias("trade_count"),
            ]
        )
    )

    conn.execute("DELETE FROM sector_summary")
    conn.executemany(
        "INSERT INTO sector_summary (sector, total_qty, total_notional, trade_count) VALUES (?, ?, ?, ?)",
        list(joined.iter_rows()),
    )
    conn.commit()
    conn.close()

    joined.write_parquet(out_pq, compression="zstd")
    ms = (time.perf_counter() - t0) * 1000.0
    print(json.dumps({"sectors_out": joined.height, "elapsed_ms": round(ms, 2)}))


if __name__ == "__main__":
    main()
