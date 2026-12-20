# 03. First-Class Columnar DataFrames & Native Parquet

## 1. Hybrid Architecture: Arrow Storage + Morselized Execution

1. **At Rest & Across Boundaries (Arrow-Compatible Buffers):**
   - Primitive numeric columns (`i32`, `i64`, `f32`, `f64`, `bool`, timestamps) are 64-byte-aligned contiguous buffers matching Apache Arrow.
   - Strings use **Arrow `Utf8View` (German-style 16-byte strings)** to eliminate pointer chasing during filters, sorts, and hash joins while remaining 100% Arrow-spec compliant.
   - **Non-Null Specialization (`T` vs `T?`):** Non-null columns allocate **no validity bitmap** (passing `NULL` on Arrow C Data Interface export). Nullable `T?` columns carry a standard Arrow validity bitmap.
2. **During Transforms (Cache-Blocked Morsels + Selection Vectors):**
   - Pipelines stream in **2,048-row L1/L2-cache-sized morsels** across cores via work-stealing.
   - Filters produce lightweight `u16` **selection vectors** instead of copying rows.
   - Static `Table<{...}>` pipelines get compile-time **projection pushdown**, **predicate pushdown** (skipping Parquet row groups via min/max stats), and **kernel fusion** in `tektite-mir`.
   - `DynTable` supports dynamic CLI scripting and `.cast<Schema>()?` narrowing.

## 2. Native Parquet (`std::parquet`)

Zero external C++ dependencies: parallel row-group decoding, dictionary/RLE/BitPacked/Delta/ByteStreamSplit encodings, `zstd`/`snappy`/`lz4`/`gzip`, row-group pruning, streaming writer, and zero-copy Arrow C Data Interface.
