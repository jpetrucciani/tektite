//! Vectorized DataFrame operations, CSV/JSONL/in-memory Parquet readers,
//! multi-key Rayon sort, hash join, GROUP BY aggregations, column statistics,
//! and zero-JSON Apache Arrow IPC Stream export for [`ColumnarTable`].

use super::{Column, ColumnarTable, DataFrameError, MORSEL_SIZE, NumericColumn, Utf8ViewColumn};
use arrow_ipc::writer::StreamWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::file::statistics::Statistics;
use rayon::prelude::*;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

/// Convert Arrow `Date32` (days since 1970-01-01) to ISO-8601 `"YYYY-MM-DD"` (Hinnant algorithm).
#[must_use]
pub fn format_date32(days: i32) -> String {
    let z = i64::from(days) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    format!("{yr:04}-{m:02}-{d:02}")
}

/// Format an Arrow `Decimal128(p, scale)` value as a decimal string.
#[must_use]
pub fn format_decimal128(val: i128, scale: i8) -> String {
    if scale <= 0 {
        let mult = 10_i128.saturating_pow((-scale) as u32);
        return format!("{}", val.saturating_mul(mult));
    }
    let neg = val < 0;
    let abs = val.unsigned_abs();
    let div = 10_u128.pow(scale as u32);
    let whole = abs / div;
    let frac = abs % div;
    let width = scale as usize;
    if neg {
        format!("-{whole}.{frac:0width$}")
    } else {
        format!("{whole}.{frac:0width$}")
    }
}

/// Parse a decimal string such as `"-123.45"` into a scaled `Decimal128` `i128`.
#[must_use]
pub fn parse_decimal128(s: &str, scale: i8) -> Option<i128> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let (neg, body) = if let Some(rest) = t.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = t.strip_prefix('+') {
        (false, rest)
    } else {
        (false, t)
    };
    let (whole_s, frac_s) = body.split_once('.').unwrap_or((body, ""));
    let whole: i128 = if whole_s.is_empty() {
        0
    } else {
        whole_s.parse().ok()?
    };
    let sc = scale.max(0) as usize;
    let mut frac_val: i128 = 0;
    let mut digits = 0usize;
    for ch in frac_s.chars() {
        if !ch.is_ascii_digit() {
            return None;
        }
        if digits < sc {
            frac_val = frac_val * 10 + i128::from((ch as u8) - b'0');
            digits += 1;
        }
    }
    while digits < sc {
        frac_val *= 10;
        digits += 1;
    }
    let total = whole
        .checked_mul(10_i128.pow(sc as u32))?
        .checked_add(frac_val)?;
    Some(if neg { -total } else { total })
}

/// Return Parquet file metadata (total rows, schema, and per-row-group row counts & min/max stats) as JSON.
pub fn parquet_metadata_json(path: &Path) -> Result<String, DataFrameError> {
    let file = File::open(path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
    let meta = builder.metadata();
    let schema = builder.schema();
    let fields_json: Vec<serde_json::Value> = schema
        .fields()
        .iter()
        .map(|f| {
            serde_json::json!({
                "name": f.name(),
                "dtype": format!("{:?}", f.data_type()),
                "nullable": f.is_nullable(),
            })
        })
        .collect();
    let mut rgs_json = Vec::with_capacity(meta.num_row_groups());
    for rg_idx in 0..meta.num_row_groups() {
        let rg = meta.row_group(rg_idx);
        let mut cols_stats = serde_json::Map::new();
        for ci in 0..rg.num_columns() {
            let col = rg.column(ci);
            let cname = col.column_descr().name().to_string();
            let mut st_obj = serde_json::Map::new();
            st_obj.insert(
                "compressed_size".into(),
                serde_json::json!(col.compressed_size()),
            );
            st_obj.insert(
                "uncompressed_size".into(),
                serde_json::json!(col.uncompressed_size()),
            );
            if let Some(st) = col.statistics() {
                if let Some(nc) = st.null_count_opt() {
                    st_obj.insert("null_count".into(), serde_json::json!(nc));
                }
                match st {
                    Statistics::Boolean(s) => {
                        if let Some(&mn) = s.min_opt() {
                            st_obj.insert("min".into(), serde_json::json!(mn));
                        }
                        if let Some(&mx) = s.max_opt() {
                            st_obj.insert("max".into(), serde_json::json!(mx));
                        }
                    }
                    Statistics::Int32(s) => {
                        if let Some(&mn) = s.min_opt() {
                            st_obj.insert("min".into(), serde_json::json!(mn));
                        }
                        if let Some(&mx) = s.max_opt() {
                            st_obj.insert("max".into(), serde_json::json!(mx));
                        }
                    }
                    Statistics::Int64(s) => {
                        if let Some(&mn) = s.min_opt() {
                            st_obj.insert("min".into(), serde_json::json!(mn));
                        }
                        if let Some(&mx) = s.max_opt() {
                            st_obj.insert("max".into(), serde_json::json!(mx));
                        }
                    }
                    Statistics::Float(s) => {
                        if let Some(&mn) = s.min_opt() {
                            st_obj.insert("min".into(), serde_json::json!(mn));
                        }
                        if let Some(&mx) = s.max_opt() {
                            st_obj.insert("max".into(), serde_json::json!(mx));
                        }
                    }
                    Statistics::Double(s) => {
                        if let Some(&mn) = s.min_opt() {
                            st_obj.insert("min".into(), serde_json::json!(mn));
                        }
                        if let Some(&mx) = s.max_opt() {
                            st_obj.insert("max".into(), serde_json::json!(mx));
                        }
                    }
                    Statistics::ByteArray(s) => {
                        if let Some(mn) = s.min_opt() {
                            st_obj.insert(
                                "min".into(),
                                serde_json::json!(String::from_utf8_lossy(mn.data())),
                            );
                        }
                        if let Some(mx) = s.max_opt() {
                            st_obj.insert(
                                "max".into(),
                                serde_json::json!(String::from_utf8_lossy(mx.data())),
                            );
                        }
                    }
                    _ => {}
                }
            }
            cols_stats.insert(cname, serde_json::Value::Object(st_obj));
        }
        rgs_json.push(serde_json::json!({
            "index": rg_idx,
            "num_rows": rg.num_rows(),
            "total_byte_size": rg.total_byte_size(),
            "columns": cols_stats,
        }));
    }
    let root = serde_json::json!({
        "num_rows": meta.file_metadata().num_rows(),
        "num_row_groups": meta.num_row_groups(),
        "schema": fields_json,
        "row_groups": rgs_json,
    });
    Ok(serde_json::to_string(&root).unwrap_or_else(|_| "{}".into()))
}

fn parse_cols_csv(cols_csv: &str) -> Option<Vec<&str>> {
    let trimmed = cols_csv.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return None;
    }
    let list: Vec<&str> = trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if list.is_empty() { None } else { Some(list) }
}

fn parse_rg_indices_csv(rg_csv: &str, total_rgs: usize) -> Vec<usize> {
    let trimmed = rg_csv.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return (0..total_rgs).collect();
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let p = part.trim();
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(st), Ok(en)) = (a.trim().parse::<usize>(), b.trim().parse::<usize>()) {
                for idx in st..=en.min(total_rgs.saturating_sub(1)) {
                    if idx < total_rgs {
                        out.push(idx);
                    }
                }
            }
        } else if let Ok(idx) = p.parse::<usize>()
            && idx < total_rgs
        {
            out.push(idx);
        }
    }
    out
}

/// Hashable join / group-by scalar key (preserves exact numeric & string equality).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ScalarKey {
    Null,
    Bool(bool),
    I64(i64),
    U64(u64),
    F64Bits(u64),
    Dec128(i128),
    Str(String),
}

impl ScalarKey {
    fn from_col(col: &Column, row: usize) -> Self {
        if !col.is_valid(row) {
            return Self::Null;
        }
        match col {
            Column::Bool(c) => Self::Bool(c.values[row]),
            Column::I32(c) | Column::Date32(c) => Self::I64(i64::from(c.values[row])),
            Column::I64(c) | Column::Timestamp(_, c) => Self::I64(c.values[row]),
            Column::U32(c) => Self::I64(i64::from(c.values[row])),
            Column::U64(c) => Self::U64(c.values[row]),
            Column::F32(c) => {
                let v = f64::from(c.values[row]);
                Self::F64Bits(if v == 0.0 {
                    0.0_f64.to_bits()
                } else {
                    v.to_bits()
                })
            }
            Column::F64(c) => {
                let v = c.values[row];
                Self::F64Bits(if v == 0.0 {
                    0.0_f64.to_bits()
                } else {
                    v.to_bits()
                })
            }
            Column::Decimal128(_, _, c) => Self::Dec128(c.values[row]),
            Column::Str(c) => Self::Str(c.get_str(row).unwrap_or_default()),
        }
    }
}

fn cmp_f64(a: f64, b: f64) -> Ordering {
    a.total_cmp(&b)
}

fn cmp_col_rows(col: &Column, a: usize, b: usize) -> Ordering {
    let va = col.is_valid(a);
    let vb = col.is_valid(b);
    match (va, vb) {
        (false, false) => Ordering::Equal,
        (false, true) => Ordering::Greater, // nulls last
        (true, false) => Ordering::Less,
        (true, true) => match col {
            Column::Bool(c) => c.values[a].cmp(&c.values[b]),
            Column::I32(c) | Column::Date32(c) => c.values[a].cmp(&c.values[b]),
            Column::I64(c) | Column::Timestamp(_, c) => c.values[a].cmp(&c.values[b]),
            Column::U32(c) => c.values[a].cmp(&c.values[b]),
            Column::U64(c) => c.values[a].cmp(&c.values[b]),
            Column::F32(c) => c.values[a].total_cmp(&c.values[b]),
            Column::F64(c) => cmp_f64(c.values[a], c.values[b]),
            Column::Decimal128(_, _, c) => c.values[a].cmp(&c.values[b]),
            Column::Str(c) => {
                let mut ia = [0u8; 12];
                let mut ib = [0u8; 12];
                let sa = c.as_str(a, &mut ia).unwrap_or("");
                let sb = c.as_str(b, &mut ib).unwrap_or("");
                sa.cmp(sb)
            }
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    StartsWith,
    EndsWith,
    IsNull,
    IsNotNull,
}

fn parse_cmp_op(op: &str) -> Result<CmpOp, DataFrameError> {
    match op.trim().to_ascii_lowercase().as_str() {
        "=" | "==" | "eq" => Ok(CmpOp::Eq),
        "!=" | "<>" | "ne" => Ok(CmpOp::Ne),
        "<" | "lt" => Ok(CmpOp::Lt),
        "<=" | "le" | "lte" => Ok(CmpOp::Le),
        ">" | "gt" => Ok(CmpOp::Gt),
        ">=" | "ge" | "gte" => Ok(CmpOp::Ge),
        "contains" | "like" => Ok(CmpOp::Contains),
        "starts_with" | "startswith" => Ok(CmpOp::StartsWith),
        "ends_with" | "endswith" => Ok(CmpOp::EndsWith),
        "is_null" | "isnull" => Ok(CmpOp::IsNull),
        "is_not_null" | "isnotnull" => Ok(CmpOp::IsNotNull),
        other => Err(DataFrameError::Schema(format!(
            "unsupported filter op `{other}`"
        ))),
    }
}

fn eval_ord(ord: Ordering, op: CmpOp) -> bool {
    match op {
        CmpOp::Eq => ord == Ordering::Equal,
        CmpOp::Ne => ord != Ordering::Equal,
        CmpOp::Lt => ord == Ordering::Less,
        CmpOp::Le => ord != Ordering::Greater,
        CmpOp::Gt => ord == Ordering::Greater,
        CmpOp::Ge => ord != Ordering::Less,
        _ => false,
    }
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_quotes {
            if ch == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    cur.push('"');
                    i += 2;
                    continue;
                }
                in_quotes = false;
            } else {
                cur.push(ch as char);
            }
        } else if ch == b'"' && cur.is_empty() {
            in_quotes = true;
        } else if ch == b',' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch as char);
        }
        i += 1;
    }
    out.push(cur);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InferredKind {
    Empty,
    Bool,
    I64,
    F64,
    Str,
}

impl InferredKind {
    fn widen(self, cell: &str) -> Self {
        let t = cell.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("null") || t.eq_ignore_ascii_case("na") {
            return self;
        }
        let cell_kind = if t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("false") {
            Self::Bool
        } else if t.parse::<i64>().is_ok() {
            Self::I64
        } else if t.parse::<f64>().is_ok() {
            Self::F64
        } else {
            Self::Str
        };
        match (self, cell_kind) {
            (Self::Empty, k) | (k, Self::Empty) => k,
            (a, b) if a == b => a,
            (Self::I64, Self::F64) | (Self::F64, Self::I64) => Self::F64,
            _ => Self::Str,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AggKind {
    Sum,
    Avg,
    Min,
    Max,
    Count,
    CountDistinct,
    First,
    Last,
}

#[derive(Debug, Clone)]
struct AggSpec {
    kind: AggKind,
    col_idx: Option<usize>,
    out_name: String,
}

#[derive(Debug, Clone)]
enum AggState {
    Sum {
        total: f64,
        count: u64,
        is_int: bool,
        int_total: i64,
    },
    Avg {
        total: f64,
        count: u64,
    },
    Min {
        val: Option<f64>,
        str_val: Option<String>,
        is_str: bool,
    },
    Max {
        val: Option<f64>,
        str_val: Option<String>,
        is_str: bool,
    },
    Count(u64),
    CountDistinct(HashSet<ScalarKey>),
    First(Option<String>),
    Last(Option<String>),
}

impl AggState {
    fn new(kind: AggKind, col: Option<&Column>) -> Self {
        let is_int = matches!(
            col,
            Some(
                Column::I32(_) | Column::I64(_) | Column::U32(_) | Column::U64(_) | Column::Bool(_)
            )
        );
        let is_str = matches!(col, Some(Column::Str(_)));
        match kind {
            AggKind::Sum => Self::Sum {
                total: 0.0,
                count: 0,
                is_int,
                int_total: 0,
            },
            AggKind::Avg => Self::Avg {
                total: 0.0,
                count: 0,
            },
            AggKind::Min => Self::Min {
                val: None,
                str_val: None,
                is_str,
            },
            AggKind::Max => Self::Max {
                val: None,
                str_val: None,
                is_str,
            },
            AggKind::Count => Self::Count(0),
            AggKind::CountDistinct => Self::CountDistinct(HashSet::new()),
            AggKind::First => Self::First(None),
            AggKind::Last => Self::Last(None),
        }
    }

    fn update(&mut self, col: Option<&Column>, row: usize) {
        match self {
            Self::Sum {
                total,
                count,
                is_int,
                int_total,
            } => {
                if let Some(c) = col
                    && c.is_valid(row)
                {
                    if *is_int {
                        if let Some(v) = c.get_i64(row) {
                            *int_total = int_total.saturating_add(v);
                            *total += v as f64;
                            *count += 1;
                        }
                    } else if let Some(v) = c.get_f64(row) {
                        *total += v;
                        *count += 1;
                    }
                }
            }
            Self::Avg { total, count } => {
                if let Some(c) = col
                    && let Some(v) = c.get_f64(row)
                {
                    *total += v;
                    *count += 1;
                }
            }
            Self::Min {
                val,
                str_val,
                is_str,
            } => {
                if let Some(c) = col
                    && c.is_valid(row)
                {
                    if *is_str {
                        if let Some(s) = c.get_str(row)
                            && str_val.as_ref().is_none_or(|cur| s < *cur)
                        {
                            *str_val = Some(s);
                        }
                    } else if let Some(v) = c.get_f64(row)
                        && val.is_none_or(|cur| v < cur)
                    {
                        *val = Some(v);
                    }
                }
            }
            Self::Max {
                val,
                str_val,
                is_str,
            } => {
                if let Some(c) = col
                    && c.is_valid(row)
                {
                    if *is_str {
                        if let Some(s) = c.get_str(row)
                            && str_val.as_ref().is_none_or(|cur| s > *cur)
                        {
                            *str_val = Some(s);
                        }
                    } else if let Some(v) = c.get_f64(row)
                        && val.is_none_or(|cur| v > cur)
                    {
                        *val = Some(v);
                    }
                }
            }
            Self::Count(n) => {
                if col.is_none_or(|c| c.is_valid(row)) {
                    *n += 1;
                }
            }
            Self::CountDistinct(set) => {
                if let Some(c) = col
                    && c.is_valid(row)
                {
                    set.insert(ScalarKey::from_col(c, row));
                }
            }
            Self::First(slot) => {
                if slot.is_none()
                    && let Some(c) = col
                {
                    *slot = c.get_str(row);
                }
            }
            Self::Last(slot) => {
                if let Some(c) = col
                    && let Some(s) = c.get_str(row)
                {
                    *slot = Some(s);
                }
            }
        }
    }

    fn merge(&mut self, other: Self) {
        match (self, other) {
            (
                Self::Sum {
                    total: t1,
                    count: c1,
                    int_total: i1,
                    ..
                },
                Self::Sum {
                    total: t2,
                    count: c2,
                    int_total: i2,
                    ..
                },
            ) => {
                *t1 += t2;
                *c1 += c2;
                *i1 = i1.saturating_add(i2);
            }
            (
                Self::Avg {
                    total: t1,
                    count: c1,
                },
                Self::Avg {
                    total: t2,
                    count: c2,
                },
            ) => {
                *t1 += t2;
                *c1 += c2;
            }
            (
                Self::Min {
                    val: v1,
                    str_val: s1,
                    ..
                },
                Self::Min {
                    val: v2,
                    str_val: s2,
                    ..
                },
            ) => {
                if let Some(x) = v2
                    && v1.is_none_or(|cur| x < cur)
                {
                    *v1 = Some(x);
                }
                if let Some(s) = s2
                    && s1.as_ref().is_none_or(|cur| s < *cur)
                {
                    *s1 = Some(s);
                }
            }
            (
                Self::Max {
                    val: v1,
                    str_val: s1,
                    ..
                },
                Self::Max {
                    val: v2,
                    str_val: s2,
                    ..
                },
            ) => {
                if let Some(x) = v2
                    && v1.is_none_or(|cur| x > cur)
                {
                    *v1 = Some(x);
                }
                if let Some(s) = s2
                    && s1.as_ref().is_none_or(|cur| s > *cur)
                {
                    *s1 = Some(s);
                }
            }
            (Self::Count(a), Self::Count(b)) => *a += b,
            (Self::CountDistinct(a), Self::CountDistinct(b)) => a.extend(b),
            (Self::First(a), Self::First(b)) => {
                if a.is_none() {
                    *a = b;
                }
            }
            (Self::Last(a), Self::Last(b)) if b.is_some() => {
                *a = b;
            }
            _ => {}
        }
    }
}

impl ColumnarTable {
    /// Read Parquet from disk with optional column projection (`cols_csv`), row-group selection
    /// (`rg_indices_csv`), and row cap (`max_rows`, `0` = all). Decodes multi-row-group files
    /// in parallel via Rayon when `max_rows == 0`.
    pub fn read_parquet_opts(
        path: &Path,
        cols_csv: &str,
        rg_indices_csv: Option<&str>,
        max_rows: usize,
    ) -> Result<Self, DataFrameError> {
        let proj_owned: Option<Vec<String>> =
            parse_cols_csv(cols_csv).map(|cs| cs.into_iter().map(str::to_string).collect());
        let kept_rgs: Option<Vec<usize>> = if let Some(rg_csv) = rg_indices_csv {
            let file = File::open(path)?;
            let builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
            let total_rgs = builder.metadata().num_row_groups();
            Some(parse_rg_indices_csv(rg_csv, total_rgs))
        } else {
            None
        };
        super::read_parquet_file_parallel(
            path,
            proj_owned.as_deref(),
            kept_rgs.as_deref(),
            max_rows,
        )
    }

    /// Read Parquet directly from an in-memory byte slice (enables zero-temp-file S3/HTTP reads).
    /// Decodes multi-row-group buffers in parallel via Rayon when `max_rows == 0`.
    pub fn read_parquet_bytes(
        raw: &[u8],
        cols_csv: &str,
        max_rows: usize,
    ) -> Result<Self, DataFrameError> {
        let proj_owned: Option<Vec<String>> =
            parse_cols_csv(cols_csv).map(|cs| cs.into_iter().map(str::to_string).collect());
        super::read_parquet_bytes_parallel(
            bytes::Bytes::copy_from_slice(raw),
            proj_owned.as_deref(),
            None,
            max_rows,
        )
    }

    /// Read a CSV file with automatic Bool/I64/F64/Str column type inference and null handling.
    pub fn read_csv(path: &Path, max_rows: usize) -> Result<Self, DataFrameError> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let mut lines = reader.lines();
        let Some(header_line) = lines.next() else {
            return Ok(Self::default());
        };
        let header_str = header_line?;
        let headers = parse_csv_line(header_str.trim_end_matches('\r'));
        let ncols = headers.len();
        if ncols == 0 {
            return Ok(Self::default());
        }
        let mut raw_rows: Vec<Vec<String>> = Vec::new();
        let mut kinds = vec![InferredKind::Empty; ncols];
        for line_res in lines {
            if max_rows > 0 && raw_rows.len() >= max_rows {
                break;
            }
            let line = line_res?;
            let clean = line.trim_end_matches('\r');
            if clean.is_empty() {
                continue;
            }
            let fields = parse_csv_line(clean);
            for (ci, k) in kinds.iter_mut().enumerate() {
                let cell = fields.get(ci).map_or("", String::as_str);
                *k = k.widen(cell);
            }
            raw_rows.push(fields);
        }
        let mut columns = Vec::with_capacity(ncols);
        for (ci, name) in headers.into_iter().enumerate() {
            let col = match kinds[ci] {
                InferredKind::Bool => {
                    let mut c = NumericColumn::<bool>::new(false);
                    for row in &raw_rows {
                        let t = row.get(ci).map_or("", String::as_str).trim();
                        if t.eq_ignore_ascii_case("true") {
                            c.push(true);
                        } else if t.eq_ignore_ascii_case("false") {
                            c.push(false);
                        } else {
                            c.push_null();
                        }
                    }
                    Column::Bool(c)
                }
                InferredKind::I64 => {
                    let mut c = NumericColumn::<i64>::new(false);
                    for row in &raw_rows {
                        let t = row.get(ci).map_or("", String::as_str).trim();
                        if let Ok(v) = t.parse::<i64>() {
                            c.push(v);
                        } else {
                            c.push_null();
                        }
                    }
                    Column::I64(c)
                }
                InferredKind::F64 => {
                    let mut c = NumericColumn::<f64>::new(false);
                    for row in &raw_rows {
                        let t = row.get(ci).map_or("", String::as_str).trim();
                        if let Ok(v) = t.parse::<f64>() {
                            c.push(v);
                        } else {
                            c.push_null();
                        }
                    }
                    Column::F64(c)
                }
                InferredKind::Empty | InferredKind::Str => {
                    let mut c = Utf8ViewColumn::new(false);
                    for row in &raw_rows {
                        let t = row.get(ci).map_or("", String::as_str);
                        if t.is_empty() {
                            c.push_null();
                        } else {
                            c.push(t);
                        }
                    }
                    Column::Str(c)
                }
            };
            columns.push((name, col));
        }
        Ok(Self { columns })
    }

    /// Read a newline-delimited JSON (`.jsonl` / `.ndjson`) file into a typed `ColumnarTable`.
    pub fn read_jsonl(path: &Path, max_rows: usize) -> Result<Self, DataFrameError> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let mut objs: Vec<serde_json::Map<String, serde_json::Value>> = Vec::new();
        let mut col_order: Vec<String> = Vec::new();
        let mut col_seen: HashMap<String, usize> = HashMap::new();
        let mut kinds: Vec<InferredKind> = Vec::new();

        for line_res in reader.lines() {
            if max_rows > 0 && objs.len() >= max_rows {
                break;
            }
            let line = line_res?;
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(t)
            else {
                continue;
            };
            for (k, v) in &map {
                let ci = if let Some(&idx) = col_seen.get(k) {
                    idx
                } else {
                    let idx = col_order.len();
                    col_order.push(k.clone());
                    col_seen.insert(k.clone(), idx);
                    kinds.push(InferredKind::Empty);
                    idx
                };
                let vk = match v {
                    serde_json::Value::Null => InferredKind::Empty,
                    serde_json::Value::Bool(_) => InferredKind::Bool,
                    serde_json::Value::Number(n) => {
                        if n.is_i64() {
                            InferredKind::I64
                        } else {
                            InferredKind::F64
                        }
                    }
                    _ => InferredKind::Str,
                };
                kinds[ci] = match (kinds[ci], vk) {
                    (InferredKind::Empty, x) | (x, InferredKind::Empty) => x,
                    (a, b) if a == b => a,
                    (InferredKind::I64, InferredKind::F64)
                    | (InferredKind::F64, InferredKind::I64) => InferredKind::F64,
                    _ => InferredKind::Str,
                };
            }
            objs.push(map);
        }

        let mut columns = Vec::with_capacity(col_order.len());
        for (ci, name) in col_order.into_iter().enumerate() {
            let col = match kinds[ci] {
                InferredKind::Bool => {
                    let mut c = NumericColumn::<bool>::new(false);
                    for obj in &objs {
                        match obj.get(&name) {
                            Some(serde_json::Value::Bool(b)) => c.push(*b),
                            _ => c.push_null(),
                        }
                    }
                    Column::Bool(c)
                }
                InferredKind::I64 => {
                    let mut c = NumericColumn::<i64>::new(false);
                    for obj in &objs {
                        match obj.get(&name) {
                            Some(serde_json::Value::Number(n)) if n.is_i64() => {
                                c.push(n.as_i64().unwrap_or(0));
                            }
                            _ => c.push_null(),
                        }
                    }
                    Column::I64(c)
                }
                InferredKind::F64 => {
                    let mut c = NumericColumn::<f64>::new(false);
                    for obj in &objs {
                        match obj.get(&name) {
                            Some(serde_json::Value::Number(n)) if n.as_f64().is_some() => {
                                c.push(n.as_f64().unwrap_or(0.0));
                            }
                            _ => c.push_null(),
                        }
                    }
                    Column::F64(c)
                }
                InferredKind::Empty | InferredKind::Str => {
                    let mut c = Utf8ViewColumn::new(false);
                    for obj in &objs {
                        match obj.get(&name) {
                            None | Some(serde_json::Value::Null) => c.push_null(),
                            Some(serde_json::Value::String(s)) => c.push(s),
                            Some(other) => c.push(&other.to_string()),
                        }
                    }
                    Column::Str(c)
                }
            };
            columns.push((name, col));
        }
        Ok(Self { columns })
    }

    /// Return the table schema as a JSON array of `{"name","dtype","nullable"}`.
    #[must_use]
    pub fn schema_json(&self) -> String {
        let arr: Vec<serde_json::Value> = self
            .columns
            .iter()
            .map(|(name, col)| {
                serde_json::json!({
                    "name": name,
                    "dtype": col.dtype_name(),
                    "nullable": col.has_validity_bitmap(),
                })
            })
            .collect();
        serde_json::to_string(&arr).unwrap_or_else(|_| "[]".into())
    }

    /// Slice a contiguous range `[offset, offset + limit)` into a new `ColumnarTable`.
    #[must_use]
    pub fn slice(&self, offset: usize, limit: usize) -> Self {
        let n = self.row_count();
        let start = offset.min(n);
        let len = if limit == 0 {
            n.saturating_sub(start)
        } else {
            limit.min(n.saturating_sub(start))
        };
        let columns = self
            .columns
            .iter()
            .map(|(name, col)| (name.clone(), col.slice(start, len)))
            .collect();
        Self { columns }
    }

    /// Vectorized comparison filter (Rayon-parallelized over 2,048-row morsels).
    pub fn filter_cmp(
        &self,
        col_name: &str,
        op_str: &str,
        val_str: &str,
    ) -> Result<Self, DataFrameError> {
        let col = self
            .column(col_name)
            .ok_or_else(|| DataFrameError::Schema(format!("missing column `{col_name}`")))?;
        let op = parse_cmp_op(op_str)?;
        let n = self.row_count();
        let target_i64 = val_str.trim().parse::<i64>().ok();
        let target_f64 = val_str.trim().parse::<f64>().ok();
        let target_bool = match val_str.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        };

        // Fast hoisted SIMD-friendly morsel paths for non-null numeric columns (`I64`, `F64`, `I32`, `F32`):
        // eliminates per-row enum dispatch, per-row validity checks, and per-row `CmpOp` branches.
        let fast_morsel_filter =
            |eval_slice: &(dyn Fn(usize, usize, &mut Vec<usize>) + Sync)| -> Vec<usize> {
                if n >= MORSEL_SIZE * 4 {
                    let num_morsels = n.div_ceil(MORSEL_SIZE);
                    let chunks: Vec<Vec<usize>> = (0..num_morsels)
                        .into_par_iter()
                        .map(|m| {
                            let start = m * MORSEL_SIZE;
                            let end = (start + MORSEL_SIZE).min(n);
                            let mut local = Vec::new();
                            eval_slice(start, end, &mut local);
                            local
                        })
                        .collect();
                    let total: usize = chunks.iter().map(Vec::len).sum();
                    let mut merged = Vec::with_capacity(total);
                    for ch in chunks {
                        merged.extend(ch);
                    }
                    merged
                } else {
                    let mut local = Vec::new();
                    eval_slice(0, n, &mut local);
                    local
                }
            };

        if let (Column::I64(c) | Column::Timestamp(_, c), Some(ti)) = (col, target_i64)
            && c.validity.is_none()
            && matches!(
                op,
                CmpOp::Eq | CmpOp::Ne | CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge
            )
        {
            let vals = c.values.as_slice();
            let indices = match op {
                CmpOp::Eq => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v == ti {
                            out.push(s + i);
                        }
                    }
                }),
                CmpOp::Ne => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v != ti {
                            out.push(s + i);
                        }
                    }
                }),
                CmpOp::Lt => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v < ti {
                            out.push(s + i);
                        }
                    }
                }),
                CmpOp::Le => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v <= ti {
                            out.push(s + i);
                        }
                    }
                }),
                CmpOp::Gt => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v > ti {
                            out.push(s + i);
                        }
                    }
                }),
                CmpOp::Ge => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v >= ti {
                            out.push(s + i);
                        }
                    }
                }),
                _ => unreachable!(),
            };
            return Ok(self.take_rows(&indices));
        }

        if let (Column::F64(c), Some(tf)) = (col, target_f64)
            && c.validity.is_none()
            && !tf.is_nan()
            && matches!(
                op,
                CmpOp::Eq | CmpOp::Ne | CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge
            )
        {
            let vals = c.values.as_slice();
            let indices = match op {
                CmpOp::Eq => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v == tf {
                            out.push(s + i);
                        }
                    }
                }),
                CmpOp::Ne => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v != tf {
                            out.push(s + i);
                        }
                    }
                }),
                CmpOp::Lt => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v < tf {
                            out.push(s + i);
                        }
                    }
                }),
                CmpOp::Le => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v <= tf {
                            out.push(s + i);
                        }
                    }
                }),
                CmpOp::Gt => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v > tf {
                            out.push(s + i);
                        }
                    }
                }),
                CmpOp::Ge => fast_morsel_filter(&|s, e, out| {
                    for (i, &v) in vals[s..e].iter().enumerate() {
                        if v >= tf {
                            out.push(s + i);
                        }
                    }
                }),
                _ => unreachable!(),
            };
            return Ok(self.take_rows(&indices));
        }

        let eval_row = |row: usize| -> bool {
            match op {
                CmpOp::IsNull => return !col.is_valid(row),
                CmpOp::IsNotNull => return col.is_valid(row),
                _ => {}
            }
            if !col.is_valid(row) {
                return false;
            }
            match col {
                Column::Bool(c) => {
                    let Some(tb) = target_bool else {
                        return false;
                    };
                    eval_ord(c.values[row].cmp(&tb), op)
                }
                Column::I32(c) | Column::Date32(c) => {
                    if let Some(ti) = target_i64 {
                        eval_ord(i64::from(c.values[row]).cmp(&ti), op)
                    } else if matches!(col, Column::Date32(_)) {
                        let s = format_date32(c.values[row]);
                        eval_ord(s.as_str().cmp(val_str), op)
                    } else {
                        false
                    }
                }
                Column::I64(c) | Column::Timestamp(_, c) => {
                    if let Some(ti) = target_i64 {
                        eval_ord(c.values[row].cmp(&ti), op)
                    } else if let Some(tf) = target_f64 {
                        eval_ord(cmp_f64(c.values[row] as f64, tf), op)
                    } else {
                        false
                    }
                }
                Column::U32(c) => {
                    if let Some(ti) = target_i64 {
                        eval_ord(i64::from(c.values[row]).cmp(&ti), op)
                    } else {
                        false
                    }
                }
                Column::U64(c) => {
                    if let Ok(tu) = val_str.trim().parse::<u64>() {
                        eval_ord(c.values[row].cmp(&tu), op)
                    } else if let Some(tf) = target_f64 {
                        eval_ord(cmp_f64(c.values[row] as f64, tf), op)
                    } else {
                        false
                    }
                }
                Column::F32(c) => {
                    let Some(tf) = target_f64 else {
                        return false;
                    };
                    eval_ord(cmp_f64(f64::from(c.values[row]), tf), op)
                }
                Column::F64(c) => {
                    let Some(tf) = target_f64 else {
                        return false;
                    };
                    eval_ord(cmp_f64(c.values[row], tf), op)
                }
                Column::Decimal128(_, scale, c) => {
                    if let Some(td) = parse_decimal128(val_str, *scale) {
                        eval_ord(c.values[row].cmp(&td), op)
                    } else if let Some(tf) = target_f64 {
                        let fv = (c.values[row] as f64) / 10_f64.powi(i32::from(*scale));
                        eval_ord(cmp_f64(fv, tf), op)
                    } else {
                        false
                    }
                }
                Column::Str(c) => {
                    let mut ibuf = [0u8; 12];
                    let s = c.as_str(row, &mut ibuf).unwrap_or("");
                    match op {
                        CmpOp::Contains => s.contains(val_str),
                        CmpOp::StartsWith => s.starts_with(val_str),
                        CmpOp::EndsWith => s.ends_with(val_str),
                        _ => eval_ord(s.cmp(val_str), op),
                    }
                }
            }
        };

        let indices: Vec<usize> = if n >= MORSEL_SIZE * 4 {
            let num_morsels = n.div_ceil(MORSEL_SIZE);
            let chunks: Vec<Vec<usize>> = (0..num_morsels)
                .into_par_iter()
                .map(|m| {
                    let start = m * MORSEL_SIZE;
                    let end = (start + MORSEL_SIZE).min(n);
                    let mut local = Vec::new();
                    for r in start..end {
                        if eval_row(r) {
                            local.push(r);
                        }
                    }
                    local
                })
                .collect();
            let total: usize = chunks.iter().map(Vec::len).sum();
            let mut merged = Vec::with_capacity(total);
            for ch in chunks {
                merged.extend(ch);
            }
            merged
        } else {
            (0..n).filter(|&r| eval_row(r)).collect()
        };

        Ok(self.take_rows(&indices))
    }

    /// Vectorized hash join (`"inner"`, `"left"`, `"right"`, `"full"`/`"outer"`, `"semi"`, `"anti"`).
    pub fn hash_join(
        &self,
        right: &Self,
        left_col: &str,
        right_col: &str,
        join_type: &str,
    ) -> Result<Self, DataFrameError> {
        let lcol = self
            .column(left_col)
            .ok_or_else(|| DataFrameError::Schema(format!("missing left join col `{left_col}`")))?;
        let rcol = right.column(right_col).ok_or_else(|| {
            DataFrameError::Schema(format!("missing right join col `{right_col}`"))
        })?;
        let jt = join_type.trim().to_ascii_lowercase();
        let ln = self.row_count();
        let rn = right.row_count();

        let mut r_index: HashMap<ScalarKey, Vec<usize>> = HashMap::with_capacity(rn);
        for r in 0..rn {
            let k = ScalarKey::from_col(rcol, r);
            if k != ScalarKey::Null {
                r_index.entry(k).or_default().push(r);
            }
        }

        if jt == "semi" || jt == "anti" {
            let want_match = jt == "semi";
            let mut keep = Vec::new();
            for l in 0..ln {
                let k = ScalarKey::from_col(lcol, l);
                let matched = k != ScalarKey::Null && r_index.contains_key(&k);
                if matched == want_match {
                    keep.push(l);
                }
            }
            return Ok(self.take_rows(&keep));
        }

        let is_left = jt == "left" || jt == "full" || jt == "outer";
        let is_right = jt == "right" || jt == "full" || jt == "outer";
        if jt != "inner" && !is_left && !is_right {
            return Err(DataFrameError::Schema(format!(
                "unsupported join_type `{join_type}`"
            )));
        }

        let mut l_out: Vec<Option<usize>> = Vec::with_capacity(ln);
        let mut r_out: Vec<Option<usize>> = Vec::with_capacity(ln);
        let mut r_matched = if is_right {
            vec![false; rn]
        } else {
            Vec::new()
        };

        for l in 0..ln {
            let k = ScalarKey::from_col(lcol, l);
            if k != ScalarKey::Null
                && let Some(matches) = r_index.get(&k)
            {
                for &r in matches {
                    l_out.push(Some(l));
                    r_out.push(Some(r));
                    if is_right {
                        r_matched[r] = true;
                    }
                }
            } else if is_left {
                l_out.push(Some(l));
                r_out.push(None);
            }
        }
        if is_right {
            for (r, &seen) in r_matched.iter().enumerate() {
                if !seen {
                    l_out.push(None);
                    r_out.push(Some(r));
                }
            }
        }

        let mut joined = if !is_right {
            let l_dense: Vec<usize> = l_out.iter().map(|o| o.unwrap_or(0)).collect();
            self.take_rows(&l_dense)
        } else {
            self.take_opt_rows(&l_out)
        };
        let right_taken = if !is_left {
            let r_dense: Vec<usize> = r_out.iter().map(|o| o.unwrap_or(0)).collect();
            right.take_rows(&r_dense)
        } else {
            right.take_opt_rows(&r_out)
        };

        let left_names: HashSet<String> = joined.columns.iter().map(|(n, _)| n.clone()).collect();
        for (name, col) in right_taken.columns {
            if name == right_col && left_col == right_col && !is_right {
                continue;
            }
            let out_name = if left_names.contains(&name) {
                format!("{name}_right")
            } else {
                name
            };
            joined.columns.push((out_name, col));
        }
        Ok(joined)
    }

    /// Vectorized `GROUP BY` + aggregations (parallelized over morsels for large tables).
    /// `group_cols_csv`: comma-separated group column names (empty for global aggregation).
    /// `aggs_spec`: comma-separated `"func:col[:alias]"` (e.g. `"sum:px,avg:px:avg_px,count:*,count_distinct:symbol"`).
    pub fn group_agg(&self, group_cols_csv: &str, aggs_spec: &str) -> Result<Self, DataFrameError> {
        let group_names: Vec<&str> = group_cols_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let mut group_idxs = Vec::with_capacity(group_names.len());
        for &gn in &group_names {
            let idx = self
                .columns
                .iter()
                .position(|(n, _)| n == gn)
                .ok_or_else(|| DataFrameError::Schema(format!("missing group col `{gn}`")))?;
            group_idxs.push(idx);
        }

        let mut agg_specs = Vec::new();
        for raw in aggs_spec.split(',') {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            let parts: Vec<&str> = t.split(':').map(str::trim).collect();
            if parts.len() < 2 {
                return Err(DataFrameError::Schema(format!(
                    "invalid agg spec `{t}` (expected `func:col[:alias]`)"
                )));
            }
            let func = parts[0].to_ascii_lowercase();
            let col_s = parts[1];
            let kind = match func.as_str() {
                "sum" => AggKind::Sum,
                "avg" | "mean" => AggKind::Avg,
                "min" => AggKind::Min,
                "max" => AggKind::Max,
                "count" => AggKind::Count,
                "count_distinct" | "nunique" => AggKind::CountDistinct,
                "first" => AggKind::First,
                "last" => AggKind::Last,
                other => {
                    return Err(DataFrameError::Schema(format!(
                        "unsupported agg func `{other}`"
                    )));
                }
            };
            let col_idx = if col_s == "*" || col_s.is_empty() {
                None
            } else {
                let idx = self
                    .columns
                    .iter()
                    .position(|(n, _)| n == col_s)
                    .ok_or_else(|| DataFrameError::Schema(format!("missing agg col `{col_s}`")))?;
                Some(idx)
            };
            let out_name = if let Some(&alias) = parts.get(2)
                && !alias.is_empty()
            {
                alias.to_string()
            } else if col_s == "*" {
                func
            } else {
                format!("{func}_{col_s}")
            };
            agg_specs.push(AggSpec {
                kind,
                col_idx,
                out_name,
            });
        }

        let n = self.row_count();
        let make_states = || -> Vec<AggState> {
            agg_specs
                .iter()
                .map(|sp| AggState::new(sp.kind, sp.col_idx.map(|i| &self.columns[i].1)))
                .collect()
        };

        // Parallel morselized partial hash aggregation for large tables
        type GroupAggMap = HashMap<Vec<ScalarKey>, (usize, Vec<AggState>)>;
        let merged: GroupAggMap = if n >= MORSEL_SIZE * 4 {
            let num_morsels = n.div_ceil(MORSEL_SIZE);
            let partials: Vec<GroupAggMap> = (0..num_morsels)
                .into_par_iter()
                .map(|m| {
                    let start = m * MORSEL_SIZE;
                    let end = (start + MORSEL_SIZE).min(n);
                    let mut local: GroupAggMap = HashMap::new();
                    for row in start..end {
                        let key: Vec<ScalarKey> = group_idxs
                            .iter()
                            .map(|&ci| ScalarKey::from_col(&self.columns[ci].1, row))
                            .collect();
                        let entry = local.entry(key).or_insert_with(|| (row, make_states()));
                        for (si, sp) in agg_specs.iter().enumerate() {
                            entry.1[si].update(sp.col_idx.map(|i| &self.columns[i].1), row);
                        }
                    }
                    local
                })
                .collect();
            let mut acc: HashMap<Vec<ScalarKey>, (usize, Vec<AggState>)> = HashMap::new();
            for part in partials {
                for (k, (rep_row, states)) in part {
                    match acc.entry(k) {
                        std::collections::hash_map::Entry::Vacant(v) => {
                            v.insert((rep_row, states));
                        }
                        std::collections::hash_map::Entry::Occupied(mut o) => {
                            let (cur_rep, cur_states) = o.get_mut();
                            if rep_row < *cur_rep {
                                *cur_rep = rep_row;
                            }
                            for (dst, src) in cur_states.iter_mut().zip(states) {
                                dst.merge(src);
                            }
                        }
                    }
                }
            }
            acc
        } else {
            let mut acc: HashMap<Vec<ScalarKey>, (usize, Vec<AggState>)> = HashMap::new();
            for row in 0..n {
                let key: Vec<ScalarKey> = group_idxs
                    .iter()
                    .map(|&ci| ScalarKey::from_col(&self.columns[ci].1, row))
                    .collect();
                let entry = acc.entry(key).or_insert_with(|| (row, make_states()));
                for (si, sp) in agg_specs.iter().enumerate() {
                    entry.1[si].update(sp.col_idx.map(|i| &self.columns[i].1), row);
                }
            }
            acc
        };

        // Deterministic output order by first-seen representative row index
        let mut groups: Vec<(usize, Vec<AggState>)> = merged.into_values().collect();
        groups.sort_unstable_by_key(|(rep_row, _)| *rep_row);

        let mut out_cols: Vec<(String, Column)> =
            Vec::with_capacity(group_idxs.len() + agg_specs.len());
        let rep_rows: Vec<usize> = groups.iter().map(|(r, _)| *r).collect();
        for &ci in &group_idxs {
            out_cols.push((
                self.columns[ci].0.clone(),
                self.columns[ci].1.take_indices(&rep_rows),
            ));
        }

        for (si, sp) in agg_specs.iter().enumerate() {
            let col = match sp.kind {
                AggKind::Count | AggKind::CountDistinct => {
                    let mut c = NumericColumn::<i64>::new(false);
                    for (_, states) in &groups {
                        let v = match &states[si] {
                            AggState::Count(n) => *n as i64,
                            AggState::CountDistinct(s) => s.len() as i64,
                            _ => 0,
                        };
                        c.push(v);
                    }
                    Column::I64(c)
                }
                AggKind::Sum => {
                    let is_int = groups.first().is_some_and(|(_, st)| {
                        matches!(st[si], AggState::Sum { is_int: true, .. })
                    });
                    if is_int {
                        let mut c = NumericColumn::<i64>::new(false);
                        for (_, states) in &groups {
                            if let AggState::Sum {
                                count, int_total, ..
                            } = states[si]
                            {
                                if count == 0 {
                                    c.push_null();
                                } else {
                                    c.push(int_total);
                                }
                            }
                        }
                        Column::I64(c)
                    } else {
                        let mut c = NumericColumn::<f64>::new(false);
                        for (_, states) in &groups {
                            if let AggState::Sum { count, total, .. } = states[si] {
                                if count == 0 {
                                    c.push_null();
                                } else {
                                    c.push(total);
                                }
                            }
                        }
                        Column::F64(c)
                    }
                }
                AggKind::Avg => {
                    let mut c = NumericColumn::<f64>::new(false);
                    for (_, states) in &groups {
                        if let AggState::Avg { total, count } = states[si] {
                            if count == 0 {
                                c.push_null();
                            } else {
                                c.push(total / (count as f64));
                            }
                        }
                    }
                    Column::F64(c)
                }
                AggKind::Min | AggKind::Max => {
                    let is_str = groups.first().is_some_and(|(_, st)| {
                        matches!(
                            st[si],
                            AggState::Min { is_str: true, .. } | AggState::Max { is_str: true, .. }
                        )
                    });
                    if is_str {
                        let mut c = Utf8ViewColumn::new(false);
                        for (_, states) in &groups {
                            let sv = match &states[si] {
                                AggState::Min { str_val, .. } | AggState::Max { str_val, .. } => {
                                    str_val.as_deref()
                                }
                                _ => None,
                            };
                            if let Some(s) = sv {
                                c.push(s);
                            } else {
                                c.push_null();
                            }
                        }
                        Column::Str(c)
                    } else {
                        let mut c = NumericColumn::<f64>::new(false);
                        for (_, states) in &groups {
                            let fv = match &states[si] {
                                AggState::Min { val, .. } | AggState::Max { val, .. } => *val,
                                _ => None,
                            };
                            if let Some(v) = fv {
                                c.push(v);
                            } else {
                                c.push_null();
                            }
                        }
                        Column::F64(c)
                    }
                }
                AggKind::First | AggKind::Last => {
                    let mut c = Utf8ViewColumn::new(false);
                    for (_, states) in &groups {
                        let sv = match &states[si] {
                            AggState::First(s) | AggState::Last(s) => s.as_deref(),
                            _ => None,
                        };
                        if let Some(s) = sv {
                            c.push(s);
                        } else {
                            c.push_null();
                        }
                    }
                    Column::Str(c)
                }
            };
            out_cols.push((sp.out_name.clone(), col));
        }

        Ok(Self { columns: out_cols })
    }

    /// Multi-key parallel sort (`order_spec`: e.g. `"symbol:asc,px:desc"` or `"px desc"`).
    pub fn sort_by_spec(&self, order_spec: &str) -> Result<Self, DataFrameError> {
        let mut keys: Vec<(usize, bool)> = Vec::new();
        for part in order_spec.split(',') {
            let t = part.trim();
            if t.is_empty() {
                continue;
            }
            let (col_s, dir_s) = if let Some((c, d)) = t.split_once(':') {
                (c.trim(), d.trim())
            } else if let Some((c, d)) = t.split_once(char::is_whitespace) {
                (c.trim(), d.trim())
            } else {
                (t, "asc")
            };
            let ci = self
                .columns
                .iter()
                .position(|(n, _)| n == col_s)
                .ok_or_else(|| DataFrameError::Schema(format!("missing sort col `{col_s}`")))?;
            let desc = dir_s.eq_ignore_ascii_case("desc") || dir_s == "-";
            keys.push((ci, desc));
        }
        if keys.is_empty() {
            return Ok(self.clone());
        }
        let n = self.row_count();
        let mut idx: Vec<usize> = (0..n).collect();
        let cmp_rows = |&a: &usize, &b: &usize| -> Ordering {
            for &(ci, desc) in &keys {
                let col = &self.columns[ci].1;
                let va = col.is_valid(a);
                let vb = col.is_valid(b);
                let ord = match (va, vb) {
                    (false, false) => Ordering::Equal,
                    (false, true) => Ordering::Greater, // nulls always last
                    (true, false) => Ordering::Less,
                    (true, true) => {
                        let o = cmp_col_rows(col, a, b);
                        if desc { o.reverse() } else { o }
                    }
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            a.cmp(&b)
        };
        if n >= 4096 {
            idx.par_sort_unstable_by(cmp_rows);
        } else {
            idx.sort_unstable_by(cmp_rows);
        }
        Ok(self.take_rows(&idx))
    }

    /// Compute rich column statistics (count, nulls, distinct, min, max, mean, std, quantiles,
    /// 16-bin histogram / top-K value frequencies) as JSON.
    pub fn col_stats_json(&self, col_name: &str) -> Result<String, DataFrameError> {
        let col = self
            .column(col_name)
            .ok_or_else(|| DataFrameError::Schema(format!("missing column `{col_name}`")))?;
        let n = col.len();
        let mut null_count = 0usize;
        let mut distinct: HashSet<ScalarKey> = HashSet::new();

        match col {
            Column::I32(_)
            | Column::I64(_)
            | Column::U32(_)
            | Column::U64(_)
            | Column::F32(_)
            | Column::F64(_)
            | Column::Date32(_)
            | Column::Timestamp(_, _)
            | Column::Decimal128(_, _, _) => {
                let mut vals: Vec<f64> = Vec::with_capacity(n);
                let mut sum = 0.0_f64;
                for r in 0..n {
                    if !col.is_valid(r) {
                        null_count += 1;
                        continue;
                    }
                    distinct.insert(ScalarKey::from_col(col, r));
                    if let Some(v) = col.get_f64(r)
                        && !v.is_nan()
                    {
                        vals.push(v);
                        sum += v;
                    }
                }
                let valid = vals.len();
                if valid == 0 {
                    return Ok(serde_json::json!({
                        "column": col_name,
                        "dtype": col.dtype_name(),
                        "count": n,
                        "null_count": null_count,
                        "distinct_count": 0,
                        "min": null,
                        "max": null,
                        "mean": null,
                        "std": null,
                        "quantiles": {},
                        "histogram": [],
                    })
                    .to_string());
                }
                if valid >= 4096 {
                    vals.par_sort_unstable_by(f64::total_cmp);
                } else {
                    vals.sort_unstable_by(f64::total_cmp);
                }
                let min_v = vals[0];
                let max_v = vals[valid - 1];
                let mean = sum / (valid as f64);
                let var =
                    vals.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / (valid as f64);
                let std_v = var.sqrt();
                let quant = |p: f64| -> f64 {
                    let pos = ((valid - 1) as f64 * p).clamp(0.0, (valid - 1) as f64);
                    let lo = pos.floor() as usize;
                    let hi = pos.ceil() as usize;
                    let frac = pos - (lo as f64);
                    vals[lo] * (1.0 - frac) + vals[hi] * frac
                };

                const BINS: usize = 16;
                let mut hist = Vec::with_capacity(BINS);
                let span = max_v - min_v;
                if span > 0.0 && span.is_finite() {
                    let mut counts = [0u64; BINS];
                    for &v in &vals {
                        let b = (((v - min_v) / span) * (BINS as f64)).floor() as usize;
                        counts[b.min(BINS - 1)] += 1;
                    }
                    let step = span / (BINS as f64);
                    for (bi, &cnt) in counts.iter().enumerate() {
                        hist.push(serde_json::json!({
                            "lo": min_v + (bi as f64) * step,
                            "hi": min_v + ((bi + 1) as f64) * step,
                            "count": cnt,
                        }));
                    }
                } else {
                    hist.push(serde_json::json!({
                        "lo": min_v,
                        "hi": max_v,
                        "count": valid,
                    }));
                }

                Ok(serde_json::json!({
                    "column": col_name,
                    "dtype": col.dtype_name(),
                    "count": n,
                    "null_count": null_count,
                    "distinct_count": distinct.len(),
                    "min": min_v,
                    "max": max_v,
                    "mean": mean,
                    "std": std_v,
                    "quantiles": {
                        "p05": quant(0.05),
                        "p25": quant(0.25),
                        "p50": quant(0.50),
                        "p75": quant(0.75),
                        "p95": quant(0.95),
                    },
                    "histogram": hist,
                })
                .to_string())
            }
            Column::Bool(_) | Column::Str(_) => {
                let mut freqs: BTreeMap<String, u64> = BTreeMap::new();
                let mut min_s: Option<String> = None;
                let mut max_s: Option<String> = None;
                for r in 0..n {
                    if !col.is_valid(r) {
                        null_count += 1;
                        continue;
                    }
                    distinct.insert(ScalarKey::from_col(col, r));
                    if let Some(s) = col.get_str(r) {
                        if min_s.as_ref().is_none_or(|m| s < *m) {
                            min_s = Some(s.clone());
                        }
                        if max_s.as_ref().is_none_or(|m| s > *m) {
                            max_s = Some(s.clone());
                        }
                        *freqs.entry(s).or_insert(0) += 1;
                    }
                }
                let mut top: Vec<(String, u64)> = freqs.into_iter().collect();
                top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                top.truncate(16);
                let hist: Vec<serde_json::Value> = top
                    .into_iter()
                    .map(|(val, count)| serde_json::json!({"value": val, "count": count}))
                    .collect();
                Ok(serde_json::json!({
                    "column": col_name,
                    "dtype": col.dtype_name(),
                    "count": n,
                    "null_count": null_count,
                    "distinct_count": distinct.len(),
                    "min": min_s,
                    "max": max_s,
                    "mean": null,
                    "std": null,
                    "quantiles": {},
                    "histogram": hist,
                })
                .to_string())
            }
        }
    }

    /// Serialize `self.slice(offset, limit)` directly into an Apache Arrow IPC Stream byte vector
    /// (zero JSON serialization overhead — directly consumable by browser JS/WASM Arrow decoders!).
    pub fn to_arrow_ipc_bytes(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<u8>, DataFrameError> {
        let sub = if offset == 0 && (limit == 0 || limit >= self.row_count()) {
            self.to_record_batch()?
        } else {
            self.slice(offset, limit).to_record_batch()?
        };
        let schema = sub.schema();
        let mut buf = Vec::new();
        {
            let mut writer = StreamWriter::try_new(&mut buf, &schema)?;
            writer.write(&sub)?;
            writer.finish()?;
        }
        Ok(buf)
    }
}
