//! Hybrid Arrow-compatible columnar storage (`Utf8View`, non-null specialization),
//! 2,048-row cache-blocked morsel / `u16` selection-vector execution, and native Parquet I/O.

use arrow_array::builder::{
    BooleanBuilder, Date32Builder, Decimal128Builder, Float32Builder, Float64Builder, Int32Builder,
    Int64Builder, StringBuilder, TimestampMicrosecondBuilder, TimestampMillisecondBuilder,
    TimestampNanosecondBuilder, TimestampSecondBuilder, UInt32Builder, UInt64Builder,
};
use arrow_array::{
    Array, ArrayRef, BooleanArray, Date32Array, Date64Array, Decimal128Array, Float32Array,
    Float64Array, Int8Array, Int16Array, Int32Array, Int64Array, LargeStringArray, RecordBatch,
    StringArray, StringViewArray, TimestampMicrosecondArray, TimestampMillisecondArray,
    TimestampNanosecondArray, TimestampSecondArray, UInt8Array, UInt16Array, UInt32Array,
    UInt64Array,
};
use arrow_schema::{DataType, Field, Schema, TimeUnit};
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

#[path = "arrow_df_ops.rs"]
mod ops;
pub use ops::{format_date32, format_decimal128, parquet_metadata_json};

pub const MORSEL_SIZE: usize = 2048;

#[derive(Debug, Error)]
pub enum DataFrameError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Parquet error: {0}")]
    Parquet(#[from] parquet::errors::ParquetError),
    #[error("Arrow error: {0}")]
    Arrow(#[from] arrow_schema::ArrowError),
    #[error("Schema mismatch: {0}")]
    Schema(String),
}

/// 16-byte German-style Arrow `Utf8View` entry (exact Apache Arrow StringView layout).
/// - `len <= 12`: bytes stored inline in `prefix[0..4]` + `tail[0..8]` (zero pointer chasing!)
/// - `len > 12`: `prefix[0..4]` caches first 4 bytes; `tail` holds `(buf_idx: u32, offset: u32)`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Utf8ViewItem {
    pub len: u32,
    pub prefix: [u8; 4],
    pub tail: [u8; 8],
}

/// Arrow-compatible `Utf8View` string column with optional validity bitmap (`None` for non-null `Str`).
#[derive(Debug, Clone, Default)]
pub struct Utf8ViewColumn {
    pub views: Vec<Utf8ViewItem>,
    pub data_buffers: Vec<Vec<u8>>,
    /// Non-null `Str` columns allocate NO validity bitmap (`None`).
    pub validity: Option<Vec<u8>>,
}

impl Utf8ViewColumn {
    #[must_use]
    pub fn new(nullable: bool) -> Self {
        Self {
            views: Vec::new(),
            data_buffers: vec![Vec::new()],
            validity: if nullable { Some(Vec::new()) } else { None },
        }
    }

    pub fn push(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let len = u32::try_from(bytes.len()).expect("Utf8View string exceeds 4 GiB Arrow limit");
        let mut prefix = [0u8; 4];
        let pcopy = bytes.len().min(4);
        prefix[..pcopy].copy_from_slice(&bytes[..pcopy]);

        let mut tail = [0u8; 8];
        if bytes.len() <= 12 {
            if bytes.len() > 4 {
                tail[..(bytes.len() - 4)].copy_from_slice(&bytes[4..]);
            }
        } else {
            if self.data_buffers.is_empty() {
                self.data_buffers.push(Vec::new());
            }
            let need_new_buf = self.data_buffers.last().is_some_and(|b| {
                !b.is_empty() && b.len().saturating_add(bytes.len()) > u32::MAX as usize
            });
            if need_new_buf {
                self.data_buffers.push(Vec::new());
            }
            let buf_idx = u32::try_from(self.data_buffers.len() - 1)
                .expect("Utf8View data buffer count exceeds u32::MAX");
            let buf = &mut self.data_buffers[buf_idx as usize];
            let offset = u32::try_from(buf.len()).expect("Utf8View buffer offset exceeds u32::MAX");
            buf.extend_from_slice(bytes);
            tail[0..4].copy_from_slice(&buf_idx.to_le_bytes());
            tail[4..8].copy_from_slice(&offset.to_le_bytes());
        }

        let idx = self.views.len();
        self.views.push(Utf8ViewItem { len, prefix, tail });
        if let Some(bm) = &mut self.validity {
            set_valid_bit(bm, idx, true);
        }
    }

    pub fn push_null(&mut self) {
        let idx = self.views.len();
        self.views.push(Utf8ViewItem {
            len: 0,
            prefix: [0; 4],
            tail: [0; 8],
        });
        let bm = self.validity.get_or_insert_with(|| {
            // Materialize all previously pushed non-null rows `0..idx` as valid!
            let mut v = Vec::new();
            for prev in 0..idx {
                set_valid_bit(&mut v, prev, true);
            }
            v
        });
        set_valid_bit(bm, idx, false);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.views.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.views.is_empty()
    }

    #[must_use]
    pub fn is_valid(&self, idx: usize) -> bool {
        if idx >= self.views.len() {
            return false;
        }
        match &self.validity {
            None => true,
            Some(bm) => get_valid_bit(bm, idx),
        }
    }

    /// Zero-copy slice borrow for strings > 12 bytes, or owned/inline slice helper.
    #[must_use]
    pub fn get_str(&self, idx: usize) -> Option<String> {
        if !self.is_valid(idx) {
            return None;
        }
        let v = *self.views.get(idx)?;
        let len = v.len as usize;
        if len <= 12 {
            let mut buf = [0u8; 12];
            buf[0..4].copy_from_slice(&v.prefix);
            buf[4..12].copy_from_slice(&v.tail);
            Some(String::from_utf8_lossy(&buf[..len]).into_owned())
        } else {
            let buf_idx = u32::from_le_bytes(v.tail[0..4].try_into().ok()?) as usize;
            let offset = u32::from_le_bytes(v.tail[4..8].try_into().ok()?) as usize;
            let end = offset.checked_add(len)?;
            let bytes = self.data_buffers.get(buf_idx)?.get(offset..end)?;
            Some(String::from_utf8_lossy(bytes).into_owned())
        }
    }

    /// Zero-allocation string access: copies `<= 12`-byte inline views into `inline_buf`
    /// or borrows directly from the out-of-line data buffer.
    #[must_use]
    pub fn as_str<'a>(&'a self, idx: usize, inline_buf: &'a mut [u8; 12]) -> Option<&'a str> {
        if !self.is_valid(idx) {
            return None;
        }
        let v = *self.views.get(idx)?;
        let len = v.len as usize;
        if len <= 12 {
            inline_buf[0..4].copy_from_slice(&v.prefix);
            inline_buf[4..12].copy_from_slice(&v.tail);
            std::str::from_utf8(&inline_buf[..len]).ok()
        } else {
            let buf_idx = u32::from_le_bytes(v.tail[0..4].try_into().ok()?) as usize;
            let offset = u32::from_le_bytes(v.tail[4..8].try_into().ok()?) as usize;
            let end = offset.checked_add(len)?;
            let bytes = self.data_buffers.get(buf_idx)?.get(offset..end)?;
            std::str::from_utf8(bytes).ok()
        }
    }

    /// Prefix-accelerated equality check avoiding buffer dereference when len or 4-byte prefix differs.
    #[must_use]
    pub fn eq_at(&self, idx: usize, target: &str) -> bool {
        if !self.is_valid(idx) {
            return false;
        }
        let Some(&v) = self.views.get(idx) else {
            return false;
        };
        let tb = target.as_bytes();
        if v.len as usize != tb.len() {
            return false;
        }
        let pcopy = tb.len().min(4);
        if v.prefix[..pcopy] != tb[..pcopy] {
            return false;
        }
        if tb.len() <= 12 {
            if tb.len() <= 4 {
                return true;
            }
            return v.tail[..(tb.len() - 4)] == tb[4..];
        }
        let buf_idx = u32::from_le_bytes([v.tail[0], v.tail[1], v.tail[2], v.tail[3]]) as usize;
        let offset = u32::from_le_bytes([v.tail[4], v.tail[5], v.tail[6], v.tail[7]]) as usize;
        let Some(end) = offset.checked_add(tb.len()) else {
            return false;
        };
        self.data_buffers
            .get(buf_idx)
            .and_then(|b| b.get(offset..end))
            .is_some_and(|slice| slice == tb)
    }

    #[must_use]
    pub fn take_indices(&self, indices: &[usize]) -> Self {
        let mut out = Self::new(self.validity.is_some());
        let mut ibuf = [0u8; 12];
        for &i in indices {
            if let Some(s) = self.as_str(i, &mut ibuf) {
                out.push(s);
            } else {
                out.push_null();
            }
        }
        out
    }

    #[must_use]
    pub fn take_opt_indices(&self, indices: &[Option<usize>]) -> Self {
        let mut out = Self::new(true);
        let mut ibuf = [0u8; 12];
        for &oi in indices {
            match oi {
                Some(i) => {
                    if let Some(s) = self.as_str(i, &mut ibuf) {
                        out.push(s);
                    } else {
                        out.push_null();
                    }
                }
                None => out.push_null(),
            }
        }
        out
    }

    #[must_use]
    pub fn slice(&self, offset: usize, len: usize) -> Self {
        let end = offset.saturating_add(len).min(self.len());
        let start = offset.min(end);
        let mut out = Self::new(self.validity.is_some());
        let mut ibuf = [0u8; 12];
        for i in start..end {
            if let Some(s) = self.as_str(i, &mut ibuf) {
                out.push(s);
            } else {
                out.push_null();
            }
        }
        out
    }
}

fn set_valid_bit(bm: &mut Vec<u8>, idx: usize, valid: bool) {
    let byte = idx / 8;
    let bit = idx % 8;
    if bm.len() <= byte {
        bm.resize(byte + 1, 0);
    }
    if valid {
        bm[byte] |= 1 << bit;
    } else {
        bm[byte] &= !(1 << bit);
    }
}

fn get_valid_bit(bm: &[u8], idx: usize) -> bool {
    let byte = idx / 8;
    let bit = idx % 8;
    bm.get(byte).is_some_and(|b| (b & (1 << bit)) != 0)
}

/// Non-null specialized numeric column (`validity == None` for non-null `T`).
#[derive(Debug, Clone)]
pub struct NumericColumn<T> {
    pub values: Vec<T>,
    pub validity: Option<Vec<u8>>,
}

impl<T: Copy + Default> NumericColumn<T> {
    #[must_use]
    pub fn new(nullable: bool) -> Self {
        Self {
            values: Vec::new(),
            validity: if nullable { Some(Vec::new()) } else { None },
        }
    }

    #[must_use]
    pub fn from_non_null(values: Vec<T>) -> Self {
        Self {
            values,
            validity: None,
        }
    }

    pub fn push(&mut self, val: T) {
        let idx = self.values.len();
        self.values.push(val);
        if let Some(bm) = &mut self.validity {
            set_valid_bit(bm, idx, true);
        }
    }

    pub fn extend_nonnull_slice(&mut self, slice: &[T]) {
        let start = self.values.len();
        self.values.extend_from_slice(slice);
        if let Some(bm) = &mut self.validity {
            let end = start + slice.len();
            let need_bytes = end.div_ceil(8);
            if bm.len() < need_bytes {
                bm.resize(need_bytes, 0);
            }
            let mut i = start;
            while i < end && (i & 7) != 0 {
                bm[i >> 3] |= 1u8 << (i & 7);
                i += 1;
            }
            let full_end = end & !7;
            if i < full_end {
                bm[(i >> 3)..(full_end >> 3)].fill(0xFF);
                i = full_end;
            }
            while i < end {
                bm[i >> 3] |= 1u8 << (i & 7);
                i += 1;
            }
        }
    }

    pub fn push_null(&mut self) {
        let idx = self.values.len();
        self.values.push(T::default());
        let bm = self.validity.get_or_insert_with(|| {
            let mut v = Vec::new();
            for prev in 0..idx {
                set_valid_bit(&mut v, prev, true);
            }
            v
        });
        set_valid_bit(bm, idx, false);
    }

    #[must_use]
    pub fn is_valid(&self, idx: usize) -> bool {
        if idx >= self.values.len() {
            return false;
        }
        match &self.validity {
            None => true,
            Some(bm) => get_valid_bit(bm, idx),
        }
    }

    #[must_use]
    pub fn get(&self, idx: usize) -> Option<T> {
        if self.is_valid(idx) {
            self.values.get(idx).copied()
        } else {
            None
        }
    }

    #[must_use]
    pub fn take_indices(&self, indices: &[usize]) -> Self {
        if self.validity.is_none() {
            return Self::from_non_null(indices.iter().map(|&i| self.values[i]).collect());
        }
        let mut out = Self::new(true);
        out.values.reserve(indices.len());
        for &i in indices {
            if self.is_valid(i) {
                out.push(self.values[i]);
            } else {
                out.push_null();
            }
        }
        out
    }

    #[must_use]
    pub fn take_opt_indices(&self, indices: &[Option<usize>]) -> Self {
        let mut out = Self::new(true);
        out.values.reserve(indices.len());
        for &oi in indices {
            match oi {
                Some(i) if self.is_valid(i) => out.push(self.values[i]),
                _ => out.push_null(),
            }
        }
        out
    }

    #[must_use]
    pub fn slice(&self, offset: usize, len: usize) -> Self {
        let end = offset.saturating_add(len).min(self.values.len());
        let start = offset.min(end);
        if self.validity.is_none() {
            return Self::from_non_null(self.values[start..end].to_vec());
        }
        let mut out = Self::new(true);
        out.values.reserve(end - start);
        for i in start..end {
            if self.is_valid(i) {
                out.push(self.values[i]);
            } else {
                out.push_null();
            }
        }
        out
    }

    #[must_use]
    pub fn has_validity_bitmap(&self) -> bool {
        self.validity.is_some()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// Compact `u16` selection vector for 2,048-row cache-blocked morsels.
#[derive(Debug, Clone, Default)]
pub struct SelectionVector {
    pub indices: Vec<u16>,
}

/// Runtime columnar value column.
#[derive(Debug, Clone)]
pub enum Column {
    Bool(NumericColumn<bool>),
    I32(NumericColumn<i32>),
    I64(NumericColumn<i64>),
    U32(NumericColumn<u32>),
    U64(NumericColumn<u64>),
    F32(NumericColumn<f32>),
    F64(NumericColumn<f64>),
    Date32(NumericColumn<i32>),
    Timestamp(TimeUnit, NumericColumn<i64>),
    Decimal128(u8, i8, NumericColumn<i128>),
    Str(Utf8ViewColumn),
}

impl Column {
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Bool(c) => c.len(),
            Self::I32(c) | Self::Date32(c) => c.len(),
            Self::I64(c) | Self::Timestamp(_, c) => c.len(),
            Self::U32(c) => c.len(),
            Self::U64(c) => c.len(),
            Self::F32(c) => c.len(),
            Self::F64(c) => c.len(),
            Self::Decimal128(_, _, c) => c.len(),
            Self::Str(c) => c.len(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn has_validity_bitmap(&self) -> bool {
        match self {
            Self::Bool(c) => c.has_validity_bitmap(),
            Self::I32(c) | Self::Date32(c) => c.has_validity_bitmap(),
            Self::I64(c) | Self::Timestamp(_, c) => c.has_validity_bitmap(),
            Self::U32(c) => c.has_validity_bitmap(),
            Self::U64(c) => c.has_validity_bitmap(),
            Self::F32(c) => c.has_validity_bitmap(),
            Self::F64(c) => c.has_validity_bitmap(),
            Self::Decimal128(_, _, c) => c.has_validity_bitmap(),
            Self::Str(c) => c.validity.is_some(),
        }
    }

    #[must_use]
    pub fn dtype_name(&self) -> &'static str {
        match self {
            Self::Bool(_) => "bool",
            Self::I32(_) => "i32",
            Self::I64(_) => "i64",
            Self::U32(_) => "u32",
            Self::U64(_) => "u64",
            Self::F32(_) => "f32",
            Self::F64(_) => "f64",
            Self::Date32(_) => "date32",
            Self::Timestamp(TimeUnit::Second, _) => "timestamp_s",
            Self::Timestamp(TimeUnit::Millisecond, _) => "timestamp_ms",
            Self::Timestamp(TimeUnit::Microsecond, _) => "timestamp_us",
            Self::Timestamp(TimeUnit::Nanosecond, _) => "timestamp_ns",
            Self::Decimal128(_, _, _) => "decimal128",
            Self::Str(_) => "Str",
        }
    }

    #[must_use]
    pub fn arrow_data_type(&self) -> DataType {
        match self {
            Self::Bool(_) => DataType::Boolean,
            Self::I32(_) => DataType::Int32,
            Self::I64(_) => DataType::Int64,
            Self::U32(_) => DataType::UInt32,
            Self::U64(_) => DataType::UInt64,
            Self::F32(_) => DataType::Float32,
            Self::F64(_) => DataType::Float64,
            Self::Date32(_) => DataType::Date32,
            Self::Timestamp(u, _) => DataType::Timestamp(*u, None),
            Self::Decimal128(p, s, _) => DataType::Decimal128(*p, *s),
            Self::Str(_) => DataType::Utf8,
        }
    }

    #[must_use]
    pub fn is_valid(&self, row: usize) -> bool {
        match self {
            Self::Bool(c) => c.is_valid(row),
            Self::I32(c) | Self::Date32(c) => c.is_valid(row),
            Self::I64(c) | Self::Timestamp(_, c) => c.is_valid(row),
            Self::U32(c) => c.is_valid(row),
            Self::U64(c) => c.is_valid(row),
            Self::F32(c) => c.is_valid(row),
            Self::F64(c) => c.is_valid(row),
            Self::Decimal128(_, _, c) => c.is_valid(row),
            Self::Str(c) => c.is_valid(row),
        }
    }

    #[must_use]
    pub fn get_i64(&self, row: usize) -> Option<i64> {
        match self {
            Self::Bool(c) => c.get(row).map(i64::from),
            Self::I32(c) | Self::Date32(c) => c.get(row).map(i64::from),
            Self::I64(c) | Self::Timestamp(_, c) => c.get(row),
            Self::U32(c) => c.get(row).map(i64::from),
            Self::U64(c) => c.get(row).map(|v| v as i64),
            Self::F32(c) => c.get(row).map(|v| v as i64),
            Self::F64(c) => c.get(row).map(|v| v as i64),
            Self::Decimal128(_, s, c) => c.get(row).map(|v| {
                if *s > 0 {
                    (v / 10_i128.pow(*s as u32)) as i64
                } else {
                    v as i64
                }
            }),
            Self::Str(c) => c.get_str(row).and_then(|s| s.trim().parse::<i64>().ok()),
        }
    }

    #[must_use]
    pub fn get_f64(&self, row: usize) -> Option<f64> {
        match self {
            Self::Bool(c) => c.get(row).map(|b| if b { 1.0 } else { 0.0 }),
            Self::I32(c) | Self::Date32(c) => c.get(row).map(f64::from),
            Self::I64(c) | Self::Timestamp(_, c) => c.get(row).map(|v| v as f64),
            Self::U32(c) => c.get(row).map(f64::from),
            Self::U64(c) => c.get(row).map(|v| v as f64),
            Self::F32(c) => c.get(row).map(f64::from),
            Self::F64(c) => c.get(row),
            Self::Decimal128(_, s, c) => {
                c.get(row).map(|v| (v as f64) / 10_f64.powi(i32::from(*s)))
            }
            Self::Str(c) => c.get_str(row).and_then(|s| s.trim().parse::<f64>().ok()),
        }
    }

    #[must_use]
    pub fn get_str(&self, row: usize) -> Option<String> {
        match self {
            Self::Bool(c) => c.get(row).map(|b| if b { "true" } else { "false" }.into()),
            Self::I32(c) => c.get(row).map(|v| v.to_string()),
            Self::I64(c) | Self::Timestamp(_, c) => c.get(row).map(|v| v.to_string()),
            Self::U32(c) => c.get(row).map(|v| v.to_string()),
            Self::U64(c) => c.get(row).map(|v| v.to_string()),
            Self::F32(c) => c.get(row).map(|v| format!("{v}")),
            Self::F64(c) => c.get(row).map(|v| format!("{v}")),
            Self::Date32(c) => c.get(row).map(format_date32),
            Self::Decimal128(_, s, c) => c.get(row).map(|v| format_decimal128(v, *s)),
            Self::Str(c) => c.get_str(row),
        }
    }

    #[must_use]
    pub fn take_indices(&self, indices: &[usize]) -> Self {
        match self {
            Self::Bool(c) => Self::Bool(c.take_indices(indices)),
            Self::I32(c) => Self::I32(c.take_indices(indices)),
            Self::I64(c) => Self::I64(c.take_indices(indices)),
            Self::U32(c) => Self::U32(c.take_indices(indices)),
            Self::U64(c) => Self::U64(c.take_indices(indices)),
            Self::F32(c) => Self::F32(c.take_indices(indices)),
            Self::F64(c) => Self::F64(c.take_indices(indices)),
            Self::Date32(c) => Self::Date32(c.take_indices(indices)),
            Self::Timestamp(u, c) => Self::Timestamp(*u, c.take_indices(indices)),
            Self::Decimal128(p, s, c) => Self::Decimal128(*p, *s, c.take_indices(indices)),
            Self::Str(c) => Self::Str(c.take_indices(indices)),
        }
    }

    #[must_use]
    pub fn take_opt_indices(&self, indices: &[Option<usize>]) -> Self {
        match self {
            Self::Bool(c) => Self::Bool(c.take_opt_indices(indices)),
            Self::I32(c) => Self::I32(c.take_opt_indices(indices)),
            Self::I64(c) => Self::I64(c.take_opt_indices(indices)),
            Self::U32(c) => Self::U32(c.take_opt_indices(indices)),
            Self::U64(c) => Self::U64(c.take_opt_indices(indices)),
            Self::F32(c) => Self::F32(c.take_opt_indices(indices)),
            Self::F64(c) => Self::F64(c.take_opt_indices(indices)),
            Self::Date32(c) => Self::Date32(c.take_opt_indices(indices)),
            Self::Timestamp(u, c) => Self::Timestamp(*u, c.take_opt_indices(indices)),
            Self::Decimal128(p, s, c) => Self::Decimal128(*p, *s, c.take_opt_indices(indices)),
            Self::Str(c) => Self::Str(c.take_opt_indices(indices)),
        }
    }

    #[must_use]
    pub fn slice(&self, offset: usize, len: usize) -> Self {
        match self {
            Self::Bool(c) => Self::Bool(c.slice(offset, len)),
            Self::I32(c) => Self::I32(c.slice(offset, len)),
            Self::I64(c) => Self::I64(c.slice(offset, len)),
            Self::U32(c) => Self::U32(c.slice(offset, len)),
            Self::U64(c) => Self::U64(c.slice(offset, len)),
            Self::F32(c) => Self::F32(c.slice(offset, len)),
            Self::F64(c) => Self::F64(c.slice(offset, len)),
            Self::Date32(c) => Self::Date32(c.slice(offset, len)),
            Self::Timestamp(u, c) => Self::Timestamp(*u, c.slice(offset, len)),
            Self::Decimal128(p, s, c) => Self::Decimal128(*p, *s, c.slice(offset, len)),
            Self::Str(c) => Self::Str(c.slice(offset, len)),
        }
    }

    pub fn to_arrow_array(&self) -> Result<(DataType, ArrayRef), DataFrameError> {
        let n = self.len();
        match self {
            Self::Bool(c) => {
                let mut b = BooleanBuilder::with_capacity(n);
                for i in 0..n {
                    b.append_option(c.get(i));
                }
                Ok((DataType::Boolean, Arc::new(b.finish())))
            }
            Self::I32(c) => {
                if c.validity.is_none() {
                    Ok((
                        DataType::Int32,
                        Arc::new(Int32Array::from(c.values.clone())),
                    ))
                } else {
                    let mut b = Int32Builder::with_capacity(n);
                    for i in 0..n {
                        b.append_option(c.get(i));
                    }
                    Ok((DataType::Int32, Arc::new(b.finish())))
                }
            }
            Self::I64(c) => {
                if c.validity.is_none() {
                    Ok((
                        DataType::Int64,
                        Arc::new(Int64Array::from(c.values.clone())),
                    ))
                } else {
                    let mut b = Int64Builder::with_capacity(n);
                    for i in 0..n {
                        b.append_option(c.get(i));
                    }
                    Ok((DataType::Int64, Arc::new(b.finish())))
                }
            }
            Self::U32(c) => {
                if c.validity.is_none() {
                    Ok((
                        DataType::UInt32,
                        Arc::new(UInt32Array::from(c.values.clone())),
                    ))
                } else {
                    let mut b = UInt32Builder::with_capacity(n);
                    for i in 0..n {
                        b.append_option(c.get(i));
                    }
                    Ok((DataType::UInt32, Arc::new(b.finish())))
                }
            }
            Self::U64(c) => {
                if c.validity.is_none() {
                    Ok((
                        DataType::UInt64,
                        Arc::new(UInt64Array::from(c.values.clone())),
                    ))
                } else {
                    let mut b = UInt64Builder::with_capacity(n);
                    for i in 0..n {
                        b.append_option(c.get(i));
                    }
                    Ok((DataType::UInt64, Arc::new(b.finish())))
                }
            }
            Self::F32(c) => {
                if c.validity.is_none() {
                    Ok((
                        DataType::Float32,
                        Arc::new(Float32Array::from(c.values.clone())),
                    ))
                } else {
                    let mut b = Float32Builder::with_capacity(n);
                    for i in 0..n {
                        b.append_option(c.get(i));
                    }
                    Ok((DataType::Float32, Arc::new(b.finish())))
                }
            }
            Self::F64(c) => {
                if c.validity.is_none() {
                    Ok((
                        DataType::Float64,
                        Arc::new(Float64Array::from(c.values.clone())),
                    ))
                } else {
                    let mut b = Float64Builder::with_capacity(n);
                    for i in 0..n {
                        b.append_option(c.get(i));
                    }
                    Ok((DataType::Float64, Arc::new(b.finish())))
                }
            }
            Self::Date32(c) => {
                let mut b = Date32Builder::with_capacity(n);
                for i in 0..n {
                    b.append_option(c.get(i));
                }
                Ok((DataType::Date32, Arc::new(b.finish())))
            }
            Self::Timestamp(u, c) => {
                let dt = DataType::Timestamp(*u, None);
                let arr: ArrayRef = match u {
                    TimeUnit::Second => {
                        let mut b = TimestampSecondBuilder::with_capacity(n);
                        for i in 0..n {
                            b.append_option(c.get(i));
                        }
                        Arc::new(b.finish())
                    }
                    TimeUnit::Millisecond => {
                        let mut b = TimestampMillisecondBuilder::with_capacity(n);
                        for i in 0..n {
                            b.append_option(c.get(i));
                        }
                        Arc::new(b.finish())
                    }
                    TimeUnit::Microsecond => {
                        let mut b = TimestampMicrosecondBuilder::with_capacity(n);
                        for i in 0..n {
                            b.append_option(c.get(i));
                        }
                        Arc::new(b.finish())
                    }
                    TimeUnit::Nanosecond => {
                        let mut b = TimestampNanosecondBuilder::with_capacity(n);
                        for i in 0..n {
                            b.append_option(c.get(i));
                        }
                        Arc::new(b.finish())
                    }
                };
                Ok((dt, arr))
            }
            Self::Decimal128(p, s, c) => {
                let mut b = Decimal128Builder::with_capacity(n);
                for i in 0..n {
                    b.append_option(c.get(i));
                }
                let arr = b.finish().with_precision_and_scale(*p, *s)?;
                Ok((DataType::Decimal128(*p, *s), Arc::new(arr)))
            }
            Self::Str(c) => {
                let mut b = StringBuilder::with_capacity(n, n * 12);
                let mut ibuf = [0u8; 12];
                for i in 0..n {
                    b.append_option(c.as_str(i, &mut ibuf));
                }
                Ok((DataType::Utf8, Arc::new(b.finish())))
            }
        }
    }
}

/// Columnar DataFrame (`Table<S>` / `DynTable`).
#[derive(Debug, Clone, Default)]
pub struct ColumnarTable {
    pub columns: Vec<(String, Column)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VwapSummaryRow {
    pub symbol: String,
    pub vwap: f64,
    pub total_qty: u64,
    pub trade_count: u64,
}

impl ColumnarTable {
    #[must_use]
    pub fn row_count(&self) -> usize {
        self.columns.first().map_or(0, |(_, c)| c.len())
    }

    #[must_use]
    pub fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|(n, _)| n == name).map(|(_, c)| c)
    }

    /// Validate dynamic table against expected `(name, dtype)` schema (`.cast<Schema>()?`).
    pub fn cast_schema(&self, expected: &[(&str, &str)]) -> Result<(), DataFrameError> {
        for (name, dtype) in expected {
            let Some(col) = self.column(name) else {
                return Err(DataFrameError::Schema(format!("missing column `{name}`")));
            };
            if col.dtype_name() != *dtype {
                return Err(DataFrameError::Schema(format!(
                    "column `{name}` expected `{dtype}`, found `{}`",
                    col.dtype_name()
                )));
            }
        }
        Ok(())
    }

    /// Generate synthetic trades table matching `examples/02_dataframe_parquet.tek`.
    #[must_use]
    pub fn generate_synthetic_trades(rows: usize) -> Self {
        let symbols = [
            "AAPL", "NVDA", "MSFT", "GOOG", "AMZN", "META", "TSLA", "AMD",
        ];
        let mut ts = Vec::with_capacity(rows);
        let mut sym = Utf8ViewColumn::new(false);
        let mut px = Vec::with_capacity(rows);
        let mut qty = Vec::with_capacity(rows);

        for i in 0..rows {
            ts.push(1_700_000_000_000i64 + (i as i64) * 10);
            sym.push(symbols[i % symbols.len()]);
            let price = 80.0 + ((i * 37) % 120) as f64 + ((i % 100) as f64) * 0.01;
            px.push(price);
            qty.push(((i * 13) % 500) as u32);
        }

        Self {
            columns: vec![
                (
                    "ts".to_string(),
                    Column::I64(NumericColumn::from_non_null(ts)),
                ),
                ("symbol".to_string(), Column::Str(sym)),
                (
                    "px".to_string(),
                    Column::F64(NumericColumn::from_non_null(px)),
                ),
                (
                    "qty".to_string(),
                    Column::U32(NumericColumn::from_non_null(qty)),
                ),
            ],
        }
    }

    /// Fused parallel morselized VWAP pipeline (2,048-row morsels + `u16` selection vectors,
    /// matching `examples/02_dataframe_parquet.tek`!).
    pub fn fused_vwap_pipeline(&self, min_px: f64) -> Result<Vec<VwapSummaryRow>, DataFrameError> {
        let Some(Column::Str(sym_col)) = self.column("symbol") else {
            return Err(DataFrameError::Schema("missing Str column `symbol`".into()));
        };
        let Some(Column::F64(px_col)) = self.column("px") else {
            return Err(DataFrameError::Schema("missing f64 column `px`".into()));
        };
        let Some(Column::U32(qty_col)) = self.column("qty") else {
            return Err(DataFrameError::Schema("missing u32 column `qty`".into()));
        };

        let n = self.row_count();
        let num_morsels = n.div_ceil(MORSEL_SIZE);

        // Parallel cache-blocked morsel execution via rayon work-stealing
        let partials: Vec<BTreeMap<String, (f64, u64, u64)>> = (0..num_morsels)
            .into_par_iter()
            .map(|m| {
                let start = m * MORSEL_SIZE;
                let end = (start + MORSEL_SIZE).min(n);
                let len = end - start;

                // Stage 1: Evaluate filter into compact u16 selection vector (no row copying!)
                let mut sel = SelectionVector {
                    indices: Vec::with_capacity(len),
                };
                for local_idx in 0..len {
                    let row = start + local_idx;
                    if px_col.values[row] >= min_px && qty_col.values[row] > 0 {
                        sel.indices.push(local_idx as u16);
                    }
                }

                // Stage 2: Fused hash aggregation directly over selection vector
                let mut local_agg: BTreeMap<String, (f64, u64, u64)> = BTreeMap::new();
                for &local_idx in &sel.indices {
                    let row = start + (local_idx as usize);
                    let p = px_col.values[row];
                    let q = qty_col.values[row] as u64;
                    let s = sym_col.get_str(row).unwrap_or_default();
                    let entry = local_agg.entry(s).or_insert((0.0, 0, 0));
                    entry.0 += p * (q as f64);
                    entry.1 += q;
                    entry.2 += 1;
                }
                local_agg
            })
            .collect();

        // Merge morsel partials
        let mut merged: BTreeMap<String, (f64, u64, u64)> = BTreeMap::new();
        for part in partials {
            for (k, (px_qty, tot_q, cnt)) in part {
                let e = merged.entry(k).or_insert((0.0, 0, 0));
                e.0 += px_qty;
                e.1 += tot_q;
                e.2 += cnt;
            }
        }

        let mut rows: Vec<VwapSummaryRow> = merged
            .into_iter()
            .map(
                |(symbol, (px_qty, total_qty, trade_count))| VwapSummaryRow {
                    symbol,
                    vwap: if total_qty > 0 {
                        px_qty / (total_qty as f64)
                    } else {
                        0.0
                    },
                    total_qty,
                    trade_count,
                },
            )
            .collect();

        // Sort by total_qty descending
        rows.sort_by(|a, b| {
            b.total_qty
                .cmp(&a.total_qty)
                .then_with(|| a.symbol.cmp(&b.symbol))
        });
        Ok(rows)
    }

    /// Build a [`ColumnarTable`] from VWAP summary rows (matching `Summary` schema).
    #[must_use]
    pub fn from_vwap_summary(rows: &[VwapSummaryRow]) -> Self {
        let mut sym = Utf8ViewColumn::new(false);
        let mut vwap = Vec::with_capacity(rows.len());
        let mut total_qty = Vec::with_capacity(rows.len());
        let mut trade_count = Vec::with_capacity(rows.len());
        for r in rows {
            sym.push(&r.symbol);
            vwap.push(r.vwap);
            total_qty.push(r.total_qty);
            trade_count.push(r.trade_count);
        }
        Self {
            columns: vec![
                ("symbol".to_string(), Column::Str(sym)),
                (
                    "vwap".to_string(),
                    Column::F64(NumericColumn::from_non_null(vwap)),
                ),
                (
                    "total_qty".to_string(),
                    Column::U64(NumericColumn::from_non_null(total_qty)),
                ),
                (
                    "trade_count".to_string(),
                    Column::U64(NumericColumn::from_non_null(trade_count)),
                ),
            ],
        }
    }

    /// Project a subset of columns (`.select(.col1, .col2)`).
    pub fn select_columns(&self, names: &[&str]) -> Result<Self, DataFrameError> {
        let mut cols = Vec::with_capacity(names.len());
        for &n in names {
            let c = self
                .column(n)
                .ok_or_else(|| DataFrameError::Schema(format!("missing column `{n}`")))?;
            cols.push((n.to_string(), c.clone()));
        }
        Ok(Self { columns: cols })
    }

    /// Filter rows where `u64` column >= `min_val`.
    pub fn filter_u64_ge(&self, col_name: &str, min_val: u64) -> Result<Self, DataFrameError> {
        let Some(Column::U64(target)) = self.column(col_name) else {
            return Err(DataFrameError::Schema(format!(
                "missing u64 column `{col_name}`"
            )));
        };
        let mut kept_rows = Vec::new();
        for (i, &v) in target.values.iter().enumerate() {
            if v >= min_val {
                kept_rows.push(i);
            }
        }
        Ok(self.take_rows(&kept_rows))
    }

    /// Materialize rows by index vector (used after selection-vector filtering or joins).
    #[must_use]
    pub fn take_rows(&self, indices: &[usize]) -> Self {
        let columns = if indices.len() >= 4096 && self.columns.len() >= 2 {
            self.columns
                .par_iter()
                .map(|(name, col)| (name.clone(), col.take_indices(indices)))
                .collect()
        } else {
            self.columns
                .iter()
                .map(|(name, col)| (name.clone(), col.take_indices(indices)))
                .collect()
        };
        Self { columns }
    }

    /// Materialize rows by optional index vector (emitting nulls for `None`, used in outer joins).
    #[must_use]
    pub fn take_opt_rows(&self, indices: &[Option<usize>]) -> Self {
        let columns = if indices.len() >= 4096 && self.columns.len() >= 2 {
            self.columns
                .par_iter()
                .map(|(name, col)| (name.clone(), col.take_opt_indices(indices)))
                .collect()
        } else {
            self.columns
                .iter()
                .map(|(name, col)| (name.clone(), col.take_opt_indices(indices)))
                .collect()
        };
        Self { columns }
    }

    /// Inner hash join on a `Str` key column (`Utf8View` prefix-accelerated).
    pub fn hash_join_str(&self, other: &Self, key_col: &str) -> Result<Self, DataFrameError> {
        let Some(Column::Str(left_keys)) = self.column(key_col) else {
            return Err(DataFrameError::Schema(format!(
                "missing left Str key `{key_col}`"
            )));
        };
        let Some(Column::Str(right_keys)) = other.column(key_col) else {
            return Err(DataFrameError::Schema(format!(
                "missing right Str key `{key_col}`"
            )));
        };
        let mut index: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for r in 0..right_keys.len() {
            index
                .entry(right_keys.get_str(r).unwrap_or_default())
                .or_default()
                .push(r);
        }
        let mut l_idx = Vec::new();
        let mut r_idx = Vec::new();
        for l in 0..left_keys.len() {
            let k = left_keys.get_str(l).unwrap_or_default();
            if let Some(matches) = index.get(&k) {
                for &r in matches {
                    l_idx.push(l);
                    r_idx.push(r);
                }
            }
        }
        let mut joined = self.take_rows(&l_idx);
        let right_taken = other.take_rows(&r_idx);
        for (name, col) in right_taken.columns {
            if name != key_col {
                joined.columns.push((name, col));
            }
        }
        Ok(joined)
    }

    /// Write table to CSV (`std::csv`).
    pub fn write_csv(&self, path: &Path) -> Result<(), DataFrameError> {
        use std::io::Write;
        let mut f = File::create(path)?;
        let header: Vec<&str> = self.columns.iter().map(|(n, _)| n.as_str()).collect();
        writeln!(f, "{}", header.join(","))?;
        for r in 0..self.row_count() {
            let vals: Vec<String> = self
                .columns
                .iter()
                .map(|(_, c)| c.get_str(r).unwrap_or_default())
                .collect();
            writeln!(f, "{}", vals.join(","))?;
        }
        Ok(())
    }

    /// Build an Arrow `RecordBatch` from this table (preserving all types and null bitmaps).
    pub fn to_record_batch(&self) -> Result<RecordBatch, DataFrameError> {
        let mut fields = Vec::with_capacity(self.columns.len());
        let mut arrays = Vec::with_capacity(self.columns.len());
        for (name, col) in &self.columns {
            let (dt, arr) = col.to_arrow_array()?;
            fields.push(Field::new(name, dt, col.has_validity_bitmap()));
            arrays.push(arr);
        }
        let schema = Arc::new(Schema::new(fields));
        Ok(RecordBatch::try_new(schema, arrays)?)
    }

    /// Write Parquet with explicit `max_row_group_size` (enables row-group min/max pruning).
    pub fn write_parquet_with_row_groups(
        &self,
        path: &Path,
        compression: &str,
        max_row_group_size: usize,
    ) -> Result<(), DataFrameError> {
        let batch = self.to_record_batch()?;
        let schema = batch.schema();
        let comp = match compression {
            "zstd" => Compression::ZSTD(ZstdLevel::default()),
            "snappy" => Compression::SNAPPY,
            "lz4" => Compression::LZ4,
            "gzip" => Compression::GZIP(Default::default()),
            _ => Compression::UNCOMPRESSED,
        };
        let props = WriterProperties::builder()
            .set_compression(comp)
            .set_max_row_group_row_count(Some(max_row_group_size))
            .build();
        let file = File::create(path)?;
        let mut writer = ArrowWriter::try_new(file, schema, Some(props))?;
        writer.write(&batch)?;
        writer.close()?;
        Ok(())
    }

    /// Read Parquet with BOTH **projection pushdown** and **row-group min/max predicate pruning**.
    pub fn read_parquet_pruned(
        path: &Path,
        projected_cols: Option<&[&str]>,
        f64_min_predicate: Option<(&str, f64)>,
    ) -> Result<(Self, ParquetScanStats), DataFrameError> {
        use parquet::file::statistics::Statistics;
        let file = File::open(path)?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
        let metadata = builder.metadata().clone();
        let arrow_schema = builder.schema().clone();
        let total_rgs = metadata.num_row_groups();

        let mut kept_rgs = Vec::new();
        for rg_idx in 0..total_rgs {
            let rg = metadata.row_group(rg_idx);
            let mut pruned = false;
            if let Some((col_name, min_val)) = f64_min_predicate
                && let Ok(col_idx) = arrow_schema.index_of(col_name)
                && let Some(stats) = rg.column(col_idx).statistics()
                && let Statistics::Double(ds) = stats
                && let Some(&max_v) = ds.max_opt()
                && max_v < min_val
            {
                pruned = true;
            }
            if !pruned {
                kept_rgs.push(rg_idx);
            }
        }
        let stats = ParquetScanStats {
            row_groups_total: total_rgs,
            row_groups_pruned: total_rgs - kept_rgs.len(),
        };

        let table = if kept_rgs.len() >= 2 {
            let proj_owned: Option<Vec<String>> =
                projected_cols.map(|cs| cs.iter().map(|s| (*s).to_string()).collect());
            drop(builder);
            read_parquet_file_parallel(path, proj_owned.as_deref(), Some(&kept_rgs), 0)?
        } else {
            let mut builder = builder.with_row_groups(kept_rgs);
            if let Some(cols) = projected_cols {
                let mut indices = Vec::new();
                for c in cols {
                    if let Ok(idx) = arrow_schema.index_of(c) {
                        indices.push(idx);
                    }
                }
                let mask = parquet::arrow::ProjectionMask::roots(builder.parquet_schema(), indices);
                builder = builder.with_projection(mask);
            }
            let reader = builder.build()?;
            collect_batches(reader)?
        };
        Ok((table, stats))
    }

    /// Write table to a real Apache Parquet file (supports `"zstd"`, `"snappy"`, `"lz4"`, `"gzip"`, `"none"`).
    pub fn write_parquet(&self, path: &Path, compression: &str) -> Result<(), DataFrameError> {
        let batch = self.to_record_batch()?;
        let schema = batch.schema();
        let comp = match compression {
            "zstd" => Compression::ZSTD(ZstdLevel::default()),
            "snappy" => Compression::SNAPPY,
            "lz4" => Compression::LZ4,
            "gzip" => Compression::GZIP(Default::default()),
            _ => Compression::UNCOMPRESSED,
        };
        let props = WriterProperties::builder().set_compression(comp).build();
        let file = File::create(path)?;
        let mut writer = ArrowWriter::try_new(file, schema, Some(props))?;
        writer.write(&batch)?;
        writer.close()?;
        Ok(())
    }

    /// Read a real Apache Parquet file with optional **projection pushdown** (`projected_cols`).
    pub fn read_parquet(
        path: &Path,
        projected_cols: Option<&[&str]>,
    ) -> Result<Self, DataFrameError> {
        let proj_owned: Option<Vec<String>> =
            projected_cols.map(|cs| cs.iter().map(|s| (*s).to_string()).collect());
        read_parquet_file_parallel(path, proj_owned.as_deref(), None, 0)
    }
}

/// Statistics reported from Parquet row-group min/max predicate pruning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParquetScanStats {
    pub row_groups_total: usize,
    pub row_groups_pruned: usize,
}

/// Declarative edit transform for reading, editing, and writing Parquet files.
#[derive(Debug, Clone)]
pub struct ParquetEditSpec {
    pub min_px: Option<f64>,
    pub px_mult: f64,
    pub qty_add: u32,
    pub rename_from: Option<String>,
    pub rename_to: Option<String>,
    pub compression: String,
}

impl Default for ParquetEditSpec {
    fn default() -> Self {
        Self {
            min_px: None,
            px_mult: 1.0,
            qty_add: 0,
            rename_from: None,
            rename_to: None,
            compression: "zstd".to_string(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ParquetEditReport {
    pub rows_in: usize,
    pub rows_out: usize,
    pub row_groups_total: usize,
    pub row_groups_pruned: usize,
    pub elapsed_ms: f64,
}

/// Read an input Parquet file (with row-group min/max pruning), fuse filter + numeric
/// transforms + symbol rename in parallel directly over Arrow `RecordBatch`es (zero `String`
/// heap allocations!), and write the modified dataset to a new Parquet file.
pub fn edit_parquet_file(
    input_path: &Path,
    output_path: &Path,
    spec: &ParquetEditSpec,
) -> Result<ParquetEditReport, DataFrameError> {
    use parquet::file::statistics::Statistics;

    let t0 = std::time::Instant::now();
    let file = File::open(input_path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
    let arrow_schema = builder.schema().clone();
    let metadata = builder.metadata().clone();
    let total_rgs = metadata.num_row_groups();

    let mut kept_rgs = Vec::with_capacity(total_rgs);
    for rg_idx in 0..total_rgs {
        let rg = metadata.row_group(rg_idx);
        let mut pruned = false;
        if let Some(min_val) = spec.min_px
            && let Ok(col_idx) = arrow_schema.index_of("px")
            && let Some(stats) = rg.column(col_idx).statistics()
            && let Statistics::Double(ds) = stats
            && let Some(&max_v) = ds.max_opt()
            && max_v < min_val
        {
            pruned = true;
        }
        if !pruned {
            kept_rgs.push(rg_idx);
        }
    }
    let row_groups_pruned = total_rgs - kept_rgs.len();

    let reader = builder
        .with_row_groups(kept_rgs)
        .with_batch_size(65_536)
        .build()?;
    let batches: Vec<RecordBatch> = reader.collect::<Result<Vec<_>, _>>()?;
    let rows_in: usize = batches.iter().map(RecordBatch::num_rows).sum();

    let out_schema = Arc::new(Schema::new(vec![
        Field::new("ts", DataType::Int64, false),
        Field::new("symbol", DataType::Utf8, false),
        Field::new("px", DataType::Float64, false),
        Field::new("qty", DataType::UInt32, false),
    ]));

    let min_px = spec.min_px;
    let px_mult = spec.px_mult;
    let qty_add = spec.qty_add;
    let rename_from = spec.rename_from.as_deref().filter(|s| !s.is_empty());
    let rename_to = spec.rename_to.as_deref().unwrap_or("");
    let scale_px = (px_mult - 1.0).abs() > f64::EPSILON;

    // Fused parallel transform over Arrow RecordBatches (zero String heap allocs!)
    let out_batches: Vec<RecordBatch> = batches
        .par_iter()
        .map(|b| -> Result<RecordBatch, DataFrameError> {
            let n = b.num_rows();
            let ts_arr = b
                .column(0)
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(|| DataFrameError::Schema("expected Int64 ts".into()))?;
            let sym_col = b.column(1);
            let px_arr = b
                .column(2)
                .as_any()
                .downcast_ref::<Float64Array>()
                .ok_or_else(|| DataFrameError::Schema("expected Float64 px".into()))?;
            let qty_arr = b
                .column(3)
                .as_any()
                .downcast_ref::<UInt32Array>()
                .ok_or_else(|| DataFrameError::Schema("expected UInt32 qty".into()))?;

            let ts_vals = ts_arr.values();
            let px_vals = px_arr.values();
            let qty_vals = qty_arr.values();

            let mut ts_out = Vec::with_capacity(n);
            let mut px_out = Vec::with_capacity(n);
            let mut qty_out = Vec::with_capacity(n);
            let mut sym_builder = StringBuilder::with_capacity(n, n * 6);

            macro_rules! process_sym_array {
                ($arr:expr) => {
                    for i in 0..n {
                        let p = px_vals[i];
                        if let Some(m) = min_px
                            && (p.is_nan() || p < m)
                        {
                            continue;
                        }
                        ts_out.push(ts_vals[i]);
                        px_out.push(if scale_px { p * px_mult } else { p });
                        qty_out.push(if qty_add > 0 {
                            qty_vals[i].saturating_add(qty_add)
                        } else {
                            qty_vals[i]
                        });
                        let s = $arr.value(i);
                        if rename_from == Some(s) {
                            sym_builder.append_value(rename_to);
                        } else {
                            sym_builder.append_value(s);
                        }
                    }
                };
            }

            if let Some(a) = sym_col.as_any().downcast_ref::<StringViewArray>() {
                process_sym_array!(a);
            } else if let Some(a) = sym_col.as_any().downcast_ref::<StringArray>() {
                process_sym_array!(a);
            } else if let Some(a) = sym_col.as_any().downcast_ref::<LargeStringArray>() {
                process_sym_array!(a);
            } else {
                return Err(DataFrameError::Schema(
                    "expected Utf8/LargeUtf8/Utf8View symbol column".into(),
                ));
            }

            let arrays: Vec<ArrayRef> = vec![
                Arc::new(Int64Array::from(ts_out)),
                Arc::new(sym_builder.finish()),
                Arc::new(Float64Array::from(px_out)),
                Arc::new(UInt32Array::from(qty_out)),
            ];
            Ok(RecordBatch::try_new(out_schema.clone(), arrays)?)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let rows_out: usize = out_batches.iter().map(RecordBatch::num_rows).sum();
    let comp = match spec.compression.as_str() {
        "zstd" => Compression::ZSTD(ZstdLevel::default()),
        "snappy" => Compression::SNAPPY,
        "lz4" => Compression::LZ4,
        "gzip" => Compression::GZIP(Default::default()),
        _ => Compression::UNCOMPRESSED,
    };
    let props = WriterProperties::builder().set_compression(comp).build();
    let out_file = File::create(output_path)?;
    let mut writer = ArrowWriter::try_new(out_file, out_schema, Some(props))?;
    for batch in &out_batches {
        if batch.num_rows() > 0 {
            writer.write(batch)?;
        }
    }
    writer.close()?;

    Ok(ParquetEditReport {
        rows_in,
        rows_out,
        row_groups_total: total_rgs,
        row_groups_pruned,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

pub(super) fn read_parquet_file_parallel(
    path: &Path,
    projected_cols: Option<&[String]>,
    row_groups: Option<&[usize]>,
    max_rows: usize,
) -> Result<ColumnarTable, DataFrameError> {
    let meta = std::fs::metadata(path)?;
    // For files <= 128 MiB, read once into an Arc-backed `bytes::Bytes` buffer so
    // parallel row-group decoders share memory with zero per-thread open/seek overhead.
    if meta.len() <= 128 * 1024 * 1024 {
        let data = std::fs::read(path)?;
        return read_parquet_bytes_parallel(
            bytes::Bytes::from(data),
            projected_cols,
            row_groups,
            max_rows,
        );
    }
    let file = File::open(path)?;
    let mut builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
    let arrow_schema = builder.schema().clone();
    let total_rgs = builder.metadata().num_row_groups();
    let kept: Vec<usize> = match row_groups {
        Some(rgs) => rgs.to_vec(),
        None => (0..total_rgs).collect(),
    };
    if kept.len() >= 2 && max_rows == 0 {
        let proj_indices: Option<Vec<usize>> = projected_cols.map(|cols| {
            cols.iter()
                .filter_map(|c| arrow_schema.index_of(c).ok())
                .collect()
        });
        drop(builder);
        let rg_batches: Result<Vec<Vec<RecordBatch>>, DataFrameError> = kept
            .into_par_iter()
            .map(|rg_idx| {
                let f = File::open(path)?;
                let mut b = ParquetRecordBatchReaderBuilder::try_new(f)?;
                b = b.with_row_groups(vec![rg_idx]);
                if let Some(ref indices) = proj_indices {
                    let mask = parquet::arrow::ProjectionMask::roots(
                        b.parquet_schema(),
                        indices.iter().copied(),
                    );
                    b = b.with_projection(mask);
                }
                let r = b.build()?;
                let mut out = Vec::new();
                for batch in r {
                    out.push(batch?);
                }
                Ok(out)
            })
            .collect();
        let all_batches: Vec<Result<RecordBatch, arrow_schema::ArrowError>> = rg_batches?
            .into_iter()
            .flat_map(|v| v.into_iter().map(Ok))
            .collect();
        return collect_record_batch_iter(all_batches, None);
    }
    if row_groups.is_some() {
        builder = builder.with_row_groups(kept);
    }
    if let Some(cols) = projected_cols {
        let indices: Vec<usize> = cols
            .iter()
            .filter_map(|c| arrow_schema.index_of(c).ok())
            .collect();
        let mask = parquet::arrow::ProjectionMask::roots(builder.parquet_schema(), indices);
        builder = builder.with_projection(mask);
    }
    if max_rows > 0 {
        builder = builder.with_limit(max_rows);
    }
    let reader = builder.build()?;
    collect_batches_limited(reader, if max_rows > 0 { Some(max_rows) } else { None })
}

pub(super) fn read_parquet_bytes_parallel(
    buf: bytes::Bytes,
    projected_cols: Option<&[String]>,
    row_groups: Option<&[usize]>,
    max_rows: usize,
) -> Result<ColumnarTable, DataFrameError> {
    let mut builder = ParquetRecordBatchReaderBuilder::try_new(buf.clone())?;
    let arrow_schema = builder.schema().clone();
    let total_rgs = builder.metadata().num_row_groups();
    let kept: Vec<usize> = match row_groups {
        Some(rgs) => rgs.to_vec(),
        None => (0..total_rgs).collect(),
    };
    if kept.len() >= 2 && max_rows == 0 {
        let proj_indices: Option<Vec<usize>> = projected_cols.map(|cols| {
            cols.iter()
                .filter_map(|c| arrow_schema.index_of(c).ok())
                .collect()
        });
        drop(builder);
        let rg_batches: Result<Vec<Vec<RecordBatch>>, DataFrameError> = kept
            .into_par_iter()
            .map(|rg_idx| {
                let mut b = ParquetRecordBatchReaderBuilder::try_new(buf.clone())?;
                b = b.with_row_groups(vec![rg_idx]);
                if let Some(ref indices) = proj_indices {
                    let mask = parquet::arrow::ProjectionMask::roots(
                        b.parquet_schema(),
                        indices.iter().copied(),
                    );
                    b = b.with_projection(mask);
                }
                let r = b.build()?;
                let mut out = Vec::new();
                for batch in r {
                    out.push(batch?);
                }
                Ok(out)
            })
            .collect();
        let all_batches: Vec<Result<RecordBatch, arrow_schema::ArrowError>> = rg_batches?
            .into_iter()
            .flat_map(|v| v.into_iter().map(Ok))
            .collect();
        return collect_record_batch_iter(all_batches, None);
    }
    if row_groups.is_some() {
        builder = builder.with_row_groups(kept);
    }
    if let Some(cols) = projected_cols {
        let indices: Vec<usize> = cols
            .iter()
            .filter_map(|c| arrow_schema.index_of(c).ok())
            .collect();
        let mask = parquet::arrow::ProjectionMask::roots(builder.parquet_schema(), indices);
        builder = builder.with_projection(mask);
    }
    if max_rows > 0 {
        builder = builder.with_limit(max_rows);
    }
    let reader = builder.build()?;
    collect_batches_limited(reader, if max_rows > 0 { Some(max_rows) } else { None })
}

fn collect_batches(
    reader: parquet::arrow::arrow_reader::ParquetRecordBatchReader,
) -> Result<ColumnarTable, DataFrameError> {
    collect_batches_limited(reader, None)
}

pub(super) fn collect_batches_limited(
    reader: parquet::arrow::arrow_reader::ParquetRecordBatchReader,
    max_rows: Option<usize>,
) -> Result<ColumnarTable, DataFrameError> {
    collect_record_batch_iter(reader, max_rows)
}

fn collect_record_batch_iter<I>(
    reader: I,
    max_rows: Option<usize>,
) -> Result<ColumnarTable, DataFrameError>
where
    I: IntoIterator<Item = Result<RecordBatch, arrow_schema::ArrowError>>,
{
    let mut col_names: Vec<String> = Vec::new();
    let mut cols: Vec<Column> = Vec::new();
    let mut kinds: Vec<DataType> = Vec::new();
    let mut total_rows = 0usize;

    for batch_res in reader {
        let batch = batch_res?;
        if col_names.is_empty() {
            for f in batch.schema().fields() {
                col_names.push(f.name().clone());
                let dt = f.data_type().clone();
                // Initialize non-null columns lazily: `push_null()` materializes the validity
                // bitmap on the first actual null, so zero-null Parquet files skip all bitmap
                // overhead and hit bulk `memcpy` paths.
                let col = match &dt {
                    DataType::Boolean => Column::Bool(NumericColumn::new(false)),
                    DataType::Int8 | DataType::Int16 | DataType::Int32 => {
                        Column::I32(NumericColumn::new(false))
                    }
                    DataType::Int64 | DataType::Date64 => Column::I64(NumericColumn::new(false)),
                    DataType::UInt8 | DataType::UInt16 | DataType::UInt32 => {
                        Column::U32(NumericColumn::new(false))
                    }
                    DataType::UInt64 => Column::U64(NumericColumn::new(false)),
                    DataType::Float32 => Column::F32(NumericColumn::new(false)),
                    DataType::Float64 => Column::F64(NumericColumn::new(false)),
                    DataType::Date32 => Column::Date32(NumericColumn::new(false)),
                    DataType::Timestamp(u, _) => Column::Timestamp(*u, NumericColumn::new(false)),
                    DataType::Decimal128(p, s) => {
                        Column::Decimal128(*p, *s, NumericColumn::new(false))
                    }
                    _ => Column::Str(Utf8ViewColumn::new(false)),
                };
                kinds.push(dt);
                cols.push(col);
            }
        }
        let take_n = match max_rows {
            Some(lim) if lim > 0 => {
                if total_rows >= lim {
                    break;
                }
                batch.num_rows().min(lim - total_rows)
            }
            _ => batch.num_rows(),
        };
        if take_n == 0 {
            continue;
        }
        for (idx, arr) in batch.columns().iter().enumerate() {
            let has_nulls = arr.null_count() > 0;
            match (&kinds[idx], &mut cols[idx]) {
                (DataType::Boolean, Column::Bool(dst)) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<BooleanArray>()
                        .ok_or_else(|| DataFrameError::Schema("expected Boolean".into()))?;
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(a.value(i));
                        }
                    }
                }
                (DataType::Int8, Column::I32(dst)) => {
                    let a = arr.as_any().downcast_ref::<Int8Array>().unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(i32::from(a.value(i)));
                        }
                    }
                }
                (DataType::Int16, Column::I32(dst)) => {
                    let a = arr.as_any().downcast_ref::<Int16Array>().unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(i32::from(a.value(i)));
                        }
                    }
                }
                (DataType::Int32, Column::I32(dst)) => {
                    let a = arr.as_any().downcast_ref::<Int32Array>().unwrap();
                    if !has_nulls {
                        dst.extend_nonnull_slice(&a.values()[..take_n]);
                    } else {
                        for i in 0..take_n {
                            if a.is_null(i) {
                                dst.push_null();
                            } else {
                                dst.push(a.value(i));
                            }
                        }
                    }
                }
                (DataType::Int64, Column::I64(dst)) => {
                    let a = arr.as_any().downcast_ref::<Int64Array>().unwrap();
                    if !has_nulls {
                        dst.extend_nonnull_slice(&a.values()[..take_n]);
                    } else {
                        for i in 0..take_n {
                            if a.is_null(i) {
                                dst.push_null();
                            } else {
                                dst.push(a.value(i));
                            }
                        }
                    }
                }
                (DataType::Date64, Column::I64(dst)) => {
                    let a = arr.as_any().downcast_ref::<Date64Array>().unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(a.value(i));
                        }
                    }
                }
                (DataType::UInt8, Column::U32(dst)) => {
                    let a = arr.as_any().downcast_ref::<UInt8Array>().unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(u32::from(a.value(i)));
                        }
                    }
                }
                (DataType::UInt16, Column::U32(dst)) => {
                    let a = arr.as_any().downcast_ref::<UInt16Array>().unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(u32::from(a.value(i)));
                        }
                    }
                }
                (DataType::UInt32, Column::U32(dst)) => {
                    let a = arr.as_any().downcast_ref::<UInt32Array>().unwrap();
                    if !has_nulls && dst.validity.is_none() {
                        dst.values.extend_from_slice(&a.values()[..take_n]);
                    } else {
                        for i in 0..take_n {
                            if has_nulls && a.is_null(i) {
                                dst.push_null();
                            } else {
                                dst.push(a.value(i));
                            }
                        }
                    }
                }
                (DataType::UInt64, Column::U64(dst)) => {
                    let a = arr.as_any().downcast_ref::<UInt64Array>().unwrap();
                    if !has_nulls && dst.validity.is_none() {
                        dst.values.extend_from_slice(&a.values()[..take_n]);
                    } else {
                        for i in 0..take_n {
                            if has_nulls && a.is_null(i) {
                                dst.push_null();
                            } else {
                                dst.push(a.value(i));
                            }
                        }
                    }
                }
                (DataType::Float32, Column::F32(dst)) => {
                    let a = arr.as_any().downcast_ref::<Float32Array>().unwrap();
                    if !has_nulls {
                        dst.extend_nonnull_slice(&a.values()[..take_n]);
                    } else {
                        for i in 0..take_n {
                            if a.is_null(i) {
                                dst.push_null();
                            } else {
                                dst.push(a.value(i));
                            }
                        }
                    }
                }
                (DataType::Float64, Column::F64(dst)) => {
                    let a = arr.as_any().downcast_ref::<Float64Array>().unwrap();
                    if !has_nulls {
                        dst.extend_nonnull_slice(&a.values()[..take_n]);
                    } else {
                        for i in 0..take_n {
                            if a.is_null(i) {
                                dst.push_null();
                            } else {
                                dst.push(a.value(i));
                            }
                        }
                    }
                }
                (DataType::Date32, Column::Date32(dst)) => {
                    let a = arr.as_any().downcast_ref::<Date32Array>().unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(a.value(i));
                        }
                    }
                }
                (DataType::Timestamp(TimeUnit::Second, _), Column::Timestamp(_, dst)) => {
                    let a = arr.as_any().downcast_ref::<TimestampSecondArray>().unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(a.value(i));
                        }
                    }
                }
                (DataType::Timestamp(TimeUnit::Millisecond, _), Column::Timestamp(_, dst)) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<TimestampMillisecondArray>()
                        .unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(a.value(i));
                        }
                    }
                }
                (DataType::Timestamp(TimeUnit::Microsecond, _), Column::Timestamp(_, dst)) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<TimestampMicrosecondArray>()
                        .unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(a.value(i));
                        }
                    }
                }
                (DataType::Timestamp(TimeUnit::Nanosecond, _), Column::Timestamp(_, dst)) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<TimestampNanosecondArray>()
                        .unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(a.value(i));
                        }
                    }
                }
                (DataType::Decimal128(_, _), Column::Decimal128(_, _, dst)) => {
                    let a = arr.as_any().downcast_ref::<Decimal128Array>().unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(a.value(i));
                        }
                    }
                }
                (DataType::Utf8, Column::Str(dst)) => {
                    let a = arr.as_any().downcast_ref::<StringArray>().unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(a.value(i));
                        }
                    }
                }
                (DataType::LargeUtf8, Column::Str(dst)) => {
                    let a = arr.as_any().downcast_ref::<LargeStringArray>().unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(a.value(i));
                        }
                    }
                }
                (DataType::Utf8View, Column::Str(dst)) => {
                    let a = arr.as_any().downcast_ref::<StringViewArray>().unwrap();
                    for i in 0..take_n {
                        if has_nulls && a.is_null(i) {
                            dst.push_null();
                        } else {
                            dst.push(a.value(i));
                        }
                    }
                }
                (_, Column::Str(dst)) => {
                    for _ in 0..take_n {
                        dst.push_null();
                    }
                }
                _ => {}
            }
        }
        total_rows += take_n;
        if let Some(lim) = max_rows
            && lim > 0
            && total_rows >= lim
        {
            break;
        }
    }

    let columns = col_names.into_iter().zip(cols).collect();
    Ok(ColumnarTable { columns })
}

/// Apache Arrow C Data Interface (`ArrowArray`) ABI descriptor for zero-copy export.
/// For non-null Tektite `T` columns, `buffers[0]` (validity bitmap) is `NULL`!
#[repr(C)]
#[derive(Debug)]
pub struct ArrowCArrayView {
    pub length: i64,
    pub null_count: i64,
    pub offset: i64,
    pub n_buffers: i64,
    pub validity_ptr: *const u8,
    pub data_ptr: *const u8,
}

impl NumericColumn<f64> {
    #[must_use]
    pub fn export_arrow_c_view(&self) -> ArrowCArrayView {
        ArrowCArrayView {
            length: self.values.len() as i64,
            null_count: 0,
            offset: 0,
            n_buffers: 2,
            validity_ptr: self.validity.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
            data_ptr: self.values.as_ptr().cast::<u8>(),
        }
    }
}

// ---------- Generic Handle-Based Parquet Writer & JSON Reader ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenericParquetColKind {
    I64,
    F64,
    Str,
}

enum GenericColBuf {
    Bool(BooleanBuilder),
    I32(Int32Builder),
    I64(Int64Builder),
    U32(UInt32Builder),
    U64(UInt64Builder),
    F32(Float32Builder),
    F64(Float64Builder),
    Date32(Date32Builder),
    Timestamp(TimeUnit, Int64Builder),
    Decimal128(u8, i8, Decimal128Builder),
    Str(StringBuilder),
}

impl GenericColBuf {
    fn len(&self) -> usize {
        use arrow_array::builder::ArrayBuilder as _;
        match self {
            Self::Bool(b) => b.len(),
            Self::I32(b) => b.len(),
            Self::I64(b) | Self::Timestamp(_, b) => b.len(),
            Self::U32(b) => b.len(),
            Self::U64(b) => b.len(),
            Self::F32(b) => b.len(),
            Self::F64(b) => b.len(),
            Self::Date32(b) => b.len(),
            Self::Decimal128(_, _, b) => b.len(),
            Self::Str(b) => b.len(),
        }
    }
    fn finish_array(&mut self) -> Result<ArrayRef, DataFrameError> {
        match self {
            Self::Bool(b) => Ok(Arc::new(b.finish())),
            Self::I32(b) => Ok(Arc::new(b.finish())),
            Self::I64(b) => Ok(Arc::new(b.finish())),
            Self::U32(b) => Ok(Arc::new(b.finish())),
            Self::U64(b) => Ok(Arc::new(b.finish())),
            Self::F32(b) => Ok(Arc::new(b.finish())),
            Self::F64(b) => Ok(Arc::new(b.finish())),
            Self::Date32(b) => Ok(Arc::new(b.finish())),
            Self::Timestamp(u, b) => {
                let raw = b.finish();
                let (_, values, nulls) = raw.into_parts();
                let arr: ArrayRef = match u {
                    TimeUnit::Second => Arc::new(TimestampSecondArray::new(values, nulls)),
                    TimeUnit::Millisecond => {
                        Arc::new(TimestampMillisecondArray::new(values, nulls))
                    }
                    TimeUnit::Microsecond => {
                        Arc::new(TimestampMicrosecondArray::new(values, nulls))
                    }
                    TimeUnit::Nanosecond => Arc::new(TimestampNanosecondArray::new(values, nulls)),
                };
                Ok(arr)
            }
            Self::Decimal128(p, s, b) => Ok(Arc::new(b.finish().with_precision_and_scale(*p, *s)?)),
            Self::Str(b) => Ok(Arc::new(b.finish())),
        }
    }
}

pub struct GenericParquetWriter {
    schema: Arc<Schema>,
    writer: Option<ArrowWriter<File>>,
    cols: Vec<GenericColBuf>,
    total_rows: usize,
}

fn parse_decimal_spec(ty: &str) -> Option<(u8, i8)> {
    if ty == "decimal" || ty == "decimal128" {
        return Some((18, 2));
    }
    let rest = ty
        .strip_prefix("decimal128(")
        .or_else(|| ty.strip_prefix("decimal("))?
        .strip_suffix(')')?;
    let (p_s, s_s) = rest.split_once(',')?;
    let p = p_s.trim().parse::<u8>().ok()?.clamp(1, 38);
    let s = s_s.trim().parse::<i8>().ok()?;
    Some((p, s))
}

impl GenericParquetWriter {
    /// Create a generic ZSTD-compressed nullable Parquet writer from a comma-separated schema spec
    /// such as `"ts:timestamp_us,ok:bool,cnt:i32,cpu:f32,px:f64,dt:date32,amt:decimal128(18,2),host:str"`.
    pub fn open(path: &Path, schema_spec: &str) -> Result<Self, DataFrameError> {
        let mut fields = Vec::new();
        let mut cols = Vec::new();
        // Split top-level commas (respecting parentheses like `decimal128(18,2)`).
        let mut parts = Vec::new();
        let mut start = 0usize;
        let mut depth = 0usize;
        for (i, ch) in schema_spec.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    parts.push(&schema_spec[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        parts.push(&schema_spec[start..]);

        for part in parts {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (name, ty_str) = trimmed.split_once(':').ok_or_else(|| {
                DataFrameError::Schema(format!("invalid column spec `{trimmed}`"))
            })?;
            let cname = name.trim();
            if cname.is_empty() {
                return Err(DataFrameError::Schema("empty column name".into()));
            }
            let ty_norm = ty_str.trim().to_ascii_lowercase();
            match ty_norm.as_str() {
                "bool" | "boolean" => {
                    fields.push(Field::new(cname, DataType::Boolean, true));
                    cols.push(GenericColBuf::Bool(BooleanBuilder::with_capacity(4096)));
                }
                "i32" | "int32" => {
                    fields.push(Field::new(cname, DataType::Int32, true));
                    cols.push(GenericColBuf::I32(Int32Builder::with_capacity(4096)));
                }
                "i64" | "int" | "int64" => {
                    fields.push(Field::new(cname, DataType::Int64, true));
                    cols.push(GenericColBuf::I64(Int64Builder::with_capacity(4096)));
                }
                "u32" | "uint32" => {
                    fields.push(Field::new(cname, DataType::UInt32, true));
                    cols.push(GenericColBuf::U32(UInt32Builder::with_capacity(4096)));
                }
                "u64" | "uint64" => {
                    fields.push(Field::new(cname, DataType::UInt64, true));
                    cols.push(GenericColBuf::U64(UInt64Builder::with_capacity(4096)));
                }
                "f32" | "float32" => {
                    fields.push(Field::new(cname, DataType::Float32, true));
                    cols.push(GenericColBuf::F32(Float32Builder::with_capacity(4096)));
                }
                "f64" | "float" | "float64" | "double" => {
                    fields.push(Field::new(cname, DataType::Float64, true));
                    cols.push(GenericColBuf::F64(Float64Builder::with_capacity(4096)));
                }
                "date" | "date32" => {
                    fields.push(Field::new(cname, DataType::Date32, true));
                    cols.push(GenericColBuf::Date32(Date32Builder::with_capacity(4096)));
                }
                "timestamp_s" => {
                    fields.push(Field::new(
                        cname,
                        DataType::Timestamp(TimeUnit::Second, None),
                        true,
                    ));
                    cols.push(GenericColBuf::Timestamp(
                        TimeUnit::Second,
                        Int64Builder::with_capacity(4096),
                    ));
                }
                "timestamp_ms" => {
                    fields.push(Field::new(
                        cname,
                        DataType::Timestamp(TimeUnit::Millisecond, None),
                        true,
                    ));
                    cols.push(GenericColBuf::Timestamp(
                        TimeUnit::Millisecond,
                        Int64Builder::with_capacity(4096),
                    ));
                }
                "timestamp_us" | "timestamp" => {
                    fields.push(Field::new(
                        cname,
                        DataType::Timestamp(TimeUnit::Microsecond, None),
                        true,
                    ));
                    cols.push(GenericColBuf::Timestamp(
                        TimeUnit::Microsecond,
                        Int64Builder::with_capacity(4096),
                    ));
                }
                "timestamp_ns" => {
                    fields.push(Field::new(
                        cname,
                        DataType::Timestamp(TimeUnit::Nanosecond, None),
                        true,
                    ));
                    cols.push(GenericColBuf::Timestamp(
                        TimeUnit::Nanosecond,
                        Int64Builder::with_capacity(4096),
                    ));
                }
                "str" | "string" | "utf8" => {
                    fields.push(Field::new(cname, DataType::Utf8, true));
                    cols.push(GenericColBuf::Str(StringBuilder::with_capacity(
                        4096,
                        4096 * 16,
                    )));
                }
                other => {
                    if let Some((p, s)) = parse_decimal_spec(other) {
                        fields.push(Field::new(cname, DataType::Decimal128(p, s), true));
                        cols.push(GenericColBuf::Decimal128(
                            p,
                            s,
                            Decimal128Builder::with_capacity(4096),
                        ));
                    } else {
                        return Err(DataFrameError::Schema(format!(
                            "unsupported Parquet column type `{other}`"
                        )));
                    }
                }
            }
        }
        if fields.is_empty() {
            return Err(DataFrameError::Schema("empty Parquet schema".into()));
        }
        let schema = Arc::new(Schema::new(fields));
        let file = File::create(path)?;
        let zstd_lvl = ZstdLevel::try_new(1).unwrap_or_default();
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(zstd_lvl))
            .build();
        let writer = ArrowWriter::try_new(file, Arc::clone(&schema), Some(props))?;
        Ok(Self {
            schema,
            writer: Some(writer),
            cols,
            total_rows: 0,
        })
    }

    pub fn push_bool(&mut self, col_idx: usize, val: bool) -> Result<(), DataFrameError> {
        match self.cols.get_mut(col_idx) {
            Some(GenericColBuf::Bool(b)) => {
                b.append_value(val);
                Ok(())
            }
            Some(GenericColBuf::I64(b)) => {
                b.append_value(i64::from(val));
                Ok(())
            }
            Some(GenericColBuf::I32(b)) => {
                b.append_value(i32::from(val));
                Ok(())
            }
            _ => Err(DataFrameError::Schema(format!(
                "column {col_idx} is not bool"
            ))),
        }
    }

    pub fn push_null(&mut self, col_idx: usize) -> Result<(), DataFrameError> {
        match self.cols.get_mut(col_idx) {
            Some(GenericColBuf::Bool(b)) => b.append_null(),
            Some(GenericColBuf::I32(b)) => b.append_null(),
            Some(GenericColBuf::Date32(b)) => b.append_null(),
            Some(GenericColBuf::I64(b) | GenericColBuf::Timestamp(_, b)) => b.append_null(),
            Some(GenericColBuf::U32(b)) => b.append_null(),
            Some(GenericColBuf::U64(b)) => b.append_null(),
            Some(GenericColBuf::F32(b)) => b.append_null(),
            Some(GenericColBuf::F64(b)) => b.append_null(),
            Some(GenericColBuf::Decimal128(_, _, b)) => b.append_null(),
            Some(GenericColBuf::Str(b)) => b.append_null(),
            None => {
                return Err(DataFrameError::Schema(format!(
                    "column {col_idx} out of bounds"
                )));
            }
        }
        Ok(())
    }

    pub fn push_i64(&mut self, col_idx: usize, val: i64) -> Result<(), DataFrameError> {
        match self.cols.get_mut(col_idx) {
            Some(GenericColBuf::Bool(b)) => b.append_value(val != 0),
            Some(GenericColBuf::I32(b)) => b.append_value(val as i32),
            Some(GenericColBuf::Date32(b)) => b.append_value(val as i32),
            Some(GenericColBuf::I64(b) | GenericColBuf::Timestamp(_, b)) => b.append_value(val),
            Some(GenericColBuf::U32(b)) => b.append_value(val as u32),
            Some(GenericColBuf::U64(b)) => b.append_value(val as u64),
            Some(GenericColBuf::F32(b)) => b.append_value(val as f32),
            Some(GenericColBuf::F64(b)) => b.append_value(val as f64),
            Some(GenericColBuf::Decimal128(_, _, b)) => b.append_value(i128::from(val)),
            _ => {
                return Err(DataFrameError::Schema(format!(
                    "column {col_idx} does not accept i64"
                )));
            }
        }
        Ok(())
    }

    pub fn push_f64(&mut self, col_idx: usize, val: f64) -> Result<(), DataFrameError> {
        match self.cols.get_mut(col_idx) {
            Some(GenericColBuf::F64(b)) => b.append_value(val),
            Some(GenericColBuf::F32(b)) => b.append_value(val as f32),
            Some(GenericColBuf::I64(b)) => b.append_value(val as i64),
            Some(GenericColBuf::I32(b)) => b.append_value(val as i32),
            Some(GenericColBuf::Decimal128(_, s, b)) => {
                let scaled = (val * 10_f64.powi(i32::from(*s))).round() as i128;
                b.append_value(scaled);
            }
            _ => {
                return Err(DataFrameError::Schema(format!(
                    "column {col_idx} does not accept f64"
                )));
            }
        }
        Ok(())
    }

    pub fn push_str(&mut self, col_idx: usize, val: &str) -> Result<(), DataFrameError> {
        match self.cols.get_mut(col_idx) {
            Some(GenericColBuf::Str(b)) => {
                b.append_value(val);
                Ok(())
            }
            Some(GenericColBuf::Decimal128(_, s, b)) => {
                let parsed = ops::parse_decimal128(val, *s).ok_or_else(|| {
                    DataFrameError::Schema(format!("invalid decimal `{val}` for col {col_idx}"))
                })?;
                b.append_value(parsed);
                Ok(())
            }
            _ => Err(DataFrameError::Schema(format!(
                "column {col_idx} is not str"
            ))),
        }
    }

    pub fn flush_row_group(&mut self) -> Result<usize, DataFrameError> {
        let Some(first) = self.cols.first() else {
            return Ok(0);
        };
        let n = first.len();
        if n == 0 {
            return Ok(0);
        }
        for (ci, c) in self.cols.iter().enumerate() {
            if c.len() != n {
                return Err(DataFrameError::Schema(format!(
                    "column {ci} has {} rows, expected {n}",
                    c.len()
                )));
            }
        }
        let mut arrays: Vec<ArrayRef> = Vec::with_capacity(self.cols.len());
        for c in &mut self.cols {
            arrays.push(c.finish_array()?);
        }
        let batch = RecordBatch::try_new(Arc::clone(&self.schema), arrays)?;
        let Some(w) = self.writer.as_mut() else {
            return Err(DataFrameError::Schema("writer already closed".into()));
        };
        w.write(&batch)?;
        w.flush()?;
        self.total_rows += n;
        Ok(n)
    }

    pub fn close(&mut self) -> Result<usize, DataFrameError> {
        if self.cols.first().is_some_and(|c| c.len() > 0) {
            let _ = self.flush_row_group()?;
        }
        if let Some(w) = self.writer.take() {
            let _ = w.close()?;
        }
        Ok(self.total_rows)
    }
}

/// Read up to `max_rows` (0 = all) rows from any Parquet file as a JSON array of row objects.
pub fn read_parquet_to_json(path: &Path, max_rows: usize) -> Result<String, DataFrameError> {
    let file = File::open(path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
    let reader = builder.build()?;
    let mut rows_out: Vec<serde_json::Value> = Vec::new();
    for batch_res in reader {
        let batch = batch_res?;
        let schema = batch.schema();
        for r in 0..batch.num_rows() {
            if max_rows > 0 && rows_out.len() >= max_rows {
                return Ok(serde_json::to_string(&rows_out).unwrap_or_else(|_| "[]".into()));
            }
            let mut obj = serde_json::Map::with_capacity(batch.num_columns());
            for (ci, field) in schema.fields().iter().enumerate() {
                let col = batch.column(ci);
                let val = if col.is_null(r) {
                    serde_json::Value::Null
                } else {
                    match field.data_type() {
                        DataType::Boolean => col
                            .as_any()
                            .downcast_ref::<BooleanArray>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Int8 => col
                            .as_any()
                            .downcast_ref::<Int8Array>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Int16 => col
                            .as_any()
                            .downcast_ref::<Int16Array>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Int32 => col
                            .as_any()
                            .downcast_ref::<Int32Array>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Int64 => col
                            .as_any()
                            .downcast_ref::<Int64Array>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::UInt8 => col
                            .as_any()
                            .downcast_ref::<UInt8Array>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::UInt16 => col
                            .as_any()
                            .downcast_ref::<UInt16Array>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::UInt32 => col
                            .as_any()
                            .downcast_ref::<UInt32Array>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::UInt64 => col
                            .as_any()
                            .downcast_ref::<UInt64Array>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Float32 => col
                            .as_any()
                            .downcast_ref::<Float32Array>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Float64 => col
                            .as_any()
                            .downcast_ref::<Float64Array>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Date32 => col
                            .as_any()
                            .downcast_ref::<Date32Array>()
                            .map_or(serde_json::Value::Null, |a| {
                                serde_json::Value::String(format_date32(a.value(r)))
                            }),
                        DataType::Date64 => col
                            .as_any()
                            .downcast_ref::<Date64Array>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Timestamp(TimeUnit::Second, _) => col
                            .as_any()
                            .downcast_ref::<TimestampSecondArray>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Timestamp(TimeUnit::Millisecond, _) => col
                            .as_any()
                            .downcast_ref::<TimestampMillisecondArray>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Timestamp(TimeUnit::Microsecond, _) => col
                            .as_any()
                            .downcast_ref::<TimestampMicrosecondArray>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Timestamp(TimeUnit::Nanosecond, _) => col
                            .as_any()
                            .downcast_ref::<TimestampNanosecondArray>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Decimal128(_, scale) => col
                            .as_any()
                            .downcast_ref::<Decimal128Array>()
                            .map_or(serde_json::Value::Null, |a| {
                                serde_json::Value::String(format_decimal128(a.value(r), *scale))
                            }),
                        DataType::Utf8 => col
                            .as_any()
                            .downcast_ref::<StringArray>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::LargeUtf8 => col
                            .as_any()
                            .downcast_ref::<LargeStringArray>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        DataType::Utf8View => col
                            .as_any()
                            .downcast_ref::<StringViewArray>()
                            .map_or(serde_json::Value::Null, |a| serde_json::json!(a.value(r))),
                        _ => serde_json::Value::Null,
                    }
                };
                obj.insert(field.name().clone(), val);
            }
            rows_out.push(serde_json::Value::Object(obj));
        }
    }
    Ok(serde_json::to_string(&rows_out).unwrap_or_else(|_| "[]".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_view_inline_and_out_of_line() {
        let mut col = Utf8ViewColumn::new(false);
        assert!(
            col.validity.is_none(),
            "non-null Str must not allocate validity bitmap"
        );
        col.push("AAPL");
        col.push("a_string_longer_than_twelve_bytes");
        assert_eq!(col.get_str(0).as_deref(), Some("AAPL"));
        assert_eq!(
            col.get_str(1).as_deref(),
            Some("a_string_longer_than_twelve_bytes")
        );
        assert!(col.eq_at(0, "AAPL"));
        assert!(!col.eq_at(0, "NVDA"));
        assert!(col.eq_at(1, "a_string_longer_than_twelve_bytes"));
    }

    #[test]
    fn non_null_arrow_c_export_has_null_validity_pointer() {
        let col = NumericColumn::from_non_null(vec![1.0_f64, 2.5, 3.75]);
        let view = col.export_arrow_c_view();
        assert_eq!(view.length, 3);
        assert_eq!(view.null_count, 0);
        assert!(view.validity_ptr.is_null());
        assert!(!view.data_ptr.is_null());
    }

    #[test]
    fn parquet_zstd_roundtrip_with_projection_pushdown_and_vwap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("trades.parquet");

        let trades = ColumnarTable::generate_synthetic_trades(10_000);
        trades
            .write_parquet(&path, "zstd")
            .expect("write zstd parquet");

        // Projection pushdown: skip `ts`, read only `symbol`, `px`, `qty`
        let projected = ColumnarTable::read_parquet(&path, Some(&["symbol", "px", "qty"]))
            .expect("read projected parquet");
        assert_eq!(projected.columns.len(), 3);
        assert!(projected.column("ts").is_none());
        assert_eq!(projected.row_count(), 10_000);

        let summary = projected.fused_vwap_pipeline(100.0).expect("vwap");
        assert_eq!(summary.len(), 8);
        assert!(summary[0].total_qty >= summary[7].total_qty);
        assert!(summary[0].vwap >= 100.0);
    }

    #[test]
    fn parquet_row_group_min_max_pruning_and_hash_join() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sorted_px.parquet");

        // Row group 0: px in [10.0, 20.0]; Row group 1: px in [200.0, 210.0]
        let mut sym = Utf8ViewColumn::new(false);
        let mut px = Vec::new();
        for i in 0..100 {
            sym.push("LOW");
            px.push(10.0 + (i as f64) * 0.1);
        }
        for i in 0..100 {
            sym.push("HIGH");
            px.push(200.0 + (i as f64) * 0.1);
        }
        let tbl = ColumnarTable {
            columns: vec![
                ("symbol".to_string(), Column::Str(sym)),
                (
                    "px".to_string(),
                    Column::F64(NumericColumn::from_non_null(px)),
                ),
            ],
        };
        tbl.write_parquet_with_row_groups(&path, "zstd", 100)
            .expect("write 2 row groups");

        let (pruned_tbl, stats) =
            ColumnarTable::read_parquet_pruned(&path, Some(&["symbol", "px"]), Some(("px", 150.0)))
                .expect("pruned read");
        assert_eq!(stats.row_groups_total, 2);
        assert_eq!(
            stats.row_groups_pruned, 1,
            "expected row group 0 to be skipped via min/max stats"
        );
        assert_eq!(pruned_tbl.row_count(), 100);

        // Hash join test
        let mut right_sym = Utf8ViewColumn::new(false);
        right_sym.push("HIGH");
        let right = ColumnarTable {
            columns: vec![
                ("symbol".to_string(), Column::Str(right_sym)),
                (
                    "tier".to_string(),
                    Column::U64(NumericColumn::from_non_null(vec![1])),
                ),
            ],
        };
        let joined = pruned_tbl.hash_join_str(&right, "symbol").expect("join");
        assert_eq!(joined.row_count(), 100);
        assert!(joined.column("tier").is_some());
    }

    #[test]
    fn utf8_view_default_push_and_null_validity_backfill() {
        let mut col = Utf8ViewColumn::default();
        col.push("alpha");
        col.push("this string is longer than twelve bytes for out-of-line buffer");
        col.push_null();
        col.push("beta");

        assert_eq!(col.len(), 4);
        assert!(col.is_valid(0));
        assert!(col.is_valid(1));
        assert!(!col.is_valid(2));
        assert!(col.is_valid(3));
        let mut ibuf = [0u8; 12];
        assert_eq!(col.as_str(0, &mut ibuf), Some("alpha"));
        assert_eq!(
            col.as_str(1, &mut ibuf),
            Some("this string is longer than twelve bytes for out-of-line buffer")
        );
        assert_eq!(col.as_str(2, &mut ibuf), None);
        assert_eq!(col.as_str(3, &mut ibuf), Some("beta"));
        assert_eq!(col.as_str(99, &mut ibuf), None);
        assert!(!col.eq_at(2, ""));
    }
}
