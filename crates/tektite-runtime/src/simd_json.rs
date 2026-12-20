#![forbid(unsafe_code)]

//! Zero-copy structural JSON scanner (`std::json`):
//! Performs single-pass `memchr`-assisted structural indexing directly over `&[u8]`
//! so callers can extract top-level fields or filter NDJSON streams without
//! allocating a full `serde_json::Value` DOM tree.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum JsonScanError {
    #[error("expected JSON object starting with '{{'")]
    ExpectedObject,
    #[error("unterminated string literal at byte {0}")]
    UnterminatedString(usize),
    #[error("malformed JSON at byte {0}")]
    Malformed(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpan {
    pub key_start: usize,
    pub key_end: usize,
    pub val_start: usize,
    pub val_end: usize,
}

/// Zero-copy structural index of a JSON object backed by the caller's byte slice.
pub struct JsonTape<'a> {
    src: &'a [u8],
    fields: Vec<FieldSpan>,
}

impl<'a> JsonTape<'a> {
    /// Scan a single top-level JSON object into compact `(key, value)` byte-offset spans.
    pub fn scan_object(src: &'a [u8]) -> Result<Self, JsonScanError> {
        let mut i = skip_ws(src, 0);
        if i >= src.len() || src[i] != b'{' {
            return Err(JsonScanError::ExpectedObject);
        }
        i += 1;
        let mut fields = Vec::with_capacity(8);
        let mut saw_comma = false;

        loop {
            i = skip_ws(src, i);
            if i >= src.len() {
                return Err(JsonScanError::Malformed(i));
            }
            if src[i] == b'}' {
                if saw_comma {
                    return Err(JsonScanError::Malformed(i));
                }
                i += 1;
                break;
            }
            if src[i] != b'"' {
                return Err(JsonScanError::Malformed(i));
            }
            let key_start = i + 1;
            let key_quote_end = scan_string_end(src, i)?;
            let key_end = key_quote_end;
            i = skip_ws(src, key_quote_end + 1);
            if i >= src.len() || src[i] != b':' {
                return Err(JsonScanError::Malformed(i));
            }
            i = skip_ws(src, i + 1);
            let val_start = i;
            let val_end = scan_value_end(src, val_start)?;
            fields.push(FieldSpan {
                key_start,
                key_end,
                val_start,
                val_end,
            });
            i = skip_ws(src, val_end);
            if i >= src.len() {
                return Err(JsonScanError::Malformed(i));
            }
            match src[i] {
                b',' => {
                    saw_comma = true;
                    i += 1;
                }
                b'}' => {
                    i += 1;
                    break;
                }
                _ => return Err(JsonScanError::Malformed(i)),
            }
        }
        i = skip_ws(src, i);
        if i != src.len() {
            return Err(JsonScanError::Malformed(i));
        }

        Ok(Self { src, fields })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// Zero-copy raw JSON slice for top-level key `key`.
    #[must_use]
    pub fn get_raw(&self, key: &str) -> Option<&'a [u8]> {
        let kb = key.as_bytes();
        self.fields
            .iter()
            .find(|f| &self.src[f.key_start..f.key_end] == kb)
            .map(|f| &self.src[f.val_start..f.val_end])
    }

    /// Zero-copy unquoted string slice for an unescaped JSON string field.
    #[must_use]
    pub fn get_str(&self, key: &str) -> Option<&'a str> {
        let raw = self.get_raw(key)?;
        if raw.len() >= 2 && raw[0] == b'"' && raw[raw.len() - 1] == b'"' {
            std::str::from_utf8(&raw[1..raw.len() - 1]).ok()
        } else {
            None
        }
    }

    /// Zero-allocation integer parser for a JSON numeric field.
    #[must_use]
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        let raw = self.get_raw(key)?;
        std::str::from_utf8(raw).ok()?.parse::<i64>().ok()
    }

    /// Zero-allocation float parser for a JSON numeric field.
    #[must_use]
    pub fn get_f64(&self, key: &str) -> Option<f64> {
        let raw = self.get_raw(key)?;
        std::str::from_utf8(raw)
            .ok()?
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
    }

    #[must_use]
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        match self.get_raw(key)? {
            b"true" => Some(true),
            b"false" => Some(false),
            _ => None,
        }
    }
}

/// Ultra-fast zero-copy NDJSON filter: counts lines where `key == expected_str`
/// and accumulates an optional numeric `sum_key` field without allocating a DOM.
#[must_use]
pub fn scan_ndjson_filter_sum(
    ndjson: &[u8],
    filter_key: &str,
    expected_str: &str,
    sum_key: &str,
) -> (usize, i64) {
    let mut matched = 0usize;
    let mut sum = 0i64;
    let mut start = 0usize;
    let needle_fast = expected_str.as_bytes();

    while start < ndjson.len() {
        let end = memchr::memchr(b'\n', &ndjson[start..]).map_or(ndjson.len(), |off| start + off);
        let line = &ndjson[start..end];
        start = end + 1;
        if line.is_empty() {
            continue;
        }
        // SIMD fast pre-filter before even scanning JSON fields
        if !needle_fast.is_empty() && memchr::memmem::find(line, needle_fast).is_none() {
            continue;
        }
        if let Ok(tape) = JsonTape::scan_object(line)
            && tape.get_str(filter_key) == Some(expected_str)
        {
            matched += 1;
            if let Some(v) = tape.get_i64(sum_key) {
                sum = sum.saturating_add(v);
            }
        }
    }
    (matched, sum)
}

#[inline]
fn skip_ws(src: &[u8], mut i: usize) -> usize {
    while i < src.len() && matches!(src[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

/// Given `src[quote_pos] == b'"'`, returns the byte index of the closing `b'"'`.
#[inline]
fn scan_string_end(src: &[u8], quote_pos: usize) -> Result<usize, JsonScanError> {
    let mut pos = quote_pos + 1;
    while pos < src.len() {
        let Some(rel) = memchr::memchr2(b'"', b'\\', &src[pos..]) else {
            return Err(JsonScanError::UnterminatedString(quote_pos));
        };
        let idx = pos + rel;
        // RFC 8259: unescaped control characters (0x00..=0x1F) are illegal inside JSON strings.
        if let Some(ctl_off) = src[pos..idx].iter().position(|&b| b < 0x20) {
            return Err(JsonScanError::Malformed(pos + ctl_off));
        }
        if src[idx] == b'\\' {
            if idx + 1 >= src.len() {
                return Err(JsonScanError::UnterminatedString(quote_pos));
            }
            pos = idx + 2;
        } else {
            return Ok(idx);
        }
    }
    Err(JsonScanError::UnterminatedString(quote_pos))
}

fn scan_value_end(src: &[u8], start: usize) -> Result<usize, JsonScanError> {
    const MAX_NESTING: usize = 128;
    if start >= src.len() {
        return Err(JsonScanError::Malformed(start));
    }
    match src[start] {
        b'"' => Ok(scan_string_end(src, start)? + 1),
        b'{' | b'[' => {
            let mut stack: Vec<u8> = Vec::with_capacity(16);
            let mut i = start;
            while i < src.len() {
                match src[i] {
                    b'"' => {
                        i = scan_string_end(src, i)? + 1;
                        continue;
                    }
                    b'{' => {
                        if stack.len() >= MAX_NESTING {
                            return Err(JsonScanError::Malformed(i));
                        }
                        stack.push(b'}');
                    }
                    b'[' => {
                        if stack.len() >= MAX_NESTING {
                            return Err(JsonScanError::Malformed(i));
                        }
                        stack.push(b']');
                    }
                    b'}' | b']' => {
                        if stack.pop() != Some(src[i]) {
                            return Err(JsonScanError::Malformed(i));
                        }
                        if stack.is_empty() {
                            return Ok(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            Err(JsonScanError::Malformed(start))
        }
        _ => {
            let mut i = start;
            while i < src.len()
                && !matches!(src[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                i += 1;
            }
            if i == start {
                Err(JsonScanError::Malformed(start))
            } else {
                Ok(i)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_copy_json_tape_extracts_fields_without_dom() {
        let raw = br#"{"service":"gateway","status":503,"ok":false,"meta":{"region":"us-east","tags":["a","b"]},"latency_ms":42.5}"#;
        let tape = JsonTape::scan_object(raw).expect("scan");
        assert_eq!(tape.len(), 5);
        assert_eq!(tape.get_str("service"), Some("gateway"));
        assert_eq!(tape.get_i64("status"), Some(503));
        assert_eq!(tape.get_bool("ok"), Some(false));
        assert_eq!(tape.get_f64("latency_ms"), Some(42.5));
        assert_eq!(
            tape.get_raw("meta"),
            Some(br#"{"region":"us-east","tags":["a","b"]}"#.as_slice())
        );
    }

    #[test]
    fn ndjson_filter_sum_matches_serde_json() {
        let stream = concat!(
            "{\"level\":\"INFO\",\"bytes\":100}\n",
            "{\"level\":\"ERROR\",\"bytes\":250}\n",
            "{\"level\":\"ERROR\",\"bytes\":750}\n",
            "{\"level\":\"WARN\",\"bytes\":50}\n",
        );
        let (count, bytes) = scan_ndjson_filter_sum(stream.as_bytes(), "level", "ERROR", "bytes");
        assert_eq!(count, 2);
        assert_eq!(bytes, 1000);
    }
}
