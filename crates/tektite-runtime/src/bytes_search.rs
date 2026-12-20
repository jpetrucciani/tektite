#![forbid(unsafe_code)]

//! SIMD byte search and linear-time multi-pattern matching (`std::bytes`, `std::regex`):
//! - `memchr` / `memrchr` / `memmem` SIMD byte & substring primitives.
//! - `MultiLiteralMatcher`: SIMD Teddy / DFA Aho-Corasick multi-literal matcher.
//! - `DfaRegexSet`: Single-pass linear-time multi-regex matcher (immune to ReDoS).

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::bytes::RegexSet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SearchError {
    #[error("Aho-Corasick build error: {0}")]
    AhoCorasick(#[from] aho_corasick::BuildError),
    #[error("RegexSet build error: {0}")]
    Regex(#[from] regex::Error),
}

/// A single byte-offset match returned by multi-literal search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteMatch {
    pub pattern_id: usize,
    pub start: usize,
    pub end: usize,
}

// ---------- SIMD Byte & Substring Primitives (`std::bytes`) ----------

#[must_use]
pub fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    memchr::memchr(needle, haystack)
}

#[must_use]
pub fn rfind_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    memchr::memrchr(needle, haystack)
}

#[must_use]
pub fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

#[must_use]
pub fn count_bytes(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() {
        return 0;
    }
    memchr::memmem::find_iter(haystack, needle).count()
}

#[must_use]
pub fn find_all_bytes(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() {
        return Vec::new();
    }
    memchr::memmem::find_iter(haystack, needle).collect()
}

// ---------- SIMD Aho-Corasick Multi-Literal Matcher ----------

/// Multi-literal leftmost-first SIMD matcher (`aho-corasick` Teddy / DFA).
/// Guaranteed O(n) scan regardless of pattern count.
pub struct MultiLiteralMatcher {
    ac: AhoCorasick,
}

impl MultiLiteralMatcher {
    pub fn new<I, P>(patterns: I) -> Result<Self, SearchError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        let ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .build(patterns)?;
        Ok(Self { ac })
    }

    pub fn new_ascii_case_insensitive<I, P>(patterns: I) -> Result<Self, SearchError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostFirst)
            .build(patterns)?;
        Ok(Self { ac })
    }

    #[must_use]
    pub fn is_match(&self, haystack: &[u8]) -> bool {
        self.ac.is_match(haystack)
    }

    #[must_use]
    pub fn count_matches(&self, haystack: &[u8]) -> usize {
        self.ac.find_iter(haystack).count()
    }

    #[must_use]
    pub fn find_all(&self, haystack: &[u8]) -> Vec<ByteMatch> {
        self.ac
            .find_iter(haystack)
            .map(|m| ByteMatch {
                pattern_id: m.pattern().as_usize(),
                start: m.start(),
                end: m.end(),
            })
            .collect()
    }

    #[must_use]
    pub fn replace_all_bytes<B: AsRef<[u8]>>(
        &self,
        haystack: &[u8],
        replacements: &[B],
    ) -> Vec<u8> {
        self.ac.replace_all_bytes(haystack, replacements)
    }
}

// ---------- Linear-Time DFA RegexSet (ReDoS-Immune) ----------

/// Single-pass DFA multi-regex matcher over raw byte slices.
pub struct DfaRegexSet {
    set: RegexSet,
}

impl DfaRegexSet {
    pub fn compile<I, S>(patterns: I) -> Result<Self, SearchError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Ok(Self {
            set: RegexSet::new(patterns)?,
        })
    }

    #[must_use]
    pub fn is_match(&self, haystack: &[u8]) -> bool {
        self.set.is_match(haystack)
    }

    /// Returns indices of every pattern that matched in a single linear pass.
    #[must_use]
    pub fn matching_ids(&self, haystack: &[u8]) -> Vec<usize> {
        self.set.matches(haystack).into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_bytes_and_aho_corasick_work() {
        let data = b"ERROR auth failed; WARN retry; CRITICAL disk full; ERROR timeout";
        assert_eq!(find_byte(data, b';'), Some(17));
        assert_eq!(rfind_byte(data, b';'), Some(49));
        assert_eq!(find_bytes(data, b"CRITICAL"), Some(31));
        assert_eq!(count_bytes(data, b"ERROR"), 2);

        let ac = MultiLiteralMatcher::new(["ERROR", "WARN", "CRITICAL"]).expect("ac");
        let hits = ac.find_all(data);
        assert_eq!(hits.len(), 4);
        assert_eq!(hits[0].pattern_id, 0);
        assert_eq!(hits[1].pattern_id, 1);
        assert_eq!(hits[2].pattern_id, 2);
        assert_eq!(hits[3].pattern_id, 0);

        let redacted = ac.replace_all_bytes(data, &[b"[E]", b"[W]", b"[C]"]);
        assert!(find_bytes(&redacted, b"[C] disk full").is_some());
    }

    #[test]
    fn dfa_regex_set_is_linear_and_matches_all() {
        let set = DfaRegexSet::compile([
            r"order_id=[0-9]+",
            r"status=5[0-9]{2}",
            r"(a+)+b", // Classic backtracking ReDoS bomb; DFA handles in linear time
        ])
        .expect("regexset");

        assert_eq!(set.matching_ids(b"order_id=9912 status=503"), vec![0, 1]);
        let redos_input = format!("{}c", "a".repeat(50_000));
        assert!(!set.is_match(redos_input.as_bytes()));
    }
}
