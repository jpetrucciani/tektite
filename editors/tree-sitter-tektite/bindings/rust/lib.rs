//! Tree-sitter grammar bindings for the Tektite programming language (`.tek`).

use tree_sitter_language::LanguageFn;

extern "C" {
    fn tree_sitter_tektite() -> *const ();
}

/// The tree-sitter [`LanguageFn`] for Tektite.
pub const LANGUAGE: LanguageFn = unsafe { LanguageFn::from_raw(tree_sitter_tektite) };

/// The syntax highlighting query for Tektite.
pub const HIGHLIGHTS_QUERY: &str = include_str!("../../queries/highlights.scm");
