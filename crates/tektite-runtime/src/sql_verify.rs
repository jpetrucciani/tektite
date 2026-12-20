#![forbid(unsafe_code)]

//! Compile-time static SQL schema & query verifier (`sql!"SELECT ..."`).
//!
//! Validates `SELECT` / `INSERT` / `UPDATE` / `DELETE` table names, column names,
//! and `?` positional parameter bindings against declared `CREATE TABLE` DDL schemas
//! before a single query hits SQLite at runtime.

use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SqlVerifyError {
    #[error("unknown SQL table `{table}` (known tables: {known})")]
    UnknownTable { table: String, known: String },
    #[error("unknown column `{column}` on table `{table}`")]
    UnknownColumn { table: String, column: String },
    #[error(
        "parameter count mismatch: query has {expected} `?` placeholders, got {actual} bindings"
    )]
    ParamCountMismatch { expected: usize, actual: usize },
    #[error("unrecognized SQL statement: `{0}`")]
    UnsupportedStatement(String),
}

#[derive(Debug, Default, Clone)]
pub struct SqlSchema {
    tables: BTreeMap<String, BTreeSet<String>>,
}

impl SqlSchema {
    /// Parse one or more `CREATE TABLE [IF NOT EXISTS] name (col type, ...)` statements.
    #[must_use]
    pub fn parse_ddl(ddl: &str) -> Self {
        let mut schema = Self::default();
        for stmt in ddl.split(';') {
            let trimmed = stmt.trim();
            let upper = trimmed.to_ascii_uppercase();
            if !upper.starts_with("CREATE TABLE") {
                continue;
            }
            let Some(open_paren) = trimmed.find('(') else {
                continue;
            };
            let Some(close_paren) = trimmed.rfind(')') else {
                continue;
            };
            if close_paren <= open_paren {
                continue;
            }
            let header = trimmed[..open_paren].trim();
            let table_name = header
                .split_whitespace()
                .next_back()
                .unwrap_or("")
                .trim_matches(|c| c == '"' || c == '`' || c == '[' || c == ']')
                .to_ascii_lowercase();
            if table_name.is_empty() {
                continue;
            }
            let cols_body = &trimmed[open_paren + 1..close_paren];
            let mut cols = BTreeSet::new();
            for part in cols_body.split(',') {
                let col_tok = part.split_whitespace().next().unwrap_or("");
                let col_upper = col_tok.to_ascii_uppercase();
                if col_tok.is_empty()
                    || matches!(
                        col_upper.as_str(),
                        "PRIMARY" | "FOREIGN" | "UNIQUE" | "CHECK" | "CONSTRAINT"
                    )
                {
                    continue;
                }
                cols.insert(
                    col_tok
                        .trim_matches(|c| c == '"' || c == '`' || c == '[' || c == ']')
                        .to_ascii_lowercase(),
                );
            }
            schema.tables.insert(table_name, cols);
        }
        schema
    }

    #[must_use]
    pub fn table_names(&self) -> Vec<String> {
        self.tables.keys().cloned().collect()
    }

    fn require_table(&self, name: &str) -> Result<&BTreeSet<String>, SqlVerifyError> {
        let key = name.to_ascii_lowercase();
        self.tables
            .get(&key)
            .ok_or_else(|| SqlVerifyError::UnknownTable {
                table: name.to_string(),
                known: self.table_names().join(", "),
            })
    }

    /// Statically verify a SQL query string and expected positional `?` bind count.
    pub fn verify_query(&self, sql: &str, bind_count: usize) -> Result<(), SqlVerifyError> {
        let trimmed = sql.trim().trim_end_matches(';');
        let placeholders = trimmed.bytes().filter(|&b| b == b'?').count();
        if placeholders != bind_count {
            return Err(SqlVerifyError::ParamCountMismatch {
                expected: placeholders,
                actual: bind_count,
            });
        }

        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("SELECT ") {
            let from_idx = upper
                .find(" FROM ")
                .ok_or_else(|| SqlVerifyError::UnsupportedStatement(trimmed.to_string()))?;
            let select_cols = trimmed[7..from_idx].trim();
            let after_from = trimmed[from_idx + 6..].trim();
            let table = after_from
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c| c == '"' || c == '`');
            let cols = self.require_table(table)?;

            for raw_col in select_cols.split(',') {
                let col = extract_column_ident(raw_col);
                if let Some(c) = col
                    && !cols.contains(&c)
                {
                    return Err(SqlVerifyError::UnknownColumn {
                        table: table.to_string(),
                        column: c,
                    });
                }
            }
            self.verify_where_columns(after_from, table, cols)?;
            Ok(())
        } else if upper.starts_with("INSERT INTO ") {
            let rest = trimmed[12..].trim();
            let open_p = rest
                .find('(')
                .ok_or_else(|| SqlVerifyError::UnsupportedStatement(trimmed.to_string()))?;
            let close_p = rest
                .find(')')
                .ok_or_else(|| SqlVerifyError::UnsupportedStatement(trimmed.to_string()))?;
            let table = rest[..open_p].trim().trim_matches(|c| c == '"' || c == '`');
            let cols = self.require_table(table)?;
            for col in rest[open_p + 1..close_p].split(',') {
                let c = col
                    .trim()
                    .trim_matches(|c| c == '"' || c == '`')
                    .to_ascii_lowercase();
                if !c.is_empty() && !cols.contains(&c) {
                    return Err(SqlVerifyError::UnknownColumn {
                        table: table.to_string(),
                        column: c,
                    });
                }
            }
            Ok(())
        } else if upper.starts_with("DELETE FROM ") {
            let rest = trimmed[12..].trim();
            let table = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c| c == '"' || c == '`');
            let cols = self.require_table(table)?;
            self.verify_where_columns(rest, table, cols)?;
            Ok(())
        } else if upper.starts_with("UPDATE ") {
            let rest = trimmed[7..].trim();
            let table = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c| c == '"' || c == '`');
            let cols = self.require_table(table)?;
            self.verify_where_columns(rest, table, cols)?;
            Ok(())
        } else {
            Err(SqlVerifyError::UnsupportedStatement(trimmed.to_string()))
        }
    }

    fn verify_where_columns(
        &self,
        clause: &str,
        table: &str,
        cols: &BTreeSet<String>,
    ) -> Result<(), SqlVerifyError> {
        let upper = clause.to_ascii_uppercase();
        let Some(where_idx) = upper.find(" WHERE ") else {
            return Ok(());
        };
        let mut pred = &clause[where_idx + 7..];
        let pred_upper = pred.to_ascii_uppercase();
        for stop in [" ORDER BY ", " GROUP BY ", " LIMIT "] {
            if let Some(idx) = pred_upper.find(stop) {
                pred = &pred[..idx];
                break;
            }
        }
        // Check identifiers on the left side of `=`, `<`, `>`, `<=`, `>=`, `!=`
        for token_group in pred.split(" AND ").flat_map(|s| s.split(" and ")) {
            let lhs = token_group
                .split(['=', '<', '>', '!'])
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches(|c| c == '(' || c == ')' || c == '"' || c == '`')
                .to_ascii_lowercase();
            if !lhs.is_empty()
                && lhs.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !lhs.chars().all(|c| c.is_ascii_digit())
                && !cols.contains(&lhs)
            {
                return Err(SqlVerifyError::UnknownColumn {
                    table: table.to_string(),
                    column: lhs,
                });
            }
        }
        Ok(())
    }
}

fn extract_column_ident(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed == "*" || trimmed.is_empty() {
        return None;
    }
    // Strip `AS alias`
    let expr = trimmed
        .split_once(" AS ")
        .or_else(|| trimmed.split_once(" as "))
        .map_or(trimmed, |(lhs, _)| lhs.trim());
    // Unwrap aggregate calls like `SUM(qty)` or `COUNT(*)`
    if let Some(open) = expr.find('(')
        && let Some(close) = expr.rfind(')')
    {
        let inner = expr[open + 1..close].trim();
        if inner == "*" || inner.is_empty() {
            return None;
        }
        return Some(
            inner
                .trim_matches(|c| c == '"' || c == '`')
                .to_ascii_lowercase(),
        );
    }
    Some(
        expr.trim_matches(|c| c == '"' || c == '`')
            .to_ascii_lowercase(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_sql_verifier_catches_typos_and_param_mismatches() {
        let schema = SqlSchema::parse_ddl(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER, price REAL);",
        );
        schema
            .verify_query(
                "SELECT id, name, SUM(qty) AS total FROM items WHERE price >= ?",
                1,
            )
            .expect("valid select");
        schema
            .verify_query("INSERT INTO items (name, qty, price) VALUES (?, ?, ?)", 3)
            .expect("valid insert");

        assert!(matches!(
            schema.verify_query("SELECT id, naem FROM items", 0),
            Err(SqlVerifyError::UnknownColumn { column, .. }) if column == "naem"
        ));
        assert!(matches!(
            schema.verify_query("SELECT id FROM itemz", 0),
            Err(SqlVerifyError::UnknownTable { table, .. }) if table == "itemz"
        ));
        assert!(matches!(
            schema.verify_query("SELECT id FROM items WHERE qty > ?", 2),
            Err(SqlVerifyError::ParamCountMismatch {
                expected: 1,
                actual: 2
            })
        ));
    }
}
