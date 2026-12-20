#![forbid(unsafe_code)]

//! Runtime support for `std::cli` (`derive(Cli, Mcp)`): static & dynamic shell completions,
//! auto-manpages, and JSON-RPC 2.0 MCP server handling (`--mcp-serve`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliCommandSpec {
    pub name: String,
    pub about: String,
    pub flags: Vec<CliFlag>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliFlag {
    pub name: String,
    pub ty: String,
    pub required: bool,
    pub default: Option<String>,
}

impl CliCommandSpec {
    #[must_use]
    pub fn render_help(&self) -> String {
        let mut out = format!("{}\n\n{}\n\nOPTIONS:\n", self.name, self.about);
        for f in &self.flags {
            let req = if f.required { " (required)" } else { "" };
            let def = f
                .default
                .as_ref()
                .map(|d| format!(" [default: {d}]"))
                .unwrap_or_default();
            out.push_str(&format!("  --{} <{}>{req}{def}\n", f.name, f.ty));
        }
        out.push_str("  --completions <bash|zsh|fish|nushell|powershell>\n");
        out.push_str("  --mcp-serve    Run as a JSON-RPC 2.0 MCP server on stdio\n");
        out
    }

    #[must_use]
    pub fn render_completions(&self, shell: &str) -> String {
        let flag_words: Vec<String> = self.flags.iter().map(|f| format!("--{}", f.name)).collect();
        let joined = flag_words.join(" ");
        match shell {
            "bash" => format!(
                "_{name}_completions() {{\n  COMPREPLY=( $(compgen -W \"{joined} --help --mcp-serve\" -- \"${{COMP_WORDS[COMP_CWORD]}}\") )\n}}\ncomplete -F _{name}_completions {name}\n",
                name = self.name
            ),
            "zsh" => format!(
                "#compdef {name}\n_arguments {}\n",
                flag_words
                    .iter()
                    .map(|f| format!("'{f}[option]'"))
                    .collect::<Vec<_>>()
                    .join(" "),
                name = self.name
            ),
            "fish" => flag_words
                .iter()
                .map(|f| {
                    format!(
                        "complete -c {} -l {}",
                        self.name,
                        f.trim_start_matches("--")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
            "nushell" => format!(
                "export extern \"{name}\" [\n{}\n]\n",
                self.flags
                    .iter()
                    .map(|f| format!("  --{}: string", f.name))
                    .collect::<Vec<_>>()
                    .join("\n"),
                name = self.name
            ),
            "powershell" => format!(
                "Register-ArgumentCompleter -Native -CommandName '{name}' -ScriptBlock {{ param($w) @({opts}) }}\n",
                name = self.name,
                opts = flag_words
                    .iter()
                    .map(|f| format!("'{f}'"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            _ => format!("# unsupported shell `{shell}`\n"),
        }
    }

    #[must_use]
    pub fn render_manpage(&self) -> String {
        let mut out = format!(
            ".TH {} 1\n.SH NAME\n{} \\- {}\n.SH OPTIONS\n",
            self.name.to_uppercase(),
            self.name,
            self.about
        );
        for f in &self.flags {
            out.push_str(&format!(".TP\n.B --{}\nType: {}\n", f.name, f.ty));
        }
        out
    }

    /// Handle a single JSON-RPC 2.0 MCP request (`initialize`, `tools/list`, `tools/call`).
    #[must_use]
    pub fn handle_mcp_request(&self, req: &Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": { "name": self.name, "version": "0.1.0" },
                    "capabilities": { "tools": {} }
                }
            }),
            "tools/list" => {
                let mut props = serde_json::Map::new();
                let mut required = Vec::new();
                for f in &self.flags {
                    props.insert(f.name.clone(), json!({ "type": "string" }));
                    if f.required {
                        required.push(json!(f.name));
                    }
                }
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{
                            "name": self.name,
                            "description": self.about,
                            "inputSchema": {
                                "type": "object",
                                "properties": props,
                                "required": required
                            }
                        }]
                    }
                })
            }
            "tools/call" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": format!("invoked tool `{}` with args {}", self.name, req["params"]["arguments"])
                    }]
                }
            }),
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_mcp_and_completions_work() {
        let spec = CliCommandSpec {
            name: "tk-grep".to_string(),
            about: "Fast Tektite grep".to_string(),
            flags: vec![
                CliFlag {
                    name: "pattern".to_string(),
                    ty: "Str".to_string(),
                    required: true,
                    default: None,
                },
                CliFlag {
                    name: "root".to_string(),
                    ty: "Path".to_string(),
                    required: false,
                    default: Some(".".to_string()),
                },
            ],
        };
        assert!(spec.render_completions("bash").contains("--pattern"));
        assert!(spec.render_completions("nushell").contains("--root"));
        assert!(spec.render_manpage().contains(".TH TK-GREP 1"));

        let list_resp = spec.handle_mcp_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list"
        }));
        assert_eq!(list_resp["result"]["tools"][0]["name"], "tk-grep");
    }
}
