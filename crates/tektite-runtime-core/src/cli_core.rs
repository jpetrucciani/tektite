//! Zero-dependency, clap-grade CLI parser, help/manpage renderer, multi-shell completion
//! generator (`bash`, `zsh`, `fish`, `nushell`, `powershell`), `COMPLETE=<shell>` dynamic
//! completions, and `--mcp-serve` JSON-RPC 2.0 server — compiled directly into every
//! standalone Tektite binary (including ~600 KiB static musl ELFs!).

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

/// Value kind accepted by a CLI argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgKind {
    /// Boolean flag (`--local`, `-l`).
    Flag,
    /// Repeatable count flag (`-v`, `-vvv` -> `3`).
    Count,
    /// String option (`--mount <DIR>`).
    Str,
    /// Integer option (`--port <INT>`), validated at parse time.
    Int,
    /// File/directory path option (hints shell completers to complete file paths).
    Path,
}

/// Specification of a single flag, option, or positional argument.
#[derive(Debug, Clone)]
pub struct ArgDef {
    pub name: String,
    pub short: Option<char>,
    pub kind: ArgKind,
    pub help: String,
    pub default: Option<String>,
    pub required: bool,
    pub multiple: bool,
    pub env: Option<String>,
    pub choices: Vec<String>,
    pub positional: bool,
}

/// Specification of a CLI command or subcommand.
#[derive(Debug, Clone)]
pub struct CommandDef {
    pub name: String,
    pub version: String,
    pub about: String,
    pub args: Vec<ArgDef>,
    pub subcommands: Vec<CommandDef>,
    pub allow_passthrough: bool,
    pub passthrough_help: String,
}

/// Result of parsing CLI arguments against a `CommandDef`.
#[derive(Debug, Clone)]
pub struct ParsedMatches {
    /// Subcommand selected (empty if root command).
    pub subcommand: String,
    /// Scalar values by canonical arg name (with `_` and `-` normalized).
    pub values: BTreeMap<String, String>,
    /// Multi-value lists by canonical arg name.
    pub multi_values: BTreeMap<String, Vec<String>>,
    /// Boolean presence / count by canonical arg name.
    pub counts: BTreeMap<String, i64>,
    /// Positional arguments after `--`.
    pub passthrough: Vec<String>,
    /// If `true`, a built-in action (`--help`, `--version`, `--completions`, `--manpage`,
    /// `--mcp-serve`, or parse error) already printed output and the app should exit with `exit_code`.
    pub handled: bool,
    /// Exit code to return when `handled` is true (`0` for help/version/completions, `2` for parse error).
    pub exit_code: i64,
    /// Captured output (for programmatic testing or direct printing).
    pub output: String,
    /// Non-empty when parsing failed.
    pub error: String,
}

// Share key normalization across parsing, help and shell completion code in CLI binaries.
#[inline(never)]
fn norm_key(s: &str) -> String {
    s.trim().replace('_', "-")
}

impl CommandDef {
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        version: impl Into<String>,
        about: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
            about: about.into(),
            args: Vec::new(),
            subcommands: Vec::new(),
            allow_passthrough: false,
            passthrough_help: String::new(),
        }
    }

    pub fn add_arg(&mut self, arg: ArgDef) {
        self.args.push(arg);
    }

    pub fn arg_mut(&mut self, name: &str) -> Option<&mut ArgDef> {
        let key = norm_key(name);
        self.args.iter_mut().find(|a| norm_key(&a.name) == key)
    }

    pub fn find_subcmd(&self, name: &str) -> Option<&CommandDef> {
        self.subcommands.iter().find(|s| s.name == name)
    }

    pub fn find_subcmd_mut(&mut self, name: &str) -> Option<&mut CommandDef> {
        self.subcommands.iter_mut().find(|s| s.name == name)
    }

    /// Render clap-style `--help` output.
    #[must_use]
    pub fn render_help(&self, parent_prefix: Option<&str>) -> String {
        let full_name = match parent_prefix {
            Some(p) if !p.is_empty() => format!("{p} {}", self.name),
            _ => self.name.clone(),
        };
        let mut out = String::new();
        if !self.about.is_empty() {
            out.push_str(&self.about);
            out.push_str("\n\n");
        }

        // Usage line
        out.push_str(&format!("Usage: {full_name}"));
        if self.args.iter().any(|a| !a.positional) {
            out.push_str(" [OPTIONS]");
        }
        for p in self.args.iter().filter(|a| a.positional) {
            if p.required {
                out.push_str(&format!(" <{}>", p.name.to_uppercase()));
            } else {
                out.push_str(&format!(" [{}]", p.name.to_uppercase()));
            }
        }
        if !self.subcommands.is_empty() {
            out.push_str(" [COMMAND]");
        }
        if self.allow_passthrough {
            out.push_str(" [-- <COMMAND>...]");
        }
        out.push('\n');

        // Positionals
        let positionals: Vec<&ArgDef> = self.args.iter().filter(|a| a.positional).collect();
        if !positionals.is_empty() {
            out.push_str("\nArguments:\n");
            for p in positionals {
                let tag = if p.required {
                    format!("<{}>", p.name.to_uppercase())
                } else {
                    format!("[{}]", p.name.to_uppercase())
                };
                out.push_str(&format!("  {tag:<22} {}\n", format_arg_meta(p)));
            }
        }

        // Subcommands
        if !self.subcommands.is_empty() {
            out.push_str("\nCommands:\n");
            for sub in &self.subcommands {
                out.push_str(&format!("  {:<22} {}\n", sub.name, sub.about));
            }
            out.push_str(&format!("  {:<22} Print help for a subcommand\n", "help"));
        }

        // Options
        out.push_str("\nOptions:\n");
        for a in self.args.iter().filter(|a| !a.positional) {
            let short_part = a
                .short
                .map(|c| format!("-{c}, "))
                .unwrap_or_else(|| "    ".to_string());
            let long = norm_key(&a.name);
            let val_part = match a.kind {
                ArgKind::Flag | ArgKind::Count => String::new(),
                ArgKind::Int => format!(" <{}>", long.to_uppercase()),
                ArgKind::Path => " <PATH>".to_string(),
                ArgKind::Str => format!(" <{}>", long.to_uppercase()),
            };
            let left = format!("{short_part}--{long}{val_part}");
            out.push_str(&format!("  {left:<28} {}\n", format_arg_meta(a)));
        }
        out.push_str(&format!(
            "  {:<28} Generate shell completions [possible values: bash, zsh, fish, nushell, powershell]\n",
            "    --completions <SHELL>"
        ));
        out.push_str(&format!("  {:<28} Print roff manpage\n", "    --manpage"));
        out.push_str(&format!(
            "  {:<28} Run as a JSON-RPC 2.0 MCP tool server on stdio\n",
            "    --mcp-serve"
        ));
        out.push_str(&format!("  {:<28} Print help\n", "-h, --help"));
        if !self.version.is_empty() {
            out.push_str(&format!("  {:<28} Print version\n", "-V, --version"));
        }
        if self.allow_passthrough && !self.passthrough_help.is_empty() {
            out.push_str(&format!(
                "\nPassthrough (`--`):\n  {}\n",
                self.passthrough_help
            ));
        }
        out
    }

    /// Generate install-ready shell completions for `bash`, `zsh`, `fish`, `nushell`, `powershell`.
    #[must_use]
    pub fn render_completions(&self, shell: &str) -> String {
        match shell.to_ascii_lowercase().as_str() {
            "bash" => self.render_bash_completions(),
            "zsh" => self.render_zsh_completions(),
            "fish" => self.render_fish_completions(),
            "nushell" | "nu" => self.render_nushell_completions(),
            "powershell" | "pwsh" => self.render_powershell_completions(),
            other => format!(
                "# unsupported shell `{other}` (expected: bash, zsh, fish, nushell, powershell)\n"
            ),
        }
    }

    fn all_opt_words(&self) -> Vec<String> {
        let mut words = Vec::new();
        for a in self.args.iter().filter(|a| !a.positional) {
            if let Some(c) = a.short {
                words.push(format!("-{c}"));
            }
            words.push(format!("--{}", norm_key(&a.name)));
        }
        words.extend(
            [
                "-h",
                "--help",
                "-V",
                "--version",
                "--completions",
                "--manpage",
                "--mcp-serve",
            ]
            .into_iter()
            .map(String::from),
        );
        words
    }

    fn render_bash_completions(&self) -> String {
        let fn_name = self.name.replace('-', "_");
        let root_opts = self.all_opt_words().join(" ");
        let sub_names: Vec<&str> = self.subcommands.iter().map(|s| s.name.as_str()).collect();
        let root_words = if sub_names.is_empty() {
            root_opts.clone()
        } else {
            format!("{} {root_opts}", sub_names.join(" "))
        };

        let mut choice_cases = String::new();
        for a in self
            .args
            .iter()
            .filter(|a| !a.positional && !a.choices.is_empty())
        {
            let pat = match a.short {
                Some(c) => format!("-{c}|--{}", norm_key(&a.name)),
                None => format!("--{}", norm_key(&a.name)),
            };
            choice_cases.push_str(&format!(
                "        {pat})\n            COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )\n            return 0\n            ;;\n",
                a.choices.join(" ")
            ));
        }
        choice_cases.push_str(
            "        --completions)\n            COMPREPLY=( $(compgen -W \"bash zsh fish nushell powershell\" -- \"$cur\") )\n            return 0\n            ;;\n",
        );

        let mut sub_cases = String::new();
        for sub in &self.subcommands {
            let sub_opts = sub.all_opt_words().join(" ");
            sub_cases.push_str(&format!(
                "            {})\n                COMPREPLY=( $(compgen -W \"{sub_opts}\" -- \"$cur\") )\n                return 0\n                ;;\n",
                sub.name
            ));
        }

        let mut out = format!(
            "# bash completion for {name}\n_{fn_name}_completions() {{\n    local cur prev cmd\n    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n    prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"\n    case \"$prev\" in\n{choice_cases}    esac\n",
            name = self.name
        );
        if !self.subcommands.is_empty() {
            out.push_str(&format!(
                "    if [[ $COMP_CWORD -ge 2 ]]; then\n        cmd=\"${{COMP_WORDS[1]}}\"\n        case \"$cmd\" in\n{sub_cases}        esac\n    fi\n"
            ));
        }
        out.push_str(&format!(
            "    COMPREPLY=( $(compgen -W \"{root_words}\" -- \"$cur\") )\n}}\ncomplete -F _{fn_name}_completions -o bashdefault -o default {name}\n",
            name = self.name
        ));
        out
    }

    fn render_zsh_completions(&self) -> String {
        let fn_name = self.name.replace('-', "_");
        let mut out = format!("#compdef {name}\n\n_{fn_name}() {{\n", name = self.name);
        if !self.subcommands.is_empty() {
            out.push_str("    local -a commands\n    commands=(\n");
            for sub in &self.subcommands {
                out.push_str(&format!(
                    "        '{}:{}'\n",
                    sub.name,
                    escape_zsh(&sub.about)
                ));
            }
            out.push_str("    )\n");
        }
        out.push_str("    _arguments -s \\\n");
        for a in self.args.iter().filter(|a| !a.positional) {
            let long = norm_key(&a.name);
            let desc = escape_zsh(&a.help);
            let val_spec = match a.kind {
                ArgKind::Flag | ArgKind::Count => String::new(),
                ArgKind::Path => ":path:_files".to_string(),
                ArgKind::Str | ArgKind::Int => {
                    if !a.choices.is_empty() {
                        format!(":{long}:({})", a.choices.join(" "))
                    } else {
                        format!(":{long}: ")
                    }
                }
            };
            if let Some(c) = a.short {
                out.push_str(&format!(
                    "        '(-{c} --{long})'{{-{c},--{long}}}'[{desc}]{val_spec}' \\\n"
                ));
            } else {
                out.push_str(&format!("        '--{long}[{desc}]{val_spec}' \\\n"));
            }
        }
        out.push_str(
            "        '--completions[Generate shell completions]:shell:(bash zsh fish nushell powershell)' \\\n",
        );
        out.push_str("        '--manpage[Print roff manpage]' \\\n");
        out.push_str("        '--mcp-serve[Run as MCP server on stdio]' \\\n");
        out.push_str("        '(-h --help)'{-h,--help}'[Print help]' \\\n");
        if !self.version.is_empty() {
            out.push_str("        '(-V --version)'{-V,--version}'[Print version]' \\\n");
        }
        if !self.subcommands.is_empty() {
            out.push_str("        '1: :->cmds' \\\n        '*::arg:->args'\n");
            out.push_str(
                "    case $state in\n        cmds)\n            _describe -t commands 'command' commands\n            ;;\n    esac\n",
            );
        } else {
            out.push_str("        '*:file:_files'\n");
        }
        out.push_str(&format!("}}\n\n_{fn_name} \"$@\"\n"));
        out
    }

    fn render_fish_completions(&self) -> String {
        let mut out = format!("# fish completions for {}\n", self.name);
        let root_cond = if self.subcommands.is_empty() {
            String::new()
        } else {
            " -n '__fish_use_subcommand'".to_string()
        };
        for a in self.args.iter().filter(|a| !a.positional) {
            let long = norm_key(&a.name);
            let short = a.short.map(|c| format!(" -s {c}")).unwrap_or_default();
            let req_arg = if matches!(a.kind, ArgKind::Flag | ArgKind::Count) {
                ""
            } else {
                " -r"
            };
            let choices = if a.choices.is_empty() {
                String::new()
            } else {
                format!(" -f -a '{}'", a.choices.join(" "))
            };
            out.push_str(&format!(
                "complete -c {}{root_cond}{short} -l {long}{req_arg}{choices} -d '{}'\n",
                self.name,
                a.help.replace('\'', "\\'")
            ));
        }
        out.push_str(&format!(
            "complete -c {}{root_cond} -l completions -r -f -a 'bash zsh fish nushell powershell' -d 'Generate shell completions'\n",
            self.name
        ));
        out.push_str(&format!(
            "complete -c {}{root_cond} -l manpage -d 'Print roff manpage'\n",
            self.name
        ));
        out.push_str(&format!(
            "complete -c {}{root_cond} -s h -l help -d 'Print help'\n",
            self.name
        ));
        if !self.version.is_empty() {
            out.push_str(&format!(
                "complete -c {}{root_cond} -s V -l version -d 'Print version'\n",
                self.name
            ));
        }
        for sub in &self.subcommands {
            out.push_str(&format!(
                "complete -c {} -n '__fish_use_subcommand' -f -a '{}' -d '{}'\n",
                self.name,
                sub.name,
                sub.about.replace('\'', "\\'")
            ));
            for a in sub.args.iter().filter(|a| !a.positional) {
                let long = norm_key(&a.name);
                let short = a.short.map(|c| format!(" -s {c}")).unwrap_or_default();
                let req_arg = if matches!(a.kind, ArgKind::Flag | ArgKind::Count) {
                    ""
                } else {
                    " -r"
                };
                out.push_str(&format!(
                    "complete -c {} -n '__fish_seen_subcommand_from {}'{short} -l {long}{req_arg} -d '{}'\n",
                    self.name,
                    sub.name,
                    a.help.replace('\'', "\\'")
                ));
            }
        }
        out
    }

    fn render_nushell_completions(&self) -> String {
        let mut out = format!("# nushell completions for {}\n", self.name);
        out.push_str(&format!("export extern \"{}\" [\n", self.name));
        for a in self.args.iter().filter(|a| !a.positional) {
            let long = norm_key(&a.name);
            let short = a.short.map(|c| format!("(-{c})")).unwrap_or_default();
            let ty = match a.kind {
                ArgKind::Flag | ArgKind::Count => String::new(),
                ArgKind::Int => ": int".to_string(),
                ArgKind::Path => ": path".to_string(),
                ArgKind::Str => ": string".to_string(),
            };
            out.push_str(&format!("  --{long}{short}{ty} # {}\n", a.help));
        }
        out.push_str("  --completions: string # Generate shell completions\n");
        out.push_str("  --manpage # Print roff manpage\n");
        out.push_str("  --help(-h) # Print help\n");
        if !self.version.is_empty() {
            out.push_str("  --version(-V) # Print version\n");
        }
        out.push_str("]\n");
        for sub in &self.subcommands {
            out.push_str(&format!(
                "\nexport extern \"{} {}\" [\n",
                self.name, sub.name
            ));
            for a in sub.args.iter().filter(|a| !a.positional) {
                let long = norm_key(&a.name);
                let short = a.short.map(|c| format!("(-{c})")).unwrap_or_default();
                let ty = match a.kind {
                    ArgKind::Flag | ArgKind::Count => String::new(),
                    ArgKind::Int => ": int".to_string(),
                    ArgKind::Path => ": path".to_string(),
                    ArgKind::Str => ": string".to_string(),
                };
                out.push_str(&format!("  --{long}{short}{ty} # {}\n", a.help));
            }
            out.push_str("  --help(-h) # Print help\n]\n");
        }
        out
    }

    fn render_powershell_completions(&self) -> String {
        let mut items: Vec<String> = self
            .all_opt_words()
            .into_iter()
            .map(|w| format!("'{w}'"))
            .collect();
        for sub in &self.subcommands {
            items.push(format!("'{}'", sub.name));
        }
        format!(
            "# PowerShell completions for {name}\nRegister-ArgumentCompleter -Native -CommandName '{name}' -ScriptBlock {{\n    param($wordToComplete, $commandAst, $cursorPosition)\n    @({opts}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n    }}\n}}\n",
            name = self.name,
            opts = items.join(", ")
        )
    }

    /// Generate a standard roff manpage (`.TH`, `.SH NAME`, `.SH SYNOPSIS`, `.SH OPTIONS`, `.SH SUBCOMMANDS`).
    #[must_use]
    pub fn render_manpage(&self) -> String {
        let mut out = format!(
            ".TH {} 1\n.SH NAME\n{} \\- {}\n.SH SYNOPSIS\n.B {}\n[OPTIONS]",
            self.name.to_uppercase(),
            self.name,
            self.about,
            self.name
        );
        for p in self.args.iter().filter(|a| a.positional) {
            out.push_str(&format!(" [{}]", p.name.to_uppercase()));
        }
        if !self.subcommands.is_empty() {
            out.push_str(" [COMMAND]");
        }
        out.push_str("\n.SH OPTIONS\n");
        for a in self.args.iter().filter(|a| !a.positional) {
            let long = norm_key(&a.name);
            let flag = match a.short {
                Some(c) => format!("\\-{c}, \\-\\-{long}"),
                None => format!("\\-\\-{long}"),
            };
            out.push_str(&format!(".TP\n.B {flag}\n{}\n", format_arg_meta(a)));
        }
        out.push_str(".TP\n.B \\-\\-completions <SHELL>\nGenerate shell completions (bash, zsh, fish, nushell, powershell).\n");
        out.push_str(".TP\n.B \\-h, \\-\\-help\nPrint help information.\n");
        if !self.subcommands.is_empty() {
            out.push_str(".SH SUBCOMMANDS\n");
            for sub in &self.subcommands {
                out.push_str(&format!(".TP\n.B {}\n{}\n", sub.name, sub.about));
            }
        }
        out
    }

    /// Handle a minimal JSON-RPC 2.0 MCP stdio loop (zero serde dependency!).
    pub fn serve_mcp_stdio(&self) -> io::Result<()> {
        let stdin = io::stdin();
        let mut stdout = io::stdout();
        for line in stdin.lock().lines() {
            let line = line?;
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let id = extract_json_id(t).unwrap_or_else(|| "1".to_string());
            let resp = if t.contains("\"initialize\"") {
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{{\"name\":\"{}\",\"version\":\"{}\"}},\"capabilities\":{{\"tools\":{{}}}}}}}}",
                    escape_json(&self.name),
                    escape_json(&self.version)
                )
            } else if t.contains("\"tools/list\"") {
                let mut props = Vec::new();
                let mut reqs = Vec::new();
                for a in &self.args {
                    let k = norm_key(&a.name);
                    let jty = match a.kind {
                        ArgKind::Flag => "boolean",
                        ArgKind::Count | ArgKind::Int => "integer",
                        ArgKind::Str | ArgKind::Path => "string",
                    };
                    props.push(format!(
                        "\"{}\":{{\"type\":\"{jty}\",\"description\":\"{}\"}}",
                        escape_json(&k),
                        escape_json(&a.help)
                    ));
                    if a.required {
                        reqs.push(format!("\"{}\"", escape_json(&k)));
                    }
                }
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"tools\":[{{\"name\":\"{}\",\"description\":\"{}\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{{}}},\"required\":[{}]}}}}]}}}}",
                    escape_json(&self.name),
                    escape_json(&self.about),
                    props.join(","),
                    reqs.join(",")
                )
            } else {
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":-32601,\"message\":\"method not found\"}}}}"
                )
            };
            writeln!(stdout, "{resp}")?;
            stdout.flush()?;
        }
        Ok(())
    }

    /// Parse `argv` (excluding `argv[0]`) against this `CommandDef`.
    #[must_use]
    pub fn parse(&self, argv: &[String]) -> ParsedMatches {
        // Dynamic `COMPLETE=<shell>` completion hook (clap CompleteEnv style).
        if let Ok(shell) = std::env::var("COMPLETE")
            && !shell.is_empty()
        {
            return ParsedMatches {
                subcommand: String::new(),
                values: BTreeMap::new(),
                multi_values: BTreeMap::new(),
                counts: BTreeMap::new(),
                passthrough: Vec::new(),
                handled: true,
                exit_code: 0,
                output: self.render_completions(&shell),
                error: String::new(),
            };
        }

        // Check for `help <subcommand>` or active subcommand before options / after global options.
        let mut active_sub: Option<&CommandDef> = None;
        let mut sub_index: Option<usize> = None;
        if !self.subcommands.is_empty() {
            let mut idx = 0;
            while idx < argv.len() {
                let tok = &argv[idx];
                if tok == "--" {
                    break;
                }
                if tok == "help" {
                    if let Some(next) = argv.get(idx + 1)
                        && let Some(sub) = self.find_subcmd(next)
                    {
                        return handled_ok(sub.render_help(Some(&self.name)));
                    }
                    return handled_ok(self.render_help(None));
                }
                if !tok.starts_with('-') {
                    if let Some(sub) = self.find_subcmd(tok) {
                        active_sub = Some(sub);
                        sub_index = Some(idx);
                    }
                    break;
                }
                // Skip option value for root option before subcommand
                if !tok.contains('=') && self.option_takes_value(tok) {
                    idx += 1;
                }
                idx += 1;
            }
        }

        let mut matches = ParsedMatches {
            subcommand: active_sub.map(|s| s.name.clone()).unwrap_or_default(),
            values: BTreeMap::new(),
            multi_values: BTreeMap::new(),
            counts: BTreeMap::new(),
            passthrough: Vec::new(),
            handled: false,
            exit_code: 0,
            output: String::new(),
            error: String::new(),
        };

        // Combined active arg list: subcommand args + root args (so global flags like `--db` work anywhere!).
        let active_cmd = active_sub.unwrap_or(self);
        let mut combined_args: Vec<&ArgDef> = Vec::new();
        if let Some(sub) = active_sub {
            combined_args.extend(sub.args.iter());
        }
        for root_arg in &self.args {
            if !combined_args
                .iter()
                .any(|a| norm_key(&a.name) == norm_key(&root_arg.name))
            {
                combined_args.push(root_arg);
            }
        }

        // Seed defaults & env fallbacks before parsing CLI args (CLI overrides env overrides default).
        for a in &combined_args {
            let key = norm_key(&a.name);
            if let Some(def) = &a.default {
                matches.values.insert(key.clone(), def.clone());
            }
            if let Some(env_name) = &a.env
                && let Ok(val) = std::env::var(env_name)
                && !val.is_empty()
            {
                if matches!(a.kind, ArgKind::Flag | ArgKind::Count) {
                    let truthy = matches!(
                        val.to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    );
                    if truthy {
                        matches.counts.insert(key.clone(), 1);
                        matches.values.insert(key.clone(), "true".to_string());
                    }
                } else {
                    matches.values.insert(key.clone(), val);
                }
            }
        }

        let positionals: Vec<&ArgDef> = active_cmd.args.iter().filter(|a| a.positional).collect();
        let mut pos_idx = 0usize;
        let mut i = 0usize;
        let mut after_double_dash = false;

        while i < argv.len() {
            if Some(i) == sub_index {
                i += 1;
                continue;
            }
            let tok = &argv[i];
            if after_double_dash {
                matches.passthrough.push(tok.clone());
                i += 1;
                continue;
            }
            if tok == "--" {
                after_double_dash = true;
                i += 1;
                continue;
            }

            // Built-in flags
            if tok == "-h" || tok == "--help" {
                let text = match active_sub {
                    Some(sub) => sub.render_help(Some(&self.name)),
                    None => self.render_help(None),
                };
                return handled_ok(text);
            }
            if tok == "-V" || tok == "--version" {
                let ver = if self.version.is_empty() {
                    self.name.clone()
                } else {
                    format!("{} {}", self.name, self.version)
                };
                return handled_ok(format!("{ver}\n"));
            }
            if tok == "--manpage" {
                return handled_ok(self.render_manpage());
            }
            if tok == "--mcp-serve" {
                let _ = self.serve_mcp_stdio();
                return handled_ok(String::new());
            }
            if let Some(shell) = tok.strip_prefix("--completions=") {
                return handled_ok(self.render_completions(shell));
            }
            if tok == "--completions" {
                let Some(shell) = argv.get(i + 1) else {
                    return handled_err(
                        "error: a value is required for '--completions <SHELL>' (bash, zsh, fish, nushell, powershell)",
                    );
                };
                return handled_ok(self.render_completions(shell));
            }

            // Long option (`--foo`, `--foo=bar`, or `--no-foo` to negate an env-enabled bool flag)
            if let Some(rest) = tok.strip_prefix("--") {
                let (raw_name, eq_val) = match rest.split_once('=') {
                    Some((k, v)) => (k, Some(v.to_string())),
                    None => (rest, None),
                };
                let key = norm_key(raw_name);
                if eq_val.is_none()
                    && let Some(pos_key) = key.strip_prefix("no-")
                    && let Some(def) = combined_args.iter().copied().find(|a| {
                        !a.positional
                            && matches!(a.kind, ArgKind::Flag)
                            && norm_key(&a.name) == pos_key
                    })
                {
                    let k = norm_key(&def.name);
                    matches.counts.insert(k.clone(), 0);
                    matches.values.insert(k, "false".to_string());
                    i += 1;
                    continue;
                }
                let Some(def) = combined_args
                    .iter()
                    .copied()
                    .find(|a| !a.positional && norm_key(&a.name) == key)
                else {
                    let suggestion = suggest_flag(&key, &combined_args);
                    let msg = match suggestion {
                        Some(s) => format!(
                            "error: unexpected argument '--{raw_name}' found\n\n  tip: a similar argument exists: '--{s}'"
                        ),
                        None => format!("error: unexpected argument '--{raw_name}' found"),
                    };
                    return handled_err(&msg);
                };
                if let Err(e) = apply_option(def, eq_val, argv, &mut i, &mut matches) {
                    return handled_err(&e);
                }
                i += 1;
                continue;
            }

            // Short option(s) (`-l`, `-lv`, `-m /tmp`, `-m=/tmp`)
            if tok.starts_with('-') && tok.len() > 1 {
                let chars: Vec<char> = tok[1..].chars().collect();
                let mut ci = 0usize;
                while ci < chars.len() {
                    let c = chars[ci];
                    if c == 'h' {
                        let text = match active_sub {
                            Some(sub) => sub.render_help(Some(&self.name)),
                            None => self.render_help(None),
                        };
                        return handled_ok(text);
                    }
                    if c == 'V' {
                        let ver = if self.version.is_empty() {
                            self.name.clone()
                        } else {
                            format!("{} {}", self.name, self.version)
                        };
                        return handled_ok(format!("{ver}\n"));
                    }
                    let Some(def) = combined_args
                        .iter()
                        .copied()
                        .find(|a| !a.positional && a.short == Some(c))
                    else {
                        return handled_err(&format!("error: unexpected argument '-{c}' found"));
                    };
                    if matches!(def.kind, ArgKind::Flag | ArgKind::Count) {
                        let _ = apply_option(def, None, argv, &mut i, &mut matches);
                        ci += 1;
                    } else {
                        // Consume remainder of cluster (e.g. `-m/tmp` or `-m=/tmp`) or next argv
                        let inline = if ci + 1 < chars.len() {
                            let rem: String = chars[ci + 1..].iter().collect();
                            Some(rem.strip_prefix('=').unwrap_or(&rem).to_string())
                        } else {
                            None
                        };
                        if let Err(e) = apply_option(def, inline, argv, &mut i, &mut matches) {
                            return handled_err(&e);
                        }
                        break;
                    }
                }
                i += 1;
                continue;
            }

            // Positional argument
            if let Some(pdef) = positionals.get(pos_idx).copied() {
                if let Err(e) = validate_value(pdef, tok) {
                    return handled_err(&e);
                }
                let key = norm_key(&pdef.name);
                if pdef.multiple {
                    matches
                        .multi_values
                        .entry(key.clone())
                        .or_default()
                        .push(tok.clone());
                    let joined = matches
                        .multi_values
                        .get(&key)
                        .map(|v| v.join(" "))
                        .unwrap_or_default();
                    matches.values.insert(key, joined);
                } else {
                    matches.values.insert(key, tok.clone());
                    pos_idx += 1;
                }
                i += 1;
                continue;
            }

            // If there are subcommands and user typed an unknown subcommand, suggest!
            if !self.subcommands.is_empty() && active_sub.is_none() {
                let sub_names: Vec<String> =
                    self.subcommands.iter().map(|s| s.name.clone()).collect();
                let tip = best_match(tok, &sub_names)
                    .map(|s| format!("\n\n  tip: a similar subcommand exists: '{s}'"))
                    .unwrap_or_default();
                return handled_err(&format!("error: unrecognized subcommand '{tok}'{tip}"));
            }

            // Otherwise treat trailing non-flag words as passthrough if allowed, or error.
            if active_cmd.allow_passthrough || self.allow_passthrough {
                matches.passthrough.push(tok.clone());
                i += 1;
            } else {
                return handled_err(&format!("error: unexpected positional argument '{tok}'"));
            }
        }

        // Validate final resolved values (including env-var values not overridden on CLI)
        for a in &combined_args {
            let key = norm_key(&a.name);
            if let Some(val) = matches.values.get(&key) {
                if a.kind == ArgKind::Int && !val.is_empty() && val.parse::<i64>().is_err() {
                    return handled_err(&format!("error: invalid integer '{val}' for '--{key}'"));
                }
                if !a.choices.is_empty() && !val.is_empty() && !a.choices.iter().any(|c| c == val) {
                    return handled_err(&format!(
                        "error: invalid value '{val}' for '--{key}'\n  [possible values: {}]",
                        a.choices.join(", ")
                    ));
                }
            }
        }

        // Validate required flags & positionals
        for a in &combined_args {
            if !a.required {
                continue;
            }
            let key = norm_key(&a.name);
            let present = matches.values.contains_key(&key)
                || matches.counts.get(&key).copied().unwrap_or(0) > 0;
            if !present {
                let label = if a.positional {
                    format!("<{}>", a.name.to_uppercase())
                } else {
                    format!("--{key}")
                };
                return handled_err(&format!(
                    "error: the following required argument was not provided:\n  {label}"
                ));
            }
        }

        matches
    }

    fn option_takes_value(&self, tok: &str) -> bool {
        if let Some(rest) = tok.strip_prefix("--") {
            let key = norm_key(rest);
            return self
                .args
                .iter()
                .find(|a| !a.positional && norm_key(&a.name) == key)
                .is_some_and(|a| !matches!(a.kind, ArgKind::Flag | ArgKind::Count));
        }
        if let Some(rest) = tok.strip_prefix('-')
            && rest.len() == 1
            && let Some(c) = rest.chars().next()
        {
            return self
                .args
                .iter()
                .find(|a| !a.positional && a.short == Some(c))
                .is_some_and(|a| !matches!(a.kind, ArgKind::Flag | ArgKind::Count));
        }
        false
    }
}

fn apply_option(
    def: &ArgDef,
    inline_val: Option<String>,
    argv: &[String],
    i: &mut usize,
    matches: &mut ParsedMatches,
) -> Result<(), String> {
    let key = norm_key(&def.name);
    match def.kind {
        ArgKind::Flag => {
            matches.counts.insert(key.clone(), 1);
            matches.values.insert(key, "true".to_string());
            Ok(())
        }
        ArgKind::Count => {
            let entry = matches.counts.entry(key.clone()).or_insert(0);
            *entry += 1;
            matches.values.insert(key, entry.to_string());
            Ok(())
        }
        ArgKind::Str | ArgKind::Int | ArgKind::Path => {
            let val = if let Some(v) = inline_val {
                v
            } else if let Some(next) = argv.get(*i + 1) {
                *i += 1;
                next.clone()
            } else {
                return Err(format!(
                    "error: a value is required for '--{key} <{}>' but none was supplied",
                    key.to_uppercase()
                ));
            };
            validate_value(def, &val)?;
            if def.multiple {
                matches
                    .multi_values
                    .entry(key.clone())
                    .or_default()
                    .push(val.clone());
            }
            matches.values.insert(key, val);
            Ok(())
        }
    }
}

fn validate_value(def: &ArgDef, val: &str) -> Result<(), String> {
    let key = norm_key(&def.name);
    if def.kind == ArgKind::Int && val.parse::<i64>().is_err() {
        return Err(format!(
            "error: invalid value '{val}' for '--{key}': expected an integer"
        ));
    }
    if !def.choices.is_empty() && !def.choices.iter().any(|c| c == val) {
        let tip = best_match(val, &def.choices)
            .map(|s| format!("\n\n  tip: a similar value exists: '{s}'"))
            .unwrap_or_default();
        return Err(format!(
            "error: invalid value '{val}' for '--{key}'\n  [possible values: {}]{tip}",
            def.choices.join(", ")
        ));
    }
    Ok(())
}

fn format_arg_meta(a: &ArgDef) -> String {
    let mut parts = Vec::new();
    if !a.help.is_empty() {
        parts.push(a.help.clone());
    }
    if let Some(env_k) = &a.env {
        parts.push(format!("[env: {env_k}]"));
    }
    if let Some(def) = &a.default
        && !def.is_empty()
    {
        parts.push(format!("[default: {def}]"));
    }
    if !a.choices.is_empty() {
        parts.push(format!("[possible values: {}]", a.choices.join(", ")));
    }
    parts.join(" ")
}

fn handled_ok(output: String) -> ParsedMatches {
    ParsedMatches {
        subcommand: String::new(),
        values: BTreeMap::new(),
        multi_values: BTreeMap::new(),
        counts: BTreeMap::new(),
        passthrough: Vec::new(),
        handled: true,
        exit_code: 0,
        output,
        error: String::new(),
    }
}

fn handled_err(msg: &str) -> ParsedMatches {
    ParsedMatches {
        subcommand: String::new(),
        values: BTreeMap::new(),
        multi_values: BTreeMap::new(),
        counts: BTreeMap::new(),
        passthrough: Vec::new(),
        handled: true,
        exit_code: 2,
        output: String::new(),
        error: msg.to_string(),
    }
}

fn escape_zsh(s: &str) -> String {
    s.replace('\'', "'\\''")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn extract_json_id(line: &str) -> Option<String> {
    let pos = line.find("\"id\"")?;
    let rest = line[pos + 4..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find([',', '}', ' ']).unwrap_or(rest.len());
    let raw = rest[..end].trim();
    if raw.is_empty() {
        None
    } else {
        Some(raw.to_string())
    }
}

fn suggest_flag(input: &str, args: &[&ArgDef]) -> Option<String> {
    let mut names: Vec<String> = args
        .iter()
        .filter(|a| !a.positional)
        .map(|a| norm_key(&a.name))
        .collect();
    names.extend(["help", "version", "completions", "manpage", "mcp-serve"].map(String::from));
    best_match(input, &names)
}

fn best_match(input: &str, candidates: &[String]) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for c in candidates {
        let d = levenshtein(input, c);
        if d <= 2 && best.as_ref().is_none_or(|(bd, _)| d < *bd) {
            best = Some((d, c.clone()));
        }
    }
    best.map(|(_, s)| s)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bv.len()).collect();
    let mut curr = vec![0usize; bv.len() + 1];
    for (i, &ac) in av.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in bv.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bv.len()]
}

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

enum CliHandle {
    Root(CommandDef),
    Sub { root_id: i64, sub_name: String },
}

static NEXT_CLI_ID: AtomicI64 = AtomicI64::new(1);
static CLI_APPS: OnceLock<Mutex<BTreeMap<i64, CliHandle>>> = OnceLock::new();
static CLI_MATCHES: OnceLock<Mutex<BTreeMap<i64, ParsedMatches>>> = OnceLock::new();

fn cli_apps() -> &'static Mutex<BTreeMap<i64, CliHandle>> {
    CLI_APPS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn cli_matches() -> &'static Mutex<BTreeMap<i64, ParsedMatches>> {
    CLI_MATCHES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn next_id() -> i64 {
    NEXT_CLI_ID.fetch_add(1, Ordering::Relaxed)
}

fn with_cmd_mut<F>(id: i64, f: F) -> i64
where
    F: FnOnce(&mut CommandDef),
{
    let Ok(mut tbl) = cli_apps().lock() else {
        return 0;
    };
    let target = match tbl.get(&id) {
        Some(CliHandle::Root(_)) => (id, None),
        Some(CliHandle::Sub { root_id, sub_name }) => (*root_id, Some(sub_name.clone())),
        None => return 0,
    };
    if let Some(CliHandle::Root(root)) = tbl.get_mut(&target.0) {
        if let Some(sub_name) = target.1 {
            if let Some(sub) = root.find_subcmd_mut(&sub_name) {
                f(sub);
                return 1;
            }
        } else {
            f(root);
            return 1;
        }
    }
    0
}

pub fn store_new(name: String, version: String, about: String) -> i64 {
    let id = next_id();
    if let Ok(mut tbl) = cli_apps().lock() {
        tbl.insert(id, CliHandle::Root(CommandDef::new(name, version, about)));
    }
    id
}

pub fn store_subcmd(app_id: i64, name: String, about: String) -> i64 {
    let sub_id = next_id();
    let Ok(mut tbl) = cli_apps().lock() else {
        return 0;
    };
    if let Some(CliHandle::Root(root)) = tbl.get_mut(&app_id) {
        root.subcommands
            .push(CommandDef::new(name.clone(), String::new(), about));
        tbl.insert(
            sub_id,
            CliHandle::Sub {
                root_id: app_id,
                sub_name: name,
            },
        );
        return sub_id;
    }
    0
}

pub fn store_add_arg(cmd_id: i64, arg: ArgDef) -> i64 {
    with_cmd_mut(cmd_id, |c| c.add_arg(arg))
}

pub fn store_set_env(cmd_id: i64, arg_name: &str, env_var: String) -> i64 {
    with_cmd_mut(cmd_id, |c| {
        if let Some(a) = c.arg_mut(arg_name) {
            a.env = Some(env_var);
        }
    })
}

pub fn store_set_choices(cmd_id: i64, arg_name: &str, csv: &str) -> i64 {
    let choices: Vec<String> = csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    with_cmd_mut(cmd_id, |c| {
        if let Some(a) = c.arg_mut(arg_name) {
            a.choices = choices;
        }
    })
}

pub fn store_set_required(cmd_id: i64, arg_name: &str) -> i64 {
    with_cmd_mut(cmd_id, |c| {
        if let Some(a) = c.arg_mut(arg_name) {
            a.required = true;
        }
    })
}

pub fn store_set_multi(cmd_id: i64, arg_name: &str) -> i64 {
    with_cmd_mut(cmd_id, |c| {
        if let Some(a) = c.arg_mut(arg_name) {
            a.multiple = true;
        }
    })
}

pub fn store_allow_passthrough(cmd_id: i64, help: String) -> i64 {
    with_cmd_mut(cmd_id, |c| {
        c.allow_passthrough = true;
        c.passthrough_help = help;
    })
}

pub fn store_parse(app_id: i64, argv: &[String], emit_io: bool) -> i64 {
    let def = {
        let Ok(tbl) = cli_apps().lock() else {
            return 0;
        };
        match tbl.get(&app_id) {
            Some(CliHandle::Root(c)) => c.clone(),
            _ => return 0,
        }
    };
    let parsed = def.parse(argv);
    if emit_io && parsed.handled {
        if !parsed.output.is_empty() {
            print!("{}", parsed.output);
            let _ = io::stdout().flush();
        }
        if !parsed.error.is_empty() {
            eprintln!("{}", parsed.error);
        }
    }
    let mid = next_id();
    if let Ok(mut mt) = cli_matches().lock() {
        mt.insert(mid, parsed);
    }
    mid
}

pub fn store_match_get<T, F: FnOnce(&ParsedMatches) -> T>(mid: i64, default: T, f: F) -> T {
    cli_matches()
        .lock()
        .ok()
        .and_then(|t| t.get(&mid).map(f))
        .unwrap_or(default)
}

pub fn store_norm_key(s: &str) -> String {
    norm_key(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_app() -> CommandDef {
        let mut app = CommandDef::new("fore", "0.1.0", "Remote Compute, Local Filesystem");
        app.add_arg(ArgDef {
            name: "mount".into(),
            short: Some('m'),
            kind: ArgKind::Path,
            help: "Local directory to mount".into(),
            default: Some(".".into()),
            required: false,
            multiple: false,
            env: Some("BACK9_TEST_MOUNT".into()),
            choices: Vec::new(),
            positional: false,
        });
        app.add_arg(ArgDef {
            name: "mode".into(),
            short: None,
            kind: ArgKind::Str,
            help: "Execution mode".into(),
            default: Some("fore".into()),
            required: false,
            multiple: false,
            env: None,
            choices: vec!["fore".into(), "wedge".into(), "hook".into()],
            positional: false,
        });
        app.add_arg(ArgDef {
            name: "verbose".into(),
            short: Some('v'),
            kind: ArgKind::Count,
            help: "Increase verbosity".into(),
            default: None,
            required: false,
            multiple: true,
            env: None,
            choices: Vec::new(),
            positional: false,
        });
        app.add_arg(ArgDef {
            name: "port".into(),
            short: Some('p'),
            kind: ArgKind::Int,
            help: "Bind port".into(),
            default: Some("9000".into()),
            required: false,
            multiple: false,
            env: None,
            choices: Vec::new(),
            positional: false,
        });
        app.add_arg(ArgDef {
            name: "target".into(),
            short: None,
            kind: ArgKind::Str,
            help: "SSH target".into(),
            default: None,
            required: false,
            multiple: false,
            env: None,
            choices: Vec::new(),
            positional: true,
        });
        app.allow_passthrough = true;
        app
    }

    #[test]
    fn clap_grade_parsing_clustering_choices_typo_and_completions() {
        let app = sample_app();

        // 1. Short clustering (-vvv), --opt=val, positional, and `--` passthrough
        let args: Vec<String> = [
            "-vvv",
            "--mount=/tmp",
            "-p",
            "8080",
            "--mode",
            "wedge",
            "user@box",
            "--",
            "cargo",
            "test",
            "--release",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let m = app.parse(&args);
        assert!(!m.handled, "unexpected error: {}", m.error);
        assert_eq!(m.counts.get("verbose"), Some(&3));
        assert_eq!(m.values.get("mount").map(String::as_str), Some("/tmp"));
        assert_eq!(m.values.get("port").map(String::as_str), Some("8080"));
        assert_eq!(m.values.get("mode").map(String::as_str), Some("wedge"));
        assert_eq!(m.values.get("target").map(String::as_str), Some("user@box"));
        assert_eq!(m.passthrough, vec!["cargo", "test", "--release"]);

        // 2. Typo suggestion (`--moont` -> `did you mean '--mount'`)
        let typo = app.parse(&["--moont".into(), "/tmp".into()]);
        assert!(typo.handled);
        assert_eq!(typo.exit_code, 2);
        assert!(typo.error.contains("--mount"), "got: {}", typo.error);

        // 3. Invalid choice & invalid integer validation
        let bad_choice = app.parse(&["--mode".into(), "bogus".into()]);
        assert!(bad_choice.handled && bad_choice.exit_code == 2);
        assert!(
            bad_choice
                .error
                .contains("possible values: fore, wedge, hook")
        );

        let bad_int = app.parse(&["--port".into(), "abc".into()]);
        assert!(bad_int.handled && bad_int.exit_code == 2);
        assert!(bad_int.error.contains("expected an integer"));

        // 4. All 5 shells + manpage
        for shell in ["bash", "zsh", "fish", "nushell", "powershell"] {
            let comp = app.parse(&["--completions".into(), shell.into()]);
            assert!(comp.handled && comp.exit_code == 0);
            assert!(comp.output.contains("fore"), "shell={shell}");
            assert!(comp.output.contains("mount"), "shell={shell}");
        }
        let man = app.parse(&["--manpage".into()]);
        assert!(man.handled && man.exit_code == 0 && man.output.contains(".TH FORE 1"));
    }

    #[test]
    fn subcommands_global_flags_and_subcommand_help_work() {
        let mut app = CommandDef::new("todo", "0.1.0", "SQLite task tracker");
        app.add_arg(ArgDef {
            name: "db".into(),
            short: Some('d'),
            kind: ArgKind::Path,
            help: "SQLite database path".into(),
            default: Some("todo.db".into()),
            required: false,
            multiple: false,
            env: None,
            choices: Vec::new(),
            positional: false,
        });
        let mut add = CommandDef::new("add", "", "Add a new task");
        add.add_arg(ArgDef {
            name: "title".into(),
            short: None,
            kind: ArgKind::Str,
            help: "Task title".into(),
            default: None,
            required: true,
            multiple: true,
            env: None,
            choices: Vec::new(),
            positional: true,
        });
        app.subcommands.push(add);

        let m = app.parse(&[
            "--db".into(),
            "/tmp/a.db".into(),
            "add".into(),
            "Ship".into(),
            "CLI".into(),
        ]);
        assert!(!m.handled, "err={}", m.error);
        assert_eq!(m.subcommand, "add");
        assert_eq!(m.values.get("db").map(String::as_str), Some("/tmp/a.db"));
        assert_eq!(m.values.get("title").map(String::as_str), Some("Ship CLI"));

        let sub_help = app.parse(&["add".into(), "--help".into()]);
        assert!(sub_help.handled && sub_help.exit_code == 0);
        assert!(sub_help.output.contains("Usage: todo add"));
        assert!(app.render_completions("zsh").contains("add:Add a new task"));
    }
}
