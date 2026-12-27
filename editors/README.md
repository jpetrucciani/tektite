# Tektite Editor, Tree-sitter & Forge Highlighting Packages

This directory contains ready-to-publish editor extensions, grammars, and forge syntax highlighters for **Tektite (`.tek`)** backed by the built-in `tektite lsp` server.

## Layout

| Directory                                           | Target                                              | Engine                                                                                                        |
| --------------------------------------------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `editors/vscode/`                                   | **VS Code** & **Cursor** (plus VSCodium / Windsurf) | TextMate (`tektite.tmLanguage.json`) + `vscode-languageclient` (`tektite lsp`)                                |
| `editors/tree-sitter-tektite/`                      | **Tree-sitter** grammar (feeds Zed, Neovim, Helix)  | Tree-sitter `grammar.js` + `queries/*.scm` + Rust/Node bindings                                               |
| `editors/zed/`                                      | **Zed** extension                                   | Tree-sitter + Rust WASM (`zed_extension_api`) auto-launching / auto-downloading `tektite lsp`                 |
| `editors/forges/chroma/`                            | **Forgejo / Gitea / Codeberg / Hugo**               | Chroma XML lexer (`tektite.xml`)                                                                              |
| `editors/forges/rouge/`                             | **GitLab**                                          | Rouge Ruby lexer (`tektite.rb` + spec + visual sample)                                                        |
| `editors/forges/linguist/`                          | **GitHub**                                          | Linguist YAML snippets (reusing `editors/vscode/syntaxes/tektite.tmLanguage.json`) + `.gitattributes` stopgap |
| `editors/helix/`, `editors/neovim/`, `editors/vim/` | **Helix / Neovim / Vim**                            | Editor configs & Vim syntax                                                                                   |

---

## 1. VS Code & Cursor (`editors/vscode/`)

```bash
cd editors/vscode
npm install
npm run typecheck
npm run build
npm run package        # builds tektite-lang-0.1.2.vsix
```

- **Local install (VS Code & Cursor):** `Extensions -> ... -> Install from VSIX...` and pick `tektite-lang-0.1.2.vsix`.
- **Publish to VS Code Marketplace:**
  ```bash
  VSCE_PAT=<azure-devops-pat> npm run publish:vscode
  ```
- **Publish to Open VSX (Cursor / VSCodium / Windsurf):**
  ```bash
  OVSX_PAT=<open-vsx-token> npm run publish:openvsx
  ```

---

## 2. Tree-sitter & Zed (`editors/tree-sitter-tektite/` + `editors/zed/`)

1. Generate and test the Tree-sitter parser:
   ```bash
   cd editors/tree-sitter-tektite
   npm install
   npx tree-sitter generate
   npx tree-sitter test
   npx tree-sitter parse ../../examples/32_ergonomics_fstr_methods_raii.tek
   ```
2. Push `editors/tree-sitter-tektite` (including generated `src/parser.c`) to a standalone Git repo `https://github.com/jpetrucciani/tree-sitter-tektite`.
3. Copy the commit SHA into `editors/zed/extension.toml` under `[grammars.tektite].rev`.
4. Test locally in Zed:
   - Command Palette → **`zed: install dev extension`** → select `editors/zed/`.
   - Ensure `rustup target add wasm32-wasip2` (or `wasm32-wasip1` depending on your Zed version) is installed.
5. Publish to the official Zed Extensions Registry:
   - Push `editors/zed` to `https://github.com/jpetrucciani/zed-tektite`.
   - Open a PR on `zed-industries/extensions` adding `extensions/tektite` as a submodule and adding `[tektite]` to `extensions.toml`.

---

## 3. Forgejo / Gitea / Codeberg / Hugo (Chroma)

1. Fork `alecthomas/chroma`.
2. Copy `editors/forges/chroma/tektite.xml` → `lexers/embedded/tektite.xml`.
3. Copy `editors/forges/chroma/tektite_sample.tek` → `lexers/testdata/tektite.actual`, run `go test ./... -update` to generate `tektite.expected`, verify token output, and open a PR.

---

## 4. GitLab (Rouge)

1. Fork `rouge-ruby/rouge`.
2. Copy:
   - `editors/forges/rouge/tektite.rb` → `lib/rouge/lexers/tektite.rb`
   - `editors/forges/rouge/tektite_spec.rb` → `spec/lexers/tektite_spec.rb`
   - `editors/forges/rouge/tektite_demo` → `spec/visual/samples/tektite`
3. Run `bundle exec rake` and open a PR.

---

## 5. GitHub (Linguist)

- **Today (stopgap):** Add `editors/forges/linguist/gitattributes.stopgap` (`*.tek linguist-language=Rust`) to `.gitattributes` in `.tek` repositories.
- **Native support:** Once public GitHub repositories using `.tek` meet Linguist's adoption threshold, open a PR on `github-linguist/linguist` referencing the TextMate grammar in `editors/vscode/syntaxes/tektite.tmLanguage.json` (in `grammars.yml`), plus the snippets in `editors/forges/linguist/{languages.yml.snippet,heuristics.yml.snippet,sample.tek}`.
