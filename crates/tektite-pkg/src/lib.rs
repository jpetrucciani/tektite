#![forbid(unsafe_code)]

//! Package manifest (`tektite.toml`), zero-IFD lockfile (`tektite.lock`),
//! capability ceiling verification (`SysRaw` / root grant), sandboxed BLAKE3-cached
//! declarative `[codegen]` hooks (Protobuf / SBE), standalone + Nix (`buildTek`) offline resolver,
//! and cross-compilation target metadata.

pub mod schema;
pub use schema::{SchemaFormat, compile_schema_file_auto, compile_schema_to_tk};

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use tektite_types::CapabilityPolicy;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PkgError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Manifest TOML parse error: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("Manifest TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("Capability violation: {0}")]
    CapabilityViolation(String),
    #[error("Offline mode (`TEKTITE_OFFLINE=1`) cannot fetch unmapped dependency `{0}`")]
    OfflineMissingDep(String),
    #[error("Codegen error for generator `{0}`: {1}")]
    Codegen(String, String),
    #[error("Git dependency error for `{0}`: {1}")]
    GitFetch(String, String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    #[serde(default)]
    pub package: PackageSection,
    #[serde(default)]
    pub workspace: WorkspaceSection,
    #[serde(default)]
    pub bin: Vec<BinTarget>,
    #[serde(default)]
    pub ffi: FfiSection,
    #[serde(default)]
    pub build: BuildSection,
    #[serde(default)]
    pub dependencies: BTreeMap<String, DepSpec>,
    #[serde(default)]
    pub codegen: Vec<CodegenHook>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkspaceSection {
    #[serde(default)]
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinTarget {
    pub name: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FfiSection {
    #[serde(default)]
    pub libs: Vec<String>,
    #[serde(default)]
    pub search_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildSection {
    #[serde(default = "default_runtime_mode")]
    pub runtime: String,
    #[serde(default)]
    pub strip: bool,
    #[serde(default)]
    pub debug: bool,
}

impl Default for BuildSection {
    fn default() -> Self {
        Self {
            runtime: default_runtime_mode(),
            strip: false,
            debug: false,
        }
    }
}

fn default_runtime_mode() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageSection {
    #[serde(default = "default_pkg_name")]
    pub name: String,
    #[serde(default = "default_pkg_version")]
    pub version: String,
    #[serde(default = "default_edition")]
    pub edition: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

impl Default for PackageSection {
    fn default() -> Self {
        Self {
            name: default_pkg_name(),
            version: default_pkg_version(),
            edition: default_edition(),
            capabilities: Vec::new(),
        }
    }
}

fn default_pkg_name() -> String {
    "workspace".to_string()
}

fn default_pkg_version() -> String {
    "0.1.0".to_string()
}

fn default_edition() -> String {
    "2026".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DepSpec {
    Version(String),
    Detailed(DetailedDep),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DetailedDep {
    pub version: Option<String>,
    pub path: Option<PathBuf>,
    pub git: Option<String>,
    pub rev: Option<String>,
    pub tag: Option<String>,
    pub branch: Option<String>,
    #[serde(default)]
    pub allow_capabilities: Vec<String>,
}

impl DepSpec {
    #[must_use]
    pub fn allow_capabilities(&self) -> &[String] {
        match self {
            Self::Version(_) => &[],
            Self::Detailed(d) => &d.allow_capabilities,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodegenHook {
    pub generator: String,
    pub inputs: Vec<PathBuf>,
    pub output: PathBuf,
}

/// Zero-IFD flat lockfile (`tektite.lock`) parseable by both `tektite` and Nix `builtins.fromTOML`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lockfile {
    pub version: u32,
    #[serde(default, rename = "package")]
    pub packages: Vec<LockedPackage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    pub source: String,
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nix_hash: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub dependencies: Vec<String>,
}

/// An import entrypoint and the package boundary used to resolve it.
#[derive(Debug)]
pub struct ResolvedDependency<'a> {
    pub dir: PathBuf,
    pub entry: PathBuf,
    pub spec: &'a DepSpec,
}

impl Manifest {
    pub fn from_file(path: &Path) -> Result<Self, PkgError> {
        let s = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&s)?)
    }

    pub fn parse_str(s: &str) -> Result<Self, PkgError> {
        Ok(toml::from_str(s)?)
    }

    /// Resolve a workspace member crate name (accepting both `foo_bar` and `foo-bar`) to its `src/lib.tek`.
    #[must_use]
    pub fn resolve_workspace_member(
        &self,
        workspace_root: &Path,
        mod_name: &str,
    ) -> Option<PathBuf> {
        let norm_mod = mod_name.replace('-', "_");
        for member in &self.workspace.members {
            let member_dir = workspace_root.join(member);
            let dir_name = member_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .replace('-', "_");
            let pkg_matches = Manifest::from_file(&member_dir.join("tektite.toml"))
                .ok()
                .is_some_and(|m| m.package.name.replace('-', "_") == norm_mod);
            if dir_name == norm_mod || pkg_matches {
                let lib = member_dir.join("src").join("lib.tek");
                if lib.is_file() {
                    return Some(lib);
                }
                let direct = member_dir.join(format!("{norm_mod}.tek"));
                if direct.is_file() {
                    return Some(direct);
                }
            }
        }
        None
    }

    /// Resolve a declared `[dependencies]` entry (local path or cached/fetched git dependency)
    /// to its entrypoint `.tek` file (`src/lib.tek`, `<name>.tek`, or `lib.tek`).
    pub fn resolve_dependency_entry(
        &self,
        manifest_dir: &Path,
        opts: &ResolveOptions,
        mod_name: &str,
    ) -> Result<Option<PathBuf>, PkgError> {
        Ok(self
            .resolve_dependency(manifest_dir, opts, mod_name)?
            .map(|dep| dep.entry))
    }

    /// Resolve the entrypoint together with its directory and matching dependency spec.
    pub fn resolve_dependency(
        &self,
        manifest_dir: &Path,
        opts: &ResolveOptions,
        mod_name: &str,
    ) -> Result<Option<ResolvedDependency<'_>>, PkgError> {
        let norm_mod = mod_name.replace('-', "_");
        let found = self
            .dependencies
            .iter()
            .find(|(k, _)| k.replace('-', "_") == norm_mod);
        let Some((dep_name, dep_spec)) = found else {
            return Ok(None);
        };
        let raw_dir = opts.resolve_dep_path(dep_name, dep_spec)?;
        let dep_dir = if raw_dir.is_absolute() {
            raw_dir
        } else {
            manifest_dir.join(raw_dir)
        };
        let candidates = [
            dep_dir.join("src").join("lib.tek"),
            dep_dir.join(format!("{norm_mod}.tek")),
            dep_dir.join("lib.tek"),
        ];
        Ok(candidates
            .into_iter()
            .find(|p| p.is_file())
            .map(|entry| ResolvedDependency {
                dir: dep_dir,
                entry,
                spec: dep_spec,
            }))
    }

    /// Resolve a named `[[bin]]` target declared in this manifest.
    #[must_use]
    pub fn resolve_bin(&self, manifest_dir: &Path, bin_name: &str) -> Option<PathBuf> {
        for b in &self.bin {
            if b.name == bin_name {
                let p = manifest_dir.join(&b.path);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }

    /// Derive the [`CapabilityPolicy`] for this root package.
    #[must_use]
    pub fn root_capability_policy(&self) -> CapabilityPolicy {
        let declared: BTreeSet<String> = self.package.capabilities.iter().cloned().collect();
        let allow_sys_raw = declared.contains("sys_raw");
        CapabilityPolicy {
            declared_capabilities: declared,
            allow_sys_raw,
            per_file_sys_raw: BTreeMap::new(),
            per_file_proc_exec: BTreeMap::new(),
        }
    }

    /// Enforce capability ceilings for all dependencies in `lockfile`:
    /// a dependency declaring `sys_raw` or `proc_exec` MUST be explicitly granted that capability
    /// via `allow_capabilities = [...]` in the root application's `tektite.toml`.
    pub fn verify_dependency_capabilities(&self, lockfile: &Lockfile) -> Result<(), PkgError> {
        for pkg in &lockfile.packages {
            for cap in ["sys_raw", "proc_exec"] {
                if pkg.capabilities.iter().any(|c| c == cap) {
                    let granted = self
                        .dependencies
                        .get(&pkg.name)
                        .is_some_and(|d| d.allow_capabilities().iter().any(|c| c == cap));
                    if !granted {
                        return Err(PkgError::CapabilityViolation(format!(
                            "dependency `{}` requires `{cap}`, but root package `{}` does not set `allow_capabilities = [\"{cap}\"]` for it",
                            pkg.name, self.package.name
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

impl Lockfile {
    pub fn from_file(path: &Path) -> Result<Self, PkgError> {
        let s = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&s)?)
    }

    pub fn parse_str(s: &str) -> Result<Self, PkgError> {
        Ok(toml::from_str(s)?)
    }

    pub fn to_toml_string(&self) -> Result<String, PkgError> {
        Ok(toml::to_string_pretty(self)?)
    }
}

/// Offline + Nix (`buildTek` / `jix`) dependency resolver.
#[derive(Debug, Clone, Default)]
pub struct ResolveOptions {
    pub offline: bool,
    pub vendor_dir: Option<PathBuf>,
    pub dep_overrides: BTreeMap<String, PathBuf>,
}

impl ResolveOptions {
    #[must_use]
    pub fn from_env_and_args(dep_args: &[(String, PathBuf)]) -> Self {
        let offline = std::env::var("TEKTITE_OFFLINE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let vendor_dir = std::env::var("TEKTITE_VENDOR_DIR").ok().map(PathBuf::from);
        let dep_overrides = dep_args.iter().cloned().collect();
        Self {
            offline,
            vendor_dir,
            dep_overrides,
        }
    }

    pub fn resolve_dep_path(&self, name: &str, dep: &DepSpec) -> Result<PathBuf, PkgError> {
        if let Some(p) = self.dep_overrides.get(name) {
            return Ok(p.clone());
        }
        if let Some(vdir) = &self.vendor_dir {
            let candidate = vdir.join(name);
            if candidate.exists() {
                return Ok(candidate);
            }
        }
        if let DepSpec::Detailed(d) = dep {
            if let Some(p) = &d.path {
                return Ok(p.clone());
            }
            if let Some(url) = &d.git {
                let fetched = fetch_git_dep(
                    self,
                    name,
                    url,
                    d.rev.as_deref(),
                    d.tag.as_deref(),
                    d.branch.as_deref(),
                )?;
                return Ok(fetched.checkout_dir);
            }
        }
        if self.offline {
            return Err(PkgError::OfflineMissingDep(name.to_string()));
        }
        Ok(PathBuf::from(".tektite/deps").join(name))
    }
}

/// Metadata returned when fetching or reusing a cached Git dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedGitDep {
    pub checkout_dir: PathBuf,
    pub commit_sha: String,
    pub tree_hash: String,
    pub nix_hash: String,
    pub version: String,
    pub capabilities: Vec<String>,
}

/// Base cache directory for fetched Git dependencies (`$TEKTITE_CACHE_DIR/git`,
/// `$XDG_CACHE_HOME/tektite/git`, or `$HOME/.tektite/cache/git`).
#[must_use]
pub fn git_cache_root() -> PathBuf {
    if let Ok(custom) = std::env::var("TEKTITE_CACHE_DIR")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom).join("git");
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("tektite").join("git");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".tektite")
            .join("cache")
            .join("git");
    }
    std::env::temp_dir().join("tektite-git-cache")
}

/// Infer a clean package name from a Git repository URL (e.g. `https://github.com/org/my-lib.git` -> `my_lib`).
#[must_use]
pub fn infer_pkg_name_from_git_url(url: &str) -> String {
    let trimmed = url.trim().trim_end_matches('/');
    let tail = trimmed
        .rsplit(['/', ':'])
        .next()
        .unwrap_or("dep")
        .strip_suffix(".git")
        .unwrap_or_else(|| trimmed.rsplit(['/', ':']).next().unwrap_or("dep"));
    let mut out = String::new();
    for ch in tail.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' {
            out.push('_');
        }
    }
    if out.is_empty() {
        "dep".to_string()
    } else {
        out
    }
}

/// Compute a deterministic BLAKE3 hash over all tracked source/manifest files in `root`
/// (excluding `.git/` and `target/`).
pub fn hash_package_tree(root: &Path) -> Result<String, PkgError> {
    fn collect(
        dir: &Path,
        base: &Path,
        files: &mut Vec<(String, PathBuf)>,
    ) -> Result<(), PkgError> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let fname = entry.file_name();
            let fname_s = fname.to_string_lossy();
            if fname_s == ".git" || fname_s == "target" || fname_s == ".tektite-cache" {
                continue;
            }
            let p = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                collect(&p, base, files)?;
            } else if ft.is_file() {
                let rel = p
                    .strip_prefix(base)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                files.push((rel, p));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    if root.is_dir() {
        collect(root, root, &mut files)?;
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = blake3::Hasher::new();
    for (rel, path) in files {
        hasher.update(rel.as_bytes());
        hasher.update(&[0u8]);
        let bytes = std::fs::read(&path)?;
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    Ok(format!("blake3:{}", hasher.finalize().to_hex()))
}

/// Pure-Rust streaming SHA-256 (FIPS 180-4) used for canonical Nix NAR SRI hashing
/// without adding external dependencies to `tektite-pkg`.
struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                Self::compress(&mut self.h, &blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            Self::compress(&mut self.h, &blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buf_len > 56 {
            let pad = [0u8; 64];
            self.update(&pad[..64 - self.buf_len]);
        }
        if self.buf_len < 56 {
            let pad = [0u8; 56];
            self.update(&pad[..56 - self.buf_len]);
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn base64_encode_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn nar_write_bytes(h: &mut Sha256, data: &[u8]) {
    h.update(&(data.len() as u64).to_le_bytes());
    h.update(data);
    let rem = data.len() % 8;
    if rem != 0 {
        let pad = [0u8; 8];
        h.update(&pad[..8 - rem]);
    }
}

fn nar_write_str(h: &mut Sha256, s: &str) {
    nar_write_bytes(h, s.as_bytes());
}

fn nar_write_node(h: &mut Sha256, path: &Path, is_root: bool) -> Result<(), PkgError> {
    let meta = std::fs::symlink_metadata(path)?;
    let ft = meta.file_type();
    nar_write_str(h, "(");
    if ft.is_symlink() {
        let target = std::fs::read_link(path)?;
        nar_write_str(h, "type");
        nar_write_str(h, "symlink");
        nar_write_str(h, "target");
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            nar_write_bytes(h, target.as_os_str().as_bytes());
        }
        #[cfg(not(unix))]
        {
            nar_write_str(h, &target.to_string_lossy());
        }
    } else if ft.is_dir() {
        nar_write_str(h, "type");
        nar_write_str(h, "directory");
        let mut entries: Vec<(Vec<u8>, PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let fname = entry.file_name();
            if is_root && fname == ".git" {
                continue;
            }
            #[cfg(unix)]
            let name_bytes = {
                use std::os::unix::ffi::OsStrExt;
                fname.as_bytes().to_vec()
            };
            #[cfg(not(unix))]
            let name_bytes = fname.to_string_lossy().as_bytes().to_vec();
            entries.push((name_bytes, entry.path()));
        }
        // Nix NAR requires strict lexicographical byte order of entry names.
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name_bytes, child_path) in entries {
            nar_write_str(h, "entry");
            nar_write_str(h, "(");
            nar_write_str(h, "name");
            nar_write_bytes(h, &name_bytes);
            nar_write_str(h, "node");
            nar_write_node(h, &child_path, false)?;
            nar_write_str(h, ")");
        }
    } else {
        nar_write_str(h, "type");
        nar_write_str(h, "regular");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o111) != 0 {
                nar_write_str(h, "executable");
                nar_write_str(h, "");
            }
        }
        nar_write_str(h, "contents");
        let bytes = std::fs::read(path)?;
        nar_write_bytes(h, &bytes);
    }
    nar_write_str(h, ")");
    Ok(())
}

/// Compute a canonical Nix NAR SHA-256 SRI hash (`sha256-<base64>`) over `root`
/// (excluding top-level `.git/`, matching `pkgs.fetchgit { leaveDotGit = false; }`).
pub fn compute_nix_nar_sha256_sri(root: &Path) -> Result<String, PkgError> {
    let mut hasher = Sha256::new();
    nar_write_str(&mut hasher, "nix-archive-1");
    nar_write_node(&mut hasher, root, true)?;
    let digest = hasher.finalize();
    Ok(format!("sha256-{}", base64_encode_std(&digest)))
}

fn validate_git_arg(name: &str, label: &str, val: &str) -> Result<(), PkgError> {
    if val.is_empty()
        || val.starts_with('-')
        || val.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
    {
        return Err(PkgError::GitFetch(
            name.to_string(),
            format!("invalid git {label} `{val}`"),
        ));
    }
    Ok(())
}

/// Fetch (or reuse cached) Git dependency with deterministic cache keying, commit SHA pinning,
/// BLAKE3 tree hashing, and strict `TEKTITE_OFFLINE=1` / `--dep` / vendor-dir parity.
pub fn fetch_git_dep(
    opts: &ResolveOptions,
    name: &str,
    url: &str,
    rev: Option<&str>,
    tag: Option<&str>,
    branch: Option<&str>,
) -> Result<FetchedGitDep, PkgError> {
    validate_git_arg(name, "url", url)?;
    let allowed_scheme = url.starts_with("https://")
        || url.starts_with("http://")
        || url.starts_with("ssh://")
        || url.starts_with("git://")
        || url.starts_with("git@")
        || url.starts_with("file://")
        || Path::new(url).exists();
    if !allowed_scheme {
        return Err(PkgError::GitFetch(
            name.to_string(),
            format!("unsupported git URL `{url}`"),
        ));
    }
    let ref_spec = rev.or(tag).or(branch);
    if let Some(r) = ref_spec {
        validate_git_arg(name, "ref", r)?;
    }

    // 1. Honor explicit `--dep` override or `TEKTITE_VENDOR_DIR` first (Nix `buildTek` parity).
    let override_dir = opts.dep_overrides.get(name).cloned().or_else(|| {
        opts.vendor_dir
            .as_ref()
            .map(|v| v.join(name))
            .filter(|p| p.exists())
    });
    if let Some(dir) = override_dir {
        let tree_hash = hash_package_tree(&dir)?;
        let nix_hash = compute_nix_nar_sha256_sri(&dir)?;
        let (version, capabilities) = read_dep_manifest_meta(&dir);
        return Ok(FetchedGitDep {
            checkout_dir: dir,
            commit_sha: ref_spec.unwrap_or("vendored").to_string(),
            tree_hash,
            nix_hash,
            version,
            capabilities,
        });
    }

    let safe_name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cache_key_in = format!("{url}\0{}", ref_spec.unwrap_or("HEAD"));
    let key = &blake3::hash(cache_key_in.as_bytes()).to_hex()[..24];
    let cache_root = git_cache_root();
    let checkout_dir = cache_root.join(format!("{safe_name}-{key}"));

    if checkout_dir.join(".git").exists() {
        let sha = git_rev_parse_head(&checkout_dir)
            .unwrap_or_else(|| ref_spec.unwrap_or("HEAD").to_string());
        let tree_hash = hash_package_tree(&checkout_dir)?;
        let nix_hash = compute_nix_nar_sha256_sri(&checkout_dir)?;
        let (version, capabilities) = read_dep_manifest_meta(&checkout_dir);
        return Ok(FetchedGitDep {
            checkout_dir,
            commit_sha: sha,
            tree_hash,
            nix_hash,
            version,
            capabilities,
        });
    }

    if opts.offline {
        return Err(PkgError::OfflineMissingDep(name.to_string()));
    }

    std::fs::create_dir_all(&cache_root)?;
    let tmp_dir = cache_root.join(format!(".tmp-{safe_name}-{key}-{}", std::process::id()));
    if tmp_dir.exists() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    let clone_out = std::process::Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.symlinks=false",
            "-c",
            "http.lowSpeedLimit=1",
            "-c",
            "http.lowSpeedTime=10",
            "clone",
            "--quiet",
            "--",
            url,
        ])
        .arg(&tmp_dir)
        .output()
        .map_err(|e| PkgError::GitFetch(name.to_string(), format!("failed to run `git`: {e}")))?;
    if !clone_out.status.success() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(PkgError::GitFetch(
            name.to_string(),
            format!(
                "`git clone` failed: {}",
                String::from_utf8_lossy(&clone_out.stderr).trim()
            ),
        ));
    }

    if let Some(target_ref) = ref_spec {
        let co = std::process::Command::new("git")
            .env("GIT_TERMINAL_PROMPT", "0")
            .arg("-C")
            .arg(&tmp_dir)
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.symlinks=false",
                "checkout",
                "--detach",
                "--quiet",
                target_ref,
            ])
            .output()
            .map_err(|e| {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                PkgError::GitFetch(
                    name.to_string(),
                    format!("failed to run `git checkout`: {e}"),
                )
            })?;
        if !co.status.success() {
            let remote_ref = format!("origin/{target_ref}");
            let co2 = std::process::Command::new("git")
                .env("GIT_TERMINAL_PROMPT", "0")
                .arg("-C")
                .arg(&tmp_dir)
                .args([
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.symlinks=false",
                    "checkout",
                    "--detach",
                    "--quiet",
                    &remote_ref,
                ])
                .output();
            if !co2.is_ok_and(|o| o.status.success()) {
                let _ = std::fs::remove_dir_all(&tmp_dir);
                return Err(PkgError::GitFetch(
                    name.to_string(),
                    format!(
                        "`git checkout {target_ref}` failed: {}",
                        String::from_utf8_lossy(&co.stderr).trim()
                    ),
                ));
            }
        }
    }

    let commit_sha = git_rev_parse_head(&tmp_dir).ok_or_else(|| {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        PkgError::GitFetch(
            name.to_string(),
            "failed to resolve HEAD commit SHA".to_string(),
        )
    })?;

    if !checkout_dir.exists() {
        if let Err(e) = std::fs::rename(&tmp_dir, &checkout_dir) {
            // Another process may have raced to populate the same cache directory.
            let _ = std::fs::remove_dir_all(&tmp_dir);
            if !checkout_dir.join(".git").exists() {
                return Err(PkgError::Io(e));
            }
        }
    } else {
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    let tree_hash = hash_package_tree(&checkout_dir)?;
    let nix_hash = compute_nix_nar_sha256_sri(&checkout_dir)?;
    let (version, capabilities) = read_dep_manifest_meta(&checkout_dir);
    Ok(FetchedGitDep {
        checkout_dir,
        commit_sha,
        tree_hash,
        nix_hash,
        version,
        capabilities,
    })
}

fn git_rev_parse_head(repo_dir: &Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn read_dep_manifest_meta(dep_dir: &Path) -> (String, Vec<String>) {
    let mp = dep_dir.join("tektite.toml");
    if let Ok(m) = Manifest::from_file(&mp) {
        return (m.package.version, m.package.capabilities);
    }
    ("0.1.0".to_string(), Vec::new())
}

/// Result of running a declarative `[codegen]` hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodegenResult {
    pub generator: String,
    pub output: PathBuf,
    pub cache_hit: bool,
    pub blake3_key: String,
}

fn validate_confined_codegen_path(
    project_root: &Path,
    rel: &Path,
    generator: &str,
    label: &str,
) -> Result<PathBuf, PkgError> {
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(PkgError::Codegen(
            generator.to_string(),
            format!(
                "{label} path `{}` escapes project root (absolute paths and `..` are forbidden)",
                rel.display()
            ),
        ));
    }
    let root_canon = project_root
        .canonicalize()
        .unwrap_or_else(|_| project_root.to_path_buf());
    // Walk every component from `root_canon` downward and reject ANY symlink (including dangling
    // symlinks) that could redirect reads/writes outside `project_root`.
    let mut cur = root_canon.clone();
    for comp in rel.components() {
        if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return Err(PkgError::Codegen(
                    generator.to_string(),
                    format!(
                        "{label} path `{}` traverses symlink `{}` (symlinks are forbidden in codegen paths)",
                        rel.display(),
                        cur.display()
                    ),
                ));
            }
        }
    }
    let joined = project_root.join(rel);
    if let Ok(canon) = joined.canonicalize()
        && !canon.starts_with(&root_canon)
    {
        return Err(PkgError::Codegen(
            generator.to_string(),
            format!(
                "{label} path `{}` resolves outside project root `{}`",
                rel.display(),
                root_canon.display()
            ),
        ));
    }
    Ok(joined)
}

/// Run all declarative `[codegen]` hooks with pure BLAKE3 caching (no `build.rs`, no `protoc`, no JVM).
pub fn run_codegen_hooks(
    project_root: &Path,
    manifest: &Manifest,
) -> Result<Vec<CodegenResult>, PkgError> {
    let cache_root = std::env::var_os("TEKTITE_CACHE_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_CACHE_HOME").map(|p| PathBuf::from(p).join("tektite")))
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache").join("tektite"))
        })
        .unwrap_or_else(|| std::env::temp_dir().join("tektite-cache"));
    let cache_dir = cache_root.join("codegen");
    let mut results = Vec::new();

    for hook in &manifest.codegen {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"tektite-codegen-v0.1\0");
        hasher.update(hook.generator.as_bytes());
        let mut input_contents = Vec::new();
        for inp in &hook.inputs {
            let full = validate_confined_codegen_path(project_root, inp, &hook.generator, "input")?;
            let bytes = std::fs::read(&full)?;
            hasher.update(inp.to_string_lossy().as_bytes());
            hasher.update(&bytes);
            input_contents.push((inp.clone(), String::from_utf8_lossy(&bytes).into_owned()));
        }
        let key = hasher.finalize().to_hex().to_string();
        let out_path =
            validate_confined_codegen_path(project_root, &hook.output, &hook.generator, "output")?;
        let stamp_path = cache_dir.join(format!("{key}.stamp"));

        if stamp_path.exists() && out_path.exists() {
            results.push(CodegenResult {
                generator: hook.generator.clone(),
                output: hook.output.clone(),
                cache_hit: true,
                blake3_key: key,
            });
            continue;
        }

        let fmt = SchemaFormat::from_generator(&hook.generator).ok_or_else(|| {
            PkgError::Codegen(
                hook.generator.clone(),
                "unknown built-in generator (supported: tektite-sbe, tektite-proto, tektite-flatbuf, tektite-openapi)"
                    .to_string(),
            )
        })?;
        let generated = compile_schema_to_tk(fmt, &input_contents)
            .map_err(|e| PkgError::Codegen(hook.generator.clone(), e))?;

        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, generated)?;
        // Cache stamp persistence is best-effort so read-only `$HOME` in Nix sandboxes never fails builds.
        if std::fs::create_dir_all(&cache_dir).is_ok() {
            let _ = std::fs::write(&stamp_path, &key);
        }

        results.push(CodegenResult {
            generator: hook.generator.clone(),
            output: hook.output.clone(),
            cache_hit: false,
            blake3_key: key,
        });
    }

    Ok(results)
}

/// Supported cross-compilation target descriptors (standalone AND Nix `buildTek`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossTargetSpec {
    pub triple: &'static str,
    pub linker: &'static str,
    pub static_linking: bool,
    pub exe_ext: &'static str,
    pub cdylib_ext: &'static str,
}

pub const SUPPORTED_TARGETS: &[CrossTargetSpec] = &[
    CrossTargetSpec {
        triple: "x86_64-unknown-linux-musl",
        linker: "lld",
        static_linking: true,
        exe_ext: "",
        cdylib_ext: "so",
    },
    CrossTargetSpec {
        triple: "aarch64-unknown-linux-musl",
        linker: "lld",
        static_linking: true,
        exe_ext: "",
        cdylib_ext: "so",
    },
    CrossTargetSpec {
        triple: "aarch64-apple-darwin",
        linker: "ld64.lld",
        static_linking: false,
        exe_ext: "",
        cdylib_ext: "dylib",
    },
    CrossTargetSpec {
        triple: "x86_64-pc-windows-msvc",
        linker: "lld-link",
        static_linking: true,
        exe_ext: ".exe",
        cdylib_ext: "dll",
    },
];

#[must_use]
pub fn lookup_target(triple: &str) -> Option<&'static CrossTargetSpec> {
    SUPPORTED_TARGETS.iter().find(|t| t.triple == triple)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_ceiling_blocks_ungranted_sys_raw_dependency() {
        let manifest_denied = Manifest::parse_str(
            r#"
[package]
name = "app"
version = "0.1.0"
capabilities = ["net"]

[dependencies]
sys-linux = { version = "0.1.0" }
"#,
        )
        .expect("parse manifest");

        let lock = Lockfile::parse_str(
            r#"
version = 1

[[package]]
name = "sys-linux"
version = "0.1.0"
source = "git+https://example.invalid/sys-linux?rev=abc"
hash = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
capabilities = ["sys_raw"]
dependencies = []
"#,
        )
        .expect("parse lockfile");

        assert!(
            manifest_denied
                .verify_dependency_capabilities(&lock)
                .is_err()
        );

        let manifest_granted = Manifest::parse_str(
            r#"
[package]
name = "app"
version = "0.1.0"
capabilities = ["net"]

[dependencies]
sys-linux = { version = "0.1.0", allow_capabilities = ["sys_raw"] }
"#,
        )
        .expect("parse manifest");
        assert!(
            manifest_granted
                .verify_dependency_capabilities(&lock)
                .is_ok()
        );
    }

    #[test]
    fn declarative_codegen_sbe_and_proto_cached_by_blake3() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("schemas")).expect("mkdir");
        std::fs::write(
            dir.path().join("schemas/mdp3.xml"),
            r#"<sbe:message name="SbeHeader" id="1">
  <field name="block_length" id="1" type="uint16"/>
  <field name="template_id" id="2" type="uint16"/>
</sbe:message>"#,
        )
        .expect("write xml");
        std::fs::write(
            dir.path().join("schemas/orders.proto"),
            "message NewOrder {\n  uint64 order_id = 1;\n  string symbol = 2;\n  double price = 3;\n}\n",
        )
        .expect("write proto");

        let manifest = Manifest::parse_str(
            r#"
[package]
name = "gateway"
version = "0.1.0"

[[codegen]]
generator = "tektite-sbe"
inputs = ["schemas/mdp3.xml"]
output = "gen/mdp3.tek"

[[codegen]]
generator = "tektite-proto"
inputs = ["schemas/orders.proto"]
output = "gen/orders.tek"
"#,
        )
        .expect("manifest");

        let r1 = run_codegen_hooks(dir.path(), &manifest).expect("codegen cold");
        assert_eq!(r1.len(), 2);
        assert!(!r1[0].cache_hit);
        assert!(!r1[1].cache_hit);

        let sbe_tk = std::fs::read_to_string(dir.path().join("gen/mdp3.tek")).expect("read sbe");
        assert!(sbe_tk.contains("endian(little)"));
        assert!(sbe_tk.contains("pub bitstruct SbeHeader"));
        let proto_tk =
            std::fs::read_to_string(dir.path().join("gen/orders.tek")).expect("read proto");
        assert!(proto_tk.contains("pub struct NewOrder"));

        // Second run must be a 100% BLAKE3 cache hit!
        let r2 = run_codegen_hooks(dir.path(), &manifest).expect("codegen warm");
        assert!(r2[0].cache_hit);
        assert!(r2[1].cache_hit);
    }

    #[test]
    fn compute_nix_nar_sha256_sri_deterministic_and_excludes_git() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("src")).expect("mkdir src");
        std::fs::write(
            dir.path().join("tektite.toml"),
            "[package]\nname = \"demo\"\n",
        )
        .expect("write manifest");
        std::fs::write(
            dir.path().join("src/lib.tek"),
            "pub fn id(x: i64) -> i64 { return x }\n",
        )
        .expect("write lib");

        let h1 = compute_nix_nar_sha256_sri(dir.path()).expect("nar hash 1");
        assert!(h1.starts_with("sha256-"), "expected SRI prefix, got {h1}");
        assert_eq!(h1.len(), "sha256-".len() + 44);

        // Adding a `.git/` directory must NOT change the Nix NAR hash (matches `fetchgit`).
        std::fs::create_dir_all(dir.path().join(".git")).expect("mkdir .git");
        std::fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
        let h2 = compute_nix_nar_sha256_sri(dir.path()).expect("nar hash 2");
        assert_eq!(
            h1, h2,
            "top-level .git directory must be excluded from NAR hash"
        );

        // Modifying a tracked file must change the NAR hash.
        std::fs::write(
            dir.path().join("src/lib.tek"),
            "pub fn id(x: i64) -> i64 { return x + 1 }\n",
        )
        .expect("edit lib");
        let h3 = compute_nix_nar_sha256_sri(dir.path()).expect("nar hash 3");
        assert_ne!(h1, h3, "source edit must change NAR hash");
    }
}
