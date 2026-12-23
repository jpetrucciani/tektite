use std::fs;
use zed_extension_api::{
    self as zed, settings::LspSettings, DownloadedFileType, GithubReleaseOptions, LanguageServerId,
    Os, Result, Worktree,
};

const GITHUB_REPO: &str = "jpetrucciani/tektite";

struct TektiteExtension {
    cached_binary_path: Option<String>,
}

impl TektiteExtension {
    fn language_server_binary(
        &mut self,
        language_server_id: &LanguageServerId,
        worktree: &Worktree,
    ) -> Result<(String, Vec<String>)> {
        let binary_settings = LspSettings::for_worktree("tektite-lsp", worktree)
            .ok()
            .and_then(|s| s.binary);

        let args = binary_settings
            .as_ref()
            .and_then(|b| b.arguments.clone())
            .unwrap_or_else(|| vec!["lsp".to_string()]);

        // 1. Explicit user setting: `lsp.tektite-lsp.binary.path`
        if let Some(path) = binary_settings.and_then(|b| b.path) {
            return Ok((path, args));
        }

        // 2. Installed `tektite` binary on PATH
        if let Some(path) = worktree.which("tektite") {
            return Ok((path, args));
        }

        // 3. Previously downloaded release binary in extension workdir
        if let Some(path) = &self.cached_binary_path {
            if fs::metadata(path).map_or(false, |m| m.is_file()) {
                return Ok((path.clone(), args));
            }
        }

        // 4. Auto-download latest GitHub Release archive for the host OS/arch
        zed::set_language_server_installation_status(
            language_server_id,
            &zed::LanguageServerInstallationStatus::CheckingForUpdate,
        );

        let release = zed::latest_github_release(
            GITHUB_REPO,
            GithubReleaseOptions {
                require_assets: true,
                pre_release: false,
            },
        )?;

        let (platform, arch) = zed::current_platform();
        let target = match (platform, arch) {
            (Os::Mac, zed::Architecture::Aarch64) => "aarch64-apple-darwin",
            (Os::Linux, zed::Architecture::X8664) => "x86_64-unknown-linux-musl",
            (Os::Linux, zed::Architecture::Aarch64) => "aarch64-unknown-linux-musl",
            (Os::Windows, zed::Architecture::X8664) => "x86_64-pc-windows-msvc",
            (os, arch) => {
                return Err(format!(
                    "no prebuilt `tektite` release binary for {os:?}/{arch:?}; install `tektite` on PATH or set `lsp.tektite-lsp.binary.path`"
                ));
            }
        };

        let archive_stem = format!("tektite-{}-{target}", release.version);
        let (ext, file_type, exe_name) = match platform {
            Os::Windows => ("zip", DownloadedFileType::Zip, "tektite.exe"),
            _ => ("tar.gz", DownloadedFileType::GzipTar, "tektite"),
        };
        let asset_name = format!("{archive_stem}.{ext}");

        let asset = release
            .assets
            .iter()
            .find(|a| a.name == asset_name)
            .ok_or_else(|| format!("release asset `{asset_name}` not found in {GITHUB_REPO}"))?;

        let version_dir = format!("tektite-{}", release.version);
        let binary_path = format!("{version_dir}/{archive_stem}/bin/{exe_name}");

        if !fs::metadata(&binary_path).map_or(false, |m| m.is_file()) {
            zed::set_language_server_installation_status(
                language_server_id,
                &zed::LanguageServerInstallationStatus::Downloading,
            );

            zed::download_file(&asset.download_url, &version_dir, file_type)
                .map_err(|e| format!("failed to download `{asset_name}`: {e}"))?;

            zed::make_file_executable(&binary_path)?;

            // Clean up older downloaded versions in the extension directory.
            if let Ok(entries) = fs::read_dir(".") {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        if name.starts_with("tektite-") && name != version_dir {
                            let _ = fs::remove_dir_all(entry.path());
                        }
                    }
                }
            }
        }

        self.cached_binary_path = Some(binary_path.clone());
        Ok((binary_path, args))
    }
}

impl zed::Extension for TektiteExtension {
    fn new() -> Self {
        Self {
            cached_binary_path: None,
        }
    }

    fn language_server_command(
        &mut self,
        language_server_id: &LanguageServerId,
        worktree: &Worktree,
    ) -> Result<zed::Command> {
        let (command, args) = self.language_server_binary(language_server_id, worktree)?;
        Ok(zed::Command {
            command,
            args,
            env: worktree.shell_env(),
        })
    }
}

zed::register_extension!(TektiteExtension);
