//! Zero-dependency core runtime staticlib for standalone static Tektite binaries
//! (`tektite build --release --static` / musl / macOS / scratch containers).
//!
//! Contains:
//! - Core handle tables (`Str`, `Vec`, `Map`, `Bytes`, `Obj`, `Enum`, RAII `drop_handle`)
//! - Real POSIX/Linux systems layer (`mount(2)` 9p, `/dev/fuse` v2 loop, `unshare`, `/dev/net/tun`,
//!   `signal`, `ioctl(TIOCGWINSZ)`, `poll(2)`, piped subprocesses, SSH auto-bootstrap)
//! - `back9-mux` binary framing over TCP sockets AND `stdin`/`stdout` pipes
//! - 9P2000.L server/client (`LocalFsProvider` with `RESOLVE_BENEATH` + `NixStoreProvider`)
//! - Userspace IPv4/UDP + IPv4/TCP egress forwarder, RFC 6455 WebSocket, & K8s kubeconfig parser

#[cfg(feature = "web")]
pub mod app_platform_core;
pub mod cli_core;
#[cfg(feature = "c_abi")]
pub mod core_abi;
pub mod coreutils_core;
pub mod crypto_kdf_ed25519;
pub mod crypto_pq_ssh;
pub mod dom_core;
pub mod http_data_core;
pub mod linux_sys;
pub mod media_formats;
pub mod moreutils_core;
pub mod mux_stdio;
pub mod net_egress;
pub mod ninep_core;
pub mod posix_sys;
pub mod swiss_core;
pub mod tasks_core;
pub mod tls_client;
#[cfg(feature = "toolbox")]
pub mod toolbox_archive;
#[cfg(feature = "toolbox")]
pub mod toolbox_core;
#[cfg(feature = "toolbox")]
pub mod toolbox_extra;
pub mod toolbox_hash_net;
#[cfg(feature = "toolbox")]
pub mod toolbox_help;
pub mod toolbox_jq;
#[cfg(feature = "toolbox")]
pub mod toolbox_net_sys;
#[cfg(feature = "toolbox")]
pub mod toolbox_sh;
pub mod tui_core;
pub mod ui_core;
#[cfg(feature = "web")]
pub mod web_auth_core;
pub mod webauthn_p256;
#[cfg(feature = "web")]
pub mod wire_db_core;

use std::collections::BTreeSet;
use std::sync::{OnceLock, RwLock};

/// Control-Flow Integrity (CFI) callback signature tags.
pub const CB_SIG_VOID_I64: i64 = 1;
pub const CB_SIG_I64_I64: i64 = 2;
pub const CB_SIG_I64_I64_I64: i64 = 3;
pub const CB_SIG_I64_3: i64 = 4;
pub const CB_SIG_I64_4: i64 = 5;

static CALLBACK_REGISTRY: OnceLock<RwLock<BTreeSet<(usize, i64)>>> = OnceLock::new();

fn callback_registry() -> &'static RwLock<BTreeSet<(usize, i64)>> {
    CALLBACK_REGISTRY.get_or_init(|| RwLock::new(BTreeSet::new()))
}

/// Register a compiler-emitted callback pointer with its verified signature tag.
pub fn register_callback(ptr: usize, sig_tag: i64) {
    if ptr == 0 || sig_tag <= 0 {
        return;
    }
    if let Ok(mut reg) = callback_registry().write() {
        reg.insert((ptr, sig_tag));
    }
}

/// Unregister a previously registered callback pointer (e.g., on `ClifJit::drop`).
pub fn unregister_callback(ptr: usize, sig_tag: i64) {
    if ptr == 0 || sig_tag <= 0 {
        return;
    }
    if let Ok(mut reg) = callback_registry().write() {
        reg.remove(&(ptr, sig_tag));
    }
}

/// Verify that `ptr` was registered by Tektite codegen with the exact expected `sig_tag`.
#[must_use]
pub fn is_registered_callback(ptr: usize, sig_tag: i64) -> bool {
    if ptr == 0 || sig_tag <= 0 {
        return false;
    }
    callback_registry()
        .read()
        .map(|reg| reg.contains(&(ptr, sig_tag)))
        .unwrap_or(false)
}
