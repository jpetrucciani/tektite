//! Persistent streaming TLS 1.3/1.2 client sockets with custom CA bundles and mTLS client certs.
//!
//! Designed for Kubernetes API clients & operators (`List`/`Watch` chunked NDJSON streams,
//! in-cluster `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`, `~/.kube/config` mTLS
//! client certificates, IP-literal `KUBERNETES_SERVICE_HOST` SANs, and graceful read timeouts).

use std::cell::RefCell;

thread_local! {
    static LAST_TLS_ERR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn set_last_error(msg: impl Into<String>) {
    let s = msg.into();
    LAST_TLS_ERR.with(|cell| {
        *cell.borrow_mut() = s;
    });
}

/// Return the thread-local last TLS error description (empty string if last call succeeded).
#[must_use]
pub fn tls_last_error() -> String {
    LAST_TLS_ERR.with(|cell| cell.borrow().clone())
}

#[cfg(feature = "tls")]
mod imp {
    use super::set_last_error;
    use crate::crypto_pq_ssh::{
        MLKEM768_CT_LEN, MLKEM768_DK_LEN, MLKEM768_EK_LEN, mlkem768_decaps_internal,
        mlkem768_encaps, mlkem768_keygen, x25519_dh, x25519_keygen, zeroize_bytes,
    };
    use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use rustls::{Error as TlsError, NamedGroup};
    use std::collections::HashMap;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    /// IETF `X25519MLKEM768` (0x11EC) Post-Quantum Hybrid TLS 1.3 Key Exchange Group
    /// backed by our constant-time FIPS 203 ML-KEM-768 + RFC 7748 X25519 implementation.
    #[derive(Debug)]
    struct X25519MlKem768Group;

    struct X25519MlKem768Active {
        dk: Box<[u8; MLKEM768_DK_LEN]>,
        x_sk: [u8; 32],
        pub_key: Vec<u8>,
    }

    impl Drop for X25519MlKem768Active {
        fn drop(&mut self) {
            zeroize_bytes(self.dk.as_mut_slice());
            zeroize_bytes(&mut self.x_sk);
        }
    }

    impl ActiveKeyExchange for X25519MlKem768Active {
        fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, TlsError> {
            // Server share = ct_mlkem768 (1088B) || pk_x25519 (32B) = 1120B
            if peer_pub_key.len() != MLKEM768_CT_LEN + 32 {
                return Err(TlsError::InvalidMessage(
                    rustls::InvalidMessage::InvalidKeyUpdate,
                ));
            }
            let ct: &[u8; MLKEM768_CT_LEN] = peer_pub_key[..MLKEM768_CT_LEN]
                .try_into()
                .map_err(|_| TlsError::General("bad ML-KEM-768 ciphertext length".into()))?;
            let peer_x: &[u8; 32] = peer_pub_key[MLKEM768_CT_LEN..]
                .try_into()
                .map_err(|_| TlsError::General("bad X25519 share length".into()))?;
            let mut ss_pq = mlkem768_decaps_internal(&self.dk, ct)
                .ok_or_else(|| TlsError::General("ML-KEM-768 decaps failed".into()))?;
            let mut ss_x = x25519_dh(&self.x_sk, peer_x)
                .ok_or_else(|| TlsError::General("X25519 low-order point rejected".into()))?;
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&ss_pq);
            combined[32..].copy_from_slice(&ss_x);
            let secret = SharedSecret::from(&combined[..]);
            zeroize_bytes(&mut ss_pq);
            zeroize_bytes(&mut ss_x);
            zeroize_bytes(&mut combined);
            Ok(secret)
        }

        fn pub_key(&self) -> &[u8] {
            &self.pub_key
        }

        fn group(&self) -> NamedGroup {
            NamedGroup::X25519MLKEM768
        }
    }

    impl SupportedKxGroup for X25519MlKem768Group {
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
            let (dk, ek) = mlkem768_keygen()
                .ok_or_else(|| TlsError::General("OS CSPRNG unavailable for ML-KEM-768".into()))?;
            let (x_sk, x_pk) = x25519_keygen()
                .ok_or_else(|| TlsError::General("OS CSPRNG unavailable for X25519".into()))?;
            let mut pub_key = Vec::with_capacity(MLKEM768_EK_LEN + 32);
            pub_key.extend_from_slice(&ek);
            pub_key.extend_from_slice(&x_pk);
            Ok(Box::new(X25519MlKem768Active {
                dk: Box::new(dk),
                x_sk,
                pub_key,
            }))
        }

        fn start_and_complete(
            &self,
            client_pub_key: &[u8],
        ) -> Result<rustls::crypto::CompletedKeyExchange, TlsError> {
            // Client share = ek_mlkem768 (1184B) || pk_x25519 (32B) = 1216B
            if client_pub_key.len() != MLKEM768_EK_LEN + 32 {
                return Err(TlsError::General("bad X25519MLKEM768 client share".into()));
            }
            let ek: &[u8; MLKEM768_EK_LEN] = client_pub_key[..MLKEM768_EK_LEN]
                .try_into()
                .map_err(|_| TlsError::General("bad ML-KEM-768 ek length".into()))?;
            let client_x: &[u8; 32] = client_pub_key[MLKEM768_EK_LEN..]
                .try_into()
                .map_err(|_| TlsError::General("bad X25519 client share".into()))?;
            let (ct, mut ss_pq) = mlkem768_encaps(ek)
                .ok_or_else(|| TlsError::General("ML-KEM-768 encaps rejected ek".into()))?;
            let (mut x_sk, x_pk) =
                x25519_keygen().ok_or_else(|| TlsError::General("OS CSPRNG unavailable".into()))?;
            let ss_x_opt = x25519_dh(&x_sk, client_x);
            zeroize_bytes(&mut x_sk);
            let mut ss_x =
                ss_x_opt.ok_or_else(|| TlsError::General("X25519 low-order client key".into()))?;
            let mut pub_key = Vec::with_capacity(MLKEM768_CT_LEN + 32);
            pub_key.extend_from_slice(&ct);
            pub_key.extend_from_slice(&x_pk);
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&ss_pq);
            combined[32..].copy_from_slice(&ss_x);
            let secret = SharedSecret::from(&combined[..]);
            zeroize_bytes(&mut ss_pq);
            zeroize_bytes(&mut ss_x);
            zeroize_bytes(&mut combined);
            Ok(rustls::crypto::CompletedKeyExchange {
                group: NamedGroup::X25519MLKEM768,
                pub_key,
                secret,
            })
        }

        fn name(&self) -> NamedGroup {
            NamedGroup::X25519MLKEM768
        }

        fn fips(&self) -> bool {
            false
        }
    }

    static PQ_KX_GROUP: X25519MlKem768Group = X25519MlKem768Group;

    /// Build a `rustls::crypto::CryptoProvider` offering Post-Quantum `X25519MLKEM768`
    /// first, with seamless fallback to classical `X25519` / `secp256r1` / `secp384r1`.
    pub fn pq_crypto_provider() -> Arc<CryptoProvider> {
        #[allow(deprecated)]
        let mut provider = rustls::crypto::ring::default_provider();
        let mut kx = Vec::with_capacity(provider.kx_groups.len() + 1);
        kx.push(&PQ_KX_GROUP as &'static dyn SupportedKxGroup);
        kx.extend_from_slice(&provider.kx_groups);
        provider.kx_groups = kx;
        Arc::new(provider)
    }

    const MAX_TLS_CONNS: usize = 4096;

    struct TlsConnEntry {
        stream: Mutex<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>,
    }

    static NEXT_TLS_ID: AtomicI64 = AtomicI64::new(1);
    static TLS_CONNS: OnceLock<Mutex<HashMap<i64, Arc<TlsConnEntry>>>> = OnceLock::new();

    fn conns() -> &'static Mutex<HashMap<i64, Arc<TlsConnEntry>>> {
        TLS_CONNS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn parse_pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
        let mut out = Vec::new();
        for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let cert = item.map_err(|e| format!("invalid PEM certificate: {e}"))?;
            out.push(cert);
        }
        if out.is_empty() {
            return Err("no PEM certificates found".to_string());
        }
        Ok(out)
    }

    pub fn tls_connect(
        host: &str,
        port: i64,
        ca_pem: &str,
        client_cert_pem: &str,
        client_key_pem: &str,
        timeout_ms: i64,
    ) -> i64 {
        set_last_error("");
        if host.is_empty()
            || !(1..=65535).contains(&port)
            || host.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            set_last_error("invalid host or port");
            return -1;
        }
        {
            if let Ok(map) = conns().lock()
                && map.len() >= MAX_TLS_CONNS
            {
                set_last_error("maximum concurrent TLS client connections exceeded");
                return -1;
            }
        }

        // 1. Root CA store (custom PEM bundle or public webpki-root-certs)
        let mut roots = rustls::RootCertStore::empty();
        if ca_pem.trim().is_empty() {
            roots.add_parsable_certificates(
                webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned(),
            );
        } else {
            let certs = match parse_pem_certs(ca_pem) {
                Ok(c) => c,
                Err(e) => {
                    set_last_error(format!("CA bundle error: {e}"));
                    return -2;
                }
            };
            let (added, _ignored) = roots.add_parsable_certificates(certs);
            if added == 0 {
                set_last_error("no valid CA certificates in ca_pem");
                return -2;
            }
        }

        // 2. ClientConfig (PQ X25519MLKEM768 + classical fallback + optional mTLS client cert)
        let provider = pq_crypto_provider();
        let builder = match rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
        {
            Ok(b) => b.with_root_certificates(roots),
            Err(e) => {
                set_last_error(format!("TLS protocol config error: {e}"));
                return -1;
            }
        };

        let cfg = if !client_cert_pem.trim().is_empty() || !client_key_pem.trim().is_empty() {
            let certs = match parse_pem_certs(client_cert_pem) {
                Ok(c) => c,
                Err(e) => {
                    set_last_error(format!("client cert error: {e}"));
                    return -3;
                }
            };
            let key = match PrivateKeyDer::from_pem_slice(client_key_pem.as_bytes()) {
                Ok(k) => k,
                Err(e) => {
                    set_last_error(format!("client key error: {e}"));
                    return -3;
                }
            };
            match builder.with_client_auth_cert(certs, key) {
                Ok(c) => c,
                Err(e) => {
                    set_last_error(format!("mTLS client auth error: {e}"));
                    return -3;
                }
            }
        } else {
            builder.with_no_client_auth()
        };

        let host_clean = host.trim().trim_start_matches('[').trim_end_matches(']');
        let server_name = match ServerName::try_from(host_clean.to_string()) {
            Ok(sn) => sn,
            Err(e) => {
                set_last_error(format!("invalid TLS ServerName `{host_clean}`: {e}"));
                return -1;
            }
        };

        // 3. TCP connect with optional timeout
        let addr_str = if host_clean.contains(':') {
            format!("[{host_clean}]:{port}")
        } else {
            format!("{host_clean}:{port}")
        };
        let addrs: Vec<_> = match addr_str.to_socket_addrs() {
            Ok(it) => it.collect(),
            Err(e) => {
                set_last_error(format!("DNS resolve failed for `{addr_str}`: {e}"));
                return -4;
            }
        };
        let dur = if timeout_ms > 0 {
            Some(Duration::from_millis(timeout_ms as u64))
        } else {
            None
        };
        let mut tcp_opt = None;
        let mut last_io = String::new();
        for addr in addrs {
            let res = match dur {
                Some(d) => TcpStream::connect_timeout(&addr, d),
                None => TcpStream::connect(addr),
            };
            match res {
                Ok(s) => {
                    tcp_opt = Some(s);
                    break;
                }
                Err(e) => last_io = e.to_string(),
            }
        }
        let tcp = match tcp_opt {
            Some(s) => s,
            None => {
                set_last_error(format!("TCP connect failed for `{addr_str}`: {last_io}"));
                return -4;
            }
        };
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(dur);
        let _ = tcp.set_write_timeout(dur);

        // 4. Complete TLS handshake eagerly so cert/mTLS errors surface immediately
        let conn = match rustls::ClientConnection::new(Arc::new(cfg), server_name) {
            Ok(c) => c,
            Err(e) => {
                set_last_error(format!("TLS connection init error: {e}"));
                return -5;
            }
        };
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
        if let Err(e) = tls_stream.conn.complete_io(&mut tls_stream.sock) {
            set_last_error(format!("TLS handshake failed: {e}"));
            return -5;
        }

        let id = NEXT_TLS_ID.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = conns().lock() {
            if map.len() >= MAX_TLS_CONNS {
                set_last_error("maximum concurrent TLS client connections exceeded");
                return -1;
            }
            map.insert(
                id,
                Arc::new(TlsConnEntry {
                    stream: Mutex::new(tls_stream),
                }),
            );
            id
        } else {
            set_last_error("TLS handle table lock poisoned");
            -1
        }
    }

    pub fn tls_set_timeout(handle: i64, timeout_ms: i64) -> i64 {
        let entry = match conns().lock().ok().and_then(|m| m.get(&handle).cloned()) {
            Some(e) => e,
            None => return -1,
        };
        let dur = if timeout_ms > 0 {
            Some(Duration::from_millis(timeout_ms as u64))
        } else {
            None
        };
        let Ok(st) = entry.stream.lock() else {
            return -1;
        };
        if st.sock.set_read_timeout(dur).is_err() || st.sock.set_write_timeout(dur).is_err() {
            return -1;
        }
        0
    }

    pub fn tls_write_raw(handle: i64, data: &[u8]) -> i64 {
        if data.is_empty() {
            return 0;
        }
        let entry = match conns().lock().ok().and_then(|m| m.get(&handle).cloned()) {
            Some(e) => e,
            None => {
                set_last_error("invalid TLS handle");
                return -1;
            }
        };
        let Ok(mut st) = entry.stream.lock() else {
            return -1;
        };
        if let Err(e) = st.write_all(data) {
            set_last_error(format!("TLS write failed: {e}"));
            return -1;
        }
        if let Err(e) = st.flush() {
            set_last_error(format!("TLS flush failed: {e}"));
            return -1;
        }
        data.len() as i64
    }

    /// Read up to `dst.len()` decrypted bytes.
    /// Returns `> 0` bytes read, `0` on clean EOF, `-2` on read timeout / `WouldBlock`, `-1` on error.
    pub fn tls_read_raw(handle: i64, dst: &mut [u8]) -> i64 {
        if dst.is_empty() {
            return 0;
        }
        let entry = match conns().lock().ok().and_then(|m| m.get(&handle).cloned()) {
            Some(e) => e,
            None => {
                set_last_error("invalid TLS handle");
                return -1;
            }
        };
        let Ok(mut st) = entry.stream.lock() else {
            return -1;
        };
        match st.read(dst) {
            Ok(n) => n as i64,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                -2
            }
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                // Distinguish unauthenticated TCP FIN truncation from clean TLS `close_notify` (0)
                set_last_error("TLS peer closed connection without close_notify");
                -3
            }
            Err(e) => {
                set_last_error(format!("TLS read failed: {e}"));
                -1
            }
        }
    }

    pub fn tls_kx_group_name(handle: i64) -> String {
        let Some(entry) = conns().lock().ok().and_then(|m| m.get(&handle).cloned()) else {
            return String::new();
        };
        let Ok(st) = entry.stream.lock() else {
            return String::new();
        };
        st.conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .unwrap_or_default()
    }

    /// Return the underlying OS socket file descriptor for `fd_poll` multiplexing on Unix (`-1` on non-Unix or invalid handle).
    pub fn tls_fd(handle: i64) -> i64 {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd as _;
            let Some(entry) = conns().lock().ok().and_then(|m| m.get(&handle).cloned()) else {
                return -1;
            };
            entry
                .stream
                .lock()
                .map(|st| i64::from(st.sock.as_raw_fd()))
                .unwrap_or(-1)
        }
        #[cfg(not(unix))]
        {
            let _ = handle;
            -1
        }
    }

    pub fn tls_close(handle: i64) -> i64 {
        let entry = conns().lock().ok().and_then(|mut m| m.remove(&handle));
        let Some(entry) = entry else {
            return 0;
        };
        if let Ok(mut st) = entry.stream.lock() {
            let rustls::StreamOwned { conn, sock } = &mut *st;
            conn.send_close_notify();
            let _ = conn.complete_io(sock);
            let _ = sock.shutdown(std::net::Shutdown::Both);
        }
        1
    }
}

#[cfg(not(feature = "tls"))]
mod imp {
    use super::set_last_error;

    pub fn tls_connect(
        _host: &str,
        _port: i64,
        _ca_pem: &str,
        _client_cert_pem: &str,
        _client_key_pem: &str,
        _timeout_ms: i64,
    ) -> i64 {
        set_last_error("tls_connect requires tektite-runtime-core built with `--features tls`");
        -1
    }

    pub fn tls_set_timeout(_handle: i64, _timeout_ms: i64) -> i64 {
        -1
    }

    pub fn tls_write_raw(_handle: i64, _data: &[u8]) -> i64 {
        -1
    }

    pub fn tls_read_raw(_handle: i64, _dst: &mut [u8]) -> i64 {
        -1
    }

    pub fn tls_kx_group_name(_handle: i64) -> String {
        String::new()
    }

    pub fn tls_fd(_handle: i64) -> i64 {
        -1
    }

    pub fn tls_close(_handle: i64) -> i64 {
        0
    }
}

#[cfg(feature = "tls")]
pub(crate) use imp::pq_crypto_provider;

pub use imp::{
    tls_close, tls_connect, tls_fd, tls_kx_group_name, tls_read_raw, tls_set_timeout, tls_write_raw,
};

#[cfg(all(test, feature = "tls"))]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;
    use std::sync::Arc;

    #[test]
    fn custom_ca_mtls_streaming_and_timeout_roundtrip() {
        // Generate ephemeral CA + server (SAN=IP:127.0.0.1,DNS:localhost) + client cert via `openssl`
        // (skip cleanly only if `openssl` CLI is absent on a minimal test host).
        if Command::new("openssl").arg("version").output().is_err() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("tk_mtls_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let run_ossl = |args: &[&str]| {
            let o = Command::new("openssl")
                .current_dir(&dir)
                .args(args)
                .output()
                .expect("openssl");
            assert!(
                o.status.success(),
                "openssl {args:?} failed: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        };

        std::fs::write(
            dir.join("srv.ext"),
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n",
        )
        .unwrap();
        std::fs::write(dir.join("cli.ext"), "extendedKeyUsage=clientAuth\n").unwrap();

        run_ossl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
            "-days",
            "1",
            "-subj",
            "/CN=TektiteTestCA",
        ]);
        run_ossl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "srv.key",
            "-out",
            "srv.csr",
            "-subj",
            "/CN=localhost",
        ]);
        run_ossl(&[
            "x509",
            "-req",
            "-in",
            "srv.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "srv.crt",
            "-days",
            "1",
            "-extfile",
            "srv.ext",
        ]);
        run_ossl(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "cli.key",
            "-out",
            "cli.csr",
            "-subj",
            "/CN=k8s-operator",
        ]);
        run_ossl(&[
            "x509",
            "-req",
            "-in",
            "cli.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "cli.crt",
            "-days",
            "1",
            "-extfile",
            "cli.ext",
        ]);

        let ca_pem = std::fs::read_to_string(dir.join("ca.crt")).unwrap();
        let srv_crt_pem = std::fs::read_to_string(dir.join("srv.crt")).unwrap();
        let srv_key_pem = std::fs::read_to_string(dir.join("srv.key")).unwrap();
        let cli_crt_pem = std::fs::read_to_string(dir.join("cli.crt")).unwrap();
        let cli_key_pem = std::fs::read_to_string(dir.join("cli.key")).unwrap();

        let mut client_roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            client_roots.add(c.unwrap()).unwrap();
        }
        let provider = imp::pq_crypto_provider();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let srv_certs: Vec<_> = CertificateDer::pem_slice_iter(srv_crt_pem.as_bytes())
            .map(Result::unwrap)
            .collect();
        let srv_key = PrivateKeyDer::from_pem_slice(srv_key_pem.as_bytes()).unwrap();
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(srv_certs, srv_key)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port() as i64;
        let srv_thread = std::thread::spawn(move || {
            // Accept 2 connections: #1 fails mTLS (no client cert), #2 succeeds and echoes 2 frames
            for _ in 0..2 {
                if let Ok((sock, _)) = listener.accept() {
                    let conn = rustls::ServerConnection::new(srv_cfg.clone()).unwrap();
                    let mut tls = rustls::StreamOwned::new(conn, sock);
                    let mut buf = [0u8; 256];
                    if let Ok(n) = tls.read(&mut buf)
                        && n > 0
                    {
                        let _ = tls.write_all(b"WATCH-EVENT-1\n");
                        let _ = tls.flush();
                        std::thread::sleep(std::time::Duration::from_millis(80));
                        let _ = tls.write_all(b"WATCH-EVENT-2\n");
                        let _ = tls.flush();
                    }
                }
            }
        });

        // 1. Connecting without client cert fails (either at handshake or on first read)
        let bad_h = tls_connect("127.0.0.1", port, &ca_pem, "", "", 2000);
        if bad_h > 0 {
            let mut tmp = [0u8; 64];
            let _ = tls_write_raw(bad_h, b"GET /watch HTTP/1.1\r\n\r\n");
            let r = tls_read_raw(bad_h, &mut tmp);
            assert!(
                r <= 0,
                "server requiring mTLS must reject unauthenticated client"
            );
            let _ = tls_close(bad_h);
        }

        // 2. Connecting with custom CA + mTLS client cert over IP literal 127.0.0.1 succeeds
        //    AND negotiates Post-Quantum Hybrid TLS 1.3 `X25519MLKEM768`!
        let h = tls_connect("127.0.0.1", port, &ca_pem, &cli_crt_pem, &cli_key_pem, 2000);
        assert!(h > 0, "mTLS connect failed: {}", tls_last_error());
        assert_eq!(tls_kx_group_name(h), "X25519MLKEM768");
        let req = b"GET /api/v1/pods?watch=true HTTP/1.1\r\n\r\n";
        assert_eq!(tls_write_raw(h, req), req.len() as i64);

        let mut b1 = [0u8; 64];
        let n1 = tls_read_raw(h, &mut b1);
        assert!(n1 > 0);
        assert_eq!(&b1[..n1 as usize], b"WATCH-EVENT-1\n");

        // Short timeout triggers non-fatal -2 (TimedOut) without tearing down the stream!
        assert_eq!(tls_set_timeout(h, 20), 0);
        let r_to = tls_read_raw(h, &mut b1);
        assert_eq!(r_to, -2, "expected non-fatal timeout -2");

        // Restore timeout and read the second streamed watch event!
        assert_eq!(tls_set_timeout(h, 2000), 0);
        let n2 = tls_read_raw(h, &mut b1);
        assert!(n2 > 0);
        assert_eq!(&b1[..n2 as usize], b"WATCH-EVENT-2\n");

        assert_eq!(tls_close(h), 1);
        let _ = srv_thread.join();

        // 3. Real-world interoperability test: connect our pure-Rust FIPS 203 ML-KEM-768 +
        //    X25519 TLS 1.3 client to `openssl s_server -groups X25519MLKEM768` (OpenSSL 3.5+)!
        let kem_list = Command::new("openssl")
            .args(["list", "-kem-algorithms"])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        if kem_list.contains("X25519MLKEM768") {
            let free_port = {
                let l = TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            };
            let mut ossl_srv = Command::new("openssl")
                .current_dir(&dir)
                .args([
                    "s_server",
                    "-accept",
                    &format!("127.0.0.1:{free_port}"),
                    "-cert",
                    "srv.crt",
                    "-key",
                    "srv.key",
                    "-CAfile",
                    "ca.crt",
                    "-Verify",
                    "1",
                    "-tls1_3",
                    "-groups",
                    "X25519MLKEM768",
                    "-www",
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn openssl s_server");
            let mut pq_ok = false;
            for _ in 0..30 {
                let oh = tls_connect(
                    "127.0.0.1",
                    free_port as i64,
                    &ca_pem,
                    &cli_crt_pem,
                    &cli_key_pem,
                    2000,
                );
                if oh > 0 {
                    assert_eq!(tls_kx_group_name(oh), "X25519MLKEM768");
                    let req = b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
                    assert_eq!(tls_write_raw(oh, req), req.len() as i64);
                    let mut resp = [0u8; 512];
                    let n = tls_read_raw(oh, &mut resp);
                    assert!(n > 0, "expected HTTP response from OpenSSL PQ s_server");
                    let resp_s = String::from_utf8_lossy(&resp[..n as usize]);
                    assert!(
                        resp_s.contains("HTTP/1.0 200 ok"),
                        "unexpected OpenSSL s_server response: {resp_s}"
                    );
                    let _ = tls_close(oh);
                    pq_ok = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            let _ = ossl_srv.kill();
            let _ = ossl_srv.wait();
            assert!(
                pq_ok,
                "failed to complete X25519MLKEM768 mTLS handshake with OpenSSL 3.5 s_server: {}",
                tls_last_error()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
