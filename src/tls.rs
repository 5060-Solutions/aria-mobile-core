//! The one TLS configuration every HTTPS client in the core is built from.
//!
//! The provider is aws-lc-rs, not `ring`: it is the rustls provider that
//! offers the hybrid post-quantum key exchange X25519MLKEM768 in TLS 1.3 and
//! prefers it. A server that does not know the group falls back to X25519 in
//! the same handshake, and TLS 1.2 stays enabled, so nothing that connected
//! before stops connecting.
//!
//! The config is built explicitly (reqwest's `use_preconfigured_tls`) rather
//! than by installing a process-wide default provider: this library is loaded
//! into an app that may link rustls for its own reasons, and a global would
//! make the first caller win.

use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::{ClientConfig, RootCertStore};

/// The client config for the gateway and setup-server connections: aws-lc-rs,
/// the default protocol versions (TLS 1.3 and 1.2) and the webpki root set.
pub(crate) fn client_config() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    client_config_with_roots(roots)
}

/// [`client_config`] with a chosen trust store (tests trust a throwaway CA).
pub(crate) fn client_config_with_roots(roots: RootCertStore) -> ClientConfig {
    let provider: Arc<CryptoProvider> = Arc::new(aws_lc_rs::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::SupportedKxGroup;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use rustls::{ClientConnection, NamedGroup, ServerConfig, ServerConnection, StreamOwned};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::OnceLock;

    /// A throwaway self-signed certificate for `localhost`, made once per test
    /// process so the servers and the clients' trust store agree.
    fn localhost_identity() -> (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
        RootCertStore,
    ) {
        static ID: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
        let (cert, key) = ID.get_or_init(|| {
            let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
                .expect("self-signed certificate");
            (made.cert.der().to_vec(), made.signing_key.serialize_der())
        });
        let cert = CertificateDer::from(cert.clone());
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).expect("trust the test certificate");
        let key = PrivateKeyDer::try_from(key.clone()).expect("private key DER");
        (vec![cert], key, roots)
    }

    /// A server that will only agree to the given key exchange groups.
    fn server_config(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<ServerConfig> {
        let (chain, key, _) = localhost_identity();
        let provider = CryptoProvider {
            kx_groups: groups,
            ..aws_lc_rs::default_provider()
        };
        Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .unwrap(),
        )
    }

    /// Serve one connection: complete the handshake, read the request head,
    /// answer 200. Returns the address to dial.
    fn serve_once(config: Arc<ServerConfig>) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(config).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 1024];
            // A failed handshake surfaces as a read error; the client side
            // asserts on its own outcome.
            if tls.read(&mut buf).is_ok() {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                );
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        addr
    }

    #[test]
    fn handshake_negotiates_x25519mlkem768() {
        let (_, _, roots) = localhost_identity();
        let addr = serve_once(server_config(vec![aws_lc_rs::kx_group::X25519MLKEM768]));

        let conn = ClientConnection::new(
            Arc::new(client_config_with_roots(roots)),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut tls = StreamOwned::new(conn, TcpStream::connect(addr).unwrap());
        tls.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .expect("a server that only speaks X25519MLKEM768 completes the handshake");
        let mut reply = Vec::new();
        let _ = tls.read_to_end(&mut reply);

        assert!(String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 200"));
        assert_eq!(
            tls.conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            tls.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
    }

    #[test]
    fn a_classical_only_server_still_connects() {
        let (_, _, roots) = localhost_identity();
        let addr = serve_once(server_config(vec![aws_lc_rs::kx_group::X25519]));

        let conn = ClientConnection::new(
            Arc::new(client_config_with_roots(roots)),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut tls = StreamOwned::new(conn, TcpStream::connect(addr).unwrap());
        tls.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .unwrap();
        let mut reply = Vec::new();
        let _ = tls.read_to_end(&mut reply);

        assert_eq!(
            tls.conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519)
        );
    }

    #[tokio::test]
    async fn reqwest_client_reaches_a_post_quantum_only_server() {
        let (_, _, roots) = localhost_identity();
        let addr = serve_once(server_config(vec![aws_lc_rs::kx_group::X25519MLKEM768]));

        let client = reqwest::Client::builder()
            .use_preconfigured_tls(client_config_with_roots(roots))
            .resolve("localhost", addr)
            .build()
            .unwrap();
        let body = client
            .get(format!("https://localhost:{}/", addr.port()))
            .send()
            .await
            .expect("the gateway client's TLS config offers X25519MLKEM768")
            .text()
            .await
            .unwrap();
        assert_eq!(body, "ok");
    }

    #[test]
    fn the_config_offers_the_hybrid_group_first_and_keeps_tls12() {
        let config = client_config();
        let groups: Vec<NamedGroup> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
        assert!(config
            .crypto_provider()
            .cipher_suites
            .iter()
            .any(|s| s.version().version == rustls::ProtocolVersion::TLSv1_2));
    }
}
