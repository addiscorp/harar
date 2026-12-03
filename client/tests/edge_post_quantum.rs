//! harar's HTTPS clients (harar::edge and the `harar edge` CLI) negotiate the
//! hybrid post-quantum key exchange X25519MLKEM768 (addiscorp/audit#117).
//! With rustls's ring provider they get X25519 only, and this test fails.
#![cfg(feature = "edge")]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;

use rustls::NamedGroup;

/// A one-request HTTPS server that offers every group aws-lc-rs has, and
/// returns the key-exchange group the handshake settled on.
fn serve_once(listener: TcpListener) -> std::thread::JoinHandle<NamedGroup> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .unwrap();
    std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut stream = rustls::StreamOwned::new(connection, socket);
        let mut request = BufReader::new(&mut stream);
        let mut line = String::new();
        while request.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
            line.clear();
        }
        stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").unwrap();
        stream.flush().unwrap();
        let group = stream.conn.negotiated_key_exchange_group().unwrap().name();
        stream.conn.send_close_notify();
        let _ = stream.flush();
        group
    })
}

#[test]
fn edge_client_negotiates_x25519mlkem768() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = serve_once(listener);

    // harar's TLS settings; only certificate checking is off, because the
    // server's certificate is a throwaway one.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(harar::edge::tls_config().disable_verification(true).build())
        .build()
        .into();
    let body = agent.get(&format!("https://localhost:{port}/")).call().unwrap().body_mut().read_to_string().unwrap();
    assert_eq!(body, "ok");
    assert_eq!(server.join().unwrap(), NamedGroup::X25519MLKEM768);
}
