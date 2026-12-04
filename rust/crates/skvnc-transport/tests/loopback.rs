//! End-to-end TLS over a real loopback TCP connection.

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use skvnc_transport::{client_config, fingerprint, fingerprint_display, server_config};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

/// Creates a fresh self-signed certificate at test time. No key is stored in the repo.
fn make_identity() -> (Vec<u8>, Vec<u8>) {
    let key = rcgen::KeyPair::generate().expect("keygen");
    let params = rcgen::CertificateParams::new(vec!["skvnc.local".to_string()]).expect("params");
    let cert = params.self_signed(&key).expect("self-sign");
    (cert.der().to_vec(), key.serialize_der())
}

fn spawn_server(cert: Vec<u8>, key: Vec<u8>) -> (u16, thread::JoinHandle<Result<(), String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let config = server_config(cert, key).expect("server config");
    let handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().map_err(|e| e.to_string())?;
        let conn = ServerConnection::new(config).map_err(|e| e.to_string())?;
        let mut tls = StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 5];
        tls.read_exact(&mut buf).map_err(|e| e.to_string())?;
        tls.write_all(b"pong!").map_err(|e| e.to_string())?;
        tls.flush().map_err(|e| e.to_string())?;
        Ok(())
    });
    (port, handle)
}

#[test]
fn pinned_connection_succeeds_and_carries_data() {
    let (cert, key) = make_identity();
    let pin = fingerprint(&cert);
    let (port, server) = spawn_server(cert, key);

    let config = client_config(pin).expect("client config");
    let name = ServerName::try_from("skvnc.local").expect("name");
    let conn = ClientConnection::new(config, name).expect("client conn");
    let tcp = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(b"ping!").expect("write");
    tls.flush().expect("flush");
    let mut reply = [0u8; 5];
    tls.read_exact(&mut reply).expect("read");
    assert_eq!(&reply, b"pong!");

    server.join().expect("server thread").expect("server ok");
}

#[test]
fn wrong_pin_is_refused() {
    let (cert, key) = make_identity();
    let (port, server) = spawn_server(cert, key);

    let wrong_pin = [0xAAu8; 32];
    let config = client_config(wrong_pin).expect("client config");
    let name = ServerName::try_from("skvnc.local").expect("name");
    let conn = ClientConnection::new(config, name).expect("client conn");
    let tcp = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut tls = StreamOwned::new(conn, tcp);
    let mut buf = [0u8; 5];
    let result = tls.read(&mut buf);
    assert!(result.is_err(), "handshake must fail with a wrong pin");
    let _ = server.join();
}

#[test]
fn a_different_certificate_with_the_same_name_is_refused() {
    // Two identities, same name. A client pinned to A must refuse server B.
    let (cert_a, _key_a) = make_identity();
    let (cert_b, key_b) = make_identity();
    assert_ne!(fingerprint(&cert_a), fingerprint(&cert_b));
    let (port, server) = spawn_server(cert_b, key_b);

    let config = client_config(fingerprint(&cert_a)).expect("client config");
    let name = ServerName::try_from("skvnc.local").expect("name");
    let conn = ClientConnection::new(config, name).expect("client conn");
    let tcp = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut tls = StreamOwned::new(conn, tcp);
    let mut buf = [0u8; 5];
    assert!(tls.read(&mut buf).is_err());
    let _ = server.join();
}

#[test]
fn fingerprint_display_format() {
    let fp = fingerprint(b"example");
    let shown = fingerprint_display(&fp);
    assert_eq!(shown.split(':').count(), 32);
    assert!(shown.chars().all(|c| c == ':' || c.is_ascii_hexdigit()));
    assert!(!shown.chars().any(|c| c.is_ascii_lowercase()));
}

#[test]
fn server_config_builds_from_generated_identity() {
    let (cert, key) = make_identity();
    assert!(server_config(cert, key).is_ok());
    let _ = Arc::new(0);
}
