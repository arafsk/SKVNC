//! End-to-end test against a real X server (Xvfb). Skipped unless DISPLAY is set.
//! Run with: Xvfb :99 -screen 0 1024x768x24 &  then  DISPLAY=:99 cargo test -p skvnc-host

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use skvnc_host::capture::Screen;
use skvnc_host::{
    credentials, identity,
    session::{serve_one, Host},
};
use skvnc_proto::{encode_pixel_format, Action, ClientHandshake, PixelFormat, ServerInit};
use skvnc_transport::{client_config, fingerprint};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type Tls = StreamOwned<ClientConnection, TcpStream>;

fn skip_without_display() -> bool {
    if std::env::var_os("DISPLAY").is_none() {
        eprintln!("skipping: DISPLAY is not set (start Xvfb with 24-bit depth)");
        return true;
    }
    false
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("skvnc-test-{tag}-{}-{nanos}", std::process::id()))
}

/// Creates identity and password in a temp dir and returns the host plus its pin.
fn make_host(tag: &str) -> (Host, [u8; 32], String) {
    let dir = temp_dir(tag);
    let id = identity::load_or_create(&dir.join("identity"), &["127.0.0.1".to_string()]).unwrap();
    let password = credentials::ensure(&dir.join("credentials"))
        .unwrap()
        .expect("new password");
    let hash = credentials::load_hash(&dir.join("credentials")).unwrap();
    let pin = fingerprint(&id.cert_der);
    (
        Host::new(id.cert_der, id.key_der, hash),
        pin,
        password.to_string(),
    )
}

fn spawn_host(
    host: Host,
    consent_allows: bool,
) -> (u16, thread::JoinHandle<Result<String, String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let consent = move |_: &str| consent_allows;
        serve_one(&listener, &host, &Screen::open, &consent).map_err(|e| e.to_string())
    });
    (port, handle)
}

/// Viewer side: a socket that is plain until TLS starts, then TLS.
struct Client {
    tcp: TcpStream,
    tls: Option<Tls>,
    hs: ClientHandshake,
    cfg: Arc<ClientConfig>,
}

impl Client {
    fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        match self.tls.as_mut() {
            Some(t) => t.write_all(data).map_err(|e| e.to_string()),
            None => self.tcp.write_all(data).map_err(|e| e.to_string()),
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        match self.tls.as_mut() {
            Some(t) => t.read(buf).map_err(|e| e.to_string()),
            None => self.tcp.read(buf).map_err(|e| e.to_string()),
        }
    }

    fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; n];
        let mut got = 0;
        while got < n {
            let k = self.read(&mut out[got..])?;
            if k == 0 {
                return Err("connection closed".into());
            }
            got += k;
        }
        Ok(out)
    }

    fn apply(&mut self, actions: Vec<Action>) -> Result<Option<ServerInit>, String> {
        let mut done = None;
        for action in actions {
            match action {
                Action::Send(bytes) => self.write_all(&bytes)?,
                Action::SendSecret(bytes) => self.write_all(bytes.as_slice())?,
                Action::StartTls { pending } => {
                    assert!(pending.is_empty(), "server sent data before TLS");
                    let name = ServerName::try_from("skvnc.local").map_err(|e| e.to_string())?;
                    let conn = ClientConnection::new(Arc::clone(&self.cfg), name)
                        .map_err(|e| e.to_string())?;
                    let mut tls =
                        StreamOwned::new(conn, self.tcp.try_clone().map_err(|e| e.to_string())?);
                    // Finish TLS (and the pin check) before any password is sent.
                    tls.conn
                        .complete_io(&mut tls.sock)
                        .map_err(|e| e.to_string())?;
                    self.tls = Some(tls);
                    let more = self.hs.tls_established().map_err(|e| e.to_string())?;
                    if let Some(init) = self.apply(more)? {
                        done = Some(init);
                    }
                }
                Action::Done(init) => done = Some(init),
            }
        }
        Ok(done)
    }
}

fn connect(port: u16, pin: [u8; 32], password: &str) -> Result<(Client, ServerInit), String> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut c = Client {
        tcp,
        tls: None,
        hs: ClientHandshake::new(password, true).map_err(|e| e.to_string())?,
        cfg: client_config(pin).map_err(|e| e.to_string())?,
    };
    let mut buf = [0u8; 8192];
    loop {
        let n = c.read(&mut buf)?;
        if n == 0 {
            return Err("server closed the connection".into());
        }
        let actions = c.hs.feed(&buf[..n]).map_err(|e| e.to_string())?;
        if let Some(init) = c.apply(actions)? {
            return Ok((c, init));
        }
    }
}

#[test]
fn view_only_session_sends_frames_in_client_format() {
    if skip_without_display() {
        return;
    }
    let (host, pin, password) = make_host("ok");
    let (port, server) = spawn_host(host, true);

    let (mut c, init) = connect(port, pin, &password).expect("handshake");
    assert!(init.width > 0 && init.height > 0);

    // Ask for 16-bit RGB565 so the conversion path is exercised.
    let rgb565 = PixelFormat {
        bits_per_pixel: 16,
        depth: 16,
        big_endian: false,
        red_max: 31,
        green_max: 63,
        blue_max: 31,
        red_shift: 11,
        green_shift: 5,
        blue_shift: 0,
    };
    let mut set_pf = vec![0u8, 0, 0, 0];
    set_pf.extend_from_slice(&encode_pixel_format(&rgb565));
    c.write_all(&set_pf).unwrap();

    let mut req = vec![3u8, 0];
    req.extend_from_slice(&0u16.to_be_bytes());
    req.extend_from_slice(&0u16.to_be_bytes());
    req.extend_from_slice(&init.width.to_be_bytes());
    req.extend_from_slice(&init.height.to_be_bytes());
    c.write_all(&req).unwrap();

    let head = c.read_exact(16).unwrap();
    assert_eq!(head[0], 0, "FramebufferUpdate type");
    assert_eq!(u16::from_be_bytes([head[2], head[3]]), 1, "one rectangle");
    let w = u16::from_be_bytes([head[8], head[9]]);
    let h = u16::from_be_bytes([head[10], head[11]]);
    assert_eq!((w, h), (init.width, init.height));
    assert_eq!(
        i32::from_be_bytes([head[12], head[13], head[14], head[15]]),
        0,
        "Raw"
    );
    let pixels = c
        .read_exact(usize::from(w) * usize::from(h) * 2)
        .expect("pixel data");
    assert_eq!(pixels.len(), usize::from(w) * usize::from(h) * 2);

    drop(c);
    // Server returns Closed when the viewer leaves, which is a normal end.
    let _ = server.join().unwrap();
}

#[test]
fn wrong_password_is_refused_with_generic_reason() {
    if skip_without_display() {
        return;
    }
    let (host, pin, _password) = make_host("badpw");
    let (port, server) = spawn_host(host, true);
    let err = connect(port, pin, "not-the-right-password-1")
        .err()
        .expect("must fail");
    assert!(err.contains("authentication failed"), "got: {err}");
    let _ = server.join();
}

#[test]
fn host_denial_is_reported_to_viewer() {
    if skip_without_display() {
        return;
    }
    let (host, pin, password) = make_host("deny");
    let (port, server) = spawn_host(host, false);
    let err = connect(port, pin, &password).err().expect("must fail");
    assert!(err.contains("refused by the host user"), "got: {err}");
    let result = server.join().unwrap();
    assert!(result.is_err());
}
