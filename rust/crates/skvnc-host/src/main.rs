//! `skvnc-host`: command-line host for the SKVNC alpha.

use skvnc_host::capture::Screen;
use skvnc_host::session::{serve_one, Host};
use skvnc_host::{credentials, home, identity, DEFAULT_BIND};
use std::io::{self, BufRead, IsTerminal, Write};
use std::net::TcpListener;
use std::process;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("run") => run(&args[1..]),
        Some("fingerprint") => fingerprint(),
        Some("reset-password") => reset_password(),
        _ => {
            usage();
            2
        }
    };
    process::exit(code);
}

fn usage() {
    eprintln!(
        "skvnc-host (alpha)\n\n\
         Usage:\n  \
         skvnc-host run [--bind ADDR:PORT]   share this screen (view-only)\n  \
         skvnc-host fingerprint              show the host certificate fingerprint\n  \
         skvnc-host reset-password           make a new password (old one stops working)\n\n\
         Default bind: {DEFAULT_BIND} (this machine only). For LAN testing use the LAN\n\
         address, for example --bind 192.168.1.20:5900. Files are in $SKVNC_HOME,\n\
         $XDG_CONFIG_HOME/skvnc, or ~/.config/skvnc."
    );
}

fn run(args: &[String]) -> i32 {
    let mut bind = DEFAULT_BIND.to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" if i + 1 < args.len() => {
                bind = args[i + 1].clone();
                i += 2;
            }
            other => {
                eprintln!("unknown option: {other}");
                usage();
                return 2;
            }
        }
    }

    let dir = home::home_dir();
    let names = host_names(&bind);
    let identity = match identity::load_or_create(&dir.join("identity"), &names) {
        Ok(id) => id,
        Err(e) => return fail(&format!("cannot create host certificate: {e}")),
    };
    match credentials::ensure(&dir.join("credentials")) {
        Ok(Some(password)) => {
            println!("==============================================================");
            println!(" New host password (shown once, store it safely):");
            println!("   {}", password.as_str());
            println!("==============================================================");
        }
        Ok(None) => {}
        Err(e) => return fail(&format!("cannot create password: {e}")),
    }
    let hash = match credentials::load_hash(&dir.join("credentials")) {
        Ok(h) => h,
        Err(e) => return fail(&format!("cannot read password: {e}")),
    };

    let listener = match TcpListener::bind(&bind) {
        Ok(l) => l,
        Err(e) => return fail(&format!("cannot listen on {bind}: {e}")),
    };
    if bind.starts_with("0.0.0.0") || bind.starts_with("[::]") {
        eprintln!(
            "warning: listening on all interfaces. Anyone on the network can try to connect."
        );
    }

    println!("Certificate fingerprint (SHA-256):");
    println!(
        "  {}",
        skvnc_transport::fingerprint_display(&identity.fingerprint)
    );
    if identity.created {
        println!(
            "New certificate created. Viewers that pinned the old fingerprint must re-approve."
        );
    }
    println!(
        "CA file for viewers: {}",
        identity.cert_pem_path().display()
    );
    println!("Listening on {bind}. Each connection needs your approval on this terminal.");

    let host = Host::new(identity.cert_der.clone(), identity.key_der.clone(), hash);
    loop {
        match serve_one(&listener, &host, &Screen::open, &ask_consent) {
            Ok(peer) => println!("session with {peer} ended"),
            Err(e) => eprintln!("connection ended: {e}"),
        }
    }
}

fn fingerprint() -> i32 {
    let dir = home::home_dir();
    let names = host_names(DEFAULT_BIND);
    match identity::load_or_create(&dir.join("identity"), &names) {
        Ok(id) => {
            println!("{}", skvnc_transport::fingerprint_display(&id.fingerprint));
            println!("CA file for viewers: {}", id.cert_pem_path().display());
            0
        }
        Err(e) => fail(&format!("cannot read host certificate: {e}")),
    }
}

fn reset_password() -> i32 {
    let dir = home::home_dir();
    match credentials::reset(&dir.join("credentials")) {
        Ok(password) => {
            println!("New host password (shown once):");
            println!("  {}", password.as_str());
            println!("The old password no longer works.");
            0
        }
        Err(e) => fail(&format!("cannot reset password: {e}")),
    }
}

/// Names the certificate should cover: localhost, this machine's name, and the bind IP.
fn host_names(bind: &str) -> Vec<String> {
    let mut names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "skvnc.local".to_string(),
    ];
    if let Ok(hostname) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let h = hostname.trim();
        if !h.is_empty() {
            names.push(h.to_string());
        }
    }
    let ip = bind
        .rsplit_once(':')
        .map(|(ip, _)| ip.trim_matches(['[', ']'].as_ref()));
    if let Some(ip) = ip {
        if !ip.is_empty() && ip != "0.0.0.0" && ip != "::" {
            names.push(ip.to_string());
        }
    }
    names
}

/// Asks the person at the host terminal. No terminal means no consent.
fn ask_consent(peer: &str) -> bool {
    if !io::stdin().is_terminal() {
        eprintln!("no terminal to ask: refusing {peer}");
        return false;
    }
    eprint!("Allow {peer} to VIEW this screen for this session? [y/N] ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn fail(msg: &str) -> i32 {
    eprintln!("error: {msg}");
    1
}
