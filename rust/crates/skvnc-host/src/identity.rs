//! The host's TLS identity: a self-signed certificate created on first run.
//! The viewer pins its SHA-256 fingerprint (ADR 0001). The names in the
//! certificate let standard VNC viewers that check host names also accept it.

use crate::home::{ensure_private_dir, write_private};
use skvnc_transport::{fingerprint, Fingerprint};
use std::fs;
use std::path::{Path, PathBuf};

const CERT_PEM: &str = "cert.pem";
const CERT_DER: &str = "cert.der";
const KEY_DER: &str = "key.pkcs8.der";
const NAMES: &str = "names.txt";

/// The host certificate and its private key.
pub struct Identity {
    pub cert_der: Vec<u8>,
    /// PKCS#8 private key. Stored with owner-only permissions.
    pub key_der: Vec<u8>,
    pub cert_pem: String,
    pub fingerprint: Fingerprint,
    /// True if the certificate was created by this call.
    pub created: bool,
    pub dir: PathBuf,
}

impl Identity {
    /// Path of the PEM certificate, for viewers that need a CA file.
    pub fn cert_pem_path(&self) -> PathBuf {
        self.dir.join(CERT_PEM)
    }
}

/// Loads the identity in `dir`, or creates it. If `names` differ from the stored
/// names, a new certificate is created and `created` is true.
pub fn load_or_create(
    dir: &Path,
    names: &[String],
) -> Result<Identity, Box<dyn std::error::Error + Send + Sync>> {
    ensure_private_dir(dir)?;
    let mut names: Vec<String> = names.to_vec();
    names.sort();
    names.dedup();
    let names_text = names.join("\n");

    let stored_names = fs::read_to_string(dir.join(NAMES)).ok();
    let usable = stored_names.as_deref() == Some(names_text.as_str())
        && dir.join(CERT_DER).exists()
        && dir.join(KEY_DER).exists()
        && dir.join(CERT_PEM).exists();

    let created = !usable;
    if created {
        let key = rcgen::KeyPair::generate()?;
        let params = rcgen::CertificateParams::new(names.clone())?;
        let cert = params.self_signed(&key)?;
        write_private(&dir.join(CERT_DER), cert.der().as_ref())?;
        write_private(&dir.join(KEY_DER), &key.serialize_der())?;
        write_private(&dir.join(CERT_PEM), cert.pem().as_bytes())?;
        write_private(&dir.join(NAMES), names_text.as_bytes())?;
    }

    let cert_der = fs::read(dir.join(CERT_DER))?;
    let key_der = fs::read(dir.join(KEY_DER))?;
    let cert_pem = fs::read_to_string(dir.join(CERT_PEM))?;
    let fp = fingerprint(&cert_der);
    Ok(Identity {
        cert_der,
        key_der,
        cert_pem,
        fingerprint: fp,
        created,
        dir: dir.to_path_buf(),
    })
}
