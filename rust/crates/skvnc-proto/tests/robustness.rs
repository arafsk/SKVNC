//! Feeds random bytes into every parser. Each call must return without
//! panicking, and any consumed length must stay inside the input.
//! This is a deterministic stand-in for fuzzing. A cargo-fuzz harness is planned.

use skvnc_proto::{parse_protocol_version, parse_security_list, select_security};

/// Small deterministic PRNG (xorshift64*). No external dependency.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }
}

#[test]
fn random_input_never_panics_or_overreads() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..50_000 {
        let len = (rng.next_u64() % 40) as usize;
        let buf = rng.bytes(len);

        if let Ok((_, n)) = parse_protocol_version(&buf) {
            assert!(n <= buf.len());
        }
        if let Ok((list, n)) = parse_security_list(&buf) {
            assert!(n <= buf.len());
            let _ = select_security(&list);
        }
    }
}

#[test]
fn random_input_prefixed_with_valid_version_never_panics() {
    let mut rng = Rng(42);
    for _ in 0..20_000 {
        let mut buf = b"RFB 003.008\n".to_vec();
        let tail_len = (rng.next_u64() % 40) as usize;
        buf.extend(rng.bytes(tail_len));
        if let Ok((list, n)) = parse_security_list(&buf[12..]) {
            assert!(n <= buf.len() - 12);
            let _ = select_security(&list);
        }
    }
}

#[test]
fn venc_and_init_parsers_never_panic() {
    use skvnc_proto::{
        parse_pixel_format, parse_server_init, parse_server_version, parse_subtype_ack,
        parse_subtype_list, parse_version_ack, select_subtype,
    };
    let mut rng = Rng(7);
    for _ in 0..50_000 {
        let len = (rng.next_u64() % 64) as usize;
        let buf = rng.bytes(len);

        if let Ok((_, n)) = parse_server_version(&buf) {
            assert!(n <= buf.len());
        }
        if let Ok((list, n)) = parse_subtype_list(&buf) {
            assert!(n <= buf.len());
            let _ = select_subtype(&list);
        }
        let _ = parse_version_ack(&buf);
        let _ = parse_subtype_ack(&buf);
        if let Ok(pf) = parse_pixel_format(&buf) {
            assert!(pf.bits_per_pixel == 8 || pf.bits_per_pixel == 16 || pf.bits_per_pixel == 32);
        }
        if let Ok((si, n)) = parse_server_init(&buf) {
            assert!(n <= buf.len());
            assert!(si.width > 0 && si.height > 0);
        }
    }
}

#[test]
fn client_handshake_never_panics_on_random_chunks() {
    use skvnc_proto::ClientHandshake;
    let mut rng = Rng(0xDEAD_BEEF);
    for _ in 0..5_000 {
        let Ok(mut hs) = ClientHandshake::new("a-long-random-pass-1", false) else {
            panic!("valid password rejected");
        };
        let mut prefix = b"RFB 003.008\n".to_vec();
        prefix.extend_from_slice(&[1, 19, 0, 2, 0, 1, 2, 0, 0, 1, 6, 0, 0, 0, 0]);
        for step in 0..12 {
            let chunk_len = (rng.next_u64() % 24) as usize;
            let chunk = if step == 0 {
                prefix.clone()
            } else {
                rng.bytes(chunk_len)
            };
            match hs.feed(&chunk) {
                Ok(_) => {}
                Err(_) => break,
            }
            if rng.next_u64() % 4 == 0 {
                let _ = hs.tls_established();
            }
        }
    }
}
