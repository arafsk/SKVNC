# ADR 0002: Host password and authentication

Status: Accepted for alpha 0.1.0 (owner approved 2026-12-05). Review again before beta.
Date: 2026-12-05

## Context

Requirements from the project owner:
- No accounts and no subscriptions.
- The host generates a random password on first run.
- The password is shown once.
- The host stores only a salted hash.

`AGENTS.md` requires:
- No plaintext passwords, tokens, or private keys.
- Authenticate peers and authorize every privileged operation.
- Explicit user consent for attended remote-control sessions.
- Least privilege and view-only access where practical.
- Tests for authentication, authorization, and malformed input.

## Decision

### Password generation
- Generated from the OS CSPRNG (`getrandom`), at least 16 characters, drawn
  from a 62-character alphanumeric alphabet (about 95 bits of entropy).
- Shown once in the host UI. The host does not log it and does not write it to
  disk in plaintext.
- A reset action generates a new password, invalidates the old one, and ends
  all active sessions.

### Storage
- Stored as an Argon2id hash (PHC string format) with a per-password random
  salt. Parameters follow OWASP guidance at the time of implementation.
- The credentials file is created with `0600` permissions in a `0700` config
  directory. Its path is configurable.
- Comparison is constant-time (done inside the Argon2 verifier).

### Verification flow (inside TLS 1.3, see ADR 0001)
1. Viewer connects, pins the certificate fingerprint, and completes TLS.
2. Viewer sends the password over the TLS channel. The host verifies it
   against the Argon2id hash.
3. On failure, the host waits with exponential backoff and locks out after N
   consecutive failures. N and the backoff curve are set in the threat model.
   Failed attempts are logged without the password.
4. On success, the host asks the local user for explicit consent (see below).
   Nothing is shared before consent.

### Consent and authorization
- Every incoming session needs an explicit approval on the host.
- New sessions default to view-only. Input injection requires the host user to
  enable control for that session.
- Authorization is checked on every privileged operation (input, and clipboard
  or file transfer when added later), not only at connect time.

## Decision: fixed username (owner approved)

VeNCrypt X509Plain sends a username and a password. SKVNC always sends the fixed
username `skvnc`. The viewer hides the username field, so users only see a
password box. Access is still controlled by the password alone, as above.

## OPEN QUESTION for review: password-over-TLS vs. a PAKE

A salted hash alone cannot verify a challenge-response. The host would need the
password-equivalent secret to compute the response, so a plain hash does not
work with HMAC challenge-response. The two options are:

A. Send the password inside TLS and verify it against the Argon2id hash (the
   flow above). Simple to implement and audit. The host sees the password in
   memory during verification, and TLS protects it in transit.

B. Use a password-authenticated key exchange (SPAKE2+ or OPAQUE). The host
   never sees the plaintext password, and a stolen credentials file does not
   directly allow login. Stronger, but more complex, and library maturity must
   be checked first.

Recommendation: A for milestone 1, with B as a planned hardening step. This is
the one decision that needs review before implementation. Under option A, "no
plaintext passwords" applies to storage and logs, not the in-memory
verification step.

## Dependency check (2026-12-05, per AGENTS.md)

Pinned in `rust/crates/skvnc-auth/Cargo.toml`:

| Crate | Pinned | Newest stable | License | Use |
|---|---|---|---|---|
| argon2 (RustCrypto) | =0.5.3 | 0.6.0 (needs Rust 1.85) | MIT OR Apache-2.0 | Argon2id hashing and constant-time verify |
| getrandom | =0.3.4 | 0.4.3 (needs Rust 1.85) | MIT OR Apache-2.0 | CSPRNG for passwords and salts |
| zeroize | =1.8.2 | 1.9.2 (needs Rust 1.85) | Apache-2.0 OR MIT | Clear secrets from memory |

Not used: `subtle`. The Argon2 verifier already compares in constant time, so a
separate crate is not needed. Re-add it only if SKVNC gains its own secret
comparisons.

Toolchain constraint: the build environment has Rust 1.75 (Ubuntu package). The
newest releases need Rust 1.85, so the versions above are the newest that build
on 1.75. Transitive pins: `base64ct` =1.6.0 and `wasip2` 1.0.1 / `wit-bindgen`
0.46.0 (pulled in by getrandom's WASI target, which Cargo fetches on every
platform). Revisit all pins when the toolchain moves to 1.85 or newer.

## Consequences

- The password is the only long-term secret. Its strength depends on the
  generator, and the generator is covered by tests.
- Lockout makes online guessing impractical. Offline guessing of the stored
  hash is limited by Argon2id cost.
- Losing the password means the user resets it on the host. That is an
  intentional local-control recovery path.

## Test requirements

- Correct password accepted. Wrong password rejected. Empty and oversized
  passwords rejected.
- Lockout triggers after N failures and resets correctly.
- Hash file is created with `0600` permissions.
- Password never appears in logs (asserted by test).
- Reset invalidates the old password and existing sessions.
