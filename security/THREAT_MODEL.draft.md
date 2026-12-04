# Threat model (DRAFT for milestone 1: LAN, attended, view-only default)

Note: The repo's existing `security/THREAT_MODEL.md` was not available in this
session. Merge this draft into it rather than replacing it.

## Scope

Milestone 1: a host machine on a local network, shared with an attended
viewer on the same LAN, over RFB inside TLS 1.3. Out of scope: internet
exposure, relays, file transfer, clipboard, unattended access.

## Assets

1. Host desktop contents (screen, and input if control is granted).
2. Host password and its Argon2id hash.
3. TLS private key of the host.
4. Host approval decisions and session state.

## Actors

- Legitimate viewer with the password.
- Attacker on the same LAN (passive sniffing, active MITM, port scanning).
- Attacker who guesses the password online or offline.
- Local unprivileged user on the host machine.
- Malicious or malformed network peer.

## Threats and mitigations

| Threat | Mitigation | Test |
|---|---|---|
| Passive sniffing of screen or password | TLS 1.3 before any RFB data | Handshake test rejects non-TLS |
| MITM with a forged certificate | Viewer pins fingerprint; changes need re-approval | Changed-fingerprint test |
| Online password guessing | Lockout with backoff (ADR 0002) | Lockout test |
| Offline cracking of stored hash | Argon2id, `0600` file, `0700` dir | Permission test; parameter test |
| Weak DES auth downgrade | Security types 1 and 2 rejected | Negotiation test |
| Malformed RFB messages (overflow, huge allocation) | Length limits before allocation; fuzzing | Malformed-input tests; fuzz target |
| Unauthorized input or control | Consent prompt; view-only default; per-operation checks | Authorization tests |
| Password leaked into logs | Logging policy | Log-capture test asserts absence |
| Exposure to internet by default | Bind to LAN interface only; no port forwarding | Bind-address test |
| Local user reads credentials | `0600`; zeroize secrets in memory where practical | Permission test |

## Residual risks (accepted for milestone 1)

- First-connection MITM on a hostile LAN if the user accepts an unverified
  fingerprint. The UI must show the fingerprint clearly.
- The host sees the password in memory during verification (ADR 0002, option A).
- A compromised host user account can read the screen and the credentials.
- No protection against a malicious host or viewer after a session is approved.

## Open items

- Confirm lockout parameters (N and backoff curve).
- Decide PAKE vs. password-over-TLS (ADR 0002 open question).
