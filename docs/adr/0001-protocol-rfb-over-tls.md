# ADR 0001: Remote protocol is RFB 3.8 wrapped in TLS 1.3

Status: Accepted for alpha 0.1.0 (owner approved 2026-12-05). Review again before beta.
Date: 2026-12-05
Note: If the repo already has ADRs, renumber this file to the next free number.

## Context

SKVNC needs a remote framebuffer protocol for LAN remote control in its first
milestone. `AGENTS.md` requires open standards, forbids inventing a proprietary
transport when an established one fits, and forbids copying private protocols
from RealVNC Connect. RealVNC Connect is a functional reference only.

RFB (Remote Framebuffer, the protocol behind VNC) is an open, documented
standard. RFC 6143 documents RFB 3.8.

RFC 6143 security type 2 ("VNC Authentication") is a DES challenge-response
that truncates passwords to 8 characters. It is cryptographically weak and
must not be used.

## Decision

1. Speak RFB 3.8 (RFC 6143 framing).
2. Require a TLS 1.3 channel before any RFB authentication. Negotiate it with
   VeNCrypt (security type 19), a documented extension implemented by TigerVNC
   and others.
3. Reject security types 1 (None) and 2 (VNC Authentication) on every path.
   VeNCrypt is version 0.2. Subtype numbers: 256 Plain, 257 TLSNone, 258 TLSVnc,
   259 TLSPlain, 260 X509None, 261 X509Vnc, 262 X509Plain.
   SKVNC accepts only X509Plain (262). It is the only subtype that authenticates
   the server certificate, which fingerprint pinning needs. TLSPlain (259) uses
   anonymous TLS and is refused for that reason.
4. Certificate verification stays on. The host generates a self-signed
   certificate on first run. The viewer pins its SHA-256 fingerprint on first
   connect (trust on first use, shown to the user) and refuses a changed
   fingerprint unless the user re-approves it.
5. Milestone 1 encodings: Raw first, then ZRLE once Raw works end to end.
6. Clipboard, file transfer, audio, and multi-monitor are out of scope for
   milestone 1.
7. RFB codec: write our own in `skvnc-proto`. Do not depend on the `rfb` crate.
   Dependency check (crates.io and GitHub API, 2026-12-05): `rfb` 0.1.0 was last
   published 2022-05-02, is MPL-2.0 licensed, has about 9.6k total downloads, and
   is aimed mainly at server implementations. Its GitHub repo is still active
   (last push 2026-04-23), so it stays a reference, not a dependency. Owning the
   codec lets us enforce length limits before allocation and build our own
   fuzz targets, which `AGENTS.md` requires.

## Consequences

- Standard VNC viewers that support VeNCrypt can connect. Viewers that only
  offer security type 2 cannot connect, and that is intentional.
- Every RFB message parser is a network input path. It needs length checks,
  maximum framebuffer size limits, malformed-input tests, and a fuzz target.
- Passwords never cross the network outside TLS.

## Alternatives considered

- Custom protocol: rejected. Violates the `AGENTS.md` rule against inventing a
  transport when a standard fits.
- RDP: large, Microsoft-centric, and costly to implement and audit.
- WebRTC: a good fit for NAT traversal in a later relay phase. Heavier than
  needed for LAN-only milestone 1. Revisit in the relay ADR.
- SPICE: mainly targets VM consoles. Poor fit for general desktop sharing.
