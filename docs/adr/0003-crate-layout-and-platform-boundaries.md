# ADR 0003: Crate layout and platform boundaries

Status: Accepted for alpha 0.1.0 (owner approved 2026-12-05). Review again before beta.
Date: 2026-12-05
Note: If the repo already defines a layout, reconcile with it before adopting this.

## Context

`AGENTS.md` requires that host, viewer, relay, and shared protocol boundaries
stay explicit, that Linux comes first, and that platform-specific code stays
behind interfaces. Windows, macOS, Android, iOS, and web are separate targets.

## Decision

Rust workspace, with GUIs in Tauri. The repo's `.gitignore` already lists
`rust/`, `src-tauri/`, and `relay/`, so the layout below assumes those paths.

| Crate | Responsibility | I/O? |
|---|---|---|
| `skvnc-proto` | RFB 3.8 message types, parsing and encoding, limits | No (pure, fuzzable) |
| `skvnc-crypto` | TLS config, certificate fingerprint pinning, Argon2id, CSPRNG password generation | Only the OS RNG |
| `skvnc-auth` | Password policy, lockout state machine, consent state | No |
| `skvnc-host` | Session logic; uses the platform traits below | Network via traits |
| `skvnc-viewer` | Client session logic and framebuffer state | Network via traits |
| `skvnc-platform-api` | Traits: `FrameSource`, `InputSink`, `ConsentPrompt`, `CredentialStore` | No |
| `skvnc-platform-linux-x11` | XShm capture, XTest input | Yes (Linux only) |
| `skvnc-platform-linux-wayland` | xdg-desktop-portal ScreenCast and RemoteDesktop | Yes (later phase) |
| `src-tauri` (host) and viewer GUI | Tauri shells, UI only, no protocol logic | UI |

Platform crates implement the traits from `skvnc-platform-api`. Core crates
never import platform crates directly, so Windows, macOS, and mobile targets
can be added later without touching the protocol.

## Rules

- `skvnc-proto` and `skvnc-auth` must compile with no platform dependencies.
- Every parser in `skvnc-proto` enforces length limits before allocating.
- Each crate has unit tests. `skvnc-proto` has fuzz targets.
- Remote-control code (capture and input) is not added until the review gate
  in the Phase 1 plan is passed.

## Consequences

- More crates to maintain, but protocol and auth logic can be tested without a
  display server.
- Wayland support is a separate crate and can ship later without blocking
  Linux X11.

## Alternatives considered

- Single crate: simpler to start, but blurs the host, viewer, and protocol
  boundaries that `AGENTS.md` asks us to keep explicit.
