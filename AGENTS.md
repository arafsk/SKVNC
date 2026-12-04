# SKVNC — AI Agent Instructions

## Mission
Build an independent, secure, open-source, cross-platform remote desktop
and remote support application.

RealVNC Connect is a high-level functional reference only.
Never copy proprietary source code, assets, branding, private protocols,
or bypass licensing.

## Before coding
1. Read README.md, docs/REQUIREMENTS.md, docs/ROADMAP.md,
   security/THREAT_MODEL.md, and all relevant ADRs.
2. Inspect the existing code and git status.
3. Propose a short implementation plan.
4. Identify risks, dependencies, and tests.
5. Do not overwrite or delete existing work without approval.

## Architecture principles
- Prefer open standards and actively maintained open-source dependencies.
- Keep host, viewer, relay, and shared protocol boundaries explicit.
- Design for Linux first; keep platform-specific code behind interfaces.
- Treat Windows, macOS, Android, iOS, and web as separate platform targets.
- Do not claim iOS remote input control is supported.
- Document protocol and dependency decisions in architecture/adr.
- Do not invent a proprietary transport when an established standard fits.

## Security requirements
- No plaintext passwords, tokens, or private keys.
- Never disable TLS certificate verification.
- Require explicit user consent for attended remote-control sessions.
- Default to least privilege and view-only access where practical.
- Authenticate peers and authorize every privileged operation.
- Validate all network input and file-transfer paths.
- Never expose remote-control services to the public internet by default.
- Add tests for authentication, authorization, and malformed input.

## Engineering workflow
- Make small, reviewable changes.
- Add tests for new behavior and bug fixes.
- Run formatting, linting, and tests before reporting completion.
- Never claim a test passed unless it was actually run.
- Do not add dependencies without checking maintenance, license, and security.
- Do not commit secrets, generated credentials, or local environment files.

## Current development stage
Planning and architecture first. Do not implement remote-control,
screen-capture, input-injection, or networking features until the
protocol and security design has been reviewed and recorded.
