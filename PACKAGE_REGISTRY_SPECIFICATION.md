# HS7 Package Registry Specification

## Status
**Design specification only — server implementation not yet started (L9).**

## Core Endpoints (Planned REST API v1)
- `GET  /v1/search?q=<query>&page=<n>` — Search packages with version, publisher, capabilities, and advisory count.
- `GET  /v1/packages/<name>` — Package metadata, version history, owners, and deprecation status.
- `GET  /v1/packages/<name>/<version>/download` — Download signed archive with `X-HS7-SHA256` and `X-HS7-Signature` headers.
- `POST /v1/packages/<name>/<version>/publish` — Publish signed archive (requires verified publisher token + matching Ed25519 signature).
- `POST /v1/packages/<name>/<version>/yank` — Mark version deprecated/yanked (preserves lockfile audit trail).
- `GET  /v1/advisories?pkg=<name>` — Retrieve security advisories (severity, affected SemVer range, fixed version, CVE/GHSA link).

## Security & Trust Model
1. **Publisher authentication:** Short-lived scoped API tokens + mandatory 2FA for account management and ownership transfers.
2. **Artifact signing:** Publishers sign SHA-256 manifest digests with Ed25519 keys; HSPM verifies signatures against pinned registry key metadata.
3. **Immutable releases:** Published versions are never overwritten; compromised releases are yanked and flagged via advisories.
4. **Capability transparency:** Every package index entry lists required capabilities (`CryptoRngCap`, `DbCap`, `FsReadCap`, `NetListenCap`) and `unsafe`/FFI audit count.
5. **No arbitrary install scripts:** Registry rejects packages containing unreviewed post-install execution hooks.
