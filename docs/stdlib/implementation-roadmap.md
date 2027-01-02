# HS7 Standard Library & HSPM Compatibility Roadmap

## Stage 1 — Core Foundation *(Implemented — Awaiting Green CI)*
- `std.core`, `std.math`, `std.strings`, `std.collections`, `std.io`, `std.errors`, `std.format`, `std.testing`
- Dual import syntax: `use std.<name>` and `import std::<name>;`

## Stage 2 — Runtime Hardening & System Starter *(Current Stage)*
- Atomic `hs7_secret_live_count` (`SEC-06`)
- Path traversal guard (`..` + leading `/`/`\`) in `hs7_sanitize_path` (`SEC-09`)
- Real `time_unix_secs()` & `clock_monotonic_ns()` runtime contracts + `std.time`
- Borrow-safe `std.memory` helpers for checked `Box<i64>` & `Vec<i64>`

## Stage 3 — Full System Libraries (L3)
- Extract `runtime/hs7_rt.{h,c}` out of `src/codegen_c.rs`
- Full `std.filesystem` (write, list, stat, canonicalize, Windows reparse-point check)
- Safe `std.process` (`posix_spawn` / `CreateProcessW` argv array — no shell injection)
- Full Windows threading (`CreateThread` / `SRWLOCK` / `CONDITION_VARIABLE`) + `std.sync`
- `std.environment` (capability-gated) and bounded `std.serialization`

## Stage 4 — Established Crypto & Security (L5–L7)
- Integrate vetted crypto libraries (`BCrypt`/OpenSSL/`libsodium`) replacing bootstrap SHA-256/HMAC (`SEC-01`)
- Fixed-length constant-time `ct_eq_hex` (`SEC-04`)
- Real bounded sockets + TLS (`SEC-05`) and Windows Job Objects sandbox (`SEC-02`)

## HSPM Package Compatibility Requirements (No Registry Yet)
To keep future `hspm.exe` cleanly compatible with `std/` and runtime:
- **Semantic Versioning:** `MAJOR.MINOR.PATCH` in `hs7.toml` `[package] version`.
- **Manifest schema (`hs7.toml`):** `[package]`, `[security]` (`allow_unsafe`, `allow_gc`), `[capabilities]` (`allow = [...]`), `[dependencies]` (`path`, `version`, `capabilities`).
- **Lockfile format (`hs7.lock`):** Deterministic TOML/line entries pinning resolved version, source path/URL, FIPS 180-4 SHA-256 digest, and granted capabilities.
- **Package signing design:** Ed25519 signature over canonical `hs7.lock` digest verified against pinned publisher key fingerprint.
- **Reproducible builds:** Sorted module ordering, pinned compiler flags, normalized checksums, zero silent post-install scripts.
- **Security audit interface:** `hs7 pkg audit` / `hs7 audit --format=json|sarif` emitting `S101`–`S501` findings + per-dependency capability diff.
