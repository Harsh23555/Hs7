# HS7 Security Library Reference

## Implemented Built-ins & Guarantees (C99 Runtime — Pending Green CI)
- **Taint tracking (`S101`):** `read_user_input() -> Untrusted<str>`, `net_recv(cap) -> Untrusted<str>`, `fs_read(cap, Sanitized<str>) -> Untrusted<str>`; sanitizers `sanitize`, `sanitize_sql`, `sanitize_path`, `sanitize_shell`; parameterized SQL `db_query_params(cap, sql, param)`.
- **Secret protection (`S201`–`S202`):** `Secret<i64>`, `Secret<str>`, `rng_secret_i64(CryptoRngCap)`, `mlock`/`VirtualLock`, optimizer-proof `hs7_secure_zero`, `secret_assert_zero_leaks()`.
- **Constant-time verification (`S203`–`S204`):** `ct fn`, `ct_eq_i64`, `ct_eq_str`, `ct_select_i64`, `ct_eq_hex` *(note: `hs7_ct_eq_hex` is strictly fixed-length safe; variable-length hardening tracked under `SEC-04`)*.
- **Hashing & MAC (bootstrap only — `SEC-01`):** `sha256_hex(str)` (rejects `Secret<T>` with `S201`), `hmac_sha256_hex(Secret<str>, str)` (wipes key buffers with `hs7_secure_zero`). **Must be backed by an established audited library (`BCrypt`/OpenSSL/`libsodium`) before production cryptography.**
- **Capabilities & sandboxing (`S301`–`S302`, `S501`):** `CryptoRngCap`, `DbCap`, `FsReadCap`, `NetListenCap`, `sandbox(mem_limit, timeout, caps)` (compile-time on all OSes; Linux `rlimit`/`setitimer`/Landlock/seccomp-bpf at runtime).
- **Audited unsafe & policies (`S401`–`S403`):** `@forbid(unsafe)`, `@forbid(gc)`, `@audit(id = "...", reason = "...")`.

## Planned Security Modules (Not Yet Implemented)
- Authenticated encryption (AES-256-GCM / ChaCha20-Poly1305 via established libraries)
- Digital signatures (Ed25519 via established libraries)
- Password hashing (Argon2id / PBKDF2)
- TLS networking (`SChannel` / OpenSSL / `rustls`)
- Windows Job Objects / AppContainer runtime sandbox
