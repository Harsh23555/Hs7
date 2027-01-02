# HS7 Security Audit (Phase 1 Baseline — Commit `e5328a4`)

## Summary

HS7 already enforces a strong compile-time security core (`S101`–`S501`, `E401`–`E405`, `E601`) and hardened Linux C99 compilation flags. However, several **runtime, cryptographic, platform, and verification gaps** must be resolved before HS7 can be treated as production-grade for real cybersecurity software.

---

## Findings

### High Severity

| ID | Location | Issue | Remediation |
| --- | --- | --- | --- |
| `SEC-01` | `src/codegen_c.rs` (`hs7_sha256_bytes`, `hs7_hmac_sha256_hex`) | **Custom cryptographic implementation:** Master Spec Phase 4 prohibits relying on custom crypto in production. Hand-rolled C99 SHA-256/HMAC lacks FIPS/side-channel hardening and formal audit. | Integrate established system/vetted libraries (Windows CNG/`BCrypt`, OpenSSL 3/`libsodium`, or Rust `ring`/`sha2`+`hmac`) behind backend runtime hooks; keep pure-C99 fallback clearly labeled non-FIPS/bootstrap-only or remove once linked. |
| `SEC-02` | `src/codegen_c.rs` (`hs7_enter_sandbox`) | **No Windows runtime sandboxing:** On Windows, `sandbox(...)` only logs a message to stderr and enforces no memory, timeout, filesystem, or network isolation. | Implement Windows Job Objects (memory/CPU/timeout) + restricted token / AppContainer policy enforcement in the Windows runtime. |
| `SEC-03` | GitHub Actions Run #9 (`e5328a4`) | **Unverified test suite:** Step 7 (`cargo test`) is currently failing; downstream ASan/UBSan, TSan, ELF hardening, and vulnerable-demo CI checks are skipped. | Resolve Step 7 failure(s) immediately so all security regression and sanitizer gates run on every commit. |

### Medium Severity

| ID | Location | Issue | Remediation |
| --- | --- | --- | --- |
| `SEC-04` | `src/codegen_c.rs` (`hs7_ct_eq_hex`) | **Length-dependent loop:** Iterates `max(strlen(a), strlen(b))` and returns early on NULL; safe for fixed 64-char SHA-256 hex tags, not strictly constant-time for secret variable-length inputs. | Accept explicit fixed-length parameters (e.g., 32-byte digest / 64-char hex) or pad/clamp comparison length to a public constant; reject variable-length `Secret<str>` flows in `ct fn`. |
| `SEC-05` | `src/codegen_c.rs` (`hs7_net_listen`, `hs7_net_recv`) | **No TLS / incomplete socket I/O:** `hs7_net_recv` currently returns an empty buffer stub; no TLS encryption or certificate verification exists. | Wire real `recv()`/`send()` loops with explicit bounds and integrate TLS (`SChannel` on Windows / OpenSSL or `rustls`). |
| `SEC-06` | `src/codegen_c.rs` (`hs7_secret_live_count`) | **Non-atomic global secret counter:** `hs7_secret_live_count` is a plain `static int64_t` mutated without synchronization across spawned threads. | Use C11/compiler `__atomic_add_fetch` / `__atomic_sub_fetch` (or protect with `pthread_mutex_t` / Windows `InterlockedIncrement64`). |
| `SEC-07` | `src/codegen_c.rs` (`emit_call` for `spawn`) | **Silent closure spawn stub:** `spawn(|...| ...)` emits `0LL /* closure task spawned */` without actually spawning the closure. | Either lower closures into real worker trampolines or reject closure arguments to `spawn` with a compile-time diagnostic until lowered. |
| `SEC-08` | `src/codegen_c.rs` (`emit_secret_wipes` on `Stmt::Return`) | **Owned-return hazard:** Returning a local `String`/`Vec`/`Box`/`Channel` directly by value would copy the handle and then immediately drop it (UAF/double-free). No existing example/test does this today, but the compiler does not yet reject or handle move-out returns. | Either exclude the moved return identifier from `emit_secret_wipes()` or emit a clear compile-time error until full move-return lowering is implemented. |
| `SEC-09` | `src/codegen_c.rs` (`hs7_sanitize_buf`) | **Single static buffer / coarse allowlist:** `hs7_sanitize*` uses static 256-byte buffers (not thread-safe across concurrent calls) and applies the same character filter for SQL, path, and shell contexts. | Use caller-owned/RAII `String` buffers and strict context-specific validators (keep `db_query_params` preferred over SQL escaping; disallow `..` traversal in `sanitize_path`; use argv exec instead of shell strings). |

### Low / Informational

| ID | Location | Issue | Remediation |
| --- | --- | --- | --- |
| `SEC-10` | `src/codegen_c.rs` (`hs7_db_query`, `hs7_exec_shell`) | Simulated sinks (print rather than execute DB/process calls). | Document clearly in API docs; implement real safe subprocess (`posix_spawn`/`CreateProcessW` with argv array) and optional SQLite parameterized driver. |
| `SEC-11` | `src/backend/wasm.rs`, `src/backend/llvm.rs` | Non-C99 backends do not yet emit full runtime checks (`hs7_bounds_check`, overflow traps, `hs7_enter_sandbox`). | Keep clearly marked IR-only; reject programs relying on unenforced runtime guarantees or lower all checks before marking complete. |
| `SEC-12` | Repo root | Missing `SECURITY.md` disclosure policy and `LICENSE`. | Add in Phase 10 (or earlier before public release). |

---

## Controls Already Enforced (Pending Green CI Verification)
- `S101`: `Untrusted<T>` taint rejected at `db_query`, `fs_read`, `exec_shell`, and non-tainted bindings.
- `S201`: `Secret<T>` rejected in print/output sinks, FFI boundaries, `gc<T>`, unkeyed `sha256_hex`, and downgrades.
- `S202`: Timing-unsafe `==`, `!=`, `<`, `<=`, `>`, `>=` rejected on `Secret<T>`.
- `S203`: Secret-dependent `if`, `while`, `match`, `for` bound, `?`, and indexing rejected inside `ct fn`.
- `S204`: Variable-latency `/` and `%` rejected inside `ct fn`.
- `S301`/`S302`: Explicit capability tokens and `hs7.toml`/`hs7.lock` allowlist + SHA-256 hash enforcement.
- `S401`/`S402`/`S403`: `@audit(...)` required for `unsafe` and `extern "C"`; `@forbid(unsafe)` and `@forbid(gc)` enforced.
- `S501`: `sandbox(mem_limit, timeout, caps)` compile-time capability restriction.
- `E401`–`E405`: MIR-based use-after-move and NLL borrow checks with field-level borrow splitting.
- `E601`: `Send`/`Sync` enforcement across channel and `spawn` boundaries.
- Heap-allocated `hs7_chan_i64` avoids POSIX `pthread_mutex_t`/`pthread_cond_t` copy UB.
- Linux ELF hardening flags: `-fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack`.
