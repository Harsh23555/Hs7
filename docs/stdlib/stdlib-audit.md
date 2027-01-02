# HS7 Standard Library Audit

- **Audited commit:** `13635f1` (`main`)
- **Latest CI run:** [Run #14 (`53315951779`)](https://github.com/Harsh23555/Hs7/actions/runs/53315951779)
  - `build-test-verify` (`ubuntu-latest`): `cargo build --release` **PASS**; `cargo test` **FAIL** (raw log returns `403 Forbidden` without auth)
  - `windows-build-test` (`windows-latest`): `cargo build --release` (`hs7.exe`) **PASS**; `cargo test` **FAIL** (same auth-gated log)

> **Honesty rule:** No module is marked `verified` until live CI tests pass green on Ubuntu and Windows.

## Status Legend
- `implemented` — Real working `.hs7` implementation + tests (awaiting green CI log)
- `partial` — Working subset or built-in runtime hook exists; full module API incomplete
- `stub` — Placeholder behavior (e.g., returns empty buffer or prints instead of real OS call)
- `missing` — Not yet created

## Core (L1 & L2)

| Module | Status | File | Notes |
| --- | --- | --- | --- |
| `std.core` | `implemented` | `std/core.hs7` | Pure value/bool helpers; tested via `std_demo.hs7` + unit test |
| `std.strings` | `implemented` | `std/strings.hs7` | Borrow-safe RAII `String` helpers (`&String` / `&mut String`) |
| `std.math` | `implemented` | `std/math.hs7` | Checked 64-bit math (`abs`, `min`, `max`, `clamp`, `pow`, `gcd`) |
| `std.collections` | `implemented` | `std/collections.hs7` | Bounds-checked slices + `Vec<i64>` helpers |
| `std.io` | `implemented` | `std/io.hs7` | Stdout helpers + `read_line_untrusted() -> Untrusted<str>` |
| `std.errors` | `implemented` | `std/errors.hs7` | `ERR_*` constants + `Option`/`Result` combinators |
| `std.format` | `implemented` | `std/format.hs7` | Deterministic key/value, bool, HTTP status formatters |
| `std.testing` | `implemented` | `std/testing.hs7` | Real `requires(...)` trapping assertions for `@test` |

## System (L3)

| Module | Status | File | Notes |
| --- | --- | --- | --- |
| `std.memory` | `implemented` | `std/memory.hs7` | Borrow-safe checked `Box<i64>` / `Vec<i64>` helpers (added in this stage) |
| `std.time` | `implemented` | `std/time.hs7` | Backed by real `time_unix_secs()` & `clock_monotonic_ns()` runtime (added in this stage) |
| `std.filesystem` | `partial` | Built-in `fs_read` | Real `openat(..., O_NOFOLLOW)` on POSIX & `fopen` on Windows; missing write/list/stat/dir APIs |
| `std.process` | `stub` | Built-in `exec_shell` | Prints command only; safe argv `posix_spawn`/`CreateProcessW` needed |
| `std.threading` | `partial` | Built-ins `spawn`/`task_join` | Real POSIX pthreads for named fns; closure `spawn` is a stub (`SEC-07`); Windows uses synchronous fallback |
| `std.sync` | `partial` | Built-in `Channel<i64>` | Heap-allocated mutex/condvar channel on POSIX; missing `Mutex<T>`, `RwLock<T>`, `Atomic` |
| `std.environment` | `missing` | — | Needs capability-gated `env_get` |
| `std.serialization` | `missing` | — | Needs bounded safe encoder/decoder |

## Security (L5–L7)

| Module | Status | File | Notes |
| --- | --- | --- | --- |
| `std.crypto` | `partial` | `stdlib/crypto.hs7` | Real CSPRNG (`getrandom`/`BCryptGenRandom`); SHA-256/HMAC are pure-C99 bootstrap (**must integrate established crypto lib `SEC-01`**) |
| `std.security` | `partial` | Compiler built-ins | `ct_eq_*`, `ct_select_i64`, `sanitize*`, `secret_assert_zero_leaks` |
| `std.secrets` | `partial` | Compiler built-ins | `Secret<T>`, `mlock`/`VirtualLock`, atomic leak counter, `hs7_secure_zero` |
| `std.validation` | `partial` | Built-ins `sanitize*` | `sanitize_path` now blocks `..` traversal and leading `/`/`\`; SQL/shell still need context-specific alloc-safe validators |
| `std.auth` | `missing` | — | Needs Argon2id/PBKDF2, Ed25519, session tokens |
| `std.network` | `partial` | Built-in `net_listen` | Real TCP `socket`/`bind`/`listen` on POSIX; `net_recv` is a stub (`SEC-05`); Windows returns `-1` |
| `std.tls` | `missing` | — | Needs `SChannel` / OpenSSL / `rustls` |
| `std.audit` | `partial` | `hs7 audit` CLI | Text/JSON/SARIF 2.1.0 audit reports |
| `std.permissions` | `partial` | Compiler built-ins | `CryptoRngCap`, `DbCap`, `FsReadCap`, `NetListenCap` + `hs7.toml` |
| `std.sandbox` | `partial` | Compiler `sandbox(...)` | Linux `rlimit`/Landlock/seccomp-bpf; Windows compile-time only (`SEC-02`) |
| `std.encoding` | `missing` | — | Needs hex/base64/UTF-8 helpers |
| `std.integrity` | `partial` | `src/lockfile.rs` | Compiler-internal SHA-256 `hs7.lock` verification |

## Application

| Module | Status | Notes |
| --- | --- | --- |
| `http`, `json`, `database`, `logging`, `cli`, `compression`, `plugin` | `missing` | `db_query`/`db_query_params` are simulated printf sinks only (`SEC-10`) |
