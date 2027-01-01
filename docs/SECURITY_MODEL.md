# HS7 Security Model

HS7 enforces compile-time and runtime security guarantees across all six development phases.

## 1. Memory Safety & Deterministic RAII
- **Ownership & Move Semantics (`E401`, `E404`)**: Non-`Copy` values (`struct`, `enum`, `Secret<T>`, `String`, `Vec<T>`, `Box<T>`, `&mut T`) move by default; reuse after move is rejected at compile time.
- **Non-Lexical Lifetimes (`E402`, `E403`, `E405`)**: Backward liveness dataflow on the MIR CFG expires borrows immediately after their last use. Field-level borrow splitting allows disjoint `&mut s.a` and `&mut s.b` while rejecting overlapping borrows.
- **Checked Allocation & RAII Drop**: `String`, `Vec<T>`, and `Box<T>` use overflow-checked `hs7_alloc_checked` and deterministic `*_drop` calls elaborated on every MIR exit path (normal exit, early `return`, `?` propagation).
- **Trapping Arithmetic & Bounds**: Signed 64-bit `+`, `-`, `*` use `__builtin_*_overflow`; division/modulo by zero and `INT64_MIN / -1` trap; array, slice, and `Vec` indexing runs `hs7_bounds_check` in **both** debug and release builds.

## 2. Taint Tracking (`S101`) & Injection-Proof SQL
- External inputs (`read_user_input`, `net_recv`, `fs_read`) return `Untrusted<str>`.
- Sensitive sinks (`db_query`, `fs_read`, `exec_shell`) reject `Untrusted<str>` unless validated via `sanitize`, `sanitize_sql`, `sanitize_path`, or `sanitize_shell` into `Sanitized<str>`.
- `db_query_params(cap, sql_template, param)` separates SQL syntax from bound parameters: tainted `sql_template` fails with `S101`, while `Untrusted<str>` bound parameters are permitted safely.

## 3. Secret Protection (`S201`–`S202`) & Constant-Time Execution (`S203`–`S204`)
- `Secret<T>` cannot be printed, logged, sent over networks, passed to SQL/shell/FS sinks, boxed into `gc<T>`/`Box`/`Vec`/`String`, sent across threads (`E601`), or passed across `extern "C"` FFI (`S201`).
- Timing-unsafe comparisons (`==`, `!=`, `<`, `<=`, `>`, `>=`) on `Secret<T>` are forbidden (`S202`); use branchless `ct_eq_i64`, `ct_eq_str`, or `ct_select_i64`.
- Inside `ct fn`, secret-dependent `if`, `while`, `match`, `for` range bounds, `?` early returns, and array/slice indexing are rejected (`S203`), as are variable-latency `/` and `%` (`S204`).
- At runtime, secrets are pinned with `mlock` (Linux/POSIX) or `VirtualLock` (Windows) and wiped via optimizer-proof `hs7_secure_zero` (volatile wipe + memory fence) on every exit path, with `hs7_secret_live_count` tracking zero leaks.

## 4. Capability-Based Security (`S301`–`S302`) & Supply-Chain Locking
- Zero ambient OS authority: RNG (`CryptoRngCap`), database (`DbCap`), filesystem (`FsReadCap` via `openat(..., O_NOFOLLOW | O_CLOEXEC)`), and sockets (`NetListenCap`) require explicit capability tokens injected into `main(...)`.
- `hs7.toml` enforces crate-level `[security] allow_unsafe`/`allow_gc`, `[capabilities] allow`, and per-dependency capability allowlists.
- `hs7.lock` pins every dependency's **FIPS 180-4 SHA-256** digest and capability allowlist; any mismatch or tampering fails with `S302`.

## 5. Audited `unsafe`, FFI (`S401`–`S403`), Concurrency (`E601`), & Sandboxing (`S501`)
- Every `unsafe { ... }` block and `extern "C" fn` requires `@audit(id = "...", reason = "...")` (`S401`); `extern "C"` also requires at least one capability token (`S301`).
- `@forbid(unsafe)` / `allow_unsafe = false` rejects `unsafe` and FFI (`S402`); `@forbid(gc)` / `allow_gc = false` rejects `gc<T>` (`S403`).
- `spawn` and `chan_send` enforce `Send` and `Sync` across thread boundaries (`E601`).
- `sandbox(mem_limit, timeout, caps)` enforces capability limits and forbids `unsafe` at compile time (`S501`) and installs Linux `setrlimit`, `setitimer`, `PR_SET_NO_NEW_PRIVS`, Landlock, and seccomp-bpf filters at runtime.

## 6. Hardened Native Binaries
On Linux/ELF, `hs7 build` compiles generated C99 with:
`-std=c99 -O2 -Wall -Wextra -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -pthread`
