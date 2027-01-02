# HS7 Security Model

See also [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for current open findings (`SEC-01`–`SEC-12`) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for threat analysis.

## 1. Core Security Guarantees

| Rule | Guarantee | Mechanism |
| --- | --- | --- |
| `S101` | No injection via tainted inputs | `Untrusted<T>` cannot flow into `db_query`, `fs_read`, `exec_shell`, or plain `T` |
| `S201` | No secret leakage | `Secret<T>` cannot print, log, cross FFI, enter `gc<T>`, become global `const`, or enter unkeyed `sha256_hex` |
| `S202` | No timing-unsafe secret compare | Direct `==`, `!=`, `<`, `<=`, `>`, `>=` forbidden on `Secret<T>` |
| `S203`–`S204` | Constant-time functions (`ct fn`) | Secret-dependent branches, loops, `match`, `?`, indexing, `/`, `%` forbidden |
| `S301`–`S302` | Zero ambient OS authority | Explicit `CapKind` tokens required + `hs7.toml`/`hs7.lock` allowlists + SHA-256 lock verification |
| `S401`–`S403` | Audited `unsafe` & policies | `@audit(id, reason)` required for `unsafe`/`extern "C"`; `@forbid(unsafe\|gc)` enforced |
| `S501` | Sandboxed execution | `sandbox(mem_limit, timeout, caps)` enforced at compile time + Linux `rlimit`/Landlock/seccomp-bpf |
| `E401`–`E405` | Memory & borrow safety | MIR use-after-move + NLL borrows + field-level borrow splitting |
| `E601` | Thread safety | `Send`/`Sync` enforced across `Channel<T>` and `spawn` |
| Traps | Safe arithmetic & bounds | Overflow, div/mod-by-zero, and out-of-bounds index trap in **both** debug and release |

## 2. Hardening Stack
- **Memory locking & wiping:** `mlock`/`VirtualLock` + optimizer-proof `hs7_secure_zero` (volatile write + memory barrier) on every return, early return, and `?` path.
- **Linux ELF hardening:** `-fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack`.
- **Windows PE flags (`--target windows-x64`):** `-fstack-protector-strong -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va -lbcrypt`.
- **Parameterized SQL by design:** `db_query_params(cap, sql_template, untrusted_param)` separates SQL syntax from bound user data.

## 3. Open Security Gaps (Tracked Honestly)
1. **`SEC-01` (High):** Bootstrap pure-C99 SHA-256/HMAC must be replaced/backed by an established audited library (`BCrypt`/OpenSSL/`libsodium`).
2. **`SEC-02` (High):** Windows runtime sandboxing (Job Objects + restricted tokens/AppContainer) is not yet implemented.
3. **`SEC-03` (High):** Live CI Step 7 (`cargo test`) must reach green so ASan/UBSan, TSan, and ELF checks execute on every commit.
4. **`SEC-04` (Medium):** Variable-length inputs to `hs7_ct_eq_hex` need fixed-length compile-time enforcement.
5. **`SEC-05` (Medium):** TLS networking and complete bounded `net_recv`/`net_send` are not yet implemented.
6. **`SEC-06`–`SEC-09` (Medium):** Atomic `hs7_secret_live_count`, closure `spawn` lowering/rejection, owned-return drop handling, and thread-safe context-specific sanitizers.
