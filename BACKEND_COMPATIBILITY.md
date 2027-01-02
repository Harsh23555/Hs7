# HS7 Backend Compatibility Matrix

| Module / Feature | C99 (`--backend c`) | LLVM (`--backend llvm`) | Cranelift (`--backend cranelift`) | WebAssembly (`--backend wasm`) | Rust | C++20 |
| --- | --- | --- | --- | --- | --- | --- |
| `std.core` | Full (awaiting CI) | IR-only | IR-only | WAT IR-only | Planned | Planned |
| `std.math` | Full (awaiting CI) | IR-only | IR-only | WAT IR-only | Planned | Planned |
| `std.strings` | Full (awaiting CI) | IR-only | IR-only | WAT IR-only | Planned | Planned |
| `std.collections` | Full (awaiting CI) | IR-only | IR-only | WAT IR-only | Planned | Planned |
| `std.io` | Full (awaiting CI) | IR-only | IR-only | Host imports only | Planned | Planned |
| `std.errors` | Full (awaiting CI) | IR-only | IR-only | WAT IR-only | Planned | Planned |
| `std.format` | Full (awaiting CI) | IR-only | IR-only | WAT IR-only | Planned | Planned |
| `std.testing` | Full (awaiting CI) | IR-only | IR-only | Trap import only | Planned | Planned |
| `Secret<T>` zeroization | `mlock` + `hs7_secure_zero` | Metadata + call | Slot + call | Import hook | Planned | Planned |
| `ct fn` enforcement | Compile-time + branchless C | Compile-time + `!hs7.ct` | Compile-time | Compile-time | Planned | Planned |
| `sandbox(...)` | Compile-time + Linux Landlock/seccomp | Compile-time | Compile-time | Linear memory sandbox | Planned | Planned |
| Crypto (`sha256`/`hmac`) | Pure-C99 bootstrap (`SEC-01`) | Not lowered | Not lowered | Not lowered | Planned | Planned |

**Policy:** Security-critical guarantees must never be silently weakened on a target backend. Unsupported runtime enforcement must remain clearly documented or be rejected at compile time.
