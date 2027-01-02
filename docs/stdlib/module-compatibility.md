# HS7 Standard Library Module Compatibility Matrix

| Module | C99 (Linux) | C99 (Windows) | LLVM IR | Cranelift IR | Wasm WAT | Rust / C++20 |
| --- | --- | --- | --- | --- | --- | --- |
| `std.core` | Supported* | Supported* | IR-only | IR-only | WAT IR-only | Planned |
| `std.math` | Supported* | Supported* | IR-only | IR-only | WAT IR-only | Planned |
| `std.strings` | Supported* | Supported* | IR-only | IR-only | WAT IR-only | Planned |
| `std.collections` | Supported* | Supported* | IR-only | IR-only | WAT IR-only | Planned |
| `std.io` | Supported* | Supported* | IR-only | IR-only | Host import | Planned |
| `std.errors` | Supported* | Supported* | IR-only | IR-only | WAT IR-only | Planned |
| `std.format` | Supported* | Supported* | IR-only | IR-only | WAT IR-only | Planned |
| `std.testing` | Supported* | Supported* | IR-only | IR-only | Trap import | Planned |
| `std.memory` | Supported* | Supported* | IR-only | IR-only | WAT IR-only | Planned |
| `std.time` | Supported* | Supported* | Not lowered | Not lowered | Not lowered | Planned |
| `std.filesystem` (`fs_read`) | POSIX `openat(O_NOFOLLOW)` | `fopen` fallback | Not lowered | Not lowered | Not lowered | Planned |
| `std.threading` / `std.sync` | POSIX pthreads | Sync fallback | Not lowered | Not lowered | Not lowered | Planned |
| `std.sandbox` | Landlock + seccomp-bpf + `rlimit` | Compile-time `S501` only | Compile-time | Compile-time | Linear memory | Planned |
| `std.crypto` (bootstrap) | `getrandom` + C99 SHA-256/HMAC | `BCryptGenRandom` + C99 SHA-256/HMAC | Not lowered | Not lowered | Not lowered | Planned |

\* *Implemented and statically audited; awaiting green live CI `cargo test` run on both Ubuntu and Windows (`13635f1` built cleanly on both platforms, `cargo test` log auth-gated `403`).*
