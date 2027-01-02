# HS7 Implementation Status (Phase 1 Baseline — Commit `e5328a4`)

Legend:
- **Verified (Build):** Compiles in GitHub Actions `cargo build --release` (PASS on `e5328a4`).
- **Implemented (Unverified in CI):** Code and tests exist, awaiting green Step 7 (`cargo test`) and downstream CI steps.
- **Partial / IR-Only:** Working subset or IR text emitter; not yet full end-to-end execution.
- **Missing:** Not yet implemented.

---

## Compiler Pipeline & Architecture

| Component | Status | File(s) | Notes |
| --- | --- | --- | --- |
| Lexer | Implemented (Unverified in CI) | `src/lexer.rs` | Comments, nested `/* */`, strings + `\uXXXX`/`\u{...}`, hex ints, attributes |
| Parser | Implemented (Unverified in CI) | `src/parser.rs` | Pratt precedence, `>>` splitting, named generics, `@forbid(unsafe\|gc)` |
| AST | Implemented (Unverified in CI) | `src/ast.rs` | Security wrapper types, generics, closures, enums, traits, `extern "C"` |
| Resolver | Implemented (Unverified in CI) | `src/resolver.rs` | Multi-file `module`/`import`, cycle detection (`E302`) |
| Type checker | Implemented (Unverified in CI) | `src/checker.rs` | Types, exhaustiveness (`E201`), `?` (`E202`), `Send`/`Sync` (`E601`) |
| Security analyzer | Implemented (Unverified in CI) | `src/checker.rs` | `S101`–`S501`, `hs7.toml` policy enforcement, `AuditReport` |
| HIR | Missing | — | Not separated from AST |
| MIR | Partial | `src/mir.rs` | Basic-block CFG + `Drop`/`SecureZero` elaboration; not consumed by C99 backend |
| Borrow checker (NLL) | Implemented (Unverified in CI) | `src/borrow.rs` | Move tracking, NLL loans, field-level borrow splitting (`E401`–`E405`) |
| Optimizer | Missing | — | Relies on backend C/LLVM optimizer |
| Backend interface | Partial | `src/backend/mod.rs` | `Backend` trait exists; `C99Backend` consumes AST, others consume `MirProgram` |
| Runtime | Partial | `src/codegen_c.rs` | Embedded in emitted C99 (not yet a separate versioned runtime library) |
| Diagnostics | Implemented (Unverified in CI) | `src/diag.rs`, `src/report.rs` | Line/col spans, fix hints, text/JSON/SARIF 2.1.0 |

---

## Compilation Targets (Master Spec Phase 3)

| Target | Status | Notes |
| --- | --- | --- |
| Rust source code | Missing | No `src/backend/rust.rs` |
| C99 | Partial / Production Prototype | Full HS7 lowering + hardened flags + POSIX/Windows runtime; awaiting green CI run (`cargo test` + demos + ASan/UBSan + TSan) |
| C++20 | Missing | No `src/backend/cpp20.rs` |
| LLVM native codegen | Partial / IR-Only | Emits target-aware `.ll` with CFI/CET/PAC/BTI/CT metadata; no direct `llc`/`clang` invocation or full runtime lowering yet |
| Cranelift (extra) | Partial / IR-Only | Emits `.clif` text IR; no direct object emission yet |
| WebAssembly / WASI | Partial / IR-Only | Emits structured `.wat` with linear memory and host imports; optional `wat2wasm` assembly; no full runtime lowering yet |
| Windows x64 executable | Partial | `--target windows-x64` flags & MinGW/Clang cross-compile wiring exist; **not yet tested on `windows-latest` CI** |

---

## Cybersecurity Features (Master Spec Phase 4)

| Feature | Status | Notes |
| --- | --- | --- |
| `Secret<T>` & auto-zeroization | Implemented (Unverified in CI) | `mlock`/`VirtualLock` + `hs7_secure_zero` + leak check |
| `Untrusted<T>` / `Sanitized<T>` taint | Implemented (Unverified in CI) | `S101` compile-time sink rejection |
| Constant-time verification (`ct fn`) | Implemented (Unverified in CI) | `S203`/`S204`, branchless `ct_eq_i64`, `ct_eq_str`, `ct_select_i64` |
| Capability-based security | Implemented (Unverified in CI) | `S301`–`S302`, root injection in `main`, `hs7.toml` allowlists |
| Audited `unsafe` & policies | Implemented (Unverified in CI) | `S401`–`S403`, `@forbid(unsafe\|gc)`, `@audit(...)` |
| Sandboxed execution | Partial | Linux `rlimit`/`setitimer`/Landlock/seccomp-bpf; **no Windows AppContainer/Job Object runtime enforcement yet** |
| Established crypto library integration | Missing | Currently uses custom pure-C99 SHA-256/HMAC (`codegen_c.rs`) and `getrandom`/`BCryptGenRandom` CSPRNG |
| Secure networking (TLS) | Missing | Raw POSIX TCP `socket`/`bind`/`listen` only; no TLS |
| Authentication primitives | Partial | Constant-time compare + HMAC helper only; no Argon2/scrypt/Ed25519/JWT |
| Audit reports | Implemented (Unverified in CI) | `hs7 audit` (text, JSON, SARIF 2.1.0) |

---

## Tooling, Stdlib, Package Manager & Distribution (Phases 5–10)

| Area | Status | Notes |
| --- | --- | --- |
| Standard library | Partial | 2 minimal modules (`stdlib/crypto.hs7`, `stdlib/collections.hs7`) |
| Package manager (`hspm.exe`) | Missing / Partial | Local `hs7 pkg init/verify/audit` + `hs7 lock` exist inside `hs7`; no `hspm.exe`, registry, signing, or CVE scanner |
| Formatter (`hs7 fmt`) | Implemented (Unverified in CI) | Supports stdout, `--write`, and `--check` |
| LSP (`hs7 lsp`) | Partial | Recursive-descent JSON parser, `didOpen`/`didChange`, `completion`; no hover, goto-def, or code actions |
| Debugger integration | Partial | Emits `-g` DWARF debug info; no `.hs7` line mapping (`#line` directives) or debugger adapter |
| VS Code extension | Missing | No extension directory / TextMate grammar / LSP client |
| Windows installer / portable ZIP | Missing | Source-build script `packaging/install.ps1` only; no MSI/Inno installer or prebuilt ZIP |
| Automated testing & fuzzing | Partial | 68 `#[test]` cases, `hs7 test`, `tests/fuzz_harness.rs`, `fuzz/`; **no backend equivalence tests, no Windows CI** |
| Public release artifacts | Missing | No LICENSE, CONTRIBUTING.md, full language spec, website, or release notes |
