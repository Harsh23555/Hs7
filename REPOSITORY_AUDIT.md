# HS7 Repository Audit (Phase 1)

- **Repository:** `https://github.com/Harsh23555/Hs7`
- **Audited commit:** `e5328a4` (`main`)
- **Compiler implementation:** Rust (edition 2021, v0.7.0, zero external dependencies by default)
- **Automated tests defined (`#[test]`):** 68 (unit + integration + fuzz harness)
- **Latest CI run:** [Run #9 (`53313876856`)](https://github.com/Harsh23555/Hs7/actions/runs/53313876856)
  - Step 6 (`cargo build --release`): **PASS** (5s)
  - Step 7 (`cargo test -- --nocapture`): **FAIL** (3s; raw log download returns `403 Forbidden` without auth — paste Step 7 output to triage)
  - Steps 8–15 (demos, `hs7 test`, Phase 6, Phase 7, multi-backend, TSan, vuln demos, ELF hardening): **SKIPPED** (blocked by Step 7)
- **Local host environment (Windows):** `rustc`, `cargo`, `gcc`, `clang`, `llc`, `readelf`, `z3`, and `wat2wasm` are not installed; live builds/tests run in GitHub Actions.

---

## Compiler Architecture

```mermaid
flowchart LR
    Src[".hs7 source"] --> Lex["src/lexer.rs"]
    Lex --> Parse["src/parser.rs"]
    Parse --> Ast["src/ast.rs"]
    Ast --> Res["src/resolver.rs"]
    Res --> Chk["src/checker.rs"]
    Chk --> Mir["src/mir.rs"]
    Mir --> Bor["src/borrow.rs (NLL)"]
    Chk --> C99["src/codegen_c.rs (C99)"]
    Mir --> Llvm["src/backend/llvm.rs (IR)"]
    Mir --> Clif["src/backend/cranelift.rs (IR)"]
    Mir --> Wasm["src/backend/wasm.rs (WAT)"]
    Mir --> Ver["src/verify.rs (SMT-LIB2)"]
```

## File Inventory

| File | Lines | Role |
| --- | ---: | --- |
| `Cargo.toml` | 16 | Package manifest (`hs7` v0.7.0, zero default deps, feature flags `backend-cranelift`, `backend-llvm`) |
| `hs7.toml` | 11 | Workspace security & capability policy manifest |
| `README.md` | 51 | Project overview & CLI usage |
| `.github/workflows/ci.yml` | 139 | Ubuntu CI pipeline (build, test, demos, Phase 6/7, multi-backend, TSan, ELF hardening) |
| `src/main.rs` | 2,384 | CLI driver (`check`, `audit`, `verify`, `mir`, `test`, `lock`, `pkg`, `fmt`, `lsp`, `build`, `run`) + unit tests |
| `src/ast.rs` | 810 | AST nodes, security wrapper types, `CapKind`, `Type` helpers |
| `src/diag.rs` | 99 | Source spans and formatted `E###`/`S###` diagnostics with fix hints |
| `src/lexer.rs` | 537 | Tokenizer (comments, nested `/* */`, strings + `\uXXXX`/`\u{...}`, hex ints, attributes, keywords) |
| `src/parser.rs` | 1,757 | Recursive-descent parser + Pratt precedence climbing, `>>` splitting in types, named generic type args |
| `src/resolver.rs` | 254 | Multi-file `module`/`import` resolver with cycle detection (`E302`) and missing module check (`E301`) |
| `src/checker.rs` | 2,810 | Type checker, exhaustiveness (`E201`), `?` (`E202`), taint/secret/CT/cap/unsafe (`S101`–`S501`), `Send`/`Sync` (`E601`), `hs7.toml` policy parser, `AuditReport` |
| `src/mir.rs` | 854 | Basic-block CFG MIR with `Drop` and `SecureZero` elaboration on exits |
| `src/borrow.rs` | 407 | Ownership/move tracker and NLL borrow checker with field-level borrow splitting (`E401`–`E405`) |
| `src/codegen_c.rs` | 2,520 | Hardened C99 backend (`hs7_secure_zero`, `mlock`/`VirtualLock`, checked math, heap channels, `String`/`Vec`/`Box`, OS I/O, pure-C99 SHA-256/HMAC-SHA256) |
| `src/backend/mod.rs` | 148 | `Backend` trait, `BackendKind`, `TargetArch` (`linux-x64`, `linux-arm64`, `windows-x64`, `wasm32-wasi`) |
| `src/backend/cranelift.rs` | 249 | Cranelift CLIF text IR emitter |
| `src/backend/llvm.rs` | 477 | Target-aware LLVM IR (`.ll`) emitter with CFI/CET/PAC/BTI/CT metadata |
| `src/backend/wasm.rs` | 384 | WebAssembly Text (`.wat`) emitter with linear memory, string data segments, host imports |
| `src/incremental.rs` | 125 | SHA-256 incremental cache planner with reverse-dependency invalidation |
| `src/lockfile.rs` | 272 | Pure-Rust FIPS 180-4 SHA-256 + `hs7.lock` generation and verification |
| `src/report.rs` | 140 | JSON and SARIF 2.1.0 audit report renderers |
| `src/fmt.rs` | 70 | Canonical indentation/whitespace formatter (`--write`, `--check`) |
| `src/lsp.rs` | 416 | Stdio JSON-RPC 2.0 LSP server with recursive-descent JSON parser |
| `src/verify.rs` | 319 | SMT-LIB2 contract exporter + optional `z3` prover integration |
| `stdlib/crypto.hs7` | 20 | Stdlib constant-time, SHA-256, and HMAC-SHA256 wrappers |
| `stdlib/collections.hs7` | 25 | Stdlib bounds-checked slice helpers |
| `examples/*.hs7` | 341 | 6 passing demos (`secure_auth`, `auth_utils`, `phase2_demo`, `phase3_demo`, `phase4_demo`, `mini_server`) + 3 vulnerable demos (`vuln_taint`, `vuln_secret`, `vuln_unsafe`) |
| `tests/integration_tests.rs` | 126 | End-to-end CLI binary integration tests (`CARGO_BIN_EXE_hs7`) |
| `tests/fuzz_harness.rs` | 53 | Malformed-input non-panic fuzz harness |
| `fuzz/Cargo.toml`, `fuzz/fuzz_targets/fuzz_compiler.rs` | 32 | `cargo-fuzz` target |
| `scripts/verify_phase7.sh` | 82 | Phase 7 verify/LLVM/ASan+UBSan/benchmark/CT timing script |
| `packaging/install.sh`, `packaging/install.ps1` | 38 | Source-build installers for Linux/macOS and Windows |
| `docs/{BACKENDS,ENTERPRISE_GUIDE,SECURITY_MODEL,THREAT_MODEL}.md` | 130 | Architecture, security model, threat model, enterprise guide |

## Key Architectural Limitations Found
1. **No HIR or Optimizer layer:** `checker.rs` checks AST directly; `codegen_c.rs` consumes AST directly while `llvm`/`cranelift`/`wasm` consume `mir.rs`. Backends do not yet share one fully lowered semantic IR.
2. **Non-C99 backends are IR emitters, not complete lowering compilers:** `llvm.rs`, `cranelift.rs`, and `wasm.rs` do not yet lower full HS7 runtime calls, structs/enums/matches, or link native binaries directly.
3. **No Rust source backend or C++20 backend** yet (required by Master Spec Phase 3).
4. **No standalone `hspm.exe` binary** yet (`hs7 pkg` handles local `hs7.toml` / `hs7.lock` only).
5. **No VS Code extension or prebuilt Windows installer/ZIP** yet.
6. **Custom C99 SHA-256/HMAC** in `codegen_c.rs` should be replaced or optionally backed by an established vetted cryptographic library (OpenSSL / BCrypt / `libsodium` / `ring`).
7. **Owned-value return move semantics:** Returning a local `String`/`Vec`/`Box`/`Channel` directly from a function is not yet supported without excluding the moved variable from `emit_secret_wipes()`.
8. **Closure spawning stub:** `spawn(|...| ...)` currently emits `0LL` in `codegen_c.rs` (only named function pointers spawn real pthreads).
9. **Windows CI job missing:** `.github/workflows/ci.yml` only runs `ubuntu-latest` — no `windows-latest` job validates `hs7.exe` or `BCryptGenRandom` builds.
