# HS7 Compiler Architecture

## 1. Current Pipeline (`v0.1` — Commit `271f414`)

```mermaid
flowchart TD
    Src[".hs7 source files"] --> Lex["src/lexer.rs (Tokens)"]
    Lex --> Parse["src/parser.rs (AST)"]
    Parse --> Res["src/resolver.rs (std.* + multi-file workspace)"]
    Res --> Chk["src/checker.rs (Types, Taint, Secrets, CT, Caps, Send/Sync)"]
    Chk --> Mir["src/mir.rs (Basic-block CFG + Drop + SecureZero)"]
    Mir --> Bor["src/borrow.rs (Ownership + NLL Borrow Checker)"]
    Chk --> C99["src/codegen_c.rs (Hardened C99 Backend)"]
    Mir --> Llvm["src/backend/llvm.rs (LLVM IR)"]
    Mir --> Clif["src/backend/cranelift.rs (CLIF IR)"]
    Mir --> Wasm["src/backend/wasm.rs (WebAssembly WAT)"]
    Mir --> Ver["src/verify.rs (SMT-LIB2 / optional Z3)"]
```

## 2. Target Independent Architecture (`v1.0` Design Proposal)

```mermaid
flowchart LR
    Src[".hs7"] --> Front["Frontend (Lexer, Parser, Resolver)"]
    Front --> Hir["HIR (Desugared, Typed, Edition-Normalized)"]
    Hir --> Sec["Security Analyzer (Taint, Secret, CT, Caps, Sandbox)"]
    Sec --> Mir["MIR (CFG + Drop + SecureZero + Contracts)"]
    Mir --> Opt["Optimizer (Const-Fold, DCE, Proven-Check Elision)"]
    Opt --> Rust["Rust Backend"]
    Opt --> C99["C99 Backend"]
    Opt --> Cpp["C++20 Backend"]
    Opt --> Llvm["LLVM Native Backend"]
    Opt --> Wasm["WebAssembly / WASI Backend"]
```

## 3. Why This Design Preserves Existing Work
- Rust stays strictly **inside** the compiler (`hs7.exe`, `hspm.exe`); HS7 developers only see `.hs7` syntax, `std.*`, `hs7.toml`, and `E###`/`S###` diagnostics.
- Adding `src/hir.rs` and `src/opt.rs` happens incrementally **without rewriting** `lexer.rs`, `parser.rs`, `checker.rs`, or `codegen_c.rs`.
- `C99Backend` continues working unchanged while each new backend (`rust`, `cpp20`, `llvm`, `wasm`) plugs into the existing `Backend` trait (`src/backend/mod.rs`) and consumes the same validated `MirProgram`.
- External runtime hooks are extracted into versioned target-specific runtime libraries (`runtime/c/`, `runtime/cpp/`, `runtime/rust/`, `runtime/wasm/`) rather than duplicated strings.

## 4. Module Boundaries & Responsibilities
| Layer | Current File(s) | Responsibility |
| --- | --- | --- |
| Diagnostics | `src/diag.rs`, `src/report.rs` | Spans, error codes, hints, JSON/SARIF 2.1.0 |
| Frontend | `src/lexer.rs`, `src/parser.rs`, `src/ast.rs`, `src/resolver.rs` | Independent HS7 syntax & `std.*` resolution |
| Semantics & Security | `src/checker.rs`, `src/verify.rs` | Type system, `S101`–`S501`, `E601`, SMT verification |
| IR & Safety | `src/mir.rs`, `src/borrow.rs` | CFG lowering, drops, `hs7_secure_zero`, NLL borrows |
| Backends | `src/codegen_c.rs`, `src/backend/{mod,cranelift,llvm,wasm}.rs` | Code generation + target hardening flags |
| Tooling | `src/fmt.rs`, `src/lsp.rs`, `src/incremental.rs`, `src/lockfile.rs` | Formatting, LSP, caching, SHA-256 lockfiles |
