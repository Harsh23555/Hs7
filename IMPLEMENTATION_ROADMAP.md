# HS7 Independent Language Implementation Roadmap

Design-first, phased roadmap ensuring every feature is implemented end-to-end (lexer -> parser -> AST/HIR -> checker -> MIR -> backend -> tests) with zero fake stubs.

## Phase 0 — Independent Language Design *(Current Stage — Complete)*
- [x] `LANGUAGE_SPECIFICATION.md`, `HS7_GRAMMAR.md`, `KEYWORDS.md`, `TYPE_SYSTEM.md`, `COMPILER_ARCHITECTURE.md`, `SECURITY_MODEL.md`, `IMPLEMENTATION_ROADMAP.md`
- [x] Prior repository audit (`REPOSITORY_AUDIT.md`, `IMPLEMENTATION_STATUS.md`, `MISSING_FEATURES.md`, `SECURITY_AUDIT.md`)

## Phase 1 — Green CI Baseline & Windows Validation
- [ ] Resolve Step 7 (`cargo test`) failure in GitHub Actions so steps 7–15 execute end-to-end.
- [ ] Confirm `windows-build-test` (`windows-latest`) compiles `hs7.exe` and passes all tests.

## Phase 2 — HIR, Optimizer & Standalone Runtime
- [ ] Introduce `src/hir.rs` separating desugared typed IR from surface AST.
- [ ] Extract `runtime/c/hs7_rt.{h,c}` with atomic secret tracking (`SEC-06`) and thread-safe sanitizers (`SEC-09`).
- [ ] Implement `src/opt.rs` (constant folding, DCE, verified contract check elision).
- [ ] Support owned-return move-out (`SEC-08`) and real closure `spawn` (`SEC-07`).
- [ ] Emit `#line` directives for `.hs7`-level debugging.

## Phase 3 — Opt-in Independent v1.0 Syntax (`edition = "2027"`)
- [ ] Add `secret`, `untrusted`, `sanitized`, `validate`, `grant`, `policy`, `consttime`, `task` strictly alongside v0.1 syntax (zero breakage).
- [ ] Add context-specific taint tags: `Sanitized<str, Sql|Path|Shell>`.
- [ ] Add structured `try { ... } fail (e) { ... }` lowering to `Result<T, E>`.
- [ ] Implement every keyword across lexer, parser, AST, HIR, checker, MIR, backend, and tests.

## Phase 4 — Complete Multi-Backend Suite
- [ ] **Rust backend** (`src/backend/rust.rs`) — compile and run via `rustc`.
- [ ] **C99 backend** — migrate onto shared HIR/MIR; keep ASan/UBSan/TSan + `readelf` green.
- [ ] **C++20 backend** (`src/backend/cpp20.rs`) — RAII, `std::span`, compile and run via `g++`/`clang++ -std=c++20`.
- [ ] **LLVM native backend** — full MIR lowering + `llc`/`clang` native linking.
- [ ] **WebAssembly / WASI backend** — full runtime lowering + `wasmtime` execution in CI.
- [ ] Automated 5-backend equivalence test suite asserting identical stdout & exit codes.

## Phase 5 — Established Crypto, Stdlib & Security Runtime
- [ ] Integrate established crypto libraries (`BCrypt`/OpenSSL/`libsodium`) replacing bootstrap SHA-256/HMAC (`SEC-01`).
- [ ] Add Windows Job Objects / AppContainer runtime sandbox (`SEC-02`) and TLS networking (`SEC-05`).
- [ ] Grow `std/` from Phase 1+2 Core (8 modules, done) through System, Security, and Application modules.

## Phase 6 — HSPM, Registry, IDE & Release
- [ ] Standalone `hspm.exe` (SemVer solver, Ed25519 signing, advisory scanner, registry client).
- [ ] VS Code extension (`editors/vscode/`), expanded LSP, formatter, and debugger adapter.
- [ ] Prebuilt Windows installer, portable ZIP, `SHA256SUMS.txt`, `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, website, and `v1.0.0` release.
