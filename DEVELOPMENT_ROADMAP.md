# HS7 Development Roadmap (Phases 1–10)

Execution rule: **Do not start the next major phase until the current phase passes its acceptance tests in CI.**

---

## Phase 1: Repository Audit *(Complete — Docs Written)*
- [x] Inventory all source files, tests, examples, stdlib, scripts, packaging, and CI.
- [x] Generate `REPOSITORY_AUDIT.md`, `IMPLEMENTATION_STATUS.md`, `MISSING_FEATURES.md`, `SECURITY_AUDIT.md`, and `DEVELOPMENT_ROADMAP.md`.
- **Gate before Phase 2:**
  - [ ] Fix failing Step 7 (`cargo test`) on GitHub Actions (`Run #9`, `e5328a4`).
  - [ ] Confirm all CI steps 6–15 pass green on `ubuntu-latest`.

## Phase 2: Modular Compiler Architecture & Windows CI
- [ ] Add `windows-latest` CI job building and testing `hs7.exe` natively.
- [ ] Introduce `src/hir.rs` (typed, desugared HIR) between `checker.rs` and `mir.rs`.
- [ ] Extract runtime into `runtime/hs7_rt.h` + `runtime/hs7_rt.c` (with atomic `hs7_secret_live_count` and thread-safe sanitizers — fixes `SEC-06`, `SEC-09`).
- [ ] Add MIR optimization pass (`src/opt.rs`: const-fold, DCE, verified contract elision).
- [ ] Fix owned-return drop hazard (`SEC-08`) and reject or lower closure `spawn` (`SEC-07`).
- [ ] Add `#line` directives in C/C++ emitters for real `.hs7` debugging.
- **Acceptance criteria:** Green CI on both `ubuntu-latest` and `windows-latest`; zero regressions on all 68+ tests.

## Phase 3: Multi-Backend Compiler (5 Real Backends)
- [ ] **Rust source backend** (`src/backend/rust.rs`) — compile via `rustc` and execute.
- [ ] **C99 backend** — consume shared HIR/MIR and pass ASan/UBSan/TSan + `readelf`.
- [ ] **C++20 backend** (`src/backend/cpp20.rs`) — RAII, `std::span`, `std::optional`, compile via `g++`/`clang++ -std=c++20` and execute.
- [ ] **LLVM native backend** — complete MIR lowering + `llc`/`clang` native linking with CFI/CET/PAC/BTI/CT metadata.
- [ ] **WebAssembly / WASI backend** — complete WASI runtime lowering + execute compiled `.wasm` via `wasmtime` in CI.
- [ ] Enforce strict rejection of any unsupported security semantic per backend.
- **Acceptance criteria:** Shared equivalence test suite produces identical stdout & exit codes across all 5 backends in CI.

## Phase 4: Cybersecurity & Established Crypto Integration
- [ ] Replace/back custom SHA-256/HMAC with established crypto libraries (`BCrypt` / OpenSSL 3 / `libsodium` / Rust `ring`) (`SEC-01`).
- [ ] Fix `hs7_ct_eq_hex` fixed-length constant-time contract (`SEC-04`).
- [ ] Implement Windows Job Objects / restricted-token sandbox (`SEC-02`).
- [ ] Implement real bounded socket I/O + TLS (`SEC-05`) and safe argv subprocess execution (`SEC-10`).
- [ ] Add Argon2id/PBKDF2 and Ed25519 authentication primitives.
- **Acceptance criteria:** Known-answer tests (NIST/RFC vectors) pass via established crypto libraries; Windows & Linux sandbox escape tests pass.

## Phase 5: Standard Library (`stdlib/`)
- [ ] Build tested modules: `core`, `memory`, `collections`, `crypto`, `net`, `fs`, `process`, `thread`, `serde`, `auth`, `security`, `testing`.
- **Acceptance criteria:** Every module compiles cleanly and has dedicated `@test` coverage passing via `hs7 test`.

## Phase 6: Standalone Package Manager (`hspm.exe`)
- [ ] Add `[[bin]] name = "hspm"` sharing manifest/lockfile crates.
- [ ] SemVer solver, lockfile pinning, local + registry fetch, Ed25519 package signing, advisory vulnerability scanning, reproducible builds.
- **Acceptance criteria:** End-to-end `hspm init` -> `add` -> `install` -> `verify` -> `audit` -> `build` passes in CI on Windows and Linux.

## Phase 7: Developer Tools & VS Code Extension
- [ ] Create `editors/vscode/` (TextMate grammar, snippets, LSP client, build/audit tasks, launch config).
- [ ] Expand `hs7 lsp` (hover, goto-def, symbols, formatting, quick fixes).
- **Acceptance criteria:** Extension packages cleanly as `.vsix`; LSP round-trip integration tests pass.

## Phase 8: Full Automated Verification Suite
- [ ] Unit, integration, 5-backend equivalence, fuzzing (`cargo-fuzz` + deterministic harness), security regression, statistical constant-time (dudect-style), performance benchmarks, and installer tests.
- **Acceptance criteria:** Full matrix green on `ubuntu-latest` and `windows-latest`.

## Phase 9: Windows Distribution
- [ ] Release artifacts: `hs7.exe`, `hspm.exe`, `stdlib/`, runtime libraries, `.vsix`, Windows installer (WiX/Inno), portable `.zip`, `SHA256SUMS.txt`.
- **Acceptance criteria:** Clean Windows VM/runner installs from installer & portable ZIP, compiles and runs a program with every backend.

## Phase 10: Public Release
- [ ] `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`.
- [ ] `docs/LANGUAGE_SPEC.md`, `docs/API_REFERENCE.md`, tutorials, cybersecurity example projects, documentation website.
- **Acceptance criteria:** Tagged `v1.0.0` release published with verified checksums and docs.
