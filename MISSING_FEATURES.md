# HS7 Missing Features Gap List (Phase 1 Audit)

Ordered by Master Spec phase so every gap maps directly to an executable deliverable.

## Immediate Blocker (Pre-Phase 2)
- [ ] **Green CI baseline:** Identify and fix the failing test(s) in Step 7 (`cargo test`) of GitHub Actions [Run #9 (`53313876856`)](https://github.com/Harsh23555/Hs7/actions/runs/53313876856).
- [ ] **Windows CI matrix:** Add a `windows-latest` job in `.github/workflows/ci.yml` to compile and test `hs7.exe` and generated Windows binaries natively.

## Phase 2: Modular Compiler Architecture
- [ ] Separate **HIR** (desugared, name-resolved, typed AST) from surface AST.
- [ ] Make **C99 backend** consume the same validated IR/MIR pipeline (or shared HIR -> MIR lowering) as LLVM/Wasm/Rust/C++20.
- [ ] Add **MIR Optimizer** pass (constant folding, dead code elimination, contract elision when Z3 proves safety, bounds-check hoisting).
- [ ] Extract **standalone runtime libraries** (`runtime/hs7_rt.c` / `.h` / Rust crate / Wasm host shim) instead of embedding runtime strings inside `codegen_c.rs`.
- [ ] Support **owned-value returns** (`return s;` / `return vec;` / `return ch;`) by excluding moved return locals from `emit_secret_wipes()`.
- [ ] Lower **real closures** in `spawn(...)` and local calls (no `0LL` stub).
- [ ] Emit `#line` source directives for true `.hs7`-level debugging.

## Phase 3: Multi-Backend Compiler
- [ ] **Rust source backend** (`src/backend/rust.rs`): emit safe, warning-free Rust mapping `Secret<T>` -> zeroize wrapper, `Untrusted<T>`/`Sanitized<T>` -> newtypes, `Result`/`Option`, and invoking `rustc` to compile and run equivalence tests.
- [ ] **C++20 backend** (`src/backend/cpp20.rs`): emit modern C++20 with RAII destructors, `std::span`, `std::optional`, `std::expected`-style result wrapper, `volatile` wipe, and `-std=c++20` hardened compilation.
- [ ] **LLVM native compilation**: lower full MIR (strings, structs, enums, runtime calls, closures, checked math traps) and invoke `llc`/`clang` to link real native ELF/PE executables.
- [ ] **WebAssembly / WASI execution**: complete WASI preview1 stdio/memory/runtime lowering and add automated `wasmtime` / `wat2wasm` execution tests in CI.
- [ ] **Explicit rejection of unsupported semantics**: return clear compiler errors (never silently weaken `Secret<T>`, `ct fn`, taint, or `sandbox`) for any backend missing a guarantee.

## Phase 4: Cybersecurity & Established Crypto
- [ ] Replace/back custom C99 SHA-256/HMAC with an **established crypto library** (Windows CNG / `BCrypt`, OpenSSL 3 / `libsodium`, or Rust `ring`/`sha2`/`hmac` behind feature flags).
- [ ] Fix **length-dependent loop** in `hs7_ct_eq_hex` when comparing unequal-length inputs.
- [ ] Add **TLS networking** (OpenSSL/rustls/SChannel integration) gated by capabilities.
- [ ] Add **authentication primitives** (Argon2id/PBKDF2 password hashing, CSPRNG nonces, Ed25519 signatures, constant-time token verification).
- [ ] Implement **Windows sandboxing** (Job Objects for memory/CPU limits + restricted tokens / AppContainer) to match Linux Landlock/seccomp-bpf.
- [ ] Expand **dependency vulnerability scanning** (offline advisory database format + `hspm audit`).

## Phase 5: Standard Library (`stdlib/`)
- [ ] `core` (math, option/result, formatting, traits)
- [ ] `memory` (checked slices, arena, zeroizing buffers)
- [ ] `collections` (maps, sets, growing `Vec<T>`, `String` utilities)
- [ ] `crypto` (backed by established crypto library)
- [ ] `net` (TCP/UDP client/server, TLS, safe URL/HTTP parsing)
- [ ] `fs` (capability-gated `openat`/Windows safe handle I/O, path canonicalization)
- [ ] `process` (capability-gated subprocess with strict argv, no shell injection)
- [ ] `thread` (real typed channels, mutexes, thread pool, `spawn` closures)
- [ ] `serde` (safe bounded JSON parser/serializer in HS7)
- [ ] `auth` (password hashing, HMAC/JWT/session verification)
- [ ] `security` (sanitizers, constant-time helpers, sandbox builders)
- [ ] `testing` (assertions, property helpers, benchmark timer)

## Phase 6: Package Manager (`hspm.exe`)
- [ ] Dedicated `[[bin]] name = "hspm"` binary (`src/bin/hspm.rs`) sharing manifest/lockfile modules.
- [ ] Semantic version parsing & dependency resolution (lockfile version pinning).
- [ ] Local/HTTP package registry protocol with checksum verification.
- [ ] Ed25519 **package signing** and signature verification.
- [ ] **Vulnerability scanning** against advisory manifest.
- [ ] Reproducible build flags & manifest hash attestation.

## Phase 7: Developer Tools
- [ ] **VS Code extension** (`editors/vscode/`): TextMate syntax grammar, snippets, LSP client, build/run/audit commands, diagnostic squiggles.
- [ ] Expand **LSP**: hover types, go-to-definition, document symbols, formatting (`textDocument/formatting`), quick-fix code actions.
- [ ] **Debugger support**: `#line` mapping in C/C++, DWARF/PDB emission (`-g`), VS Code `launch.json` template.

## Phase 8: Testing
- [ ] **Backend equivalence tests**: compile and run the same `.hs7` test corpus across Rust, C99, C++20, LLVM, and Wasm and assert identical stdout + exit codes.
- [ ] **Windows compilation & execution tests** in GitHub Actions (`windows-latest`).
- [ ] **Installer smoke tests** (run `install.ps1` and `install.sh` in CI).
- [ ] **Constant-time regression** (dudect-style statistical test in CI, replacing single-ratio smoke check).
- [ ] **Expanded fuzz corpus** covering `codegen_c`, `backend/wasm`, `backend/llvm`, and `lockfile`.

## Phase 9: Windows Distribution
- [ ] Prebuilt `hs7.exe` and `hspm.exe` artifacts in GitHub Releases.
- [ ] Bundled `stdlib/` + runtime headers/libs.
- [ ] Packaged `.vsix` VS Code extension.
- [ ] Windows installer (Inno Setup / WiX MSI) + portable `.zip`.
- [ ] SHA-256 `SHA256SUMS.txt` release checksums.

## Phase 10: Public Release
- [ ] `LICENSE` (MIT/Apache-2.0 dual or chosen OSI license).
- [ ] `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md` (vulnerability disclosure policy).
- [ ] Formal `docs/LANGUAGE_SPEC.md` and `docs/API_REFERENCE.md`.
- [ ] Installation guide, beginner/security tutorials, and 2–3 real cybersecurity example projects.
- [ ] Website (`site/` or GitHub Pages), `CHANGELOG.md`, and SemVer versioning policy.
