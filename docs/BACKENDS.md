# HS7 Multi-Backend Compiler Architecture & Maturity Matrix

HS7 shares one typed frontend (`lexer` -> `parser` -> `resolver` -> `checker`), one basic-block CFG IR (`mir`), and one NLL borrow checker (`borrow`) across all backends.

## CLI Usage

```sh
hs7 check program.hs7
hs7 run program.hs7
hs7 build program.hs7
hs7 build program.hs7 --backend c
hs7 build program.hs7 --backend llvm
hs7 build program.hs7 --backend wasm
hs7 build program.hs7 --target windows-x64
hs7 build program.hs7 --target linux-arm64 --backend llvm --emit out.ll
hs7 build program.hs7 --backend wasm --emit out.wat -o out.wasm
```

## Supported Targets

| Target Flag | LLVM Triple | Default Extension | Hardening Flags |
| --- | --- | --- | --- |
| `linux-x64` | `x86_64-unknown-linux-gnu` | *(none)* | PIE, Full RELRO, NX, stack protector, `_FORTIFY_SOURCE=3`, CET |
| `linux-arm64` | `aarch64-unknown-linux-gnu` | *(none)* | PIE, Full RELRO, NX, stack protector, `_FORTIFY_SOURCE=3`, PAC/BTI |
| `windows-x64` | `x86_64-pc-windows-msvc` | `.exe` | Stack protector, ASLR (`--dynamicbase`), DEP (`--nxcompat`), High-Entropy VA, `BCryptGenRandom` |
| `wasm32-wasi` | `wasm32-unknown-wasi` | `.wasm` | Linear-memory sandbox, explicit host imports (zero ambient authority) |

## Honest Feature Maturity Matrix

| Component | Status | Notes |
| --- | --- | --- |
| C99 backend (`--backend c` / `c99`) | **Production prototype** | Full language lowering, checked math, RAII drops, heap-allocated channels, pure-C99 SHA-256 & HMAC-SHA256, `ct_*` helpers, `sandbox(...)` |
| LLVM backend (`--backend llvm`) | **IR emitter** | Emits target-aware `.ll` with `target triple`, global strings, `switch i64`, CFI/CET/PAC/BTI flags, and `!hs7.ct` metadata; linking native binaries directly via `llc`/`clang` is next |
| Cranelift backend (`--backend cranelift`) | **IR emitter** | Emits CLIF text IR from `MirProgram` (no direct object linking crate yet so HS7 stays zero-dependency offline) |
| WebAssembly backend (`--backend wasm`) | **WAT emitter (+ optional `wat2wasm`)** | Emits structured `.wat` with linear memory, data segments, host imports, and CFG dispatcher; auto-assembles `.wasm` when `wat2wasm` is installed |
| Windows x64 executables (`--target windows-x64`) | **Implemented (cross-compile via MinGW/Clang)** | Uses `x86_64-w64-mingw32-gcc` or `clang --target=x86_64-w64-mingw32` from Linux/macOS, or native compiler on Windows |
| Package manager (`hs7 pkg init/verify/audit`) | **Local lockfile & policy verifier** | Hardened `hs7.toml` starter, SHA-256 `hs7.lock` verification, per-dependency capability allowlists (`S302`); remote registry fetch not yet implemented |
| Crypto runtime (`sha256_hex`, `hmac_sha256_hex`, `ct_eq_hex`) | **Implemented in C99 runtime** | FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256 with `hs7_secure_zero` wiping all key buffers |
| Formatter & LSP (`hs7 fmt`, `hs7 lsp`) | **Implemented** | `--write` and `--check` formatting modes; recursive-descent JSON-RPC LSP with live diagnostics & completion |
