# HS7 Library Testing Strategy

## Current Test Layers
1. **Rust compiler unit tests (`cargo test`):** 68+ tests in `src/main.rs` covering lexing, parsing, `const`, generics, `match`, `?`, MIR, NLL borrow checking, `Send`/`Sync`, `S101`–`S501`, `std::*` resolution, `use std.*` dot-imports, Wasm/LLVM IR, and C99 emission.
2. **End-to-end CLI integration tests (`tests/integration_tests.rs`):** Invokes compiled `hs7` binary on real `.hs7` files (overflow/bounds traps in release mode, DB params, Phase 4 OS runtime).
3. **Built-in HS7 test runner (`hs7 test [file.hs7]`):** Executes `@test` and `@should_panic` functions using POSIX `fork()`/`waitpid()` trap isolation and `std.testing` contract assertions.
4. **Fuzzing (`tests/fuzz_harness.rs`, `fuzz/`):** Ensures malformed inputs never panic `lexer`, `parser`, `checker`, `mir`, or `borrow`.
5. **Sanitizers & hardening (`.github/workflows/ci.yml`):** ASan + UBSan (`detect_leaks=1`), TSan (`-fsanitize=thread -pthread`), and `readelf` PIE/Full RELRO/NX verification.
6. **Windows CI (`windows-build-test`):** Compiles `hs7.exe`, runs `cargo test`, and smoke-tests `hs7 new` + `hs7 check` on `windows-latest`.

## Planned Test Additions (L10)
- Cross-backend equivalence harness comparing stdout/exit code across Rust, C99, C++20, LLVM, and Wasm.
- NIST/RFC known-answer crypto vectors against established crypto libraries.
- Statistical constant-time regression suite (`dudect`-style).
