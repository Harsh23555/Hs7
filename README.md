# HS7 — Security-First Hybrid Systems Language (Phases 1–7)

HS7 (`hs7`) combines the strengths of C, C++, Rust, and Java with compile-time and runtime security guarantees enforced by default.

- Source extension: `.hs7`
- Manifest / policy file: `hs7.toml` (lockfile: `hs7.lock`)
- CLI binary: `hs7`
- Implementation: Zero-dependency Rust (edition 2021)

## Architecture

- [`src/diag.rs`](src/diag.rs) — Source spans and formatted `E###` / `S###` diagnostics with fix hints.
- [`src/lexer.rs`](src/lexer.rs) — Tokenizer for comments (`//`, nested `/* */`), strings, decimal/hex ints, `@` attributes, keywords (`module`, `import`, `for`, `in`, etc.), and `..` / `..=`.
- [`src/ast.rs`](src/ast.rs) — AST nodes and types (`Secret<T>`, `Untrusted<T>`, `Sanitized<T>`, `Option<T>`, `Result<T, E>`, `[T]`, `[T; N]`, payload `enum`s, `CapKind`).
- [`src/parser.rs`](src/parser.rs) — Recursive-descent parser with Pratt precedence climbing, `match` expressions/statements, postfix `?`, slices, `for` loops, `module`/`import`.
- [`src/resolver.rs`](src/resolver.rs) — Zero-header multi-file `module`/`import` resolver with cycle detection (`E302`), missing module errors (`E301`), and per-module policies.
- [`src/checker.rs`](src/checker.rs) — Static type checker, exhaustiveness checker (`E201`), `?` propagation verifier (`E202`), `for`/slice verifier (`E203`), cross-module visibility (`E303`), security verifier (`S101`–`S403`), `hs7.toml` parser (`[security] allow_unsafe`/`allow_gc`, `[capabilities]`, per-dependency `[dependencies]` allowlists), and `AuditReport` collector.
- [`src/codegen_c.rs`](src/codegen_c.rs) — Hardened pure-C99 emitter with `__builtin_*_overflow`, `hs7_secure_zero`, branchless `ct_*` helpers, tagged-union enums, `Option`/`Result` + `?` early return with secret zeroization, bounds-checked slices, `for` loops, contract traps, and root capability injection.
- [`src/backend/`](src/backend/) — Multi-backend compiler layer (`c99`, `cranelift`, `llvm`, `wasm`) with target triples (`linux-x64`, `linux-arm64`, `windows-x64`, `wasm32-wasi`).
- [`stdlib/`](stdlib/) — Standard library helpers (`crypto.hs7`, `collections.hs7`).
- [`packaging/`](packaging/) — Cross-platform installers (`install.sh`, `install.ps1`).
- [`docs/BACKENDS.md`](docs/BACKENDS.md) — Multi-backend CLI guide and honest feature maturity matrix.
- [`src/main.rs`](src/main.rs) — CLI (`check`, `audit`, `verify`, `mir`, `test`, `lock`, `pkg`, `fmt`, `lsp`, `build`, `run`) and test suite.

## Error Codes

| Code | Rule |
| --- | --- |
| `E201` | Non-exhaustive `match` on enum, `bool`, `Option<T>`, `Result<T, E>`, or integer |
| `E202` | Invalid postfix `?` propagation (wrong return type, non-Option/Result, error type mismatch) |
| `E203` | Non-iterable expression in `for` loop |
| `E301` | Imported `.hs7` module not found |
| `E302` | Circular module import detected |
| `E303` | Private item accessed from another module |
| `S101` | Tainted `Untrusted<T>` flowing into sensitive sink or non-tainted type |
| `S201` | `Secret<T>` leaked to external/output sinks, downgraded, or boxed in `gc<T>` |
| `S202` | Timing-unsafe comparison on `Secret<T>` |
| `S203` | Secret-dependent branch (`if`/`while`/`match`/`for` bound/`?`) or index inside `ct fn` |
| `S204` | Variable-latency `/` or `%` inside `ct fn` |
| `S301` | Missing or mismatched capability token |
| `S302` | Capability denied by crate `[capabilities]` or per-dependency `[dependencies]` allowlist in `hs7.toml` |
| `S401` | `unsafe { ... }` block missing `@audit(id = "...", reason = "...")` |
| `S402` | `unsafe { ... }` forbidden by `@forbid(unsafe)` or `[security] allow_unsafe = false` |
| `S403` | `gc<T>` / `gc(...)` forbidden by `@forbid(gc)` or `[security] allow_gc = false` |

## Build & Verify (Linux / macOS / WSL with Rust + GCC/Clang)

```sh
cargo build --release
cargo test
./target/release/hs7 check examples/secure_auth.hs7
./target/release/hs7 audit examples/secure_auth.hs7
./target/release/hs7 run examples/phase2_demo.hs7
./target/release/hs7 build examples/secure_auth.hs7 --backend c -o /tmp/secure_auth --emit /tmp/secure_auth.c
./target/release/hs7 build examples/secure_auth.hs7 --backend llvm --target windows-x64 --emit /tmp/secure_auth_win.ll
./target/release/hs7 build examples/secure_auth.hs7 --backend wasm --emit /tmp/secure_auth.wat
./target/release/hs7 pkg audit examples/phase2_demo.hs7
./target/release/hs7 fmt examples/secure_auth.hs7 --check
```
