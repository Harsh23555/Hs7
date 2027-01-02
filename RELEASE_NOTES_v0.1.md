# HS7 v0.1 Release Notes (Language Foundation)

HS7 v0.1 establishes the independent HS7 language syntax, compiler pipeline, security analyzer, project scaffolding CLI, and hardened C99 execution backend.

## Included in v0.1
- **Independent frontend:** Lexer (`src/lexer.rs`, supporting `\uXXXX`/`\u{...}` escapes, hex ints, nested `/* */` comments), recursive-descent parser with Pratt precedence (`src/parser.rs`, splitting `>>` in nested generics), and multi-file `module`/`import` resolver (`src/resolver.rs`).
- **Language features:**
  - `let`, `let mut`, and module-level/local `const NAME: Type = expr;`
  - Primitives: `i64`, `i32`, `u64`, `u8`, `usize`, `bool`, `str`, `()`
  - Strings & collections: `String`, `Vec<i64>`, `Box<i64>`, `[T; N]`, `[T]`, `Channel<i64>`
  - Functions, return values, `if`/`else`, `while`, `for .. in ..`, `break`, `continue`
  - Structs (`@repr(C)`), tagged-union enums, exhaustive `match` with nested patterns & guards, traits & `impl`, closures
  - Error handling: `Option<T>` (`T?`), `Result<T, E>`, postfix `?`
- **Security built in by default:** Taint tracking (`S101`), `Secret<T>` zeroization & leak prevention (`S201`–`S202`), constant-time verification (`S203`–`S204`), capabilities (`S301`–`S302`), audited `unsafe`/policies (`S401`–`S403`), `sandbox(...)` (`S501`), NLL borrow checker (`E401`–`E405`), `Send`/`Sync` (`E601`).
- **CLI workflow:**
  - `hs7 new <project_name>`
  - `hs7 check <file.hs7>`
  - `hs7 run <file.hs7>`
  - `hs7 build <file.hs7> [--backend c|llvm|wasm] [--target linux-x64|linux-arm64|windows-x64|wasm32-wasi] [--emit <path>] [-o <out>] [-g]`
  - `hs7 fmt <file.hs7> [--write|--check]`
  - `hs7 test [file.hs7]`
  - `hs7 audit <file.hs7> [--format=text|json|sarif]`
  - `hs7 verify`, `hs7 mir`, `hs7 lock`, `hs7 pkg init|verify|audit`, `hs7 lsp`
- **Documentation & examples:** `docs/LANGUAGE_SPEC.md`, `docs/GRAMMAR.md`, `docs/WINDOWS_BUILD.md`, `docs/BACKENDS.md`, `examples/hello_v01.hs7`, and existing Phase 1–5 demos.

## Known Limitations (Honest Status)
- **Live CI gate:** Step 7 (`cargo test`) is pending green confirmation on GitHub Actions; `rustc`/`cargo`/`gcc` are not installed on the authoring Windows host.
- **IR-only experimental backends:** `--backend llvm`, `--backend cranelift`, and `--backend wasm` emit IR text (`.ll`, `.clif`, `.wat`) rather than full linked native executables yet.
- **Crypto backend:** `sha256_hex` and `hmac_sha256_hex` currently use a pure-C99 bootstrap implementation rather than an external audited library (`BCrypt`/OpenSSL/`libsodium`).
- **Windows sandbox:** Linux enforces `rlimit`/`setitimer`/Landlock/seccomp-bpf; Windows enforces compile-time `S501` checks only (Job Objects planned).
