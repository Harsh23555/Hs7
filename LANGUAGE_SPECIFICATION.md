# HS7 Independent Language Specification (Design v1.0 + Current v0.1 Baseline)

- **Repository:** `https://github.com/Harsh23555/Hs7`
- **Audited commit:** `271f414` (`main`)
- **Compiler implementation:** Rust (internal only; HS7 developers write pure `.hs7`)
- **Core rule:** HS7 defines its own syntax, semantics, types, libraries, and tooling. No Rust, C, or C++ knowledge is required to write HS7.

---

## 1. Status Legend
- **[Implemented v0.1]** — Accepted today by `src/lexer.rs`, `src/parser.rs`, `src/checker.rs`, and `src/codegen_c.rs` (awaiting green live CI confirmation).
- **[Proposed v1.0]** — Design proposal for independent HS7 evolution; **NOT yet accepted by the compiler**.

## 2. Design Goals
1. **Security by default:** Taint tracking, secret protection, constant-time enforcement, explicit capabilities, and audited `unsafe` are first-class language rules, not optional linters.
2. **Systems performance without manual UB:** Predictable layouts (`@repr(C)`), deterministic RAII, checked arithmetic, and bounds-checked collections in both debug and release builds.
3. **Approachable, readable syntax:** Familiar C/Java/Python-clear blocks and declarations without exposing Rust lifetimes, borrow-annotation noise, or C header files.
4. **Target independence:** A single HS7 program targets C99 today, with Rust, C++20, LLVM, and WebAssembly/WASI backends planned over a shared validated IR.

## 3. Program Structure
- Source extension: `.hs7` **[Implemented v0.1]**
- Manifest / lockfile: `hs7.toml` / `hs7.lock` **[Implemented v0.1]**
- Entry point: `main(...)` with explicit injected capability parameters (zero ambient OS authority) **[Implemented v0.1]**
- Modules & imports **[Implemented v0.1]**:
  - `module name;`
  - `use std.strings` / `use std.math;` / `import std::math;` / `import a::b::{item1, item2};`

## 4. Values, Bindings & Constants
- Immutable binding: `let x: i64 = 10;` **[Implemented v0.1]**
- Mutable binding: `let mut x: i64 = 10;` **[Implemented v0.1]**
- Explicit constant: `const MAX: i64 = 100;` **[Implemented v0.1]**
- Independent readable aliases **[Proposed v1.0]** (opt-in behind compatibility window; existing syntax stays valid):
  - `val name: Int = 10` (immutable binding)
  - `var name: Int = 10` (mutable binding)
  - `secret key: Text = ...` (first-class secret binding sugar for `Secret<T>`)

## 5. Error Handling
- `Option<T>` (`T?`), `Result<T, E>`, and postfix `?` propagation **[Implemented v0.1]**
- Exhaustive `match` with optional `if` guards and nested `Some`/`Ok`/`Err` patterns **[Implemented v0.1]**
- Contracts: `requires(cond)` preconditions trapping in debug and release **[Implemented v0.1]**
- **[Proposed v1.0]:** `try { ... } fail (e) { ... }` structured error block lowering directly to `Result<T, E>` (no hidden exceptions or stack unwinding overhead).

## 6. Concurrency & Capabilities
- Explicit capability injection into `main(...)` (`CryptoRngCap`, `DbCap`, `FsReadCap`, `NetListenCap`) **[Implemented v0.1]**
- `sandbox(mem_limit, timeout, caps) { ... }` **[Implemented v0.1]**
- Typed channels (`Channel<i64>`) + `spawn` / `task_join` with `Send`/`Sync` checking (`E601`) **[Implemented v0.1]**
- **[Proposed v1.0]:** `task fn` structured concurrency scopes ensuring child tasks cannot outlive borrowed capability tokens.

## 7. Backward-Compatibility Strategy
1. Every existing `.hs7` example (`hello_v01.hs7`, `std_demo.hs7`, `secure_auth.hs7`, `phase2_demo.hs7`–`phase4_demo.hs7`, `mini_server.hs7`, `vuln_*.hs7`) MUST continue compiling without modification.
2. Any new v1.0 keyword enters strictly in a phased edition (`edition = "2027"` in `hs7.toml`) or as additive syntax parsed into the existing HIR/MIR without removing v0.1 syntax.
3. No keyword may be added to `src/lexer.rs` without simultaneous `parser.rs`, `ast.rs`, `checker.rs`, backend lowering, documentation, and automated tests.
