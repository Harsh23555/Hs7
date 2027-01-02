# HS7 Language Specification — v0.1

HS7 (`.hs7`) is a security-first, statically typed systems programming language implemented in Rust with a hardened C99 bootstrap backend and experimental LLVM/Cranelift/WebAssembly IR emitters.

## 1. Source Files & Modules
- Source extension: `.hs7`
- Project manifest: `hs7.toml` (lockfile: `hs7.lock`)
- Comments: `// line comment` and nested `/* block comment */`
- Module declarations: `module name;`
- Imports: `import other;` or `import a::b::{item1, item2};`

## 2. Primitive & Built-in Types
- Signed/unsigned integers: `i64`, `i32`, `u64`, `u8`, `usize`
- Boolean: `bool` (`true`, `false`)
- Strings: `str` (borrowed string slice), `String` (RAII owned mutable string)
- Unit: `()`
- Collections & heap: `[T; N]` (fixed array), `[T]` (bounds-checked slice), `Vec<i64>`, `Box<i64>`, `Channel<i64>`
- Error handling: `Option<T>` (shorthand `T?`), `Result<T, E>`
- References: `&T`, `&mut T` (NLL borrow-checked with field-level borrow splitting)
- Security wrapper types: `Secret<T>`, `Untrusted<T>`, `Sanitized<T>`
- Capability tokens: `CryptoRngCap`, `DbCap`, `FsReadCap`, `NetListenCap`

## 3. Bindings & Constants
- Immutable local: `let x: i64 = 10;` (type annotation optional when inferable)
- Mutable local: `let mut x: i64 = 10;`
- Module-level or local constant: `const MAX: i64 = 100;` (explicit type required; immutable; module-level `const` cannot hold `Secret<T>`)

## 4. Functions, Control Flow & Error Handling
- Functions: `fn name(a: i64, b: str) -> i64 { ... }`
- Constant-time functions: `ct fn verify(a: Secret<i64>, b: Secret<i64>) -> bool { ... }`
- Contracts: `requires(cond)` preconditions (traps at runtime)
- Branching: `if cond { ... } else { ... }`
- Loops: `while cond { ... }`, `for x in start..end { ... }`, `for x in start..=end { ... }`, `for x in slice_or_array { ... }`, `break;`, `continue;`
- Pattern matching: exhaustive `match` expression/statement with optional `if` guards and nested `Some(...)`/`Ok(...)`/`Err(...)` patterns
- Error propagation: postfix `?` on `Option<T>` and `Result<T, E>` (type-checked against enclosing function return type; forbidden on secrets inside `ct fn`)

## 5. User-Defined Types
- Structs: `struct Point { x: i64, y: i64 }` (supports `@repr(C)` and generic parameters `<T>`)
- Enums: `enum Status { Ready(i64), Stopped }` (tagged unions; exhaustive `match` enforced)
- Traits & impls: `trait Name { fn m(self: &Self) -> i64; }` and `impl Name for Type { ... }`
- Closures: `|x: i64| -> i64 { return x + 1; }` or `|| expr`

## 6. Security Rules Enforced at Compile Time
- `S101`: `Untrusted<T>` taint rejected by `db_query`, `fs_read`, `exec_shell`, and non-tainted bindings
- `S201`: `Secret<T>` rejected in print/output sinks, `gc<T>`, FFI, unkeyed `sha256_hex`, global `const`, and downgrades
- `S202`: Timing-unsafe comparison operators rejected on `Secret<T>`
- `S203` / `S204`: Secret-dependent branches/indexing/`?` and `/` or `%` rejected inside `ct fn`
- `S301` / `S302`: Capability tokens required; `hs7.toml` / `hs7.lock` allowlists enforced
- `S401`–`S403`: `@audit(...)` required on `unsafe` and `extern "C"`; `@forbid(unsafe)` and `@forbid(gc)` enforced
- `S501`: `sandbox(mem_limit, timeout, caps)` enforced at compile time (and Linux Landlock/seccomp-bpf at runtime)

## 7. Checked Arithmetic & Memory Safety
- Signed 64-bit `+`, `-`, `*`, `/`, `%` trap on overflow and division by zero in both debug and release builds.
- Array/slice indexing traps on out-of-bounds access.
- `Secret<T>` locals are wiped on every return/exit path via `hs7_secure_zero`.
- `String`, `Vec<i64>`, `Box<i64>`, and `Channel<i64>` are deterministically dropped on every exit path.
