# HS7 Standard Library Architecture

## Design Principles
1. **Independent HS7 APIs:** Every public module in `std/` is written in `.hs7` using HS7 types (`i64`, `str`, `String`, `Vec<i64>`, `[T]`, `Option<T>`, `Result<T, E>`, `Secret<T>`, `Untrusted<T>`, `Sanitized<T>`). Rust is strictly an internal compiler implementation detail.
2. **Zero ambient authority:** I/O, filesystem, network, and CSPRNG modules require explicit capability tokens (`FsReadCap`, `NetListenCap`, `DbCap`, `CryptoRngCap`).
3. **Borrow-safe interfaces:** Until owned-return move-out is implemented (`SEC-08`), `std.strings` and `std.collections` accept `&String`/`&mut String` and `&Vec<i64>` references rather than returning owned heap handles.
4. **Module resolution (`src/resolver.rs`):** Both `use std.foo` and `import std::foo;` resolve against:
   1. `HS7_STD_PATH` environment variable
   2. `<manifest_dir>/std/`
   3. `<cwd>/std/`
   4. `<exe_dir>/std/`, `<exe_dir>/../std/`, `<exe_dir>/../share/hs7/std/`
   5. Ancestor directories containing `std/`
5. **Runtime boundary:** Core pure modules (`core`, `math`, `errors`, `format`, `testing`) require only checked integer math and `hs7_require`/`printf`. OS/crypto modules call explicit runtime hooks rather than exposing C/Rust internals.
