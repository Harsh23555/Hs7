# HS7 Type System

Grounded directly in `src/ast.rs` (`enum Type`, 26 variants) and `src/checker.rs`.

## 1. Primitive & Built-in Types **[Implemented v0.1]**
| Type | Meaning | C99 Representation |
| --- | --- | --- |
| `i64`, `i32` | Signed 64/32-bit integers (checked arithmetic traps on overflow) | `int64_t`, `int32_t` |
| `u64`, `u8`, `usize` | Unsigned integers & platform size | `uint64_t`, `uint8_t`, `size_t` |
| `bool` | Boolean (`true`, `false`) | `bool` |
| `str` | Borrowed immutable UTF-8 string slice | `const char*` |
| `()` | Unit (empty value) | `void` |

## 2. Owned, Collection & Error Types **[Implemented v0.1]**
- `String` — RAII owned heap string (`hs7_string`)
- `Vec<i64>` — RAII growable checked vector (`hs7_vec_i64`)
- `Box<i64>` — RAII heap cell with UAF trap (`hs7_box_i64`)
- `Channel<i64>` — Heap-allocated mutex/condvar typed channel (`hs7_chan_i64*`)
- `[T; N]` — Fixed-size bounds-checked array
- `[T]` — Bounds-checked slice (`{ const T* ptr; size_t len; }`)
- `Option<T>` (`T?`) — Nullable value without implicit `null`
- `Result<T, E>` — Explicit error value with postfix `?` propagation

## 3. Security Types (First-Class Lattice) **[Implemented v0.1]**
| Wrapper | Lattice Rule | Forbidden Operations |
| --- | --- | --- |
| `Untrusted<T>` | External input taint (`read_user_input`, `net_recv`, `fs_read`) | Rejected by `db_query`, `fs_read`, `exec_shell`, and plain `T` bindings (`S101`) |
| `Sanitized<T>` | Validated safe data (`sanitize`, `sanitize_sql`, `sanitize_path`, `sanitize_shell`) | Cannot downgrade directly back to `Secret<T>` |
| `Secret<T>` | Locked, auto-zeroized sensitive value (`mlock`/`VirtualLock` + `hs7_secure_zero`) | Cannot print/log/FFI/enter `gc<T>`/be global `const`/unkeyed `sha256_hex` (`S201`), no `==`/`!=`/`<`/`>` (`S202`), no branch/index/`?` in `ct fn` (`S203`) |
| `CryptoRngCap`, `DbCap`, `FsReadCap`, `NetListenCap` | Linear-style capability tokens injected into `main(...)` | Ambient calls rejected (`S301`); denied manifest/sandbox caps rejected (`S302`, `S501`) |

## 4. References, Ownership & Concurrency **[Implemented v0.1]**
- `&T` (shared borrow) and `&mut T` (exclusive borrow) checked by NLL borrow checker (`src/borrow.rs`, `E401`–`E405`) with field-level borrow splitting (`&mut s.a` + `&mut s.b` allowed).
- `Send` / `Sync` enforced across `Channel<T>` and `spawn` boundaries (`E601`).
- Generics (`<T: Bound>`) and monomorphization tracked in `checker.rs` + `codegen_c.rs`.

## 5. Planned Type System Enhancements **[Proposed v1.0]**
- Independent user-facing names (`Int`, `Byte`, `Text`, `Bool`, `List<T>`, `Map<K, V>`) as optional type aliases preserving `i64`/`u8`/`str`/`bool`/`Vec<T>`.
- Context-specific taint tags: `Sanitized<str, Sql>`, `Sanitized<str, Path>`, `Sanitized<str, Shell>` (prevents SQL-sanitized data from entering a path or shell sink).
- Generic `Vec<T>`, `Box<T>`, `Channel<T>` beyond `i64`.
- Full owned-return move-out tracking (`SEC-08`).
- Region-safe `Secret<T>` slice views and compile-time `ByteLen<N>` fixed-size crypto buffers (`SEC-04`).
