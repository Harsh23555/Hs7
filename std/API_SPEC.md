# HS7 Standard Library API Specification (`std/`)

HS7 programs import standard library modules with `import std::<module>;` — no Rust knowledge is required. The compiler resolves `std::*` via `HS7_STD_PATH`, manifest directory, current working directory, executable-relative `std/`, and ancestor directories (`src/resolver.rs`).

## Honest Module Status

### Phase 1 — Core *(Implemented — Awaiting Live CI Confirmation)*

| Module | File | Public API |
| --- | --- | --- |
| `std::core` | `std/core.hs7` | `identity_i64`, `identity_bool`, `bool_to_i64`, `is_zero_i64`, `is_positive_i64`, `is_negative_i64`, `select_i64` |
| `std::math` | `std/math.hs7` | `abs_i64`, `min_i64`, `max_i64`, `clamp_i64`, `is_even_i64`, `is_odd_i64`, `pow_i64`, `gcd_i64` |
| `std::strings` | `std/strings.hs7` | `len_of`, `is_empty`, `as_str`, `append_str`, `print_string` *(borrow-safe; avoids owned-return UAF)* |
| `std::collections` | `std/collections.hs7` | `sum_slice_i64`, `min_slice_i64`, `max_slice_i64`, `contains_i64`, `count_i64`, `first_positive_i64`, `vec_is_empty`, `vec_sum_i64` |
| `std::io` | `std/io.hs7` | `write_line`, `write_i64`, `write_bool`, `read_line_untrusted` *(returns `Untrusted<str>`)* |
| `std::errors` | `std/errors.hs7` | `ERR_OK`, `ERR_INVALID_INPUT`, `ERR_NOT_FOUND`, `ERR_PERMISSION_DENIED`, `ERR_IO`, `ERR_OVERFLOW`, `unwrap_or_i64`, `is_some_i64`, `is_none_i64`, `result_ok_or_i64`, `result_is_ok_i64`, `result_is_err_i64` |

### Phase 2 — System *(Not Yet Complete — Planned)*
- `std::filesystem` — capability-gated safe file I/O (only built-in `fs_read` exists today)
- `std::memory` — arena, zeroizing buffer, checked byte views
- `std::process` — capability-gated argv subprocess execution (only simulated `exec_shell` exists today)
- `std::threading` — full channel/pool API (only built-in `spawn`, `task_join`, `chan_*` exist today)
- `std::serialization` — bounded safe JSON parser/encoder

### Phase 3 — Security *(Partial / Planned — Established Crypto Required)*
- `std::crypto` — starter wrappers live in `stdlib/crypto.hs7` (using C99 bootstrap SHA-256/HMAC; **must be replaced/backed by an established library like `BCrypt`/OpenSSL/`libsodium` before production**)
- `std::security`, `std::network` (TLS + full socket recv/send), `std::authentication` (Argon2id/Ed25519), `std::input_validation`, `std::secret_management` — **planned**

### Phase 4 — Developer Tools *(Planned)*
- `std::testing` — assertions & property helpers (built-in `@test` / `@should_panic` already exists)
- `std::logging` — structured secret-redacting logger
- `std::debugging`, `std::diagnostics` — **planned**

## Backend Compatibility Note
- **C99 backend (`--backend c`):** Full execution support for all Phase 1 `std::*` modules (verified by `examples/std_demo.hs7` in CI).
- **LLVM / Cranelift / Wasm backends:** Currently emit IR text only; full `std::*` execution across those backends is scheduled for Phase 3 of the compiler roadmap.
