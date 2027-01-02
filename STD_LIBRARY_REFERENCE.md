# HS7 Standard Library Reference

Import syntax supported (both equivalent):
- `use std.strings` / `use std.strings;`
- `import std::strings;`

## L1 & L2 — Core *(Implemented — Awaiting Live CI Confirmation)*

| Module | File | Public Functions & Constants |
| --- | --- | --- |
| `std.core` | `std/core.hs7` | `identity_i64(x)`, `identity_bool(b)`, `bool_to_i64(b)`, `is_zero_i64(x)`, `is_positive_i64(x)`, `is_negative_i64(x)`, `select_i64(cond, when_true, when_false)` |
| `std.math` | `std/math.hs7` | `abs_i64(x)`, `min_i64(a, b)`, `max_i64(a, b)`, `clamp_i64(x, lo, hi)`, `is_even_i64(x)`, `is_odd_i64(x)`, `pow_i64(base, exp)`, `gcd_i64(a, b)` |
| `std.strings` | `std/strings.hs7` | `len_of(&String)`, `is_empty(&String)`, `as_str(&String)`, `append_str(&mut String, part)`, `print_string(&String)` |
| `std.collections` | `std/collections.hs7` | `sum_slice_i64([i64])`, `min_slice_i64([i64])`, `max_slice_i64([i64])`, `contains_i64([i64], i64)`, `count_i64([i64], i64)`, `first_positive_i64([i64])`, `vec_is_empty(&Vec<i64>)`, `vec_sum_i64(&Vec<i64>)` |
| `std.io` | `std/io.hs7` | `write_line(str)`, `write_i64(i64)`, `write_bool(bool)`, `read_line_untrusted() -> Untrusted<str>` |
| `std.errors` | `std/errors.hs7` | `ERR_OK`, `ERR_INVALID_INPUT`, `ERR_NOT_FOUND`, `ERR_PERMISSION_DENIED`, `ERR_IO`, `ERR_OVERFLOW`, `unwrap_or_i64`, `is_some_i64`, `is_none_i64`, `result_ok_or_i64`, `result_is_ok_i64`, `result_is_err_i64` |
| `std.format` | `std/format.hs7` | `bool_label(bool)`, `status_label(i64)`, `kv_line_str(str, str)`, `kv_line_i64(str, i64)`, `kv_line_bool(str, bool)` |
| `std.testing` | `std/testing.hs7` | `assert_true(bool)`, `assert_false(bool)`, `assert_eq_i64(i64, i64)`, `assert_ne_i64(i64, i64)`, `assert_eq_bool(bool, bool)` *(backed by `requires(...)` runtime traps)* |

## L3–L7 — Planned / Partial Modules *(Not Marked Complete)*
- **System (L3):** `memory`, `filesystem`, `process`, `threading`, `sync`, `time`, `environment`, `serialization`
- **Security (L5–L7):** `crypto` *(starter wrappers in `stdlib/crypto.hs7`)*, `security`, `secrets`, `validation`, `auth`, `network`, `tls`, `audit`, `permissions`, `sandbox`, `encoding`, `integrity`
- **Application (L4+):** `http`, `json`, `database`, `logging`, `cli`, `compression`, `plugin`

## Example

```hs7
use std.format
use std.math
use std.testing

fn main() {
    let g: i64 = math::gcd_i64(48, 18);
    testing::assert_eq_i64(g, 6);
    format::kv_line_i64("gcd", g);
}
```
