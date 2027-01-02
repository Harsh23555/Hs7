# HS7 Library Development Guide

## Authoring a New `std` Module
1. Create `std/<name>.hs7` starting with `module <name>;`.
2. Export public functions and constants with `pub fn` / `pub const`.
3. Follow safety rules:
   - Never bypass taint tracking (`Untrusted<str>` must stay tainted until validated).
   - Never print, log, or return unkeyed hashes of `Secret<T>`.
   - Require explicit capability tokens for OS, network, filesystem, or CSPRNG operations.
   - Use `&String` / `&mut String` / `&Vec<i64>` borrowed parameters until owned-return move-out is implemented (`SEC-08`).
   - Add `@audit(id = "...", reason = "...")` on any `unsafe` or `extern "C"` declaration.
4. Document every public API and its backend compatibility in `STD_LIBRARY_REFERENCE.md` and `BACKEND_COMPATIBILITY.md`.
5. Add `@test` functions using `use std.testing` and an executable example in `examples/`.
6. Verify formatting with `hs7 fmt std/<name>.hs7 --check`.
7. Verify compilation, security audit, and execution:
   ```sh
   hs7 check examples/your_demo.hs7
   hs7 audit examples/your_demo.hs7
   hs7 run examples/your_demo.hs7
   hs7 test std/<name>.hs7
   ```
