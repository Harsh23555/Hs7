# HS7 Enterprise & Team Usage Guide

## 1. Repository Policy (`hs7.toml`)
Commit `hs7.toml` at the repository root to enforce org-wide policies:

```toml
[package]
name = "payments-gateway"
version = "1.0.0"

[security]
allow_unsafe = false
allow_gc = false

[capabilities]
allow = ["CryptoRngCap", "DbCap", "FsReadCap", "NetListenCap"]

[dependencies]
auth_utils = { path = "deps/auth_utils.hs7", capabilities = ["CryptoRngCap"] }
```

## 2. Supply-Chain Locking (`hs7.lock`)
Generate and commit `hs7.lock` after reviewing dependencies:

```sh
hs7 lock src/main.hs7
```

Every subsequent `check`, `audit`, `build`, `run`, and `test` verifies SHA-256 hashes and capability allowlists automatically, failing with `S302` on tampering or escalation.

## 3. CI/CD Security Scanning (JSON & SARIF v2.1.0)
Emit structured reports for GitHub Code Scanning or GitLab Security tabs:

```sh
hs7 audit src/main.hs7 --format=json
hs7 audit src/main.hs7 --format=sarif > hs7-results.sarif
```

Both commands emit valid output on **pass** and **fail** (returning exit code `1` on violations so CI gates PRs cleanly).

## 4. Team Developer Workflows
- **Formatting**: `hs7 fmt src/main.hs7 --write`
- **Built-in Tests**: `hs7 test examples/mini_server.hs7` (supports `@test` and `@should_panic`)
- **Incremental Builds**: `hs7 build src/main.hs7 --incremental -o bin/app` (reuses `.hs7_cache` hashes)
- **Debug Builds (`gdb`/`lldb`)**: `hs7 build src/main.hs7 -g -o bin/app-debug`
- **Editor Integration (LSP)**: configure your editor to launch `hs7 lsp` over stdio for live `E###`/`S###` diagnostics and autocompletion.
- **MIR Inspection**: `hs7 mir src/main.hs7` to verify `Drop` and `hs7_secure_zero` placement.

## 5. Fuzzing the Compiler
Run the zero-dependency corpus fuzz harness with:

```sh
cargo test --test fuzz_harness
```

For continuous coverage-guided fuzzing on nightly Linux:

```sh
cd fuzz && cargo fuzz run fuzz_compiler
```
