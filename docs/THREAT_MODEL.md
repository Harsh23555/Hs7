# HS7 Threat Model

## Attacker Profile
1. **Unauthenticated Network/Input Attacker**: Controls stdin, socket payloads, HTTP parameters, and file contents (modeled as `Untrusted<str>`).
2. **Side-Channel Observer**: Measures execution latency or cache access patterns during authentication/crypto checks.
3. **Compromised Dependency Maintainer**: Attempts to silently modify imported `.hs7` code or escalate OS capabilities (DB, FS, Network, RNG).
4. **Memory-Safety Exploiter**: Attempts integer overflows, out-of-bounds reads/writes, use-after-free, double-free, or symlink traversal.
5. **Post-Compromise / Crash Forensics**: Inspects swap files, core dumps, or residual stack memory for plaintext secrets.

## Mitigations Matrix

| Threat | HS7 Control | Error / Trap |
| --- | --- | --- |
| SQL / command / path injection | Taint tracking + `db_query_params` | `S101` |
| Secret leakage to logs / network / FFI / heap | `Secret<T>` sink & container bans | `S201` |
| Timing / cache side channels | `ct fn` rules + branchless `ct_*` helpers | `S202`, `S203`, `S204` |
| Ambient authority / over-privileged deps | Explicit caps + `hs7.toml` allowlists | `S301`, `S302` |
| Supply-chain tampering | SHA-256 `hs7.lock` verification | `S302` |
| Unreviewed unsafe / FFI | `@audit(...)` + `@forbid(unsafe)` | `S401`, `S402` |
| Symlink traversal on file read | `openat(..., O_RDONLY \| O_NOFOLLOW \| O_CLOEXEC)` | OS kernel |
| Sandbox breakout | Compile-time `S501` + Landlock / seccomp-bpf / `rlimit` | `S501` / `EPERM` |
| Integer overflow / OOB / div-by-zero | Checked arithmetic & bounds checks in release | `abort()` trap |
| Use-after-free / double-free / data races | MIR move/drop + NLL + `Send`/`Sync` | `E401`–`E405`, `E601` |
| Swap/stack secret persistence | `mlock` + `hs7_secure_zero` on every exit | Runtime wipe |

## Out-of-Scope / Known Bootstrap Limitations
- Phase 1–6 targets a **hardened C99 bootstrap backend**. Full machine-code constant-time IR verification (preventing backend branch insertion) awaits a future LLVM/Cranelift backend.
- Verified C libraries invoked via `@audit extern "C"` are trusted according to the recorded audit rationale.
- Hardware microarchitectural attacks (Spectre/Meltdown, physical fault injection, cold-boot RAM extraction) are outside the language compiler's scope.
- On non-Linux hosts (Windows/macOS), Landlock and seccomp-bpf are inactive; compile-time `S501` checks remain enforced.
