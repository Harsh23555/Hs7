# HS7 Runtime Audit (`src/codegen_c.rs` C99 Runtime)

## Runtime Contract Inventory

| Category | Runtime Function(s) | Contract & Guarantees | Thread Safety / Platform Limits |
| --- | --- | --- | --- |
| Secret Memory | `hs7_secure_zero`, `hs7_secret_str_from`, `hs7_secret_lock`, `hs7_secret_unlock_and_zero`, `hs7_secret_assert_zero_leaks` | Volatile byte wipe + memory fence; `mlock` (POSIX) / `VirtualLock` (Windows) best-effort pinning; traps on non-zero live secret count | **Fixed (`SEC-06`):** `hs7_secret_live_count` now uses atomic increment/decrement/load on GCC/Clang & Windows |
| Traps & Bounds | `hs7_trap`, `hs7_require`, `hs7_bounds_check` | Prints diagnostic to stderr and calls `abort()` in **both** debug and release builds | Thread-safe fatal trap |
| Checked Math | `hs7_add_i64`, `hs7_sub_i64`, `hs7_mul_i64`, `hs7_div_i64`, `hs7_rem_i64` | Traps on signed overflow, `INT64_MIN / -1`, and div/mod by zero | Pure / thread-safe |
| Constant-Time | `hs7_ct_eq_i64`, `hs7_ct_select_i64`, `hs7_ct_eq_str`, `hs7_ct_eq_hex` | Branchless bitmasks; fixed 128-byte sweep for `hs7_ct_eq_str` | `hs7_ct_eq_hex` length-sensitive on unequal lengths (`SEC-04`) |
| Crypto (Bootstrap) | `hs7_csprng_fill`, `hs7_rng_secret_i64`, `hs7_sha256_bytes`, `hs7_sha256_hex`, `hs7_hmac_sha256_hex` | CSPRNG uses `getrandom`/`/dev/urandom` (Linux) or `BCryptGenRandom` (Windows). HMAC wipes all key buffers via `hs7_secure_zero` | `hs7_sha256_hex`/`hs7_hmac_sha256_hex` return static 65-byte buffer (not thread-safe); bootstrap only (`SEC-01`) |
| Heap & RAII | `hs7_alloc_checked`, `hs7_string_*`, `hs7_vec_*`, `hs7_box_*` | Checked mul overflow + zeroed `calloc`; traps on OOM/UAF/OOB; deterministic drops on all exits | Single-owner RAII; owned-return move-out pending (`SEC-08`) |
| Time & Clocks | `hs7_time_unix_secs`, `hs7_clock_monotonic_ns` | Real `time(NULL)` and `clock_gettime(CLOCK_MONOTONIC)` / `QueryPerformanceCounter` | Thread-safe *(added in this stage)* |
| Concurrency | `hs7_chan_new/send/recv/drop`, `hs7_spawn_task`, `hs7_task_join`, `hs7_join_all_tasks` | Heap-allocated `hs7_chan_i64*` (no POSIX mutex/cond copy UB); dynamic buffer growth; mutex/cond destroy + free + null | POSIX pthreads; Windows synchronous fallback; closure spawn stub (`SEC-07`) |
| Sandbox | `hs7_enter_sandbox`, `hs7_exit_sandbox` | Linux: `RLIMIT_AS`, `RLIMIT_CPU`, `setitimer`, `PR_SET_NO_NEW_PRIVS`, Landlock, seccomp-bpf | Windows: compile-time `S501` only; Job Objects pending (`SEC-02`) |
| I/O & Sinks | `hs7_read_user_input`, `hs7_fs_read`, `hs7_net_listen`, `hs7_net_recv`, `hs7_db_query`, `hs7_db_query_params`, `hs7_exec_shell`, `hs7_println_*` | `fs_read` uses `O_NOFOLLOW | O_CLOEXEC` on POSIX; `net_listen` binds loopback TCP on POSIX | `net_recv` stub (`SEC-05`); `db_query*` and `exec_shell` simulated (`SEC-10`); `read_user_input` uses static buffer |
| Sanitizers | `hs7_sanitize`, `hs7_sanitize_sql`, `hs7_sanitize_path`, `hs7_sanitize_shell` | Allowlist filter; **hardened:** `hs7_sanitize_path` blocks `..` traversal and leading `/`/`\` | Static 256-byte buffers (not thread-safe across concurrent calls — `SEC-09`) |

## Known Limitations
- All runtime helpers are currently embedded inside `src/codegen_c.rs` rather than a separate versioned `runtime/c/hs7_rt.{h,c}` library.
- Non-C99 backends (`llvm`, `cranelift`, `wasm`) emit declarations/import hooks only — full runtime linking is scheduled for the multi-backend phase.
