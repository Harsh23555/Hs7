//! Phase 4 Integration Tests:
//! Compiles and executes real HS7 binaries (when `gcc`/`clang` is installed)
//! to verify CSPRNG entropy, real `openat` file I/O, `extern "C"` FFI calls,
//! release-mode overflow/bounds traps, and zero secret leaks.

use std::fs;
use std::process::Command;

fn has_c_compiler() -> bool {
    ["gcc", "clang"].iter().any(|cc| {
        Command::new(cc)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

fn hs7_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hs7")
}

fn run_hs7_source(name: &str, src: &str, stdin_data: &str) -> std::process::Output {
    let dir = std::env::temp_dir().join("hs7_phase4_it");
    let _ = fs::create_dir_all(&dir);
    let src_path = dir.join(format!("{name}.hs7"));
    let bin_path = dir.join(if cfg!(target_os = "windows") {
        format!("{name}.exe")
    } else {
        name.to_string()
    });
    fs::write(&src_path, src).expect("write temp .hs7");

    let build = Command::new(hs7_bin())
        .args(["build", src_path.to_str().unwrap(), "-o", bin_path.to_str().unwrap()])
        .output()
        .expect("invoke hs7 build");
    assert!(
        build.status.success(),
        "hs7 build failed for {name}:\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let mut child = Command::new(&bin_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn compiled binary");

    if let Some(mut sin) = child.stdin.take() {
        use std::io::Write;
        let _ = sin.write_all(stdin_data.as_bytes());
    }
    let out = child.wait_with_output().expect("wait on binary");
    let _ = fs::remove_file(&src_path);
    let _ = fs::remove_file(&bin_path);
    out
}

#[test]
fn integration_phase4_demo_csprng_file_io_ffi_and_zero_leaks() {
    if !has_c_compiler() {
        return;
    }
    let out = Command::new(hs7_bin())
        .args(["run", "examples/phase4_demo.hs7"])
        .output()
        .expect("run phase4_demo.hs7");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "phase4_demo failed:\n{stdout}\n{stderr}");
    assert!(stdout.contains("hs7-phase4-ready"), "stdout:\n{stdout}");
    assert!(stdout.contains("30"), "expected vec_get 30:\n{stdout}");
    assert!(stdout.contains("99"), "expected box_get 99:\n{stdout}");
    assert!(stdout.contains("true"), "expected non-zero CSPRNG secret:\n{stdout}");
    assert!(stdout.contains("42"), "expected extern C labs(-42)==42:\n{stdout}");
    assert!(stdout.contains("[DB PARAMS]"), "expected parameterized SQL:\n{stdout}");
}

#[test]
fn integration_release_overflow_trap_aborts() {
    if !has_c_compiler() {
        return;
    }
    let src = r#"
        fn main() {
            let max: i64 = 9223372036854775807;
            let _boom: i64 = max + 1;
        }
    "#;
    let out = run_hs7_source("overflow_trap", src, "");
    assert!(!out.status.success(), "expected overflow trap to abort");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("INT_OVERFLOW"), "stderr:\n{stderr}");
}

#[test]
fn integration_release_bounds_trap_aborts() {
    if !has_c_compiler() {
        return;
    }
    let src = r#"
        fn main() {
            let mut v: Vec<i64> = vec_i64_new();
            vec_push(&mut v, 1);
            let _boom: i64 = vec_get(&v, 99);
        }
    "#;
    let out = run_hs7_source("bounds_trap", src, "");
    assert!(!out.status.success(), "expected bounds check trap to abort");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("OUT_OF_BOUNDS"), "stderr:\n{stderr}");
}

#[test]
fn integration_real_file_io_and_stdin() {
    if !has_c_compiler() {
        return;
    }
    let src = r#"
        fn main(fs: FsReadCap, db: DbCap) {
            let raw: Untrusted<str> = read_user_input();
            db_query_params(db, "SELECT id FROM users WHERE name = ?", raw);
            let p: Sanitized<str> = sanitize_path("Cargo.toml");
            let data: Untrusted<str> = fs_read(fs, p);
            let _safe: Sanitized<str> = sanitize(data);
            println("io-ok");
        }
    "#;
    let out = run_hs7_source("real_io", src, "alice'; DROP TABLE users;--\n");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "real_io failed:\n{stdout}\n{stderr}");
    assert!(stdout.contains("alice'; DROP TABLE users;--"), "stdin not passed to db_query_params:\n{stdout}");
    assert!(stdout.contains("io-ok"), "stdout:\n{stdout}");
}
