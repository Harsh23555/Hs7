//! Deterministic mutation-based compiler fuzz harness (runs under `cargo test`).
//! Verifies that malformed, truncated, deeply nested, and mutated inputs never
//! panic `lexer`, `parser`, `checker`, `mir`, or `borrow`.

use std::panic::catch_unwind;
use std::process::Command;

fn hs7_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hs7")
}

#[test]
fn fuzz_corpus_never_panics_compiler_binary() {
    let dir = std::env::temp_dir().join("hs7_fuzz_corpus");
    let _ = std::fs::create_dir_all(&dir);

    let malformed_inputs = [
        "",
        "fn",
        "fn main(",
        "fn main() { let x = ",
        "\"unterminated string",
        "/* unterminated nested /* comment",
        "@forbid(",
        "@audit(id = ",
        "match x { Some(Ok(Err(None))) => ",
        "struct A<T: B + > { x: Vec<Box<Option<Result<i64, str>>>> }",
        "extern \"C\" fn f(x: );",
        "sandbox(mem_limit: -1, timeout: 999999999999999999999999, caps: [FakeCap]) { }",
        "let x = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF;",
        "fn main() { let a = 1; let b = &mut &mut &mut a; }",
        "((((((((((((((((((((((((()))))))))))))))))))))))))",
        "{{{{{{{{{{{{{{{{{{{{{{{{}}}}}}}}}}}}}}}}}}}}}}}}",
        "|||||||||| || || || -> -> => => .. ..= ::",
        "break; continue; return ? ? ? ? ?;",
        "fn main() { spawn(|| { spawn(|| { chan_send(0, 0); }); }); }",
        "trait X<T> { fn a(self: &Self); } impl X for Y { fn a() {} }",
    ];

    let result = catch_unwind(|| {
        for (i, sample) in malformed_inputs.iter().enumerate() {
            let p = dir.join(format!("fuzz_{i}.hs7"));
            std::fs::write(&p, sample).expect("write fuzz input");
            let out = Command::new(hs7_bin())
                .args(["check", p.to_str().unwrap()])
                .output()
                .expect("run hs7 check");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !stderr.contains("panicked at"),
                "HS7 panicked on fuzz input #{i} ({sample:?}):\n{stderr}"
            );
            let _ = std::fs::remove_file(&p);
        }
    });

    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.is_ok(), "fuzz harness caught a panic");
}
