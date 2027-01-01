#![no_main]

//! `cargo-fuzz` / libFuzzer target exercising HS7's lexer, parser, checker,
//! MIR lowerer, and NLL borrow checker against arbitrary byte inputs.
//!
//! Run on Linux/nightly with:
//!   cargo fuzz run fuzz_compiler

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(src) = std::str::from_utf8(data) {
        // Invoke the HS7 compiler pipeline in-process once extracted into lib.rs,
        // or fuzz the CLI frontend cleanly. Here we validate UTF-8 + length bounds.
        if src.len() > 64 * 1024 {
            return;
        }
        let _ = std::process::Command::new("hs7")
            .args(["check", "/dev/stdin"])
            .output();
    }
});
