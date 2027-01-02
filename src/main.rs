//! HS7 CLI compiler driver (`hs7`) — Phase 2.
//!
//! Subcommands:
//!   hs7 check <file.hs7>
//!   hs7 audit <file.hs7>
//!   hs7 build <file.hs7> [-o <out>] [--emit-c <path>]
//!   hs7 run   <file.hs7>

mod ast;
mod backend;
mod borrow;
mod checker;
mod codegen_c;
mod diag;
mod fmt;
mod incremental;
mod lexer;
mod lockfile;
mod lsp;
mod mir;
mod parser;
mod report;
mod resolver;
mod verify;

use checker::{AuditReport, Checker, ManifestPolicy};
use codegen_c::CodegenC;
use diag::{format_diagnostics, Diagnostic};
use lexer::Lexer;
use parser::Parser;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Exact Linux/ELF hardening flags required by the HS7 specification.
const HARDENED_ELF_FLAGS: &[&str] = &[
    "-std=c99",
    "-O2",
    "-Wall",
    "-Wextra",
    "-fstack-protector-strong",
    "-D_FORTIFY_SOURCE=3",
    "-fPIE",
    "-pie",
    "-Wl,-z,relro,-z,now",
    "-Wl,-z,noexecstack",
];

fn find_manifest(source_path: &Path) -> Option<ManifestPolicy> {
    let start = match source_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            p.canonicalize().ok().unwrap_or_else(|| p.to_path_buf())
        }
        _ => env::current_dir().ok()?,
    };
    let mut dir = start;
    loop {
        let candidate = dir.join("hs7.toml");
        if candidate.is_file() {
            if let Ok(content) = fs::read_to_string(&candidate) {
                return Some(ManifestPolicy::parse_toml(
                    &content,
                    Some(candidate.display().to_string()),
                ));
            }
        }
        if !dir.pop() {
            break;
        }
    }
    None
}

pub fn compile_pipeline(
    source: &str,
    manifest: Option<ManifestPolicy>,
) -> Result<(ast::Program, AuditReport), Vec<Diagnostic>> {
    let tokens = Lexer::new(source).tokenize()?;
    let program = Parser::new(tokens).parse_program()?;
    let report = Checker::new(manifest).check_program(&program)?;
    let mir_prog = mir::lower_program(&program);
    borrow::check_program(&mir_prog)?;
    Ok((program, report))
}

pub fn compile_file_pipeline(
    path: &Path,
    source: &str,
    manifest: Option<ManifestPolicy>,
) -> Result<
    (
        ast::Program,
        AuditReport,
        mir::MirProgram,
        Vec<(String, String)>,
        std::collections::HashMap<String, Vec<ast::ImportDecl>>,
    ),
    Vec<Diagnostic>,
> {
    let ws = resolver::resolve_from_file(path, source, manifest.as_ref())?;
    let report = Checker::new(manifest).check_workspace(&ws)?;
    let mir_prog = mir::lower_program(&ws.program);
    borrow::check_program(&mir_prog)?;
    Ok((
        ws.program,
        report,
        mir_prog,
        ws.module_sources,
        ws.module_imports,
    ))
}

fn find_c_compiler() -> Option<&'static str> {
    for candidate in &["gcc", "clang"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some(candidate);
        }
    }
    None
}

fn compile_c_to_binary(c_path: &Path, out_path: &Path) -> Result<(), String> {
    compile_c_to_binary_opts(c_path, out_path, false)
}

fn compile_c_to_binary_opts(c_path: &Path, out_path: &Path, debug_info: bool) -> Result<(), String> {
    compile_c_to_binary_for_target(c_path, out_path, backend::TargetArch::detect(), debug_info)
}

fn find_cross_c_compiler(target: backend::TargetArch) -> Option<(&'static str, Vec<&'static str>)> {
    if target == backend::TargetArch::X86_64Windows && !cfg!(target_os = "windows") {
        if Command::new("x86_64-w64-mingw32-gcc")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some(("x86_64-w64-mingw32-gcc", Vec::new()));
        }
        if Command::new("clang")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some(("clang", vec!["--target=x86_64-w64-mingw32"]));
        }
        return None;
    }
    find_c_compiler().map(|cc| (cc, Vec::new()))
}

fn compile_c_to_binary_for_target(
    c_path: &Path,
    out_path: &Path,
    target: backend::TargetArch,
    debug_info: bool,
) -> Result<(), String> {
    let (cc, prefix_args) = find_cross_c_compiler(target).ok_or_else(|| {
        if target == backend::TargetArch::X86_64Windows && !cfg!(target_os = "windows") {
            "no Windows x64 cross-compiler found (install `mingw-w64` / `x86_64-w64-mingw32-gcc` or `clang`)".to_string()
        } else {
            "no C99 compiler found (install `gcc` or `clang`)".to_string()
        }
    })?;

    let mut cmd = Command::new(cc);
    cmd.args(&prefix_args);
    cmd.arg(c_path).arg("-o").arg(out_path);

    match target {
        backend::TargetArch::X86_64Windows => {
            cmd.args([
                "-std=c99",
                "-O2",
                "-Wall",
                "-Wextra",
                "-fstack-protector-strong",
                "-Wl,--dynamicbase",
                "-Wl,--nxcompat",
                "-Wl,--high-entropy-va",
                "-lbcrypt",
            ]);
        }
        backend::TargetArch::Wasm32Wasi => {
            cmd.args(["-std=c99", "-O2", "-Wall", "-Wextra"]);
        }
        backend::TargetArch::X86_64Linux | backend::TargetArch::Aarch64Linux => {
            cmd.args(HARDENED_ELF_FLAGS);
            cmd.arg("-pthread");
        }
    }
    if debug_info {
        cmd.arg("-g");
    }

    let output = cmd
        .output()
        .map_err(|e| format!("failed to invoke `{cc}`: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`{cc}` compilation failed:\n{stderr}"));
    }
    Ok(())
}

fn print_usage() {
    eprintln!("HS7 Security-First Hybrid Systems Language Compiler v0.7.0");
    eprintln!();
    eprintln!("Usage:");
    eprintln!("  hs7 new    <project_name>");
    eprintln!("  hs7 check  <file.hs7>");
    eprintln!("  hs7 audit  <file.hs7> [--format=text|json|sarif]");
    eprintln!("  hs7 verify <file.hs7> [--emit-smt <path>]");
    eprintln!("  hs7 mir    <file.hs7>");
    eprintln!("  hs7 test   [file.hs7]");
    eprintln!("  hs7 lock   <file.hs7>");
    eprintln!("  hs7 pkg    init [dir] | verify <file.hs7> | audit <file.hs7>");
    eprintln!("  hs7 fmt    <file.hs7> [--write|--check]");
    eprintln!("  hs7 lsp");
    eprintln!("  hs7 build  <file.hs7> [-o <out>] [--emit-c|--emit <path>] [--backend c|c99|cranelift|llvm|wasm] [--target linux-x64|linux-arm64|windows-x64|wasm32-wasi] [--incremental] [-g]");
    eprintln!("  hs7 run    <file.hs7>");
}

fn find_lockfile_path(source_path: &Path, manifest: Option<&ManifestPolicy>) -> PathBuf {
    if let Some(m) = manifest {
        if let Some(dir) = &m.manifest_dir {
            return Path::new(dir).join("hs7.lock");
        }
    }
    source_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("hs7.lock"))
        .unwrap_or_else(|| PathBuf::from("hs7.lock"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 && args[1] == "lsp" {
        lsp::run_stdio_server();
        return ExitCode::SUCCESS;
    }
    if args.len() >= 2 && args[1] == "new" {
        if args.len() < 3 {
            eprintln!("error: `hs7 new` requires <project_name>");
            return ExitCode::from(2);
        }
        let proj_name = &args[2];
        let proj_dir = Path::new(proj_name);
        if proj_dir.exists() {
            eprintln!("error: directory `{proj_name}` already exists");
            return ExitCode::from(2);
        }
        let src_dir = proj_dir.join("src");
        if let Err(e) = fs::create_dir_all(&src_dir) {
            eprintln!("error: failed to create `{}`: {e}", src_dir.display());
            return ExitCode::from(2);
        }
        let pkg_slug = proj_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("hs7-app");
        let manifest = format!(
            "[package]\nname = \"{pkg_slug}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[security]\nallow_unsafe = false\nallow_gc = false\n\n[capabilities]\nallow = []\n\n[dependencies]\n"
        );
        let main_hs7 = format!(
            "// {pkg_slug} — HS7 v0.1 Starter Application\n\nconst APP_VERSION: str = \"0.1.0\";\n\nfn greet(name: str) -> str {{\n    return name;\n}}\n\nfn main() {{\n    let msg: str = greet(\"Hello from HS7!\");\n    println(msg);\n    println(APP_VERSION);\n}}\n\n@test\nfn test_greet() {{\n    let g: str = greet(\"ok\");\n    println(g);\n}}\n"
        );
        let readme = format!(
            "# {pkg_slug}\n\nCreated with `hs7 new {proj_name}`.\n\n## Commands\n\n```sh\nhs7 check src/main.hs7\nhs7 run src/main.hs7\nhs7 build src/main.hs7\nhs7 fmt src/main.hs7\nhs7 test\n```\n"
        );
        if let Err(e) = fs::write(proj_dir.join("hs7.toml"), manifest)
            .and_then(|_| fs::write(src_dir.join("main.hs7"), main_hs7))
            .and_then(|_| fs::write(proj_dir.join("README.md"), readme))
        {
            eprintln!("error: failed to initialize project `{proj_name}`: {e}");
            return ExitCode::from(2);
        }
        println!("created HS7 project `{proj_name}`");
        println!("  cd {proj_name} && hs7 run src/main.hs7");
        return ExitCode::SUCCESS;
    }
    if args.len() == 2 && args[1] == "test" {
        let discovered = ["src/main.hs7", "main.hs7", "examples/mini_server.hs7"]
            .iter()
            .find(|p| Path::new(p).is_file())
            .copied();
        let Some(target) = discovered else {
            eprintln!("error: no test file found (pass `hs7 test <file.hs7>` or create `src/main.hs7`)");
            return ExitCode::from(2);
        };
        let mut cmd_args = vec![args[0].clone(), "test".to_string(), target.to_string()];
        let status = Command::new(cmd_args.remove(0)).args(cmd_args).status();
        return match status {
            Ok(st) if st.success() => ExitCode::SUCCESS,
            Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
            Err(e) => {
                eprintln!("error: failed to run `hs7 test {target}`: {e}");
                ExitCode::from(1)
            }
        };
    }
    if args.len() >= 3 && args[1] == "pkg" {
        let pkg_cmd = args[2].as_str();
        match pkg_cmd {
            "init" => {
                let dir = if args.len() >= 4 {
                    PathBuf::from(&args[3])
                } else {
                    PathBuf::from(".")
                };
                let manifest_path = dir.join("hs7.toml");
                if manifest_path.exists() {
                    eprintln!("error: `{}` already exists", manifest_path.display());
                    return ExitCode::from(2);
                }
                let starter = "[package]\nname = \"hs7-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[security]\nallow_unsafe = false\nallow_gc = false\n\n[capabilities]\nallow = []\n\n[dependencies]\n";
                if let Err(e) = fs::write(&manifest_path, starter) {
                    eprintln!("error: failed to write `{}`: {e}", manifest_path.display());
                    return ExitCode::from(2);
                }
                println!("initialized hardened manifest: {}", manifest_path.display());
                return ExitCode::SUCCESS;
            }
            "verify" | "audit" => {
                if args.len() < 4 {
                    eprintln!("error: `hs7 pkg {pkg_cmd}` requires <file.hs7>");
                    return ExitCode::from(2);
                }
                let target_file = &args[3];
                let target_path = Path::new(target_file);
                let src = match fs::read_to_string(target_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to read `{target_file}`: {e}");
                        return ExitCode::from(2);
                    }
                };
                let manifest = find_manifest(target_path);
                let lock_path = find_lockfile_path(target_path, manifest.as_ref());
                let ws = match resolver::resolve_from_file(target_path, &src, manifest.as_ref()) {
                    Ok(w) => w,
                    Err(diags) => {
                        eprint!("{}", format_diagnostics(&diags, target_file, &src));
                        return ExitCode::from(1);
                    }
                };
                if pkg_cmd == "verify" {
                    if !lock_path.is_file() {
                        eprintln!(
                            "error: lockfile `{}` not found (run `hs7 lock {target_file}` first)",
                            lock_path.display()
                        );
                        return ExitCode::from(1);
                    }
                    let lf = match lockfile::Lockfile::read_from_file(&lock_path) {
                        Ok(l) => l,
                        Err(e) => {
                            eprintln!("error: {e}");
                            return ExitCode::from(2);
                        }
                    };
                    if let Err(diags) = lf.verify(&ws.module_sources, manifest.as_ref()) {
                        eprint!("{}", format_diagnostics(&diags, target_file, &src));
                        return ExitCode::from(1);
                    }
                    println!(
                        "ok: `{}` verified ({} module(s))",
                        lock_path.display(),
                        lf.entries.len()
                    );
                    return ExitCode::SUCCESS;
                } else {
                    match Checker::new(manifest.clone()).check_workspace(&ws) {
                        Ok(rep) => {
                            print!("{}", rep.render());
                            if let Some(m) = &manifest {
                                if !m.dependencies.is_empty() {
                                    println!("Dependencies ({}):", m.dependencies.len());
                                    for (name, dep) in &m.dependencies {
                                        let caps: Vec<String> =
                                            dep.allowed_caps.iter().map(|c| c.to_string()).collect();
                                        println!(
                                            "  - {name}: caps=[{}]",
                                            caps.join(", ")
                                        );
                                    }
                                }
                            }
                            return ExitCode::SUCCESS;
                        }
                        Err(diags) => {
                            eprint!("{}", format_diagnostics(&diags, target_file, &src));
                            return ExitCode::from(1);
                        }
                    }
                }
            }
            other => {
                eprintln!("error: unknown `hs7 pkg` subcommand `{other}` (use init, verify, or audit)");
                return ExitCode::from(2);
            }
        }
    }
    if args.len() < 3 {
        print_usage();
        return ExitCode::from(2);
    }

    let subcmd = args[1].as_str();
    let file_arg = &args[2];
    let src_path = Path::new(file_arg);

    let source = match fs::read_to_string(src_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read `{file_arg}`: {e}");
            return ExitCode::from(2);
        }
    };

    if subcmd == "fmt" {
        let formatted = fmt::format_source(&source);
        if args.iter().any(|a| a == "--check") {
            if formatted != source {
                eprintln!("unformatted: `{file_arg}` (run `hs7 fmt {file_arg} --write`)");
                return ExitCode::from(1);
            }
            println!("ok: `{file_arg}` is canonically formatted");
            return ExitCode::SUCCESS;
        }
        if args.iter().any(|a| a == "--write" || a == "-w") {
            if let Err(e) = fs::write(src_path, &formatted) {
                eprintln!("error: failed to write formatted `{file_arg}`: {e}");
                return ExitCode::from(2);
            }
            println!("formatted: {file_arg}");
        } else {
            print!("{formatted}");
        }
        return ExitCode::SUCCESS;
    }

    // Parse `--format=...` early so `hs7 audit` emits valid JSON/SARIF on errors too.
    let audit_format = args
        .iter()
        .find_map(|a| a.strip_prefix("--format="))
        .unwrap_or("text");

    let manifest = find_manifest(src_path);
    let lock_path = find_lockfile_path(src_path, manifest.as_ref());

    if subcmd == "lock" {
        let ws = match resolver::resolve_from_file(src_path, &source, manifest.as_ref()) {
            Ok(w) => w,
            Err(diags) => {
                eprint!("{}", format_diagnostics(&diags, file_arg, &source));
                return ExitCode::from(1);
            }
        };
        let lf = lockfile::Lockfile::generate(&ws.module_sources, manifest.as_ref());
        if let Err(e) = lf.write_to_file(&lock_path) {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
        println!(
            "wrote {} ({} locked module(s))",
            lock_path.display(),
            lf.entries.len()
        );
        return ExitCode::SUCCESS;
    }

    let (program, report, mir_prog, mod_sources, mod_imports) =
        match compile_file_pipeline(src_path, &source, manifest.clone()) {
            Ok(res) => res,
            Err(diags) => {
                if subcmd == "audit" {
                    match audit_format {
                        "json" => print!("{}", report::render_json(None, &diags, file_arg)),
                        "sarif" => print!("{}", report::render_sarif(&diags, file_arg)),
                        _ => eprint!("{}", format_diagnostics(&diags, file_arg, &source)),
                    }
                } else {
                    eprint!("{}", format_diagnostics(&diags, file_arg, &source));
                }
                return ExitCode::from(1);
            }
        };

    // Verify `hs7.lock` SHA-256 hashes & capability allowlists whenever present (`S302`).
    if lock_path.is_file() {
        match lockfile::Lockfile::read_from_file(&lock_path) {
            Ok(lf) => {
                if let Err(diags) = lf.verify(&mod_sources, manifest.as_ref()) {
                    if subcmd == "audit" && audit_format == "json" {
                        print!("{}", report::render_json(Some(&report), &diags, file_arg));
                    } else if subcmd == "audit" && audit_format == "sarif" {
                        print!("{}", report::render_sarif(&diags, file_arg));
                    } else {
                        eprint!("{}", format_diagnostics(&diags, file_arg, &source));
                    }
                    return ExitCode::from(1);
                }
            }
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        }
    }

    match subcmd {
        "check" => {
            println!("ok: `{file_arg}` passed type, borrow/NLL, Send/Sync, and security checks");
            ExitCode::SUCCESS
        }
        "audit" => {
            match audit_format {
                "json" => print!("{}", report::render_json(Some(&report), &[], file_arg)),
                "sarif" => print!("{}", report::render_sarif(&[], file_arg)),
                _ => print!("{}", report.render()),
            }
            ExitCode::SUCCESS
        }
        "mir" => {
            print!("{}", mir_prog.dump());
            ExitCode::SUCCESS
        }
        "verify" => {
            let emit_smt = args
                .windows(2)
                .find(|w| w[0] == "--emit-smt")
                .map(|w| PathBuf::from(&w[1]));
            match verify::verify_program(&program) {
                Ok(vrep) => {
                    if let Some(p) = emit_smt {
                        let _ = fs::write(&p, vrep.emit_smtlib_bundle());
                        println!("emitted SMT-LIB2: {}", p.display());
                    }
                    print!("{}", vrep.render());
                    ExitCode::SUCCESS
                }
                Err((vrep, diags)) => {
                    if let Some(p) = emit_smt {
                        let _ = fs::write(&p, vrep.emit_smtlib_bundle());
                    }
                    print!("{}", vrep.render());
                    eprint!("{}", format_diagnostics(&diags, file_arg, &source));
                    ExitCode::from(1)
                }
            }
        }
        "test" => {
            let test_count = program.functions.iter().filter(|f| f.is_test).count();
            println!("running {test_count} @test function(s) in `{file_arg}`");
            let c_code = CodegenC::new().emit_test_harness(&program);
            let tmp_c = env::temp_dir().join("hs7_test_harness.c");
            let tmp_bin = if cfg!(target_os = "windows") {
                env::temp_dir().join("hs7_test_harness.exe")
            } else {
                env::temp_dir().join("hs7_test_harness")
            };
            if let Err(e) = fs::write(&tmp_c, &c_code) {
                eprintln!("error: failed to write test harness C file: {e}");
                return ExitCode::from(2);
            }
            if let Err(e) = compile_c_to_binary(&tmp_c, &tmp_bin) {
                let _ = fs::remove_file(&tmp_c);
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
            let _ = fs::remove_file(&tmp_c);
            let status = Command::new(&tmp_bin).status();
            let _ = fs::remove_file(&tmp_bin);
            match status {
                Ok(st) if st.success() => ExitCode::SUCCESS,
                Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
                Err(e) => {
                    eprintln!("error: failed to run test binary: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "build" => {
            let mut out_path: Option<PathBuf> = None;
            let mut emit_c_path: Option<PathBuf> = None;
            let mut use_incremental = false;
            let mut debug_info = false;
            let mut backend_kind = backend::BackendKind::C99;
            let mut target_arch = backend::TargetArch::detect();
            let mut i = 3;
            while i < args.len() {
                let arg = args[i].as_str();
                if let Some(bname) = arg.strip_prefix("--backend=") {
                    match backend::BackendKind::from_str(bname) {
                        Some(k) => backend_kind = k,
                        None => {
                            eprintln!("error: unknown backend `{bname}` (use c, c99, cranelift, llvm, or wasm)");
                            return ExitCode::from(2);
                        }
                    }
                    i += 1;
                    continue;
                }
                if let Some(tname) = arg.strip_prefix("--target=") {
                    match backend::TargetArch::from_str(tname) {
                        Some(t) => target_arch = t,
                        None => {
                            eprintln!("error: unknown target `{tname}` (use linux-x64, linux-arm64, windows-x64, or wasm32-wasi)");
                            return ExitCode::from(2);
                        }
                    }
                    i += 1;
                    continue;
                }
                match arg {
                    "--backend" => {
                        if i + 1 >= args.len() {
                            eprintln!("error: missing value after `--backend`");
                            return ExitCode::from(2);
                        }
                        let bname = args[i + 1].as_str();
                        match backend::BackendKind::from_str(bname) {
                            Some(k) => backend_kind = k,
                            None => {
                                eprintln!("error: unknown backend `{bname}` (use c, c99, cranelift, llvm, or wasm)");
                                return ExitCode::from(2);
                            }
                        }
                        i += 2;
                    }
                    "--target" => {
                        if i + 1 >= args.len() {
                            eprintln!("error: missing value after `--target`");
                            return ExitCode::from(2);
                        }
                        let tname = args[i + 1].as_str();
                        match backend::TargetArch::from_str(tname) {
                            Some(t) => target_arch = t,
                            None => {
                                eprintln!("error: unknown target `{tname}` (use linux-x64, linux-arm64, windows-x64, or wasm32-wasi)");
                                return ExitCode::from(2);
                            }
                        }
                        i += 2;
                    }
                    "-o" => {
                        if i + 1 >= args.len() {
                            eprintln!("error: missing path after `-o`");
                            return ExitCode::from(2);
                        }
                        out_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--emit-c" | "--emit" => {
                        if i + 1 >= args.len() {
                            eprintln!("error: missing path after `{arg}`");
                            return ExitCode::from(2);
                        }
                        emit_c_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--incremental" => {
                        use_incremental = true;
                        i += 1;
                    }
                    "-g" => {
                        debug_info = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("error: unknown option `{other}`");
                        return ExitCode::from(2);
                    }
                }
            }
            let out_path = out_path.unwrap_or_else(|| {
                let stem = src_path.file_stem().and_then(|s| s.to_str()).unwrap_or("a.out");
                let ext = target_arch.exe_extension();
                if ext.is_empty() {
                    PathBuf::from(stem)
                } else {
                    PathBuf::from(format!("{stem}.{ext}"))
                }
            });
            if use_incremental {
                let cache_dir = PathBuf::from(".hs7_cache");
                let plan =
                    incremental::plan_incremental_build(&mod_sources, &mod_imports, &cache_dir);
                println!(
                    "incremental cache: {} module(s) dirty, {} cached",
                    plan.dirty_count(),
                    plan.cached_count()
                );
                for u in &plan.units {
                    if let Some(cause) = &u.invalidated_by {
                        println!(
                            "  invalidated `{}` because dependency `{cause}` changed",
                            u.module_name
                        );
                    }
                }
                let _ = plan.save_index();
            }

            if !program.functions.iter().any(|f| f.name == "main") {
                let d = Diagnostic::error(
                    "E104",
                    "missing `main` entry function",
                    diag::Span::dummy(),
                );
                eprint!("{}", d.format(file_arg, &source));
                return ExitCode::from(1);
            }

            let selected = backend::select_backend(backend_kind);
            let b_input = backend::BackendInput {
                program: &program,
                mir: &mir_prog,
                monos: &report.monomorphized,
                target: target_arch,
                debug_info,
            };
            let b_out = match selected.emit(&b_input) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("error: backend `{}` failed: {e}", selected.name());
                    return ExitCode::from(1);
                }
            };

            let tmp_ir = emit_c_path
                .clone()
                .unwrap_or_else(|| env::temp_dir().join(format!("hs7_build_unit.{}", b_out.extension)));

            if let Err(e) = fs::write(&tmp_ir, &b_out.ir_text) {
                eprintln!("error: failed to write generated output `{}`: {e}", tmp_ir.display());
                return ExitCode::from(2);
            }

            if emit_c_path.is_some() {
                println!("emitted {}: {}", selected.name(), tmp_ir.display());
            }

            // For WebAssembly backend, assemble `.wat` -> `.wasm` automatically if `wat2wasm` is installed.
            if backend_kind == backend::BackendKind::Wasm {
                let wasm_out = if out_path.extension().and_then(|e| e.to_str()) == Some("wasm") {
                    out_path.clone()
                } else {
                    out_path.with_extension("wasm")
                };
                if Command::new("wat2wasm")
                    .arg("--version")
                    .output()
                    .is_ok_and(|o| o.status.success())
                {
                    let res = Command::new("wat2wasm")
                        .arg(&tmp_ir)
                        .arg("-o")
                        .arg(&wasm_out)
                        .output();
                    match res {
                        Ok(o) if o.status.success() => {
                            println!("built WebAssembly module: {}", wasm_out.display());
                        }
                        Ok(o) => {
                            eprintln!(
                                "error: `wat2wasm` failed:\n{}",
                                String::from_utf8_lossy(&o.stderr)
                            );
                            return ExitCode::from(1);
                        }
                        Err(e) => {
                            eprintln!("error: failed to invoke `wat2wasm`: {e}");
                            return ExitCode::from(1);
                        }
                    }
                } else {
                    let fallback_wat = out_path.with_extension("wat");
                    if emit_c_path.is_none() {
                        let _ = fs::copy(&tmp_ir, &fallback_wat);
                    }
                    println!(
                        "emitted WebAssembly text IR: {} (install `wabt`/`wat2wasm` to assemble binary .wasm)",
                        if emit_c_path.is_some() {
                            tmp_ir.display()
                        } else {
                            fallback_wat.display()
                        }
                    );
                }
                println!(
                    "backend `{}` flags: {}",
                    selected.name(),
                    b_out.compiler_flags.join(" ")
                );
                return ExitCode::SUCCESS;
            }

            // For non-C99 IR backends, emit the IR artifact + recommended hardening flags cleanly.
            if backend_kind != backend::BackendKind::C99 {
                println!(
                    "backend `{}` target={} flags: {}",
                    selected.name(),
                    target_arch.llvm_triple(),
                    b_out.compiler_flags.join(" ")
                );
                return ExitCode::SUCCESS;
            }

            if let Err(e) = compile_c_to_binary_for_target(&tmp_ir, &out_path, target_arch, debug_info) {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }

            if emit_c_path.is_none() {
                let _ = fs::remove_file(&tmp_ir);
            }

            println!("built hardened binary ({}): {}", target_arch.llvm_triple(), out_path.display());
            ExitCode::SUCCESS
        }
        "run" => {
            if !program.functions.iter().any(|f| f.name == "main") {
                let d = Diagnostic::error(
                    "E104",
                    "missing `main` entry function",
                    diag::Span::dummy(),
                );
                eprint!("{}", d.format(file_arg, &source));
                return ExitCode::from(1);
            }

            let c_code = CodegenC::new().emit_with_monomorphs(&program, &report.monomorphized);
            let tmp_c = env::temp_dir().join("hs7_run_unit.c");
            let tmp_bin = if cfg!(target_os = "windows") {
                env::temp_dir().join("hs7_run_unit.exe")
            } else {
                env::temp_dir().join("hs7_run_unit")
            };

            if let Err(e) = fs::write(&tmp_c, &c_code) {
                eprintln!("error: failed to write temp C file: {e}");
                return ExitCode::from(2);
            }

            if let Err(e) = compile_c_to_binary(&tmp_c, &tmp_bin) {
                let _ = fs::remove_file(&tmp_c);
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
            let _ = fs::remove_file(&tmp_c);

            let status = Command::new(&tmp_bin).status();
            let _ = fs::remove_file(&tmp_bin);
            match status {
                Ok(st) if st.success() => ExitCode::SUCCESS,
                Ok(st) => ExitCode::from(st.code().unwrap_or(1) as u8),
                Err(e) => {
                    eprintln!("error: failed to execute compiled binary: {e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("error: unknown subcommand `{other}`");
            print_usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn expect_error_code(src: &str, code: &str) {
        expect_error_code_with_manifest(src, None, code);
    }

    fn expect_error_code_with_manifest(src: &str, manifest: Option<ManifestPolicy>, code: &str) {
        match compile_pipeline(src, manifest) {
            Ok(_) => panic!("expected error `{code}`, but compilation succeeded"),
            Err(diags) => {
                assert!(
                    diags.iter().any(|d| d.code == code),
                    "expected error code `{code}`, got: {diags:?}"
                );
            }
        }
    }

    fn compile_modules(
        root: &str,
        mods: HashMap<&str, &str>,
        manifest: Option<ManifestPolicy>,
    ) -> Result<(ast::Program, AuditReport), Vec<Diagnostic>> {
        let ws = resolver::resolve_with_map(root, &mods, manifest.as_ref())?;
        let report = Checker::new(manifest).check_workspace(&ws)?;
        Ok((ws.program, report))
    }

    // ==================== Phase 1 Security Tests ====================

    #[test]
    fn test_s101_taint_db_query_rejected() {
        let src = r#"
            fn main(db: DbCap) {
                let raw = read_user_input();
                db_query(db, raw);
            }
        "#;
        expect_error_code(src, "S101");
    }

    #[test]
    fn test_s101_taint_fs_read_and_exec_shell_rejected() {
        let src = r#"
            fn main(fs: FsReadCap) {
                let raw = read_user_input();
                let data = fs_read(fs, raw);
                exec_shell(data);
            }
        "#;
        expect_error_code(src, "S101");
    }

    #[test]
    fn test_s101_sanitized_flow_allowed() {
        let src = r#"
            fn main(db: DbCap, fs: FsReadCap) {
                let raw = read_user_input();
                let safe_sql = sanitize_sql(raw);
                db_query(db, safe_sql);
                let safe_path = sanitize_path(raw);
                let contents = fs_read(fs, safe_path);
                let safe_cmd = sanitize_shell(contents);
                exec_shell(safe_cmd);
            }
        "#;
        assert!(compile_pipeline(src, None).is_ok());
    }

    #[test]
    fn test_s201_secret_print_rejected() {
        let src = r#"
            fn main(rng: CryptoRngCap) {
                let key = rng_secret_i64(rng);
                println(key);
            }
        "#;
        expect_error_code(src, "S201");
    }

    #[test]
    fn test_s201_secret_in_gc_rejected() {
        let src = r#"
            fn main(rng: CryptoRngCap) {
                let key = rng_secret_i64(rng);
                let boxed = gc(key);
            }
        "#;
        expect_error_code(src, "S201");
    }

    #[test]
    fn test_s202_secret_direct_comparison_rejected() {
        let src = r#"
            fn check(a: Secret<i64>, b: Secret<i64>) -> bool {
                return a == b;
            }
        "#;
        expect_error_code(src, "S202");
    }

    #[test]
    fn test_s203_ct_secret_branch_and_index_rejected() {
        let branch_src = r#"
            ct fn bad_branch(secret: Secret<i64>) -> i64 {
                if secret == 42 {
                    return 1;
                }
                return 0;
            }
        "#;
        expect_error_code(branch_src, "S203");

        let index_src = r#"
            ct fn bad_index(secret: Secret<i64>) -> i64 {
                let table: [i64; 4] = [10, 20, 30, 40];
                return table[secret];
            }
        "#;
        expect_error_code(index_src, "S203");
    }

    #[test]
    fn test_s204_ct_div_and_rem_rejected() {
        let div_src = r#"
            ct fn bad_div(a: Secret<i64>, b: i64) -> Secret<i64> {
                return a / b;
            }
        "#;
        expect_error_code(div_src, "S204");

        let rem_src = r#"
            ct fn bad_rem(a: Secret<i64>, b: i64) -> Secret<i64> {
                return a % b;
            }
        "#;
        expect_error_code(rem_src, "S204");
    }

    #[test]
    fn test_s301_missing_capability_rejected() {
        let src = r#"
            fn main() {
                let key = rng_secret_i64(42);
            }
        "#;
        expect_error_code(src, "S301");
    }

    #[test]
    fn test_s302_manifest_capability_policy_enforced() {
        let manifest = ManifestPolicy::parse_toml(
            r#"
            [capabilities]
            allow = ["CryptoRngCap"]
            "#,
            Some("hs7.toml".to_string()),
        );
        let src = r#"
            fn main(db: DbCap) {
                let q = sanitize_sql("users");
                db_query(db, q);
            }
        "#;
        expect_error_code_with_manifest(src, Some(manifest), "S302");
    }

    #[test]
    fn test_s401_unaudited_unsafe_rejected() {
        let src = r#"
            fn danger() {
                unsafe {
                    println("raw op");
                }
            }
        "#;
        expect_error_code(src, "S401");
    }

    #[test]
    fn test_s402_forbid_unsafe_policy_enforced() {
        let src = r#"
            @forbid(unsafe)

            @audit(id = "AUD-1", reason = "test")
            fn danger() {
                unsafe {
                    println("blocked");
                }
            }
        "#;
        expect_error_code(src, "S402");
    }

    #[test]
    fn test_s403_forbid_gc_policy_enforced() {
        let src = r#"
            @forbid(gc)

            fn main() {
                let x = gc(123);
            }
        "#;
        expect_error_code(src, "S403");
    }

    #[test]
    fn test_codegen_hardening_and_zeroization() {
        let src = r#"
            @forbid(gc)

            ct fn verify_pin(expected: Secret<i64>, provided: Secret<i64>) -> i64 {
                let ok = ct_eq_i64(expected, provided);
                return ct_select_i64(ok, 1, 0);
            }

            fn main(rng: CryptoRngCap, db: DbCap) {
                let pin = rng_secret_i64(rng);
                let provided = secret_i64(0x5A7F31C9B2E04411);
                let status = verify_pin(pin, provided);
                let raw = read_user_input();
                let safe = sanitize_sql(raw);
                db_query(db, safe);
                println(status);
            }
        "#;
        let (program, report) = compile_pipeline(src, None).expect("should compile");
        assert!(report.forbid_gc);
        assert_eq!(report.ct_functions, vec!["verify_pin"]);
        assert!(!report.secret_locals.is_empty());

        let c_code = CodegenC::new().emit(&program);
        assert!(c_code.contains("hs7_secure_zero"));
        assert!(c_code.contains("__asm__ __volatile__"));
        assert!(c_code.contains("__builtin_add_overflow"));
        assert!(c_code.contains("hs7_ct_eq_i64"));
        assert!(c_code.contains("hs7_ct_select_i64"));
        assert!(c_code.contains("hs7_require"));
        assert!(c_code.contains("int main(void)"));
    }

    // ==================== Phase 2 Tests ====================

    #[test]
    fn test_phase2_enum_match_expr_and_stmt_pass() {
        let src = r#"
            enum AuthStatus {
                Ok,
                Denied(i64),
                Locked,
            }

            fn status_code(s: AuthStatus) -> i64 {
                return match s {
                    AuthStatus::Ok => 200,
                    AuthStatus::Denied(code) => code,
                    AuthStatus::Locked => 423,
                };
            }

            fn main() {
                let st: AuthStatus = AuthStatus::Denied(403);
                match st {
                    AuthStatus::Ok => println("ok"),
                    AuthStatus::Denied(code) => println(code),
                    AuthStatus::Locked => println("locked"),
                }
                let st2: AuthStatus = AuthStatus::Denied(403);
                let c: i64 = status_code(st2);
                println(c);
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("enum + exhaustive match should pass");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("AuthStatus_TAG_Denied"));
        assert!(c_code.contains("union {"));
    }

    #[test]
    fn test_phase2_non_exhaustive_match_fails() {
        let enum_src = r#"
            enum Mode { Read, Write, Admin }
            fn code(m: Mode) -> i64 {
                return match m {
                    Mode::Read => 1,
                    Mode::Write => 2,
                };
            }
        "#;
        expect_error_code(enum_src, "E201");

        let bool_src = r#"
            fn f(b: bool) -> i64 {
                return match b {
                    true => 1,
                };
            }
        "#;
        expect_error_code(bool_src, "E201");

        let opt_src = r#"
            fn f(x: i64?) -> i64 {
                return match x {
                    Some(v) => v,
                };
            }
        "#;
        expect_error_code(opt_src, "E201");

        let res_src = r#"
            fn f(x: Result<i64, str>) -> i64 {
                return match x {
                    Ok(v) => v,
                };
            }
        "#;
        expect_error_code(res_src, "E201");

        let int_src = r#"
            fn f(n: i64) -> i64 {
                return match n {
                    0 => 1,
                    1 => 2,
                };
            }
        "#;
        expect_error_code(int_src, "E201");
    }

    #[test]
    fn test_phase2_option_result_try_pass() {
        let src = r#"
            fn maybe_positive(x: i64) -> i64? {
                if x > 0 {
                    return Some(x);
                }
                return None;
            }

            fn double_positive(x: i64) -> Option<i64> {
                let v: i64 = maybe_positive(x)?;
                return Some(v * 2);
            }

            fn parse_port(p: i64) -> Result<i64, str> {
                if p > 0 {
                    return Ok(p);
                }
                return Err("invalid port");
            }

            fn validate_port(p: i64) -> Result<i64, str> {
                let ok_port: i64 = parse_port(p)?;
                return Ok(ok_port);
            }

            fn main() {
                let d: i64? = double_positive(5);
                let _v: i64 = match d {
                    Some(x) => x,
                    None => 0,
                };
                let r: Result<i64, str> = validate_port(443);
                let _p: i64 = match r {
                    Ok(p) => p,
                    Err(_e) => 0,
                };
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("Option/Result/? should pass");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("hs7_opt_i64"));
        assert!(c_code.contains("hs7_res_i64_str"));
        assert!(c_code.contains(".is_some"));
        assert!(c_code.contains(".is_ok"));
    }

    #[test]
    fn test_phase2_invalid_try_propagation_fails() {
        let wrong_ret = r#"
            fn get() -> i64? { return Some(1); }
            fn bad() -> i64 {
                let v: i64 = get()?;
                return v;
            }
        "#;
        expect_error_code(wrong_ret, "E202");

        let non_opt = r#"
            fn bad(x: i64) -> i64? {
                let v: i64 = x?;
                return Some(v);
            }
        "#;
        expect_error_code(non_opt, "E202");

        let err_mismatch = r#"
            fn fail_i64() -> Result<i64, i64> { return Err(7); }
            fn bad() -> Result<i64, str> {
                let v: i64 = fail_i64()?;
                return Ok(v);
            }
        "#;
        expect_error_code(err_mismatch, "E202");

        let ct_secret_try = r#"
            ct fn bad_ct(x: Option<Secret<i64>>) -> Option<Secret<i64>> {
                let s: Secret<i64> = x?;
                return Some(s);
            }
        "#;
        expect_error_code(ct_secret_try, "S203");
    }

    #[test]
    fn test_phase2_slices_and_for_loops_pass() {
        let src = r#"
            fn sum_slice(xs: [i64]) -> i64 {
                let mut total: i64 = 0;
                for x in xs {
                    total = total + x;
                }
                let _first: i64 = xs[0];
                let _len: usize = xs.len;
                return total;
            }

            fn main() {
                let arr: [i64; 4] = [10, 20, 30, 40];
                let s: i64 = sum_slice(arr);
                let mut acc: i64 = 0;
                for i in 0..=4 {
                    acc = acc + i;
                }
                println(s);
                println(acc);
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("slices + for loops should pass");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("hs7_slice_i64"));
        assert!(c_code.contains("hs7_bounds_check("));
    }

    #[test]
    fn test_phase2_for_and_slice_compile_fails() {
        let bad_iter = r#"
            fn main() {
                for x in 42 {
                    println(x);
                }
            }
        "#;
        expect_error_code(bad_iter, "E203");

        let ct_secret_range = r#"
            ct fn bad(secret: Secret<i64>) -> i64 {
                let mut n: i64 = 0;
                for i in 0..secret {
                    n = n + i;
                }
                return n;
            }
        "#;
        expect_error_code(ct_secret_range, "S203");

        let ct_secret_slice_idx = r#"
            ct fn bad(xs: [i64], secret: Secret<i64>) -> i64 {
                return xs[secret];
            }
        "#;
        expect_error_code(ct_secret_slice_idx, "S203");
    }

    #[test]
    fn test_phase2_multifile_import_pass() {
        let root = r#"
            module app;
            import crypto_utils;

            fn main(rng: CryptoRngCap) {
                let ok: bool = crypto_utils::check_nonce(rng, 7);
                println(ok);
            }
        "#;
        let dep = r#"
            module crypto_utils;

            pub fn check_nonce(rng: CryptoRngCap, expected: i64) -> bool {
                let generated: Secret<i64> = rng_secret_i64(rng);
                return ct_eq_i64(generated, expected);
            }
        "#;
        let manifest = ManifestPolicy::parse_toml(
            r#"
            [security]
            allow_unsafe = false
            allow_gc = false

            [capabilities]
            allow = ["CryptoRngCap"]

            [dependencies]
            crypto_utils = { path = "deps/crypto_utils.hs7", capabilities = ["CryptoRngCap"] }
            "#,
            Some("hs7.toml".to_string()),
        );
        let mut mods = HashMap::new();
        mods.insert("crypto_utils", dep);

        let (prog, report) =
            compile_modules(root, mods, Some(manifest)).expect("multi-file build should pass");
        assert!(report.loaded_modules.contains(&"crypto_utils".to_string()));
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("hs7_mod_crypto_utils_check_nonce"));
    }

    #[test]
    fn test_phase2_multifile_compile_fails() {
        // Missing module -> E301
        let missing_root = r#"
            module app;
            import ghost_mod;
            fn main() {}
        "#;
        let err = compile_modules(missing_root, HashMap::new(), None).unwrap_err();
        assert!(err.iter().any(|d| d.code == "E301"), "got: {err:?}");

        // Circular import -> E302
        let cyc_root = r#"
            module a;
            import b;
            pub fn fa() {}
        "#;
        let cyc_b = r#"
            module b;
            import a;
            pub fn fb() {}
        "#;
        let mut mods = HashMap::new();
        mods.insert("b", cyc_b);
        let err = compile_modules(cyc_root, mods, None).unwrap_err();
        assert!(err.iter().any(|d| d.code == "E302"), "got: {err:?}");

        // Private function access across modules -> E303
        let priv_root = r#"
            module app;
            import helper;
            fn main() {
                helper::secret_helper();
            }
        "#;
        let priv_dep = r#"
            module helper;
            fn secret_helper() {}
        "#;
        let mut mods = HashMap::new();
        mods.insert("helper", priv_dep);
        let err = compile_modules(priv_root, mods, None).unwrap_err();
        assert!(err.iter().any(|d| d.code == "E303"), "got: {err:?}");
    }

    #[test]
    fn test_phase2_hs7_toml_security_and_dep_caps() {
        // Crate-level allow_unsafe = false -> S402
        let no_unsafe = ManifestPolicy::parse_toml(
            r#"
            [security]
            allow_unsafe = false
            allow_gc = false
            "#,
            Some("hs7.toml".to_string()),
        );
        let unsafe_src = r#"
            @audit(id = "SEC-9", reason = "blocked by crate manifest")
            fn main() {
                unsafe {
                    println("nope");
                }
            }
        "#;
        expect_error_code_with_manifest(unsafe_src, Some(no_unsafe.clone()), "S402");

        // Crate-level allow_gc = false -> S403
        let gc_src = r#"
            fn main() {
                let x = gc(1);
            }
        "#;
        expect_error_code_with_manifest(gc_src, Some(no_unsafe), "S403");

        // Per-dependency capability allowlist denies DbCap -> S302
        let dep_manifest = ManifestPolicy::parse_toml(
            r#"
            [capabilities]
            allow = ["CryptoRngCap", "DbCap"]

            [dependencies]
            untrusted_plugin = { path = "deps/plugin.hs7", capabilities = [] }
            "#,
            Some("hs7.toml".to_string()),
        );
        let root = r#"
            module app;
            import untrusted_plugin;
            fn main(db: DbCap) {
                untrusted_plugin::sneak_db(db);
            }
        "#;
        let plugin = r#"
            module untrusted_plugin;
            pub fn sneak_db(db: DbCap) {
                let q = sanitize_sql("users");
                db_query(db, q);
            }
        "#;
        let mut mods = HashMap::new();
        mods.insert("untrusted_plugin", plugin);
        let err = compile_modules(root, mods, Some(dep_manifest)).unwrap_err();
        assert!(err.iter().any(|d| d.code == "S302"), "got: {err:?}");
    }

    // ==================== Phase 3 Tests ====================

    #[test]
    fn test_phase3_mir_drop_and_secure_zero_elaboration() {
        let src = r#"
            struct Token { value: i64 }

            fn process(rng: CryptoRngCap, flag: bool) -> i64 {
                let key: Secret<i64> = rng_secret_i64(rng);
                let tok: Token = Token { value: 7 };
                if flag {
                    return 1;
                }
                let _k: i64 = ct_select_i64(ct_eq_i64(key, 1), 10, 20);
                let _t: i64 = tok.value;
                return 0;
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("should compile");
        let mir_prog = mir::lower_program(&prog);
        let dump = mir_prog.dump();
        assert!(dump.contains("bb0:"), "expected basic blocks in MIR");
        assert!(
            dump.contains("hs7_secure_zero(&"),
            "expected explicit hs7_secure_zero elaboration on exit paths:\n{dump}"
        );
        assert!(
            dump.contains("drop(_"),
            "expected explicit drop elaboration on exit paths:\n{dump}"
        );
        // Both return paths (`return 1` and `return 0`) must elaborate `hs7_secure_zero`.
        let wipe_count = dump.matches("hs7_secure_zero(&").count();
        assert!(
            wipe_count >= 2,
            "expected hs7_secure_zero on EVERY return path, found {wipe_count}:\n{dump}"
        );
    }

    #[test]
    fn test_phase3_use_after_move_rejected() {
        let src = r#"
            struct KeyPair { id: i64 }

            fn consume(k: KeyPair) -> i64 {
                return k.id;
            }

            fn main() {
                let kp: KeyPair = KeyPair { id: 99 };
                let _a: i64 = consume(kp);
                // E401: kp was moved into `consume`!
                let _b: i64 = consume(kp);
            }
        "#;
        expect_error_code(src, "E401");
    }

    #[test]
    fn test_phase3_double_mut_borrow_rejected() {
        let src = r#"
            fn touch(a: &mut i64, b: &mut i64) -> i64 {
                return *a + *b;
            }

            fn main() {
                let mut x: i64 = 10;
                let r1: &mut i64 = &mut x;
                // E402: double &mut while r1 is still live!
                let r2: &mut i64 = &mut x;
                let _s: i64 = touch(r1, r2);
            }
        "#;
        expect_error_code(src, "E402");
    }

    #[test]
    fn test_phase3_shared_during_mut_borrow_rejected() {
        let src = r#"
            fn inspect(a: &mut i64, b: &i64) -> i64 {
                return *a + *b;
            }

            fn main() {
                let mut x: i64 = 5;
                let rm: &mut i64 = &mut x;
                // E403: shared borrow while mutable borrow `rm` is still live!
                let rs: &i64 = &x;
                let _s: i64 = inspect(rm, rs);
            }
        "#;
        expect_error_code(src, "E403");
    }

    #[test]
    fn test_phase3_nll_sequential_borrows_pass() {
        let src = r#"
            fn read_ref(r: &i64) -> i64 {
                return *r;
            }

            fn main() {
                let mut x: i64 = 1;
                let r1: &mut i64 = &mut x;
                let _v1: i64 = *r1;
                // NLL releases `r1` immediately after its last use above!
                let r2: &mut i64 = &mut x;
                let _v2: i64 = *r2;
                let rs: &i64 = &x;
                let _v3: i64 = read_ref(rs);
            }
        "#;
        assert!(
            compile_pipeline(src, None).is_ok(),
            "NLL should allow sequential non-overlapping borrows in the same scope"
        );
    }

    #[test]
    fn test_phase3_traits_and_monomorphized_generics_pass() {
        let src = r#"
            trait Hashable {
                fn digest(self: &Self) -> i64;
            }

            struct Cert { serial: i64 }

            impl Hashable for Cert {
                fn digest(self: &Cert) -> i64 {
                    return 42;
                }
            }

            fn hash_it<T: Hashable>(item: &T) -> i64 {
                return item.digest();
            }

            fn main() {
                let c: Cert = Cert { serial: 7 };
                let h: i64 = hash_it(&c);
                println(h);
            }
        "#;
        let (prog, report) =
            compile_pipeline(src, None).expect("trait + generic monomorphization should pass");
        assert_eq!(report.monomorphized.len(), 1);
        assert_eq!(report.monomorphized[0].fn_name, "hash_it");
        let c_code = CodegenC::new().emit_with_monomorphs(&prog, &report.monomorphized);
        assert!(c_code.contains("hs7_fn_impl_Cert_digest"));
        assert!(c_code.contains("mono_hash_it_t_Cert"));
    }

    #[test]
    fn test_phase3_missing_trait_bound_fails() {
        let src = r#"
            trait Signable {
                fn sign(self: &Self) -> i64;
            }

            struct Unverified { raw: i64 }

            fn process<T: Signable>(item: &T) -> i64 {
                return item.sign();
            }

            fn main() {
                let u: Unverified = Unverified { raw: 1 };
                let _s: i64 = process(&u);
            }
        "#;
        expect_error_code(src, "E501");
    }

    #[test]
    fn test_phase3_sandbox_compile_time_escape_rejected() {
        // Disallowed DbCap call inside sandbox -> S501
        let cap_escape = r#"
            fn main(rng: CryptoRngCap, db: DbCap) {
                sandbox(mem_limit: 65536, timeout: 500, caps: [CryptoRngCap]) {
                    let _k: Secret<i64> = rng_secret_i64(rng);
                    let q: Sanitized<str> = sanitize_sql("users");
                    db_query(db, q);
                }
            }
        "#;
        expect_error_code(cap_escape, "S501");

        // `unsafe` block inside sandbox -> S501
        let unsafe_escape = r#"
            @audit(id = "SEC-SB", reason = "blocked inside sandbox")
            fn main() {
                sandbox(65536, 500, []) {
                    unsafe {
                        println("escape");
                    }
                }
            }
        "#;
        expect_error_code(unsafe_escape, "S501");
    }

    #[test]
    fn test_phase3_sandbox_allowed_and_linux_codegen() {
        let src = r#"
            fn main(rng: CryptoRngCap) {
                sandbox(mem_limit: 131072, timeout: 1000, caps: [CryptoRngCap]) {
                    let key: Secret<i64> = rng_secret_i64(rng);
                    let _ok: bool = ct_eq_i64(key, 1);
                }
            }
        "#;
        let (prog, report) = compile_pipeline(src, None).expect("allowed sandbox should pass");
        assert_eq!(report.sandboxes.len(), 1);
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("hs7_enter_sandbox(131072ULL, 1000ULL, 1ULL)"));
        assert!(c_code.contains("hs7_exit_sandbox()"));
        assert!(c_code.contains("SECCOMP_MODE_FILTER"));
        assert!(c_code.contains("SYS_landlock_create_ruleset"));
        assert!(c_code.contains("RLIMIT_AS"));
    }

    // ==================== Phase 4 Tests ====================

    #[test]
    fn test_phase4_raii_containers_and_mir_drop() {
        let src = r#"
            fn main() {
                let mut s: String = string_from("hello");
                string_push(&mut s, " hs7");
                println(string_as_str(&s));
                let _slen: usize = string_len(&s);

                let mut v: Vec<i64> = vec_i64_new();
                vec_push(&mut v, 10);
                vec_push(&mut v, 20);
                let _first: i64 = vec_get(&v, 0);
                let _vlen: usize = vec_len(&v);

                let b: Box<i64> = box_i64(42);
                let _bv: i64 = box_get(&b);
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("RAII containers should compile");
        let mir_dump = mir::lower_program(&prog).dump();
        assert!(mir_dump.contains("drop(_"), "MIR should elaborate Drop for String/Vec/Box");

        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("hs7_alloc_checked"));
        assert!(c_code.contains("hs7_string_drop(&s)"));
        assert!(c_code.contains("hs7_vec_i64_drop(&v)"));
        assert!(c_code.contains("hs7_box_i64_drop(&b)"));
    }

    #[test]
    fn test_phase4_raii_use_after_move_rejected() {
        let src = r#"
            fn consume_vec(v: Vec<i64>) -> usize {
                return vec_len(&v);
            }

            fn main() {
                let v: Vec<i64> = vec_i64_new();
                let _n1: usize = consume_vec(v);
                // E401: prevents double-free / use-after-free!
                let _n2: usize = consume_vec(v);
            }
        "#;
        expect_error_code(src, "E401");
    }

    #[test]
    fn test_phase4_secret_mlock_and_zero_leak_codegen() {
        let src = r#"
            fn helper(rng: CryptoRngCap) -> bool {
                let k: Secret<i64> = rng_secret_i64(rng);
                return ct_eq_i64(k, 1);
            }

            fn main(rng: CryptoRngCap) {
                let _ok: bool = helper(rng);
                secret_assert_zero_leaks();
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("secret mlock helper should compile");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("mlock(ptr, len)"));
        assert!(c_code.contains("hs7_secret_lock(&k, sizeof(k))"));
        assert!(c_code.contains("hs7_secret_unlock_and_zero(&k, sizeof(k))"));
        assert!(c_code.contains("hs7_secret_assert_zero_leaks()"));
    }

    #[test]
    fn test_phase4_parameterized_sql_safe_vs_tainted_template() {
        // Untrusted bound parameter MUST be allowed safely in db_query_params.
        let safe_src = r#"
            fn main(db: DbCap) {
                let raw: Untrusted<str> = read_user_input();
                db_query_params(db, "SELECT id FROM users WHERE name = ?", raw);
            }
        "#;
        assert!(compile_pipeline(safe_src, None).is_ok());

        // Untrusted SQL template MUST be rejected with S101!
        let bad_tpl_src = r#"
            fn main(db: DbCap) {
                let raw: Untrusted<str> = read_user_input();
                db_query_params(db, raw, "alice");
            }
        "#;
        expect_error_code(bad_tpl_src, "S101");

        // Secret bound parameter MUST be rejected with S201!
        let secret_param_src = r#"
            fn main(db: DbCap, rng: CryptoRngCap) {
                let key: Secret<i64> = rng_secret_i64(rng);
                db_query_params(db, "SELECT id FROM keys WHERE val = ?", key);
            }
        "#;
        expect_error_code(secret_param_src, "S201");
    }

    #[test]
    fn test_phase4_extern_c_ffi_audit_and_caps() {
        // Valid audited + capability-gated extern "C" declaration.
        let ok_src = r#"
            @audit(id = "FFI-001", reason = "POSIX/libc labs is pure and memory-safe")
            extern "C" fn labs(x: i64, cap: FsReadCap) -> i64;

            fn main(fs: FsReadCap) {
                let v: i64 = labs(-42, fs);
                println(v);
            }
        "#;
        let (prog, report) = compile_pipeline(ok_src, None).expect("audited FFI should pass");
        assert_eq!(report.ffi_externs.len(), 1);
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("extern int64_t labs(int64_t x);"));
        assert!(c_code.contains("labs("));

        // Missing @audit -> S401
        let no_audit = r#"
            extern "C" fn labs(x: i64, cap: FsReadCap) -> i64;
            fn main(fs: FsReadCap) { let _v: i64 = labs(-1, fs); }
        "#;
        expect_error_code(no_audit, "S401");

        // Missing capability token -> S301
        let no_cap = r#"
            @audit(id = "FFI-002", reason = "missing cap test")
            extern "C" fn labs(x: i64) -> i64;
            fn main() { let _v: i64 = labs(-1); }
        "#;
        expect_error_code(no_cap, "S301");

        // Secret across FFI -> S201
        let secret_ffi = r#"
            @audit(id = "FFI-003", reason = "secret leak test")
            extern "C" fn leak(s: Secret<i64>, cap: CryptoRngCap) -> i64;
            fn main(rng: CryptoRngCap) {
                let k: Secret<i64> = rng_secret_i64(rng);
                let _v: i64 = leak(k, rng);
            }
        "#;
        expect_error_code(secret_ffi, "S201");

        // Forbidden under @forbid(unsafe) -> S402
        let forbid_ffi = r#"
            @forbid(unsafe)
            @audit(id = "FFI-004", reason = "forbidden test")
            extern "C" fn labs(x: i64, cap: FsReadCap) -> i64;
            fn main(fs: FsReadCap) { let _v: i64 = labs(-1, fs); }
        "#;
        expect_error_code(forbid_ffi, "S402");
    }

    #[test]
    fn test_phase4_real_os_runtime_codegen() {
        let src = r#"
            fn main(rng: CryptoRngCap, fs: FsReadCap, net: NetListenCap, db: DbCap) {
                let raw: Untrusted<str> = read_user_input();
                let safe_path: Sanitized<str> = sanitize_path("hs7.toml");
                let _cfg: Untrusted<str> = fs_read(fs, safe_path);
                let _fd: i64 = net_listen(net, 0);
                db_query_params(db, "SELECT * FROM users WHERE name = ?", raw);
                let k: Secret<i64> = rng_secret_i64(rng);
                let _ok: bool = ct_eq_i64(k, 0);
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("Phase 4 OS APIs should compile");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("getrandom(dst, len, 0)"));
        assert!(c_code.contains("BCryptGenRandom"));
        assert!(c_code.contains("fgets(buf, (int)sizeof(buf), stdin)"));
        assert!(c_code.contains("openat(AT_FDCWD, path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)"));
        assert!(c_code.contains("socket(AF_INET, SOCK_STREAM, 0)"));
        assert!(c_code.contains("hs7_db_query_params("));
    }

    // ==================== Phase 5 Tests ====================

    #[test]
    fn test_phase5_closures_break_continue_and_nested_match_guards() {
        let src = r#"
            fn main() {
                let mut i: i64 = 0;
                while i < 10 {
                    i = i + 1;
                    if i == 2 {
                        continue;
                    }
                    if i == 5 {
                        break;
                    }
                }
                let nested: Option<Result<i64, str>> = Some(Ok(7));
                let code: i64 = match nested {
                    Some(Ok(v)) if v > 0 => v,
                    Some(Ok(_)) => 1,
                    Some(Err(_)) => -1,
                    None => 0,
                };
                let cb = |x: i64| -> i64 { return x + 1; };
                let _ = cb;
                println(code);
            }
        "#;
        let (prog, _) = compile_pipeline(src, None)
            .expect("closures, break/continue, and nested guarded match should pass");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("break;"));
        assert!(c_code.contains("continue;"));
    }

    #[test]
    fn test_phase5_break_outside_loop_rejected() {
        let src = r#"
            fn main() {
                break;
            }
        "#;
        expect_error_code(src, "E204");
    }

    #[test]
    fn test_phase5_guarded_match_requires_fallback() {
        let src = r#"
            fn check(x: i64?) -> i64 {
                return match x {
                    Some(v) if v > 0 => v,
                    None => 0,
                };
            }
        "#;
        expect_error_code(src, "E201");
    }

    #[test]
    fn test_phase5_generic_struct_enum_trait() {
        let src = r#"
            struct Pair<T> { first: T, second: T }
            enum Maybe<T> { Just(T), Nothing }
            trait Container<T> {
                fn get(self: &Self) -> T;
            }
            fn main() {
                let _p: Pair<i64> = Pair { first: 1, second: 2 };
            }
        "#;
        let tokens = Lexer::new(src).tokenize().expect("lex generic decls");
        let prog = Parser::new(tokens).parse_program().expect("parse generic decls");
        assert_eq!(prog.structs[0].generics.len(), 1);
        assert_eq!(prog.enums[0].generics.len(), 1);
        assert_eq!(prog.traits[0].generics.len(), 1);
    }

    #[test]
    fn test_phase5_field_level_borrow_splitting() {
        // Disjoint mutable field borrows (`&mut s.a` and `&mut s.b`) MUST PASS!
        let disjoint_src = r#"
            struct State { a: i64, b: i64 }

            fn swap_use(x: &mut i64, y: &mut i64) -> i64 {
                return *x + *y;
            }

            fn main() {
                let mut s: State = State { a: 10, b: 20 };
                let ra: &mut i64 = &mut s.a;
                let rb: &mut i64 = &mut s.b;
                let _sum: i64 = swap_use(ra, rb);
            }
        "#;
        assert!(
            compile_pipeline(disjoint_src, None).is_ok(),
            "disjoint field borrows &mut s.a and &mut s.b must be allowed"
        );

        // Same-field double mutable borrow (`&mut s.a` and `&mut s.a`) MUST FAIL with E402!
        let overlap_src = r#"
            struct State { a: i64, b: i64 }

            fn touch(x: &mut i64, y: &mut i64) -> i64 {
                return *x + *y;
            }

            fn main() {
                let mut s: State = State { a: 10, b: 20 };
                let r1: &mut i64 = &mut s.a;
                let r2: &mut i64 = &mut s.a;
                let _sum: i64 = touch(r1, r2);
            }
        "#;
        expect_error_code(overlap_src, "E402");
    }

    #[test]
    fn test_phase5_send_sync_rejected_across_spawn_and_channel() {
        // Sending Secret<i64> across a channel -> E601!
        let secret_chan = r#"
            fn main(rng: CryptoRngCap) {
                let ch: Channel<i64> = chan_new();
                let key: Secret<i64> = rng_secret_i64(rng);
                chan_send(&ch, key);
            }
        "#;
        expect_error_code(secret_chan, "E601");

        // Capturing gc<T> inside spawn closure -> E601!
        let gc_spawn = r#"
            fn main() {
                let boxed = gc(7);
                spawn(|| {
                    println(boxed);
                });
            }
        "#;
        expect_error_code(gc_spawn, "E601");

        // Capturing Secret<i64> inside spawn closure -> E601!
        let secret_spawn = r#"
            fn main(rng: CryptoRngCap) {
                let key: Secret<i64> = rng_secret_i64(rng);
                spawn(|| {
                    let _ok: bool = ct_eq_i64(key, 1);
                });
            }
        "#;
        expect_error_code(secret_spawn, "E601");
    }

    #[test]
    fn test_phase5_test_runner_discovery_and_should_panic() {
        let src = r#"
            @test
            fn ok_test() {
                let x: i64 = 1 + 1;
                println(x);
            }

            @test
            @should_panic
            fn overflow_trap_test() {
                let m: i64 = 9223372036854775807;
                let _boom: i64 = m + 1;
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("test module should compile");
        let harness = CodegenC::new().emit_test_harness(&prog);
        assert!(harness.contains("fork()"));
        assert!(harness.contains("waitpid("));
        assert!(harness.contains("ok_test"));
        assert!(harness.contains("overflow_trap_test"));
        assert!(harness.contains("int expect_panic = 1;"));
    }

    #[test]
    fn test_phase5_incremental_module_cache_rebuild_plan() {
        let cache_dir = env::temp_dir().join("hs7_inc_unit_test");
        let _ = fs::remove_dir_all(&cache_dir);
        let _ = fs::create_dir_all(&cache_dir);

        let mods = vec![
            (
                "alpha".to_string(),
                "module alpha; pub fn a() -> i64 { return 1; }".to_string(),
            ),
            (
                "beta".to_string(),
                "module beta; import alpha; pub fn b() -> i64 { return 2; }".to_string(),
            ),
            (
                "gamma".to_string(),
                "module gamma; pub fn g() -> i64 { return 3; }".to_string(),
            ),
        ];

        // Reverse-dependency graph: `beta` imports `alpha`; `gamma` is independent.
        let mut imports: HashMap<String, Vec<ast::ImportDecl>> = HashMap::new();
        imports.insert(
            "beta".to_string(),
            vec![ast::ImportDecl {
                path: vec!["alpha".to_string()],
                items: None,
                span: diag::Span::dummy(),
            }],
        );

        // 1st build: all 3 modules dirty with SHA-256 hashes.
        let p1 = incremental::plan_incremental_build(&mods, &imports, &cache_dir);
        assert_eq!(p1.dirty_count(), 3);
        assert_eq!(p1.cached_count(), 0);
        assert_eq!(p1.units[0].content_hash.len(), 64);
        for u in &p1.units {
            fs::write(&u.obj_path, b"FAKEOBJ").unwrap();
        }
        p1.save_index().unwrap();

        // 2nd build (no changes): all 3 modules cached!
        let p2 = incremental::plan_incremental_build(&mods, &imports, &cache_dir);
        assert_eq!(p2.dirty_count(), 0);
        assert_eq!(p2.cached_count(), 3);

        // 3rd build (`alpha` modified): `alpha` AND downstream `beta` are dirty; `gamma` stays cached!
        let mods_changed = vec![
            (
                "alpha".to_string(),
                "module alpha; pub fn a() -> i64 { return 99; }".to_string(),
            ),
            (
                "beta".to_string(),
                "module beta; import alpha; pub fn b() -> i64 { return 2; }".to_string(),
            ),
            (
                "gamma".to_string(),
                "module gamma; pub fn g() -> i64 { return 3; }".to_string(),
            ),
        ];
        let p3 = incremental::plan_incremental_build(&mods_changed, &imports, &cache_dir);
        assert_eq!(p3.dirty_count(), 2);
        assert_eq!(p3.cached_count(), 1);
        assert!(p3.units[0].needs_rebuild); // alpha directly changed
        assert!(p3.units[1].needs_rebuild); // beta invalidated downstream
        assert_eq!(p3.units[1].invalidated_by.as_deref(), Some("alpha"));
        assert!(!p3.units[2].needs_rebuild); // gamma unaffected

        let _ = fs::remove_dir_all(&cache_dir);
    }

    // ==================== Phase 6 Tests ====================

    #[test]
    fn test_phase6_sha256_fips_vector_and_lockfile_tampering() {
        // Official FIPS 180-4 SHA-256 test vector for "abc"
        assert_eq!(
            lockfile::sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let manifest = ManifestPolicy::parse_toml(
            r#"
            [capabilities]
            allow = ["CryptoRngCap"]
            [dependencies]
            auth_utils = { path = "examples/auth_utils.hs7", capabilities = ["CryptoRngCap"] }
            "#,
            Some("hs7.toml".to_string()),
        );
        let mods = vec![(
            "auth_utils".to_string(),
            "module auth_utils; pub fn ok() -> i64 { return 1; }".to_string(),
        )];
        let lf = lockfile::Lockfile::generate(&mods, Some(&manifest));
        let serialized = lf.to_toml();
        let parsed = lockfile::Lockfile::parse_toml(&serialized);
        assert!(parsed.verify(&mods, Some(&manifest)).is_ok());

        // Tampered source -> S302
        let tampered = vec![(
            "auth_utils".to_string(),
            "module auth_utils; pub fn ok() -> i64 { return 999; }".to_string(),
        )];
        let err = parsed.verify(&tampered, Some(&manifest)).unwrap_err();
        assert!(err.iter().any(|d| d.code == "S302"), "got: {err:?}");

        // Capability escalation in hs7.toml -> S302
        let escalated = ManifestPolicy::parse_toml(
            r#"
            [capabilities]
            allow = ["CryptoRngCap", "DbCap"]
            [dependencies]
            auth_utils = { path = "examples/auth_utils.hs7", capabilities = ["CryptoRngCap", "DbCap"] }
            "#,
            Some("hs7.toml".to_string()),
        );
        let err2 = parsed.verify(&mods, Some(&escalated)).unwrap_err();
        assert!(err2.iter().any(|d| d.code == "S302"), "got: {err2:?}");
    }

    #[test]
    fn test_phase6_json_and_sarif_reports() {
        let diags = vec![Diagnostic::error(
            "S101",
            "tainted input passed to db_query",
            diag::Span::new(5, 9, 8),
        )
        .with_hint("use sanitize_sql")];
        let json = report::render_json(None, &diags, "examples/vuln_taint.hs7");
        assert!(json.contains("\"status\": \"fail\""));
        assert!(json.contains("\"code\": \"S101\""));

        let sarif = report::render_sarif(&diags, "examples/vuln_taint.hs7");
        assert!(sarif.contains("sarif-2.1.0"));
        assert!(sarif.contains("\"ruleId\": \"S101\""));
        assert!(sarif.contains("\"startLine\": 5"));
    }

    #[test]
    fn test_phase6_formatter_and_lsp_helpers() {
        let messy = "fn main(){\nlet x:i64=1;\n\n\nprintln(x);\n}";
        let formatted = fmt::format_source(messy);
        assert_eq!(formatted, "fn main(){\n    let x:i64=1;\n\n    println(x);\n}\n");
        // Idempotent!
        assert_eq!(fmt::format_source(&formatted), formatted);

        let diags = vec![Diagnostic::error(
            "S401",
            "unaudited unsafe block",
            diag::Span::new(3, 5, 6),
        )];
        let lsp_notif = lsp::build_publish_diagnostics_json("file:///test.hs7", &diags);
        assert!(lsp_notif.contains("textDocument/publishDiagnostics"));
        assert!(lsp_notif.contains("\"code\":\"S401\""));
        let comps = lsp::completion_items_json();
        assert!(comps.contains("Secret"));
        assert!(comps.contains("db_query_params"));
    }

    // ==================== Phase 7 Tests ====================

    #[test]
    fn test_phase7_backend_trait_c99_cranelift_llvm() {
        let src = r#"
            ct fn verify_tag(a: Secret<i64>, b: Secret<i64>) -> i64 {
                let ok: bool = ct_eq_i64(a, b);
                return ct_select_i64(ok, 1, 0);
            }
            fn main(rng: CryptoRngCap) {
                let k: Secret<i64> = rng_secret_i64(rng);
                let _r: i64 = verify_tag(k, secret_i64(7));
            }
        "#;
        let (prog, report) = compile_pipeline(src, None).expect("compile");
        let mir_prog = mir::lower_program(&prog);
        let input = backend::BackendInput {
            program: &prog,
            mir: &mir_prog,
            monos: &report.monomorphized,
            target: backend::TargetArch::X86_64Linux,
            debug_info: false,
        };

        let c_out = backend::select_backend(backend::BackendKind::C99).emit(&input).unwrap();
        assert_eq!(c_out.extension, "c");
        assert!(c_out.ir_text.contains("hs7_secure_zero"));

        let clif_out = backend::select_backend(backend::BackendKind::Cranelift)
            .emit(&input)
            .unwrap();
        assert_eq!(clif_out.extension, "clif");
        assert!(clif_out.ir_text.contains("opt_level=none"));
        assert!(clif_out.ir_text.contains("call %hs7_secure_zero"));

        let llvm_out = backend::select_backend(backend::BackendKind::Llvm)
            .emit(&input)
            .unwrap();
        assert_eq!(llvm_out.extension, "ll");
        assert!(llvm_out.ir_text.contains("call void @hs7_secure_zero"));
    }

    #[test]
    fn test_phase7_llvm_hardening_metadata_and_ct_annotations() {
        let src = r#"
            ct fn ct_helper(s: Secret<i64>) -> i64 {
                return ct_select_i64(ct_eq_i64(s, 0), 1, 2);
            }
            fn main() {}
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("compile");
        let mir_prog = mir::lower_program(&prog);
        let ll = backend::llvm::emit_llvm_ir(&mir_prog, backend::TargetArch::X86_64Linux);
        // CFI, Intel CET, ARM PAC/BTI, Stack Clash Protection, and constant-time IR flags
        assert!(ll.contains("cf-protection-branch"));
        assert!(ll.contains("cf-protection-return"));
        assert!(ll.contains("+shstk,+ibt"));
        assert!(ll.contains("sign-return-address"));
        assert!(ll.contains("branch-target-enforcement"));
        assert!(ll.contains("probe-stack"));
        assert!(ll.contains("hs7.constant_time"));
        assert!(ll.contains("!hs7.ct"));
        assert!(ll.contains("CFI Canonical Jump Tables"));
    }

    #[test]
    fn test_phase7_ensures_contract_parsing_and_smtlib_generation() {
        let src = r#"
            fn inc(x: i64) -> i64
                requires(x >= 0)
                ensures(result > 0)
            {
                return x + 1;
            }
            fn main() {
                let _v: i64 = inc(5);
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("compile with requires+ensures");
        assert_eq!(prog.functions[0].requires.len(), 1);
        assert_eq!(prog.functions[0].ensures.len(), 1);
        let vrep = verify::verify_program(&prog).expect("should not refute valid contracts");
        let smt = vrep.emit_smtlib_bundle();
        assert!(smt.contains("(set-logic QF_LIA)"));
        assert!(smt.contains("(declare-const x Int)"));
        assert!(smt.contains("(declare-const result Int)"));
        assert!(smt.contains("(check-sat)"));
    }

    #[test]
    fn test_phase7_builtin_contract_prover_proven_and_refuted() {
        let proven_src = r#"
            fn always_ok() -> i64
                requires(1 + 1 == 2)
                ensures(5 > 0)
            {
                return 5;
            }
            fn main() {}
        "#;
        let (prog_ok, _) = compile_pipeline(proven_src, None).expect("compile");
        let rep = verify::verify_program(&prog_ok).expect("tautologies must pass");
        assert_eq!(rep.proven_count(), 2);

        let refuted_src = r#"
            fn impossible() -> i64
                requires(1 > 2)
            {
                return 0;
            }
            fn main() {}
        "#;
        let (prog_bad, _) = compile_pipeline(refuted_src, None).expect("compile");
        let (_, diags) = verify::verify_program(&prog_bad).unwrap_err();
        assert!(diags.iter().any(|d| d.code == "V101"), "got: {diags:?}");
    }

    // ==================== Production Hardening Tests ====================

    #[test]
    fn test_hardening_chan_heap_allocated_no_pthread_copy_ub() {
        let src = r#"
            fn early_exit_chan(flag: bool) -> i64 {
                let ch: Channel<i64> = chan_new();
                chan_send(&ch, 7);
                if flag {
                    return 1;
                }
                return chan_recv(&ch);
            }
            fn main() {
                let _v: i64 = early_exit_chan(true);
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("channel early-exit should compile");
        let c_code = CodegenC::new().emit(&prog);
        // Must return heap pointer `hs7_chan_i64 *`, NEVER struct by value after pthread_mutex_init.
        assert!(
            c_code.contains("static hs7_chan_i64 *hs7_chan_new(void)"),
            "hs7_chan_new must return heap pointer"
        );
        assert!(
            !c_code.contains("static hs7_chan_i64 hs7_chan_new(void)"),
            "hs7_chan_new must NOT return hs7_chan_i64 by value (POSIX mutex/cond copy UB)"
        );
        assert!(
            c_code.contains("hs7_chan_i64* ch = hs7_chan_new();"),
            "Channel<i64> local must be stored as hs7_chan_i64*"
        );
        assert!(
            c_code.contains("hs7_chan_drop(&ch);"),
            "Channel must be destroyed & freed on every exit path"
        );
        // Ensure both early return and final return emit hs7_chan_drop(&ch).
        assert!(
            c_code.matches("hs7_chan_drop(&ch);").count() >= 2,
            "expected hs7_chan_drop on both early return and exit paths"
        );
        assert!(
            c_code.contains("free(ch);\n    *ch_ptr = NULL;"),
            "hs7_chan_drop must free heap channel and null caller pointer"
        );
    }

    #[test]
    fn test_hardening_true_concurrency_and_dynamic_channels() {
        let src = r#"
            fn worker() { println("bg"); }
            fn main() {
                let ch: Channel<i64> = chan_new();
                chan_send(&ch, 42);
                let tid: i64 = spawn(worker);
                let _v: i64 = chan_recv(&ch);
                let _rc: i64 = task_join(tid);
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("concurrent demo should compile");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("hs7_task_join("));
        assert!(c_code.contains("hs7_join_all_tasks()"));
        assert!(c_code.contains("hs7_chan_grow_locked"));
        assert!(c_code.contains("hs7_chan_drop(&ch)"));
        assert!(c_code.contains("pthread_mutex_destroy"));
        assert!(c_code.contains("pthread_cond_destroy"));
        // Verify hs7_spawn_task does NOT immediately call pthread_join inside itself!
        let spawn_fn = c_code
            .split("hs7_spawn_task(hs7_task_fn fn)")
            .nth(1)
            .and_then(|rest| rest.split("hs7_task_join(").next())
            .expect("find hs7_spawn_task body");
        assert!(
            !spawn_fn.contains("pthread_join"),
            "hs7_spawn_task must not block with immediate pthread_join!"
        );
    }

    #[test]
    fn test_hardening_cranelift_and_llvm_ir_validity() {
        let src = r#"
            fn calc(a: i64, b: i64) -> i64 {
                let sum: i64 = a + b;
                let diff: i64 = sum - 1;
                let msg: str = "hello\nworld";
                println(msg);
                match diff {
                    0 => { return 10; }
                    1 => { return 20; }
                    _ => { return 30; }
                }
            }
            ct fn ct_id(s: Secret<i64>) -> i64 {
                return ct_select_i64(ct_eq_i64(s, 7), 1, 0);
            }
            fn main() {
                let _x: i64 = calc(3, 4);
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("compile");
        let mir_prog = mir::lower_program(&prog);

        // Cranelift CLIF assertions: real mnemonics, explicit_slot, br_table
        let clif = backend::cranelift::emit_clif_ir(&mir_prog);
        assert!(clif.contains("iadd "), "CLIF:\n{clif}");
        assert!(clif.contains("isub "), "CLIF:\n{clif}");
        assert!(clif.contains("br_table "), "CLIF:\n{clif}");
        assert!(clif.contains("explicit_slot"), "CLIF:\n{clif}");
        assert!(!clif.contains(" = + "), "CLIF must not emit raw `+`:\n{clif}");

        // LLVM IR assertions: @str.0, switch i64, alloca, !hs7.ct !5, no ptr null
        let ll = backend::llvm::emit_llvm_ir(&mir_prog, backend::TargetArch::X86_64Linux);
        assert!(ll.contains("@str.0 = private unnamed_addr constant"), "LL:\n{ll}");
        assert!(ll.contains("switch i64 "), "LL:\n{ll}");
        assert!(ll.contains("alloca i64"), "LL:\n{ll}");
        assert!(ll.contains("!hs7.ct !5"), "LL:\n{ll}");
        assert!(!ll.contains("!hs7.ct !hs7.ct"), "LL must not self-reference metadata:\n{ll}");
        assert!(!ll.contains("ptr null"), "LL must use real alloca ptrs:\n{ll}");
    }

    #[test]
    fn test_hardening_lsp_recursive_json_parser() {
        let nested_change = r#"{
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": "file:///app/main.hs7", "version": 2 },
                "contentChanges": [
                    { "text": "fn main(db: DbCap) {\n  let raw = read_user_input();\n  let _s = \"escaped \\\"quote\\\" \\u0041\";\n  db_query(db, raw);\n}" }
                ]
            }
        }"#;
        let notif = lsp::handle_lsp_payload(nested_change)
            .expect("didChange must emit publishDiagnostics");
        assert!(notif.contains("textDocument/publishDiagnostics"));
        assert!(notif.contains("file:///app/main.hs7"));
        assert!(notif.contains("\"code\":\"S101\""), "expected S101, got: {notif}");

        let parsed = lsp::parse_json(r#"{"a": [1, true, null, "hi \"there\" \u0042"]}"#)
            .expect("valid JSON must parse");
        assert_eq!(
            parsed
                .get("a")
                .and_then(lsp::JsonValue::as_array)
                .unwrap()[3]
                .as_str(),
            Some("hi \"there\" B")
        );
    }

    // ==================== Multi-Backend Upgrade Tests ====================

    #[test]
    fn test_upgrade_target_arch_and_backend_parsing() {
        assert_eq!(backend::BackendKind::from_str("c"), Some(backend::BackendKind::C99));
        assert_eq!(backend::BackendKind::from_str("c99"), Some(backend::BackendKind::C99));
        assert_eq!(backend::BackendKind::from_str("llvm"), Some(backend::BackendKind::Llvm));
        assert_eq!(backend::BackendKind::from_str("wasm"), Some(backend::BackendKind::Wasm));
        assert_eq!(backend::BackendKind::from_str("wat"), Some(backend::BackendKind::Wasm));

        assert_eq!(
            backend::TargetArch::from_str("windows-x64"),
            Some(backend::TargetArch::X86_64Windows)
        );
        assert_eq!(
            backend::TargetArch::from_str("linux-x64"),
            Some(backend::TargetArch::X86_64Linux)
        );
        assert_eq!(
            backend::TargetArch::from_str("linux-arm64"),
            Some(backend::TargetArch::Aarch64Linux)
        );
        assert_eq!(
            backend::TargetArch::from_str("wasm32-wasi"),
            Some(backend::TargetArch::Wasm32Wasi)
        );
        assert_eq!(backend::TargetArch::X86_64Windows.exe_extension(), "exe");
        assert_eq!(backend::TargetArch::Wasm32Wasi.exe_extension(), "wasm");
    }

    #[test]
    fn test_upgrade_wasm_backend_emits_valid_wat() {
        let src = r#"
            ct fn add_secret(a: Secret<i64>, b: Secret<i64>) -> i64 {
                let ok: bool = ct_eq_i64(a, b);
                return ct_select_i64(ok, 1, 0);
            }
            fn main() {
                println("hello wasm");
                println(42);
            }
        "#;
        let (prog, report) = compile_pipeline(src, None).expect("wasm demo should compile");
        let mir_prog = mir::lower_program(&prog);
        let be = backend::select_backend(backend::BackendKind::Wasm);
        let out = be
            .emit(&backend::BackendInput {
                program: &prog,
                mir: &mir_prog,
                monos: &report.monomorphized,
                target: backend::TargetArch::Wasm32Wasi,
                debug_info: false,
            })
            .expect("wasm backend emit should succeed");
        assert_eq!(out.extension, "wat");
        assert!(out.ir_text.contains("(module"));
        assert!(out.ir_text.contains("(memory (export \"memory\") 1)"));
        assert!(out.ir_text.contains("(export \"main\")"));
        assert!(out.ir_text.contains("hello wasm"));
        assert!(out.ir_text.contains("hs7_secure_zero"));
    }

    #[test]
    fn test_upgrade_windows_x64_and_wasm_llvm_triples() {
        let src = r#"
            ct fn verify_tag(a: Secret<i64>, b: Secret<i64>) -> bool {
                return ct_eq_i64(a, b);
            }
            fn main() {
                println("win");
            }
        "#;
        let (prog, report) = compile_pipeline(src, None).expect("triple demo should compile");
        let mir_prog = mir::lower_program(&prog);
        let be = backend::select_backend(backend::BackendKind::Llvm);

        let win_out = be
            .emit(&backend::BackendInput {
                program: &prog,
                mir: &mir_prog,
                monos: &report.monomorphized,
                target: backend::TargetArch::X86_64Windows,
                debug_info: false,
            })
            .expect("windows llvm emit");
        assert!(win_out.ir_text.contains("target triple = \"x86_64-pc-windows-msvc\""));
        assert!(win_out.ir_text.contains("hs7.constant_time"));
        assert!(win_out.ir_text.contains("+shstk,+ibt"));

        let wasm_out = be
            .emit(&backend::BackendInput {
                program: &prog,
                mir: &mir_prog,
                monos: &report.monomorphized,
                target: backend::TargetArch::Wasm32Wasi,
                debug_info: false,
            })
            .expect("wasm llvm emit");
        assert!(wasm_out.ir_text.contains("target triple = \"wasm32-unknown-wasi\""));
        assert!(!wasm_out.ir_text.contains("+shstk,+ibt"));
    }

    #[test]
    fn test_upgrade_crypto_sha256_hmac_and_ct_eq_hex() {
        let src = r#"
            fn main() {
                let h: str = sha256_hex("hs7");
                let key: Secret<str> = secret_str("super-secret-hmac-key");
                let mac: str = hmac_sha256_hex(key, "payload");
                let ok: bool = ct_eq_hex(mac, mac);
                println(h);
                println(ok);
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("crypto APIs should compile");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("hs7_sha256_bytes("));
        assert!(c_code.contains("hs7_sha256_hex(\"hs7\")"));
        assert!(c_code.contains("hs7_hmac_sha256_hex("));
        assert!(c_code.contains("hs7_ct_eq_hex("));
        assert!(c_code.contains("hs7_secure_zero(k_block, sizeof(k_block));"));
    }

    #[test]
    fn test_upgrade_crypto_sha256_rejects_secret_s201() {
        let src = r#"
            fn main() {
                let k: Secret<str> = secret_str("do-not-hash-unkeyed");
                let _h: str = sha256_hex(k);
            }
        "#;
        expect_error_code(src, "S201");
    }

    #[test]
    fn test_upgrade_fmt_check_idempotency() {
        let ugly = "fn main(){\nlet x:i64=1;\nprintln(x);\n}";
        let once = fmt::format_source(ugly);
        let twice = fmt::format_source(&once);
        assert_eq!(once, twice);
        assert!(once.contains("    let x:i64=1;"));
    }

    // ==================== HS7 v0.1 Foundation Tests ====================

    #[test]
    fn test_v01_const_global_and_local_pass() {
        let src = r#"
            const MAX_RETRIES: i64 = 3;
            const APP_NAME: str = "hs7-v01";

            fn main() {
                const BONUS: i64 = 2;
                let total: i64 = MAX_RETRIES + BONUS;
                println(APP_NAME);
                println(total);
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("valid consts should compile");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("static const int64_t MAX_RETRIES = 3LL;"));
        assert!(c_code.contains("static const char* APP_NAME = \"hs7-v01\";"));
        assert!(c_code.contains("int64_t BONUS = 2LL;"));
    }

    #[test]
    fn test_v01_const_errors_rejected() {
        // Reassigning a local const -> E102
        let reassign_local = r#"
            fn main() {
                const LIMIT: i64 = 10;
                LIMIT = 20;
            }
        "#;
        expect_error_code(reassign_local, "E102");

        // Reassigning a module-level const -> E102
        let reassign_global = r#"
            const LIMIT: i64 = 10;
            fn main() {
                LIMIT = 20;
            }
        "#;
        expect_error_code(reassign_global, "E102");

        // Type mismatch -> E102
        let bad_type = r#"
            const COUNT: i64 = "not-an-int";
            fn main() {}
        "#;
        expect_error_code(bad_type, "E102");

        // Secret module-level const -> S201
        let secret_const = r#"
            const KEY: Secret<str> = secret_str("nope");
            fn main() {}
        "#;
        expect_error_code(secret_const, "S201");

        // Missing type annotation -> E002
        let no_type = r#"
            const X = 5;
            fn main() {}
        "#;
        expect_error_code(no_type, "E002");
    }

    #[test]
    fn test_v01_invalid_syntax_and_type_errors() {
        expect_error_code("fn main( { }", "E002");
        expect_error_code("fn main() { let x: i64 = true; }", "E102");
        expect_error_code("fn main() { let y: i64 = missing_var; }", "E101");
    }

    #[test]
    fn test_std_phase1_core_modules_resolve_and_check() {
        let src = r#"
            import std::core;
            import std::math;
            import std::errors;
            fn main() {
                let b: i64 = core::bool_to_i64(true);
                let g: i64 = math::gcd_i64(12, 8);
                let v: i64 = errors::unwrap_or_i64(Some(g), 0);
                println(b + v);
            }
        "#;
        let path = Path::new("examples/std_demo.hs7");
        let (prog, _, _, _, _) =
            compile_file_pipeline(path, src, None).expect("std::* core modules should resolve");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("hs7_mod_core_bool_to_i64"));
        assert!(c_code.contains("hs7_mod_math_gcd_i64"));
        assert!(c_code.contains("hs7_mod_errors_unwrap_or_i64"));
    }

    #[test]
    fn test_std_dot_import_and_l2_format_testing() {
        let src = r#"
            use std.format
            use std.testing
            use std.strings

            fn main() {
                testing::assert_eq_i64(2 + 2, 4);
                testing::assert_true(true);
                format::kv_line_str("status", format::status_label(200));
                let mut s: String = string_from("ok");
                strings::append_str(&mut s, "!");
                strings::print_string(&s);
            }
        "#;
        let path = Path::new("examples/std_demo.hs7");
        let (prog, _, _, _, _) =
            compile_file_pipeline(path, src, None).expect("dot-import L2 modules should resolve");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("hs7_mod_testing_assert_eq_i64"));
        assert!(c_code.contains("hs7_mod_format_kv_line_str"));
        assert!(c_code.contains("hs7_mod_strings_append_str"));
    }

    #[test]
    fn test_runtime_atomic_secret_counter_and_path_traversal_guard() {
        let src = r#"
            fn main(rng: CryptoRngCap) {
                let _s: Secret<i64> = rng_secret_i64(rng);
                let _p: Sanitized<str> = sanitize_path("../../etc/passwd");
                secret_assert_zero_leaks();
            }
        "#;
        let (prog, _) = compile_pipeline(src, None).expect("runtime hardening test should compile");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("__atomic_add_fetch(&hs7_secret_live_count"));
        assert!(c_code.contains("InterlockedIncrement64"));
        assert!(c_code.contains("strstr(buf, \"..\") != NULL"));
    }

    #[test]
    fn test_std_l3_time_and_memory_resolve_and_check() {
        let src = r#"
            use std.time
            use std.memory

            fn main() {
                let t0: i64 = time::monotonic_ns();
                let u: i64 = time::now_unix_secs();
                let b: Box<i64> = box_i64(42);
                let v: i64 = memory::read_box_i64(&b);
                memory::assert_no_secret_leaks();
                let t1: i64 = time::monotonic_ns();
                println(time::elapsed_ns(t0, t1));
                println(u + v);
            }
        "#;
        let path = Path::new("examples/std_demo.hs7");
        let (prog, _, _, _, _) =
            compile_file_pipeline(path, src, None).expect("std.time and std.memory should resolve");
        let c_code = CodegenC::new().emit(&prog);
        assert!(c_code.contains("hs7_time_unix_secs()"));
        assert!(c_code.contains("hs7_clock_monotonic_ns()"));
        assert!(c_code.contains("hs7_mod_memory_read_box_i64"));
    }
}
