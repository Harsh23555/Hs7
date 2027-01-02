//! Backend abstraction consuming typed `Program` + lowered `MirProgram` (Phase 7).

pub mod cranelift;
pub mod llvm;
pub mod wasm;

use crate::ast::Program;
use crate::checker::MonoInstance;
use crate::codegen_c::CodegenC;
use crate::mir::MirProgram;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    C99,
    Cranelift,
    Llvm,
    Wasm,
}

impl BackendKind {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "c99" | "c" => Some(Self::C99),
            "cranelift" | "clif" => Some(Self::Cranelift),
            "llvm" | "ll" => Some(Self::Llvm),
            "wasm" | "wat" | "wasm32" => Some(Self::Wasm),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetArch {
    X86_64Linux,
    Aarch64Linux,
    X86_64Windows,
    Wasm32Wasi,
}

impl TargetArch {
    pub fn detect() -> Self {
        if cfg!(target_os = "windows") {
            Self::X86_64Windows
        } else if cfg!(target_arch = "aarch64") {
            Self::Aarch64Linux
        } else {
            Self::X86_64Linux
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "linux-x64" | "x86_64-linux" | "x86_64-unknown-linux-gnu" | "linux" => {
                Some(Self::X86_64Linux)
            }
            "linux-arm64" | "aarch64-linux" | "aarch64-unknown-linux-gnu" | "arm64-linux" => {
                Some(Self::Aarch64Linux)
            }
            "windows-x64" | "win64" | "windows" | "x86_64-pc-windows-msvc" | "x86_64-w64-mingw32" => {
                Some(Self::X86_64Windows)
            }
            "wasm32" | "wasm32-wasi" | "wasi" | "wasm32-unknown-wasi" => Some(Self::Wasm32Wasi),
            _ => None,
        }
    }

    pub fn llvm_triple(self) -> &'static str {
        match self {
            Self::X86_64Linux => "x86_64-unknown-linux-gnu",
            Self::Aarch64Linux => "aarch64-unknown-linux-gnu",
            Self::X86_64Windows => "x86_64-pc-windows-msvc",
            Self::Wasm32Wasi => "wasm32-unknown-wasi",
        }
    }

    pub fn exe_extension(self) -> &'static str {
        match self {
            Self::X86_64Windows => "exe",
            Self::Wasm32Wasi => "wasm",
            Self::X86_64Linux | Self::Aarch64Linux => "",
        }
    }
}

pub struct BackendInput<'a> {
    pub program: &'a Program,
    pub mir: &'a MirProgram,
    pub monos: &'a [MonoInstance],
    pub target: TargetArch,
    pub debug_info: bool,
}

pub struct BackendOutput {
    pub ir_text: String,
    pub extension: &'static str,
    pub compiler_flags: Vec<&'static str>,
}

pub trait Backend {
    fn name(&self) -> &'static str;
    fn emit(&self, input: &BackendInput<'_>) -> Result<BackendOutput, String>;
    fn recommended_flags(&self, target: TargetArch) -> Vec<&'static str>;
}

/// Portable default bootstrap backend emitting hardened pure C99.
pub struct C99Backend;

impl Backend for C99Backend {
    fn name(&self) -> &'static str {
        "c99"
    }

    fn emit(&self, input: &BackendInput<'_>) -> Result<BackendOutput, String> {
        let ir_text = CodegenC::new().emit_with_monomorphs(input.program, input.monos);
        Ok(BackendOutput {
            ir_text,
            extension: "c",
            compiler_flags: self.recommended_flags(input.target),
        })
    }

    fn recommended_flags(&self, target: TargetArch) -> Vec<&'static str> {
        match target {
            TargetArch::X86_64Windows => vec![
                "-std=c99",
                "-O2",
                "-Wall",
                "-Wextra",
                "-fstack-protector-strong",
                "-Wl,--dynamicbase",
                "-Wl,--nxcompat",
                "-Wl,--high-entropy-va",
                "-lbcrypt",
            ],
            TargetArch::Wasm32Wasi => vec![
                "-std=c99",
                "-O2",
                "-Wall",
                "-Wextra",
            ],
            TargetArch::X86_64Linux | TargetArch::Aarch64Linux => vec![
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
                "-pthread",
            ],
        }
    }
}

pub fn select_backend(kind: BackendKind) -> Box<dyn Backend> {
    match kind {
        BackendKind::C99 => Box::new(C99Backend),
        BackendKind::Cranelift => Box::new(cranelift::CraneliftBackend),
        BackendKind::Llvm => Box::new(llvm::LlvmBackend),
        BackendKind::Wasm => Box::new(wasm::WasmBackend),
    }
}
