# Building & Installing HS7 on Windows 10/11 x64

## Prerequisites
1. **Rust toolchain** (1.70+ recommended): install via [rustup-init.exe](https://rustup.rs/).
2. **C99 compiler** (needed for `hs7 build` and `hs7 run`):
   - Option A: [MSYS2](https://www.msys2.org/) with `pacman -S mingw-w64-ucrt-x86_64-gcc` (add `C:\msys64\ucrt64\bin` to `PATH`), **or**
   - Option B: LLVM/Clang (`winget install LLVM.LLVM`).
3. **Git** (optional, to clone the repository).

## Build from Source

```powershell
git clone https://github.com/Harsh23555/Hs7.git
cd Hs7
cargo build --release
cargo test
```

The compiled compiler binary is located at `target\release\hs7.exe`.

## Install Using PowerShell Script

```powershell
powershell -ExecutionPolicy Bypass -File packaging\install.ps1
```

By default this installs `hs7.exe` to `%LOCALAPPDATA%\HS7\bin` and the standard library to `%LOCALAPPDATA%\HS7\stdlib`. Add `%LOCALAPPDATA%\HS7\bin` to your user `PATH`.

## Verify Your Installation

```powershell
hs7 new my_project
cd my_project
hs7 check src\main.hs7
hs7 run src\main.hs7
hs7 build src\main.hs7 -o my_project.exe
hs7 fmt src\main.hs7 --check
hs7 test
```

## Troubleshooting
- **`no C99 compiler found`**: Confirm `gcc --version` or `clang --version` works in a new PowerShell window.
- **`{Illegal System DLL Relocation}`**: Replace legacy MinGW32 (`C:\MinGW\bin`) with modern MSYS2 UCRT64 (`mingw-w64-ucrt-x86_64-gcc`).
- **Windows `sandbox(...)`**: Compile-time capability restrictions (`S501`) are enforced on all OSes; OS-level Landlock/seccomp-bpf runtime isolation is currently Linux-only (Windows Job Objects are scheduled for Phase 4).
