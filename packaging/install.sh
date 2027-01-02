#!/usr/bin/env bash
# HS7 Compiler & Standard Library Installer (Linux / macOS)
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
BIN_DIR="${PREFIX}/bin"
STD_DIR="${PREFIX}/share/hs7/std"
STDLIB_DIR="${PREFIX}/share/hs7/stdlib"

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: Rust toolchain (cargo) is required. Install from https://rustup.rs"
  exit 1
fi

echo "Building HS7 release binary..."
cargo build --release

echo "Installing hs7 -> ${BIN_DIR}/hs7"
install -d "${BIN_DIR}"
install -m 0755 target/release/hs7 "${BIN_DIR}/hs7"

echo "Installing std -> ${STD_DIR}"
install -d "${STD_DIR}"
install -m 0644 std/*.hs7 "${STD_DIR}/"

echo "Installing stdlib -> ${STDLIB_DIR}"
install -d "${STDLIB_DIR}"
install -m 0644 stdlib/*.hs7 "${STDLIB_DIR}/"

echo "Done! Verify with: hs7 check examples/secure_auth.hs7"
