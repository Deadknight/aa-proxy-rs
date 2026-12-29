#!/usr/bin/env bash
# Prototype-only: build the WASM UI-state guest, run the isolated host tests,
# and run the offscreen Slint demonstration.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$ROOT/tools/slint-wasm-test"
TARGET="${CARGO_TARGET_DIR:-$HERE/target}"
GUEST="$TARGET/wasm32-wasip2/release/slint_wasm_ui_script.wasm"

cargo build --manifest-path "$HERE/Cargo.toml" \
    -p slint-wasm-ui-script \
    --target wasm32-wasip2 \
    --release

SLINT_WASM_GUEST="$GUEST" cargo test --manifest-path "$HERE/Cargo.toml" \
    -p slint-wasm-test-host

cargo run --manifest-path "$HERE/Cargo.toml" \
    -p slint-wasm-test-host \
    -- "$GUEST" "$@"
