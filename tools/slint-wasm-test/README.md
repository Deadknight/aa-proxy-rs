# Prototype-only WASM UI-state harness for `ui/vehicle_status.slint`

**This directory is an isolated, test-only prototype.** It is not part of the main
`aa-proxy-rs` Cargo package, is not built by the default build, and does not add a WASM
runtime or WASM bridge to the production path. Nothing here is wired into DRM/KMS output,
the H.264 overlay pipeline, Android Auto touch input, or the main application lifecycle.

## What it demonstrates

- A `wasm32-wasip2` component (`guest/`) is only a UI script/state producer. It calls the
  narrow `aa-proxy:slint-wasm-test/ui-state` WIT interface from `wit/ui-state.wit` with
  deterministic commands such as `set-speed`, `set-rpm`, `set-temperature`, `set-gear`,
  `set-parking-brake`, `set-status-text`, and `reset`. It has no arbitrary native access.
- The native host (`host/`) owns the existing `ui/vehicle_status.slint` component through
  the production `src/ui_engine.rs` module (included verbatim via `#[path = ...]`, not
  copied or reimplemented), runs the guest with Wasmtime, and applies the emitted state
  through `UiStateAdapter` - the narrow host adapter for this prototype. The Slint
  component's creation, ownership, rendering, and destruction stay in the native host;
  `on-create`, `on-tick`, and `on-destroy` are script callbacks driven by that host.
- The host renders the resulting component offscreen with Slint's software renderer and
  verifies that WASM updates change the rendered frame.
- `ui/vehicle_status.slint` currently has no dedicated temperature property, so the
  prototype adapter folds the deterministic `temperature` value into the component's
  existing status line instead of changing the production component.

The main `Cargo.toml`, `Cargo.lock`, default feature set, and production runtime are left
unchanged. The host links an empty WASI context only because Rust's `wasm32-wasip2`
standard library emits WASI imports even for a pure state producer; no directories,
environment, or network capabilities are preopened.

## Prerequisites

- A stable Rust toolchain with the `wasm32-wasip2` target:
  ```sh
  rustup target add wasm32-wasip2
  ```
- Slint 1.13's software renderer needs a default system font for glyph embedding (for
  example `fonts-dejavu-core` on Debian/Ubuntu; macOS uses the system fonts).
- No Linux-only aa-proxy-rs native dependencies are needed by this isolated harness.

## Build and run

From the repository root:

```sh
tools/slint-wasm-test/run.sh
```

Or manually:

```sh
# 1. Build the prototype WASM UI-state producer.
cargo build --manifest-path tools/slint-wasm-test/Cargo.toml \
    -p slint-wasm-ui-script \
    --target wasm32-wasip2 \
    --release

# 2. Run the host, adapter, component, and WASM end-to-end tests.
SLINT_WASM_GUEST="$PWD/tools/slint-wasm-test/target/wasm32-wasip2/release/slint_wasm_ui_script.wasm" \
cargo test --manifest-path tools/slint-wasm-test/Cargo.toml \
    -p slint-wasm-test-host

# 3. Run the offscreen demonstration.
cargo run --manifest-path tools/slint-wasm-test/Cargo.toml \
    -p slint-wasm-test-host \
    -- tools/slint-wasm-test/target/wasm32-wasip2/release/slint_wasm_ui_script.wasm
```

`--ticks N` controls how many deterministic `on-tick` calls the demo makes (default 3).
The demo prints the state received after `on-create`, each tick, and `on-destroy`, plus the
rendered frame size and count of visible pixels.

The integration test auto-discovers the default guest path if built, or uses
`SLINT_WASM_GUEST`. If the guest has not been built it skips with a hint; `run.sh` builds it
first and runs the full path.

## Layout

- `Cargo.toml` - nested workspace containing only `host` and `guest`; excluded from the
  main package by not being referenced from the root `Cargo.toml`.
- `wit/ui-state.wit` - narrow deterministic state-update contract and script lifecycle.
- `guest/src/lib.rs` - deterministic WASM state producer for `on-create`, `on-tick`, and
  `on-destroy`.
- `host/src/lib.rs` - `UiStateAdapter`, Wasmtime component loader, and WIT host glue;
  reuses `../../../src/ui_engine.rs` and the existing `ui/vehicle_status.slint`.
- `host/src/main.rs` - offscreen demonstration applying WASM updates to the component.
- `host/tests/wasm_component.rs` - end-to-end test from built WASM component to Slint frame.
- `run.sh` - builds the guest and runs the tests and demo.
