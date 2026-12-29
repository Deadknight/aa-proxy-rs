//! End-to-end prototype test: a real `wasm32-wasip2` component emits UI-state
//! updates through the narrow WIT interface, the native adapter applies them to
//! the existing `ui/vehicle_status.slint` component, and the frame is rendered.

use slint_wasm_test_host::ui_engine::UiEngine;
use slint_wasm_test_host::{WasmUiStateScript, DEFAULT_GUEST_WASM};
use std::path::PathBuf;

fn guest_path() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("SLINT_WASM_GUEST") {
        return Some(PathBuf::from(path));
    }
    let path = PathBuf::from(DEFAULT_GUEST_WASM);
    if path.exists() {
        Some(path)
    } else {
        eprintln!(
            "skipping WASM component test: {} not built; run tools/slint-wasm-test/run.sh",
            path.display()
        );
        None
    }
}

#[test]
fn wasm_updates_reach_vehicle_status_component() {
    let Some(guest) = guest_path() else {
        return;
    };

    let mut script = WasmUiStateScript::load(&guest).expect("load WASM UI-state guest");
    let mut ui = UiEngine::new(420, 132).expect("create offscreen Slint overlay");
    let baseline = ui.render().rgba_premultiplied_bytes();

    script.on_create().expect("call on-create");
    script.on_tick(0).expect("call on-tick(0)");
    let adapter = script.adapter();

    assert_eq!(adapter.speed_kph(), Some(42.0));
    assert_eq!(adapter.rpm(), Some(1850.0));
    assert_eq!(adapter.temperature_c(), Some(87.0));
    assert_eq!(adapter.gear(), Some(4));
    assert!(!adapter.parking_brake());
    assert_eq!(adapter.status_text(), Some("WASM cruise"));
    assert_eq!(
        adapter.vehicle_status().status_text.as_deref(),
        Some("WASM cruise · 87 °C")
    );
    assert!(adapter.applied_updates() >= 12);

    adapter.apply_to(&ui);
    let frame = ui.render();
    let pixels = frame.rgba_premultiplied_bytes();
    assert_eq!(pixels.len(), 420 * 132 * 4);
    assert!(pixels.iter().any(|byte| *byte != 0));
    assert_ne!(baseline, pixels, "WASM state must change the Slint frame");

    script.on_destroy().expect("call on-destroy");
    let adapter = script.adapter();
    assert_eq!(adapter.speed_kph(), None);
    assert_eq!(adapter.rpm(), None);
    assert_eq!(adapter.temperature_c(), None);
    assert_eq!(adapter.gear(), None);
    assert!(adapter.applied_updates() >= 13);
}
