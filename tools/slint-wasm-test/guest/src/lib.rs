//! Prototype-only WASM UI-state producer for `ui/vehicle_status.slint`.
//!
//! The guest only emits deterministic state updates through the narrow
//! `ui-state` WIT import. It cannot access Slint, DRM, touch, or native
//! aa-proxy functions.

mod bindings {
    wit_bindgen::generate!({
        path: "../wit",
        world: "ui-script",
    });
}

use bindings::aa_proxy::slint_wasm_test::ui_state::{self, StateUpdate};

struct UiScript;

impl bindings::Guest for UiScript {
    fn on_create() {
        ui_state::apply_update(&StateUpdate::SetStatusText(Some("WASM prototype".into())));
        ui_state::apply_update(&StateUpdate::SetSpeed(Some(0.0)));
        ui_state::apply_update(&StateUpdate::SetRpm(Some(800.0)));
        ui_state::apply_update(&StateUpdate::SetTemperature(Some(20.0)));
        ui_state::apply_update(&StateUpdate::SetGear(None));
        ui_state::apply_update(&StateUpdate::SetParkingBrake(true));
    }

    fn on_tick(tick: u32) {
        match tick % 3 {
            0 => {
                ui_state::apply_update(&StateUpdate::SetStatusText(Some("WASM cruise".into())));
                ui_state::apply_update(&StateUpdate::SetSpeed(Some(42.0)));
                ui_state::apply_update(&StateUpdate::SetRpm(Some(1850.0)));
                ui_state::apply_update(&StateUpdate::SetTemperature(Some(87.0)));
                ui_state::apply_update(&StateUpdate::SetGear(Some(4)));
                ui_state::apply_update(&StateUpdate::SetParkingBrake(false));
            }
            1 => {
                ui_state::apply_update(&StateUpdate::SetStatusText(Some("WASM idling".into())));
                ui_state::apply_update(&StateUpdate::SetSpeed(Some(0.0)));
                ui_state::apply_update(&StateUpdate::SetRpm(Some(720.0)));
                ui_state::apply_update(&StateUpdate::SetTemperature(Some(91.0)));
                ui_state::apply_update(&StateUpdate::SetGear(Some(1)));
                ui_state::apply_update(&StateUpdate::SetParkingBrake(true));
            }
            _ => {
                ui_state::apply_update(&StateUpdate::SetStatusText(Some("WASM coasting".into())));
                ui_state::apply_update(&StateUpdate::SetSpeed(Some(63.5)));
                ui_state::apply_update(&StateUpdate::SetRpm(Some(2100.0)));
                ui_state::apply_update(&StateUpdate::SetTemperature(Some(93.0)));
                ui_state::apply_update(&StateUpdate::SetGear(Some(5)));
                ui_state::apply_update(&StateUpdate::SetParkingBrake(false));
            }
        }
    }

    fn on_destroy() {
        ui_state::apply_update(&StateUpdate::Reset);
    }
}

bindings::export!(UiScript with_types_in bindings);
