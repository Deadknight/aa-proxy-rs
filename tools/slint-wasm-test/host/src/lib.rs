//! Prototype-only host harness for applying WASM UI-state updates to the
//! existing `ui/vehicle_status.slint` component.
//!
//! The native host owns the Slint engine, rendering, and lifecycle. The WASM
//! guest only emits deterministic updates through the narrow `ui-state` WIT
//! interface. Nothing in this crate is used by the main aa-proxy-rs build.

// Reuse the existing Slint spike module verbatim so the harness tests and
// renders the same `ui/vehicle_status.slint` component as the main project,
// without depending on the full aa-proxy-rs crate (whose native dependencies
// are Linux-only).
#[path = "../../../../src/ui_engine.rs"]
pub mod ui_engine;

use anyhow::Result;
use std::path::Path;
use ui_engine::{UiEngine, VehicleStatusData};
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

pub mod bindings {
    wasmtime::component::bindgen!({
        path: "../wit",
        world: "ui-script",
    });
}

use bindings::aa_proxy::slint_wasm_test::ui_state::{Host as UiStateHost, StateUpdate};
use bindings::UiScript;

/// Default location of the guest produced by `run.sh` / `cargo build -p
/// slint-wasm-ui-script --target wasm32-wasip2 --release`.
pub const DEFAULT_GUEST_WASM: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../target/wasm32-wasip2/release/slint_wasm_ui_script.wasm"
);

/// Narrow host-side state store. It accepts only the deterministic commands in
/// the WIT interface and converts them to the existing [`VehicleStatusData`]
/// shape consumed by the production [`UiEngine`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UiStateAdapter {
    speed_kph: Option<f32>,
    rpm: Option<f32>,
    temperature_c: Option<f32>,
    gear: Option<i32>,
    parking_brake: bool,
    status_text: Option<String>,
    applied_updates: usize,
}

impl UiStateAdapter {
    pub fn apply(&mut self, update: StateUpdate) {
        match update {
            StateUpdate::SetSpeed(value) => self.speed_kph = finite(value),
            StateUpdate::SetRpm(value) => self.rpm = finite(value),
            StateUpdate::SetTemperature(value) => self.temperature_c = finite(value),
            StateUpdate::SetGear(value) => self.gear = value,
            StateUpdate::SetParkingBrake(value) => self.parking_brake = value,
            StateUpdate::SetStatusText(value) => self.status_text = value,
            StateUpdate::Reset => {
                let applied_updates = self.applied_updates;
                *self = Self::default();
                self.applied_updates = applied_updates;
            }
        }
        self.applied_updates = self.applied_updates.saturating_add(1);
    }

    pub fn applied_updates(&self) -> usize {
        self.applied_updates
    }

    pub fn speed_kph(&self) -> Option<f32> {
        self.speed_kph
    }

    pub fn rpm(&self) -> Option<f32> {
        self.rpm
    }

    pub fn temperature_c(&self) -> Option<f32> {
        self.temperature_c
    }

    pub fn gear(&self) -> Option<i32> {
        self.gear
    }

    pub fn parking_brake(&self) -> bool {
        self.parking_brake
    }

    pub fn status_text(&self) -> Option<&str> {
        self.status_text.as_deref()
    }

    /// Converts the collected script state into the existing component data.
    ///
    /// `ui/vehicle_status.slint` has no dedicated temperature property yet, so
    /// the prototype folds the deterministic temperature value into the
    /// component's status line instead of changing the production component.
    pub fn vehicle_status(&self) -> VehicleStatusData {
        let status_text = match (&self.status_text, self.temperature_c) {
            (Some(status), Some(temperature)) => Some(format!("{status} · {temperature:.0} °C")),
            (Some(status), None) => Some(status.clone()),
            (None, Some(temperature)) => Some(format!("{temperature:.0} °C")),
            (None, None) => None,
        };
        VehicleStatusData {
            speed_kph: self.speed_kph,
            rpm: self.rpm,
            gear: self.gear,
            parking_brake: self.parking_brake,
            status_text,
        }
    }

    /// Applies the collected state to the existing Slint engine. Only the
    /// native host calls this method.
    pub fn apply_to(&self, ui: &UiEngine) {
        ui.update_vehicle_status(&self.vehicle_status());
    }
}

fn finite(value: Option<f32>) -> Option<f32> {
    value.filter(|value| value.is_finite())
}

struct HostState {
    adapter: UiStateAdapter,
    wasi_ctx: WasiCtx,
    resource_table: ResourceTable,
}

impl UiStateHost for HostState {
    fn apply_update(&mut self, update: StateUpdate) {
        self.adapter.apply(update);
    }
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi_ctx,
            table: &mut self.resource_table,
        }
    }
}

/// Loaded WASM guest plus its narrow native state adapter.
pub struct WasmUiStateScript {
    store: Store<HostState>,
    bindings: UiScript,
}

impl WasmUiStateScript {
    pub fn load(component_path: impl AsRef<Path>) -> Result<Self> {
        let mut config = Config::new();
        config.wasm_component_model(true);

        let engine = Engine::new(&config)?;
        let component = Component::from_file(&engine, component_path.as_ref())?;
        let mut linker = Linker::<HostState>::new(&engine);
        // The Rust wasm32-wasip2 std emits WASI imports even for a pure state
        // producer, so link an empty WASI context like the existing script
        // runtime does. No filesystem or environment is preopened here.
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker)?;
        bindings::aa_proxy::slint_wasm_test::ui_state::add_to_linker::<
            HostState,
            HasSelf<HostState>,
        >(&mut linker, |state: &mut HostState| state)?;

        let mut store = Store::new(
            &engine,
            HostState {
                adapter: UiStateAdapter::default(),
                wasi_ctx: WasiCtxBuilder::new().build(),
                resource_table: ResourceTable::new(),
            },
        );
        let bindings = UiScript::instantiate(&mut store, &component, &linker)?;
        Ok(Self { store, bindings })
    }

    pub fn on_create(&mut self) -> Result<()> {
        self.bindings.call_on_create(&mut self.store)?;
        Ok(())
    }

    pub fn on_tick(&mut self, tick: u32) -> Result<()> {
        self.bindings.call_on_tick(&mut self.store, tick)?;
        Ok(())
    }

    pub fn on_destroy(&mut self) -> Result<()> {
        self.bindings.call_on_destroy(&mut self.store)?;
        Ok(())
    }

    pub fn adapter(&self) -> &UiStateAdapter {
        &self.store.data().adapter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_maps_deterministic_updates_to_component_data() {
        let mut adapter = UiStateAdapter::default();
        adapter.apply(StateUpdate::SetSpeed(Some(42.4)));
        adapter.apply(StateUpdate::SetRpm(Some(1850.0)));
        adapter.apply(StateUpdate::SetTemperature(Some(87.2)));
        adapter.apply(StateUpdate::SetGear(Some(3)));
        adapter.apply(StateUpdate::SetParkingBrake(true));
        adapter.apply(StateUpdate::SetStatusText(Some("WASM cruise".into())));

        assert_eq!(adapter.applied_updates(), 6);
        assert_eq!(adapter.speed_kph(), Some(42.4));
        assert_eq!(adapter.rpm(), Some(1850.0));
        assert_eq!(adapter.temperature_c(), Some(87.2));
        assert_eq!(adapter.gear(), Some(3));
        assert!(adapter.parking_brake());

        let status = adapter.vehicle_status();
        assert_eq!(status.speed_kph, Some(42.4));
        assert_eq!(status.rpm, Some(1850.0));
        assert_eq!(status.gear, Some(3));
        assert!(status.parking_brake);
        assert_eq!(status.status_text.as_deref(), Some("WASM cruise · 87 °C"));
    }

    #[test]
    fn adapter_ignores_non_finite_floats_and_resets() {
        let mut adapter = UiStateAdapter::default();
        adapter.apply(StateUpdate::SetSpeed(Some(f32::NAN)));
        adapter.apply(StateUpdate::SetRpm(Some(f32::INFINITY)));
        adapter.apply(StateUpdate::SetTemperature(Some(88.0)));
        adapter.apply(StateUpdate::SetStatusText(Some("status".into())));

        assert_eq!(adapter.speed_kph(), None);
        assert_eq!(adapter.rpm(), None);
        assert_eq!(
            adapter.vehicle_status().status_text.as_deref(),
            Some("status · 88 °C")
        );

        adapter.apply(StateUpdate::Reset);
        assert_eq!(adapter.vehicle_status(), VehicleStatusData::default());
        assert_eq!(adapter.applied_updates(), 5);
    }

    #[test]
    fn adapter_applies_state_to_existing_slint_component() {
        let mut adapter = UiStateAdapter::default();
        adapter.apply(StateUpdate::SetStatusText(Some("WASM cruise".into())));
        adapter.apply(StateUpdate::SetSpeed(Some(42.0)));
        adapter.apply(StateUpdate::SetRpm(Some(1850.0)));
        adapter.apply(StateUpdate::SetTemperature(Some(87.0)));
        adapter.apply(StateUpdate::SetGear(Some(4)));

        let mut ui = UiEngine::new(420, 132).expect("create offscreen Slint overlay");
        let baseline = ui.render().rgba_premultiplied_bytes();
        adapter.apply_to(&ui);
        let updated = ui.render().rgba_premultiplied_bytes();

        assert_eq!(updated.len(), 420 * 132 * 4);
        assert!(updated.iter().any(|byte| *byte != 0));
        assert_ne!(
            baseline, updated,
            "state updates must change the rendered frame"
        );
    }
}
