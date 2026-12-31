//! Bounded native host for the optional WASM UI guest.
//!
//! The guest submits a Slint-native layout tree and UI state through
//! `wit/ui-state/world.wit`; native DRM/KMS, touch transport, coordinate
//! transforms, hit-testing dispatch, transparent pass-through, and lifecycle remain native.

use crate::ui_engine::UiState;
pub use crate::ui_engine::UiWidgetEvent;
use crate::ui_layout::{LayoutElement, LayoutNode, LayoutProperties, LayoutTree};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GuestStateValues {
    pub speed_kph: Option<f32>,
    pub rpm: Option<f32>,
    pub gear: Option<i32>,
    pub parking_brake: bool,
    pub status_text: Option<String>,
    pub temperature_c: Option<f32>,
}
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

pub mod bindings {
    wasmtime::component::bindgen!({
        path: "wit/ui-state",
        world: "ui-script",
    });
}

use bindings::aa_proxy::slint_wasm_test::ui_state::{
    Host as UiStateHost, LayoutElement as WitLayoutElement, LayoutNode as WitLayoutNode,
    Property as WitProperty, PropertyValue as WitPropertyValue, RuntimeOutput as WitRuntimeOutput,
    StateUpdate, WidgetEvent as WitWidgetEvent,
};
use bindings::UiScript;

const MAX_UPDATES_PER_CALL: usize = 64;
const FUEL_PER_CALL: u64 = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeOutput {
    pub id: String,
    pub width: u32,
    pub height: u32,
    pub available: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GuestBinding {
    z_index: i32,
    requested_output: Option<String>,
    bound_output: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct UiOutputRouter {
    outputs: BTreeMap<String, RuntimeOutput>,
    guests: BTreeMap<String, GuestBinding>,
}

impl UiOutputRouter {
    pub fn set_outputs(&mut self, outputs: impl IntoIterator<Item = RuntimeOutput>) {
        self.outputs = outputs
            .into_iter()
            .filter(|output| !output.id.trim().is_empty())
            .map(|output| (output.id.clone(), output))
            .collect();
        self.rebind_on_output_change();
    }

    pub fn register_guest(&mut self, guest_id: impl Into<String>, z_index: i32) {
        let guest_id = guest_id.into();
        self.guests.entry(guest_id).or_insert(GuestBinding {
            z_index,
            requested_output: None,
            bound_output: None,
        });
        self.rebind_on_output_change();
    }

    pub fn select_output(&mut self, guest_id: &str, output_id: &str) -> bool {
        let Some(output) = self.outputs.get(output_id) else {
            return false;
        };
        if !output.available {
            return false;
        }
        let guest = self
            .guests
            .entry(guest_id.to_string())
            .or_insert(GuestBinding {
                z_index: 0,
                requested_output: None,
                bound_output: None,
            });
        guest.requested_output = Some(output_id.to_string());
        guest.bound_output = Some(output_id.to_string());
        true
    }

    pub fn output_list(&self) -> Vec<RuntimeOutput> {
        self.outputs.values().cloned().collect()
    }

    pub fn bound_output(&self, guest_id: &str) -> Option<&str> {
        self.guests
            .get(guest_id)
            .and_then(|guest| guest.bound_output.as_deref())
    }

    pub fn compose_z_order(&self, output_id: &str) -> Vec<&str> {
        let mut guests: Vec<_> = self
            .guests
            .iter()
            .filter(|(_, guest)| guest.bound_output.as_deref() == Some(output_id))
            .collect();
        guests.sort_by_key(|(_, guest)| guest.z_index);
        guests.into_iter().map(|(id, _)| id.as_str()).collect()
    }

    fn rebind_on_output_change(&mut self) {
        let fallback = self
            .outputs
            .values()
            .find(|output| output.available)
            .map(|output| output.id.clone());
        for guest in self.guests.values_mut() {
            guest.bound_output = guest
                .requested_output
                .as_deref()
                .and_then(|id| self.outputs.get(id))
                .filter(|output| output.available)
                .map(|output| output.id.clone())
                .or_else(|| fallback.clone());
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UiStateAdapter {
    state_values: GuestStateValues,
    layout_nodes: BTreeMap<String, LayoutNode>,
    applied_updates: usize,
    updates_this_call: usize,
}

impl UiStateAdapter {
    pub fn begin_call(&mut self) {
        self.updates_this_call = 0;
    }

    pub fn apply(&mut self, update: StateUpdate) {
        if self.updates_this_call >= MAX_UPDATES_PER_CALL {
            return;
        }
        self.updates_this_call += 1;
        match update {
            StateUpdate::SetSpeed(value) => self.state_values.speed_kph = finite(value),
            StateUpdate::SetRpm(value) => self.state_values.rpm = finite(value),
            StateUpdate::SetTemperature(value) => self.state_values.temperature_c = finite(value),
            StateUpdate::SetGear(value) => self.state_values.gear = value,
            StateUpdate::SetParkingBrake(value) => self.state_values.parking_brake = value,
            StateUpdate::SetStatusText(value) => self.state_values.status_text = value,
            StateUpdate::SetLayoutNode(node) => {
                if let Some(node) = convert_layout_node(node) {
                    self.layout_nodes.insert(node.id.clone(), node);
                }
            }
            StateUpdate::ClearLayout => self.layout_nodes.clear(),
            StateUpdate::Reset => {
                let applied_updates = self.applied_updates;
                self.state_values = GuestStateValues::default();
                self.layout_nodes.clear();
                self.applied_updates = applied_updates;
            }
        }
        self.applied_updates = self.applied_updates.saturating_add(1);
    }

    pub fn state(&self) -> UiState {
        let layout = (!self.layout_nodes.is_empty())
            .then(|| LayoutTree::new(self.layout_nodes.values().cloned().collect()).ok())
            .flatten();
        UiState {
            layout,
            ..UiState::default()
        }
    }

    pub fn state_values(&self) -> &GuestStateValues {
        &self.state_values
    }

    pub fn applied_updates(&self) -> usize {
        self.applied_updates
    }
}

fn finite(value: Option<f32>) -> Option<f32> {
    value.filter(|value| value.is_finite())
}

fn convert_layout_node(node: WitLayoutNode) -> Option<LayoutNode> {
    let element = match node.element {
        WitLayoutElement::Window => LayoutElement::Window,
        WitLayoutElement::HorizontalBox => LayoutElement::HorizontalBox,
        WitLayoutElement::VerticalBox => LayoutElement::VerticalBox,
        WitLayoutElement::Rectangle => LayoutElement::Rectangle,
        WitLayoutElement::Text => LayoutElement::Text,
        WitLayoutElement::Stretch => LayoutElement::Stretch,
        WitLayoutElement::Button => LayoutElement::Button,
        WitLayoutElement::CheckBox => LayoutElement::CheckBox,
        WitLayoutElement::Switch => LayoutElement::Switch,
        WitLayoutElement::ComboBox => LayoutElement::ComboBox,
        WitLayoutElement::Slider => LayoutElement::Slider,
        WitLayoutElement::SpinBox => LayoutElement::SpinBox,
        WitLayoutElement::LineEdit => LayoutElement::LineEdit,
        WitLayoutElement::TextEdit => LayoutElement::TextEdit,
        WitLayoutElement::Image => LayoutElement::Image,
        WitLayoutElement::TouchArea => LayoutElement::TouchArea,
        WitLayoutElement::ScrollView => LayoutElement::ScrollView,
        WitLayoutElement::ListView => LayoutElement::ListView,
        WitLayoutElement::Path => LayoutElement::Path,
    };
    let mut properties = LayoutProperties::default();
    for property in node.properties {
        apply_property(&mut properties, property);
    }
    let text = node.text.or_else(|| properties.text.clone());
    Some(LayoutNode {
        id: node.id,
        parent: node.parent,
        order: node.order,
        element,
        preferred_width: finite(node.preferred_width),
        preferred_height: finite(node.preferred_height),
        horizontal_stretch: node.horizontal_stretch,
        vertical_stretch: node.vertical_stretch,
        interactive: node.interactive,
        z_index: node.z_index,
        text,
        properties,
    })
}

fn apply_property(properties: &mut LayoutProperties, property: WitProperty) {
    match (property.name.as_str(), property.value) {
        ("text", WitPropertyValue::Text(value)) => properties.text = Some(value),
        ("enabled", WitPropertyValue::Boolean(value)) => properties.enabled = Some(value),
        ("visible", WitPropertyValue::Boolean(value)) => properties.visible = Some(value),
        ("checked", WitPropertyValue::Boolean(value)) => properties.checked = Some(value),
        ("value", WitPropertyValue::Number(value)) => properties.value = Some(value),
        ("value", WitPropertyValue::Integer(value)) => properties.value = Some(value as f32),
        ("minimum", WitPropertyValue::Number(value)) => properties.minimum = Some(value),
        ("minimum", WitPropertyValue::Integer(value)) => properties.minimum = Some(value as f32),
        ("maximum", WitPropertyValue::Number(value)) => properties.maximum = Some(value),
        ("maximum", WitPropertyValue::Integer(value)) => properties.maximum = Some(value as f32),
        ("step", WitPropertyValue::Number(value)) => properties.step = Some(value),
        ("step", WitPropertyValue::Integer(value)) => properties.step = Some(value as f32),
        ("current-index", WitPropertyValue::Integer(value)) => {
            properties.current_index = Some(value)
        }
        ("items", WitPropertyValue::Strings(value)) => properties.items = value,
        ("path-commands", WitPropertyValue::Text(value)) => properties.path_commands = Some(value),
        ("fill", WitPropertyValue::Color(value)) => {
            properties.fill = Some([value.red, value.green, value.blue, value.alpha])
        }
        ("stroke", WitPropertyValue::Color(value)) => {
            properties.stroke = Some([value.red, value.green, value.blue, value.alpha])
        }
        ("stroke-width", WitPropertyValue::Number(value)) => properties.stroke_width = Some(value),
        _ => {}
    }
}

struct HostState {
    adapter: UiStateAdapter,
    router: Arc<Mutex<UiOutputRouter>>,
    guest_id: String,
    wasi_ctx: WasiCtx,
    resource_table: ResourceTable,
}

impl UiStateHost for HostState {
    fn apply_update(&mut self, update: StateUpdate) {
        self.adapter.apply(update);
    }

    fn runtime_outputs(&mut self) -> Vec<WitRuntimeOutput> {
        self.router
            .lock()
            .map(|router| {
                router
                    .output_list()
                    .into_iter()
                    .map(|output| WitRuntimeOutput {
                        id: output.id,
                        width: output.width,
                        height: output.height,
                        available: output.available,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn select_output(&mut self, output_id: String) -> bool {
        self.router
            .lock()
            .map(|mut router| router.select_output(&self.guest_id, &output_id))
            .unwrap_or(false)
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

/// A loaded guest. Any load or lifecycle trap is returned to the caller, which
/// disables this instance and keeps native rendering active.
pub struct WasmUiStateScript {
    store: Store<HostState>,
    bindings: UiScript,
    created: bool,
}

impl WasmUiStateScript {
    pub fn load(component_path: impl AsRef<Path>) -> Result<Self> {
        Self::load_with_router(
            component_path,
            Arc::new(Mutex::new(UiOutputRouter::default())),
            "guest",
        )
    }

    pub fn load_with_router(
        component_path: impl AsRef<Path>,
        router: Arc<Mutex<UiOutputRouter>>,
        guest_id: impl Into<String>,
    ) -> Result<Self> {
        let guest_id = guest_id.into();
        if let Ok(mut router_state) = router.lock() {
            router_state.register_guest(guest_id.clone(), 0);
        }
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        let engine = Engine::new(&config).context("create UI WASM engine")?;
        let component =
            Component::from_file(&engine, component_path.as_ref()).with_context(|| {
                format!(
                    "load UI WASM component {}",
                    component_path.as_ref().display()
                )
            })?;
        let mut linker = Linker::<HostState>::new(&engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker).context("link WASI")?;
        bindings::aa_proxy::slint_wasm_test::ui_state::add_to_linker::<
            HostState,
            HasSelf<HostState>,
        >(&mut linker, |state: &mut HostState| state)
        .context("link UI state interface")?;
        let mut store = Store::new(
            &engine,
            HostState {
                adapter: UiStateAdapter::default(),
                router,
                guest_id,
                wasi_ctx: WasiCtxBuilder::new().build(),
                resource_table: ResourceTable::new(),
            },
        );
        store.set_fuel(FUEL_PER_CALL).context("set UI WASM fuel")?;
        let bindings = UiScript::instantiate(&mut store, &component, &linker)
            .context("instantiate UI WASM component")?;
        Ok(Self {
            store,
            bindings,
            created: false,
        })
    }

    pub fn set_runtime_outputs(&mut self, outputs: impl IntoIterator<Item = RuntimeOutput>) {
        if let Ok(mut router) = self.store.data().router.lock() {
            router.set_outputs(outputs);
        }
    }

    pub fn bound_output(&self) -> Option<String> {
        self.store.data().router.lock().ok().and_then(|router| {
            router
                .bound_output(&self.store.data().guest_id)
                .map(str::to_string)
        })
    }

    fn reset_budget(&mut self) -> Result<()> {
        self.store
            .set_fuel(FUEL_PER_CALL)
            .context("reset UI WASM fuel")?;
        self.store.data_mut().adapter.begin_call();
        Ok(())
    }

    pub fn on_create(&mut self) -> Result<()> {
        self.reset_budget()?;
        self.bindings
            .call_on_create(&mut self.store)
            .context("UI WASM on-create")?;
        self.created = true;
        Ok(())
    }

    pub fn on_tick(&mut self, tick: u32) -> Result<()> {
        if !self.created {
            self.on_create()?;
        }
        self.reset_budget()?;
        self.bindings
            .call_on_tick(&mut self.store, tick)
            .context("UI WASM on-tick")?;
        Ok(())
    }

    pub fn on_pointer(&mut self, event: &crate::ui_engine::UiPointerEvent) -> Result<()> {
        if !self.created {
            self.on_create()?;
        }
        self.reset_budget()?;
        let action = match event.action {
            crate::ui_engine::UiPointerAction::Down => 0,
            crate::ui_engine::UiPointerAction::Move => 1,
            crate::ui_engine::UiPointerAction::Up => 2,
        };
        self.bindings
            .call_on_pointer(&mut self.store, event.x, event.y, action)
            .context("UI WASM on-pointer")?;
        Ok(())
    }

    pub fn on_widget_event(&mut self, event: &UiWidgetEvent) -> Result<()> {
        if !self.created {
            self.on_create()?;
        }
        self.reset_budget()?;
        self.bindings
            .call_on_widget_event(
                &mut self.store,
                &WitWidgetEvent {
                    id: event.id.clone(),
                    event: event.event.clone(),
                    text: event.text.clone(),
                    value: event.value,
                    checked: event.checked,
                },
            )
            .context("UI WASM widget event")?;
        Ok(())
    }

    pub fn on_destroy(&mut self) -> Result<()> {
        if !self.created {
            return Ok(());
        }
        self.reset_budget()?;
        self.bindings
            .call_on_destroy(&mut self.store)
            .context("UI WASM on-destroy")?;
        self.created = false;
        Ok(())
    }

    pub fn state(&self) -> UiState {
        self.store.data().adapter.state()
    }

    pub fn adapter(&self) -> &UiStateAdapter {
        &self.store.data().adapter
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_updates_are_bounded_and_map_to_host_state() {
        let mut adapter = UiStateAdapter::default();
        adapter.begin_call();
        adapter.apply(StateUpdate::SetSpeed(Some(42.4)));
        adapter.apply(StateUpdate::SetRpm(Some(1850.0)));
        adapter.apply(StateUpdate::SetTemperature(Some(87.2)));
        adapter.apply(StateUpdate::SetGear(Some(3)));
        adapter.apply(StateUpdate::SetParkingBrake(true));
        adapter.apply(StateUpdate::SetStatusText(Some("WASM cruise".into())));
        assert_eq!(adapter.state_values().speed_kph, Some(42.4));
        assert_eq!(adapter.state_values().temperature_c, Some(87.2));
        assert_eq!(
            adapter.state_values().status_text.as_deref(),
            Some("WASM cruise")
        );
        assert_eq!(adapter.applied_updates(), 6);

        for _ in 0..100 {
            adapter.apply(StateUpdate::SetSpeed(Some(1.0)));
        }
        assert_eq!(adapter.applied_updates(), 64);
    }

    #[test]
    fn invalid_values_and_reset_clear_guest_state() {
        let mut adapter = UiStateAdapter::default();
        adapter.begin_call();
        adapter.apply(StateUpdate::SetSpeed(Some(f32::NAN)));
        adapter.apply(StateUpdate::SetRpm(Some(f32::INFINITY)));
        adapter.apply(StateUpdate::SetStatusText(Some("guest".into())));
        assert_eq!(adapter.state_values().speed_kph, None);
        adapter.apply(StateUpdate::Reset);
        assert_eq!(adapter.state_values(), &GuestStateValues::default());
    }

    #[test]
    fn runtime_outputs_validate_selection_and_rebind_guests() {
        let mut router = UiOutputRouter::default();
        router.register_guest("background", 0);
        router.register_guest("foreground", 10);
        router.set_outputs([
            RuntimeOutput {
                id: "hdmi-a".into(),
                width: 1280,
                height: 720,
                available: true,
            },
            RuntimeOutput {
                id: "hdmi-b".into(),
                width: 800,
                height: 480,
                available: true,
            },
        ]);
        assert!(router.select_output("background", "hdmi-a"));
        assert!(router.select_output("foreground", "hdmi-a"));
        assert_eq!(
            router.compose_z_order("hdmi-a"),
            vec!["background", "foreground"]
        );
        assert!(!router.select_output("foreground", "missing"));
        router.set_outputs([RuntimeOutput {
            id: "hdmi-b".into(),
            width: 800,
            height: 480,
            available: true,
        }]);
        assert_eq!(router.bound_output("background"), Some("hdmi-b"));
        assert_eq!(router.bound_output("foreground"), Some("hdmi-b"));
        assert_eq!(
            router.compose_z_order("hdmi-b"),
            vec!["background", "foreground"]
        );
    }

    #[test]
    fn failed_guest_load_is_reported_without_native_fallback() {
        let result = WasmUiStateScript::load("/definitely/missing/ui-state.wasm");
        assert!(result.is_err());
    }
    #[test]
    fn adapter_without_guest_layout_stays_empty() {
        let adapter = UiStateAdapter::default();
        assert!(adapter.state().layout.is_none());
    }

    #[test]
    fn standard_widget_properties_are_preserved() {
        let mut adapter = UiStateAdapter::default();
        adapter.begin_call();
        adapter.apply(StateUpdate::SetLayoutNode(WitLayoutNode {
            id: "button".into(),
            parent: Some("root".into()),
            order: 0,
            element: WitLayoutElement::Button,
            preferred_width: Some(120.0),
            preferred_height: Some(48.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: Some("Apply".into()),
            properties: vec![
                WitProperty {
                    name: "enabled".into(),
                    value: WitPropertyValue::Boolean(true),
                },
                WitProperty {
                    name: "checked".into(),
                    value: WitPropertyValue::Boolean(false),
                },
            ],
        }));
        let node = adapter.layout_nodes.get("button").expect("button node");
        assert_eq!(node.element, LayoutElement::Button);
        assert_eq!(node.properties.enabled, Some(true));
        assert_eq!(node.properties.checked, Some(false));
    }
}
