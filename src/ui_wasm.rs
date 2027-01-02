//! Bounded native host for the optional WASM UI guest.
//!
//! The guest submits a generic layout tree and UI state through
//! `wit/ui-state/world.wit`; native DRM/KMS, touch transport, coordinate
//! transforms, hit-testing dispatch, transparent pass-through, and lifecycle remain native.

use crate::ui_assets::{AssetKind, GuestAssetRegistry};
use crate::ui_engine::UiState;
pub use crate::ui_engine::UiWidgetEvent;
use crate::ui_layout::{LayoutElement, LayoutNode, LayoutProperties, LayoutTree, PointerPolicy};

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
use std::collections::{BTreeMap, BTreeSet};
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
    AssetKind as WitAssetKind, Host as UiStateHost, LayoutElement as WitLayoutElement,
    LayoutNode as WitLayoutNode, PointerPolicy as WitPointerPolicy, Property as WitProperty,
    PropertyValue as WitPropertyValue, RuntimeOutput as WitRuntimeOutput, StateUpdate,
    WidgetEvent as WitWidgetEvent,
};
use bindings::UiScript;

// Layout submission is one update per node. Keep the guest bounded while allowing the
// production gallery and equivalent real-world trees to arrive in one lifecycle callback.
const MAX_UPDATES_PER_CALL: usize = 256;
const FUEL_PER_CALL: u64 = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeOutput {
    pub id: String,
    pub kind: String,
    pub channel: Option<u8>,
    pub width: u32,
    pub height: u32,
    pub video_width: u32,
    pub video_height: u32,
    pub rotation: u16,
    pub touch_rotation: u16,
    pub touch_enabled: bool,
    pub available: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GuestBinding {
    z_index: i32,
    requested_output: Option<String>,
    default_output: Option<String>,
    allowed_outputs: Option<BTreeSet<String>>,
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
        self.register_guest_with_policy(guest_id, z_index, None, None);
    }

    pub fn register_guest_on_output(
        &mut self,
        guest_id: impl Into<String>,
        output_id: impl Into<String>,
        z_index: i32,
    ) {
        let output_id = output_id.into();
        self.register_guest_with_policy(guest_id, z_index, None, Some(&output_id));
    }

    pub fn register_guest_with_policy(
        &mut self,
        guest_id: impl Into<String>,
        z_index: i32,
        allowed_outputs: Option<&[String]>,
        default_output: Option<&str>,
    ) {
        let guest_id = guest_id.into();
        let allowed_outputs = allowed_outputs.map(|outputs| {
            outputs
                .iter()
                .filter(|output| !output.trim().is_empty())
                .cloned()
                .collect::<BTreeSet<_>>()
        });
        let previous = self.guests.get(&guest_id);
        let requested_output = previous.and_then(|guest| guest.requested_output.clone());
        let previous_default = previous.and_then(|guest| guest.default_output.clone());
        let default_output = default_output
            .filter(|output| !output.trim().is_empty())
            .map(str::to_string)
            .or(previous_default);
        self.guests.insert(
            guest_id,
            GuestBinding {
                z_index,
                requested_output,
                default_output,
                allowed_outputs,
                bound_output: None,
            },
        );
        self.rebind_on_output_change();
    }

    /// Registers a guest without a fallback binding. The guest must call `select-output`.
    pub fn register_guest_unbound(&mut self, guest_id: impl Into<String>, z_index: i32) {
        self.register_guest_with_policy(guest_id, z_index, None, None);
    }

    pub fn remove_guest(&mut self, guest_id: &str) {
        self.guests.remove(guest_id);
        self.rebind_on_output_change();
    }

    pub fn clear_guests(&mut self) {
        self.guests.clear();
    }

    pub fn select_output(&mut self, guest_id: &str, output_id: &str) -> bool {
        let Some(output) = self.outputs.get(output_id) else {
            return false;
        };
        if !output.available {
            return false;
        }
        let Some(guest) = self.guests.get(guest_id) else {
            return false;
        };
        if guest
            .allowed_outputs
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(output_id))
        {
            return false;
        }
        if self.guests.iter().any(|(other_id, other)| {
            other_id != guest_id && other.bound_output.as_deref() == Some(output_id)
        }) {
            return false;
        }
        let guest = self.guests.get_mut(guest_id).expect("guest checked above");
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

    pub fn bound_output_descriptor(&self, guest_id: &str) -> Option<&RuntimeOutput> {
        self.bound_output(guest_id)
            .and_then(|output_id| self.outputs.get(output_id))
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
        for guest in self.guests.values_mut() {
            guest.bound_output = None;
        }
        let mut occupied = BTreeSet::new();
        // BTreeMap iteration makes ownership resolution deterministic. A guest never falls back
        // to an unrelated output: only its explicit selection or configured default can bind.
        for guest in self.guests.values_mut() {
            let candidate = guest
                .requested_output
                .as_deref()
                .or(guest.default_output.as_deref())
                .and_then(|id| self.outputs.get(id))
                .filter(|output| output.available)
                .filter(|output| {
                    guest
                        .allowed_outputs
                        .as_ref()
                        .is_none_or(|allowed| allowed.contains(&output.id))
                })
                .map(|output| output.id.clone());
            if let Some(output_id) =
                candidate.filter(|output_id| occupied.insert(output_id.clone()))
            {
                guest.bound_output = Some(output_id);
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UiStateAdapter {
    state_values: GuestStateValues,
    layout_nodes: BTreeMap<String, LayoutNode>,
    applied_updates: usize,
    updates_this_call: usize,
    protected_layout: Option<Vec<LayoutNode>>,
}

impl UiStateAdapter {
    pub fn begin_call(&mut self) {
        self.updates_this_call = 0;
    }
    /// Widget callbacks may reset or clear guest state while handling an input event. Keep the
    /// currently rendered tree as the last-resort layout so an event handler cannot make the
    /// native video overlay disappear. A valid replacement layout still wins.
    pub fn begin_widget_event(&mut self) {
        self.begin_call();
        self.protected_layout =
            (!self.layout_nodes.is_empty()).then(|| self.layout_nodes.values().cloned().collect());
    }

    pub fn finish_widget_event(&mut self) {
        let Some(previous) = self.protected_layout.take() else {
            return;
        };
        let current_is_valid = !self.layout_nodes.is_empty()
            && LayoutTree::new(self.layout_nodes.values().cloned().collect()).is_ok();
        if current_is_valid {
            return;
        }

        // A guest may reset/clear its adapter before emitting only the nodes changed by the
        // callback. Merge those post-event nodes into the last valid tree instead of discarding
        // the event state along with the transiently incomplete layout.
        let mut merged = previous
            .iter()
            .cloned()
            .map(|node| (node.id.clone(), node))
            .collect::<BTreeMap<_, _>>();
        for node in self.layout_nodes.values() {
            merged.insert(node.id.clone(), node.clone());
        }
        let merged_nodes = merged.into_values().collect::<Vec<_>>();
        if LayoutTree::new(merged_nodes.clone()).is_ok() {
            self.layout_nodes = merged_nodes
                .into_iter()
                .map(|node| (node.id.clone(), node))
                .collect();
        } else {
            self.layout_nodes = previous
                .into_iter()
                .map(|node| (node.id.clone(), node))
                .collect();
        }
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
        ("focused", WitPropertyValue::Boolean(value)) => properties.focused = Some(value),
        ("multiline", WitPropertyValue::Boolean(value)) => properties.multiline = Some(value),
        ("caret", WitPropertyValue::Integer(value)) => properties.caret = Some(value.max(0) as u32),
        ("scroll-offset", WitPropertyValue::Number(value)) => {
            properties.scroll_offset = Some(value)
        }
        ("content-height", WitPropertyValue::Number(value)) => {
            properties.content_height = Some(value)
        }
        ("items", WitPropertyValue::Strings(value)) => properties.items = value,
        ("path-commands", WitPropertyValue::Text(value)) => properties.path_commands = Some(value),
        ("image-asset", WitPropertyValue::Text(value)) => properties.image_asset = Some(value),
        ("fill", WitPropertyValue::Color(value)) => {
            properties.fill = Some([value.red, value.green, value.blue, value.alpha])
        }
        ("stroke", WitPropertyValue::Color(value)) => {
            properties.stroke = Some([value.red, value.green, value.blue, value.alpha])
        }
        ("stroke-width", WitPropertyValue::Number(value)) => properties.stroke_width = Some(value),
        ("pointer-policy", WitPropertyValue::PointerPolicy(value)) => {
            properties.pointer_policy = match value {
                WitPointerPolicy::Consume => PointerPolicy::Consume,
                WitPointerPolicy::PassThrough => PointerPolicy::PassThrough,
                WitPointerPolicy::Observe => PointerPolicy::Observe,
            }
        }
        _ => {}
    }
}

struct HostState {
    adapter: UiStateAdapter,
    router: Arc<Mutex<UiOutputRouter>>,
    guest_id: String,
    assets: GuestAssetRegistry,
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
                let outputs = router.output_list();
                log::debug!(
                    "wasm-ui guest={} runtime-outputs={:?}",
                    self.guest_id,
                    outputs
                );
                outputs
                    .into_iter()
                    .map(|output| WitRuntimeOutput {
                        id: output.id,
                        kind: output.kind,
                        channel: output.channel,
                        width: output.width,
                        height: output.height,
                        video_width: output.video_width,
                        video_height: output.video_height,
                        rotation: output.rotation,
                        touch_rotation: output.touch_rotation,
                        touch_enabled: output.touch_enabled,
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

    fn request_font(&mut self, family: String, asset_id: String) -> bool {
        self.assets.request_font(&family, &asset_id)
    }

    fn request_asset(&mut self, kind: WitAssetKind, asset_id: String) -> bool {
        let kind = match kind {
            WitAssetKind::Image => AssetKind::Image,
            WitAssetKind::Video => AssetKind::Video,
        };
        self.assets.request_asset(&asset_id, kind)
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
    output_signature: Option<RuntimeOutput>,
}

fn output_binding_changed(
    previous: Option<&RuntimeOutput>,
    current: Option<&RuntimeOutput>,
) -> bool {
    previous != current
}

fn output_identity_changed(
    previous: Option<&RuntimeOutput>,
    current: Option<&RuntimeOutput>,
) -> bool {
    match (previous, current) {
        (Some(previous), Some(current)) => {
            previous.id != current.id || previous.channel != current.channel
        }
        (None, None) => false,
        _ => true,
    }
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
        Self::load_with_router_policy(component_path, router, guest_id, None, None)
    }

    pub fn load_with_router_policy(
        component_path: impl AsRef<Path>,
        router: Arc<Mutex<UiOutputRouter>>,
        guest_id: impl Into<String>,
        allowed_outputs: Option<&[String]>,
        default_output: Option<&str>,
    ) -> Result<Self> {
        Self::load_with_router_mode(
            component_path,
            router,
            guest_id,
            allowed_outputs,
            default_output,
        )
    }

    /// Loads a guest whose output must be selected explicitly by the guest.
    pub fn load_with_router_unbound(
        component_path: impl AsRef<Path>,
        router: Arc<Mutex<UiOutputRouter>>,
        guest_id: impl Into<String>,
    ) -> Result<Self> {
        Self::load_with_router_policy(component_path, router, guest_id, None, None)
    }

    fn load_with_router_mode(
        component_path: impl AsRef<Path>,
        router: Arc<Mutex<UiOutputRouter>>,
        guest_id: impl Into<String>,
        allowed_outputs: Option<&[String]>,
        default_output: Option<&str>,
    ) -> Result<Self> {
        let guest_id = guest_id.into();
        if let Ok(mut router_state) = router.lock() {
            router_state.register_guest_with_policy(
                guest_id.clone(),
                0,
                allowed_outputs,
                default_output,
            );
        }
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        let engine = Engine::new(&config)
            .map_err(anyhow::Error::from)
            .context("create UI WASM engine")?;
        let component = Component::from_file(&engine, component_path.as_ref())
            .map_err(anyhow::Error::from)
            .with_context(|| {
                format!(
                    "load UI WASM component {}",
                    component_path.as_ref().display()
                )
            })?;
        let mut linker = Linker::<HostState>::new(&engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker)
            .map_err(anyhow::Error::from)
            .context("link WASI")?;
        bindings::aa_proxy::slint_wasm_test::ui_state::add_to_linker::<
            HostState,
            HasSelf<HostState>,
        >(
            &mut linker,
            |state: &mut HostState| state,
        )
        .map_err(anyhow::Error::from)
        .context("link UI state interface")?;
        let mut store = Store::new(
            &engine,
            HostState {
                adapter: UiStateAdapter::default(),
                router,
                assets: GuestAssetRegistry::for_guest(component_path.as_ref()),
                guest_id,
                wasi_ctx: WasiCtxBuilder::new().build(),
                resource_table: ResourceTable::new(),
            },
        );
        store
            .set_fuel(FUEL_PER_CALL)
            .map_err(anyhow::Error::from)
            .context("set UI WASM fuel")?;
        let bindings = UiScript::instantiate(&mut store, &component, &linker)
            .map_err(anyhow::Error::from)
            .context("instantiate UI WASM component")?;
        Ok(Self {
            store,
            bindings,
            created: false,
            output_signature: None,
        })
    }

    pub fn set_runtime_outputs(&mut self, outputs: impl IntoIterator<Item = RuntimeOutput>) {
        let previous_output = self.output_signature.clone();
        let current_output = self
            .store
            .data()
            .router
            .lock()
            .ok()
            .map(|mut router| {
                router.set_outputs(outputs);
                router
                    .bound_output_descriptor(&self.store.data().guest_id)
                    .cloned()
            })
            .unwrap_or_default();
        if output_binding_changed(self.output_signature.as_ref(), current_output.as_ref()) {
            // Re-run on-create for a resized/reconfigured or rebound descriptor so the guest can
            // rebuild output-relative geometry. Do not call on-destroy here: output descriptor
            // refreshes are not guest lifecycle teardown, and on-destroy resets guest-owned
            // widget state (button counts, selections, and control values).
            self.created = false;
            self.output_signature = current_output.clone();
        }
        if previous_output != current_output {
            log::debug!(
                "wasm-ui guest={} binding previous={:?} current={:?} created={}",
                self.store.data().guest_id,
                previous_output,
                current_output,
                self.created
            );
        }
    }

    pub fn bound_output(&self) -> Option<String> {
        self.store.data().router.lock().ok().and_then(|router| {
            router
                .bound_output(&self.store.data().guest_id)
                .map(str::to_string)
        })
    }

    pub fn asset_registry(&self) -> GuestAssetRegistry {
        self.store.data().assets.clone()
    }

    fn reset_budget(&mut self) -> Result<()> {
        self.store
            .set_fuel(FUEL_PER_CALL)
            .map_err(anyhow::Error::from)
            .context("reset UI WASM fuel")?;
        self.store.data_mut().adapter.begin_call();
        Ok(())
    }

    pub fn on_create(&mut self) -> Result<()> {
        self.reset_budget()?;
        self.bindings
            .call_on_create(&mut self.store)
            .map_err(anyhow::Error::from)
            .context("UI WASM on-create")?;
        self.created = true;
        self.output_signature = self.store.data().router.lock().ok().and_then(|router| {
            router
                .bound_output_descriptor(&self.store.data().guest_id)
                .cloned()
        });
        let layout_root = self
            .store
            .data()
            .adapter
            .state()
            .layout
            .as_ref()
            .map(|layout| {
                self.output_signature.as_ref().map(|output| {
                    layout
                        .layout((output.width as usize, output.height as usize))
                        .root
                })
            })
            .flatten();
        log::debug!(
            "wasm-ui guest={} on-create bound={:?} layout-root={:?}",
            self.store.data().guest_id,
            self.output_signature,
            layout_root
        );
        Ok(())
    }

    pub fn on_tick(&mut self, tick: u32) -> Result<()> {
        if !self.created {
            self.on_create()?;
        }
        self.reset_budget()?;
        self.bindings
            .call_on_tick(&mut self.store, tick)
            .map_err(anyhow::Error::from)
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
            .map_err(anyhow::Error::from)
            .context("UI WASM on-pointer")?;
        Ok(())
    }

    pub fn on_widget_event(&mut self, event: &UiWidgetEvent) -> Result<()> {
        if !self.created {
            self.on_create()?;
        }
        self.store
            .set_fuel(FUEL_PER_CALL)
            .map_err(anyhow::Error::from)
            .context("reset UI WASM fuel")?;
        self.store.data_mut().adapter.begin_widget_event();
        let result = self
            .bindings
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
            .map_err(anyhow::Error::from)
            .context("UI WASM widget event");
        self.store.data_mut().adapter.finish_widget_event();
        result?;
        Ok(())
    }

    pub fn on_destroy(&mut self) -> Result<()> {
        if !self.created {
            return Ok(());
        }
        self.reset_budget()?;
        self.bindings
            .call_on_destroy(&mut self.store)
            .map_err(anyhow::Error::from)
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

    /// Monotonic guest state key consumed by the dual-WASM renderer cache.
    pub fn render_state_key(&self) -> u64 {
        self.store.data().adapter.applied_updates() as u64
    }
}

impl Drop for WasmUiStateScript {
    fn drop(&mut self) {
        if self.created {
            let _ = self.on_destroy();
        }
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

        for _ in 0..300 {
            adapter.apply(StateUpdate::SetSpeed(Some(1.0)));
        }
        assert_eq!(adapter.applied_updates(), 256);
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
    fn widget_event_reset_preserves_the_rendered_layout() {
        let mut adapter = UiStateAdapter::default();
        adapter.begin_call();
        adapter.apply(StateUpdate::SetLayoutNode(WitLayoutNode {
            id: "root".into(),
            parent: None,
            order: 0,
            element: WitLayoutElement::Window,
            preferred_width: None,
            preferred_height: None,
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: false,
            z_index: 0,
            text: None,
            properties: Vec::new(),
        }));
        adapter.apply(StateUpdate::SetLayoutNode(WitLayoutNode {
            id: "checkbox".into(),
            parent: Some("root".into()),
            order: 0,
            element: WitLayoutElement::CheckBox,
            preferred_width: Some(180.0),
            preferred_height: Some(48.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: Some("Overlay".into()),
            properties: Vec::new(),
        }));
        let before = adapter.state().layout.expect("initial layout");
        assert_eq!(before.layout((640, 360)).root.width, 640.0);
        adapter.begin_widget_event();
        adapter.apply(StateUpdate::Reset);
        adapter.finish_widget_event();
        let after = adapter
            .state()
            .layout
            .expect("callback reset must not clear layout");
        assert_eq!(after, before);
        assert_eq!(after.layout((640, 360)).root.height, 360.0);

        adapter.begin_widget_event();
        adapter.apply(StateUpdate::Reset);
        adapter.apply(StateUpdate::SetLayoutNode(WitLayoutNode {
            id: "checkbox".into(),
            parent: Some("root".into()),
            order: 0,
            element: WitLayoutElement::CheckBox,
            preferred_width: Some(180.0),
            preferred_height: Some(48.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: Some("Overlay".into()),
            properties: vec![WitProperty {
                name: "checked".into(),
                value: WitPropertyValue::Boolean(true),
            }],
        }));
        adapter.finish_widget_event();
        let merged = adapter.state().layout.expect("merged callback layout");
        assert_eq!(
            merged
                .nodes()
                .iter()
                .find(|node| node.id == "checkbox")
                .and_then(|node| node.properties.checked),
            Some(true)
        );
        assert_eq!(merged.root, before.root);
    }

    #[test]
    fn typed_pointer_policy_property_maps_to_layout_policy() {
        let mut adapter = UiStateAdapter::default();
        adapter.begin_call();
        adapter.apply(StateUpdate::SetLayoutNode(WitLayoutNode {
            id: "root".into(),
            parent: None,
            order: 0,
            element: WitLayoutElement::Window,
            preferred_width: None,
            preferred_height: None,
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: false,
            z_index: 0,
            text: None,
            properties: Vec::new(),
        }));
        adapter.apply(StateUpdate::SetLayoutNode(WitLayoutNode {
            id: "decorative".into(),
            parent: Some("root".into()),
            order: 0,
            element: WitLayoutElement::Rectangle,
            preferred_width: Some(100.0),
            preferred_height: Some(40.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: None,
            properties: vec![WitProperty {
                name: "pointer-policy".into(),
                value: WitPropertyValue::PointerPolicy(WitPointerPolicy::PassThrough),
            }],
        }));
        let layout = adapter.state().layout.expect("layout");
        let snapshot = layout.layout((200, 100));
        assert_eq!(snapshot.pointer_policy_at(50.0, 20.0), None);
    }

    #[test]
    fn runtime_output_selection_enforces_policy_and_isolation() {
        let mut router = UiOutputRouter::default();
        router.register_guest("video-01", 0);
        router.register_guest_with_policy("video-02", 0, Some(&["hdmi-b".to_string()]), None);
        router.set_outputs([
            RuntimeOutput {
                id: "hdmi-a".into(),
                kind: "main".into(),
                channel: Some(1),
                width: 1280,
                height: 720,
                video_width: 1280,
                video_height: 720,
                rotation: 0,
                touch_rotation: 0,
                touch_enabled: true,
                available: true,
            },
            RuntimeOutput {
                id: "hdmi-b".into(),
                kind: "auxiliary".into(),
                channel: Some(2),
                width: 800,
                height: 480,
                video_width: 800,
                video_height: 480,
                rotation: 90,
                touch_rotation: 270,
                touch_enabled: false,
                available: true,
            },
        ]);
        assert_eq!(router.bound_output("video-01"), None);
        assert!(!router.select_output("video-02", "hdmi-a"));
        assert!(router.select_output("video-02", "hdmi-b"));
        assert_eq!(router.bound_output("video-02"), Some("hdmi-b"));
        assert!(router.select_output("video-01", "hdmi-a"));
        assert_eq!(router.bound_output("video-01"), Some("hdmi-a"));
        assert!(!router.select_output("video-02", "hdmi-a"));
        assert_eq!(router.bound_output("video-02"), Some("hdmi-b"));
        assert_eq!(
            router
                .bound_output_descriptor("video-02")
                .map(|output| output.channel),
            Some(Some(2))
        );
        router.set_outputs(std::iter::empty());
        assert_eq!(router.bound_output("video-01"), None);
        assert_eq!(router.bound_output("video-02"), None);
    }

    #[test]
    fn default_selection_binds_without_redirecting_other_guests() {
        let mut router = UiOutputRouter::default();
        router.register_guest_with_policy("video-02", 0, None, Some("hdmi-b"));
        router.set_outputs([RuntimeOutput {
            id: "hdmi-b".into(),
            kind: "auxiliary".into(),
            channel: Some(2),
            width: 800,
            height: 480,
            video_width: 800,
            video_height: 480,
            rotation: 0,
            touch_rotation: 0,
            touch_enabled: false,
            available: true,
        }]);
        assert_eq!(router.bound_output("video-02"), Some("hdmi-b"));
        assert_eq!(router.compose_z_order("hdmi-b"), vec!["video-02"]);
    }

    #[test]
    fn re_registering_guest_preserves_existing_output_binding() {
        let mut router = UiOutputRouter::default();
        router.register_guest_on_output("main-wasm", "main-wasm", 0);
        router.set_outputs([
            RuntimeOutput {
                id: "main-wasm".into(),
                kind: "main".into(),
                channel: Some(1),
                width: 1920,
                height: 1080,
                video_width: 1920,
                video_height: 1080,
                rotation: 0,
                touch_rotation: 0,
                touch_enabled: true,
                available: true,
            },
            RuntimeOutput {
                id: "aux-wasm".into(),
                kind: "auxiliary".into(),
                channel: Some(2),
                width: 800,
                height: 480,
                video_width: 800,
                video_height: 480,
                rotation: 0,
                touch_rotation: 0,
                touch_enabled: true,
                available: true,
            },
        ]);
        assert_eq!(router.bound_output("main-wasm"), Some("main-wasm"));
        router.register_guest_with_policy("main-wasm", 0, None, None);
        assert_eq!(
            router.bound_output("main-wasm"),
            Some("main-wasm"),
            "loading the guest must not rebind it to AUX"
        );
    }

    #[test]
    fn removing_guest_releases_output_ownership() {
        let mut router = UiOutputRouter::default();
        router.register_guest("video-a", 0);
        router.register_guest("video-b", 0);
        router.set_outputs([RuntimeOutput {
            id: "hdmi-a".into(),
            kind: "main".into(),
            channel: Some(1),
            width: 320,
            height: 192,
            video_width: 320,
            video_height: 192,
            rotation: 0,
            touch_rotation: 0,
            touch_enabled: false,
            available: true,
        }]);
        assert!(router.select_output("video-a", "hdmi-a"));
        assert!(!router.select_output("video-b", "hdmi-a"));
        router.remove_guest("video-a");
        assert!(router.select_output("video-b", "hdmi-a"));
        assert_eq!(router.bound_output("video-a"), None);
    }

    #[test]
    fn explicit_guest_selection_is_required_for_unbound_video_output() {
        let mut router = UiOutputRouter::default();
        router.register_guest_unbound("main-video", 0);
        router.set_outputs([RuntimeOutput {
            id: "main".into(),
            kind: "main".into(),
            channel: Some(1),
            width: 320,
            height: 192,
            video_width: 320,
            video_height: 192,
            rotation: 0,
            touch_rotation: 0,
            touch_enabled: false,
            available: true,
        }]);
        assert_eq!(router.bound_output("main-video"), None);
        assert!(router.select_output("main-video", "main"));
        assert_eq!(router.bound_output("main-video"), Some("main"));
    }

    #[test]
    fn main_wasm_selection_wins_over_hdmi_auxiliary_fallback() {
        let mut router = UiOutputRouter::default();
        router.register_guest_unbound("main-video", 0);
        router.set_outputs([
            RuntimeOutput {
                id: "hdmi-1".into(),
                kind: "auxiliary".into(),
                channel: Some(2),
                width: 800,
                height: 480,
                video_width: 800,
                video_height: 480,
                rotation: 0,
                touch_rotation: 0,
                touch_enabled: false,
                available: true,
            },
            RuntimeOutput {
                id: "main-wasm".into(),
                kind: "main".into(),
                channel: Some(1),
                width: 1920,
                height: 1080,
                video_width: 1920,
                video_height: 1080,
                rotation: 0,
                touch_rotation: 0,
                touch_enabled: false,
                available: true,
            },
        ]);
        assert_eq!(router.bound_output("main-video"), None);
        assert!(router.select_output("main-video", "main-wasm"));
        assert_eq!(router.bound_output("main-video"), Some("main-wasm"));
    }

    #[test]
    fn simultaneous_video_and_drm_guests_keep_bindings_dimensions_transforms_and_state_isolated() {
        let main_router = Arc::new(Mutex::new(UiOutputRouter::default()));
        let aux_router = Arc::new(Mutex::new(UiOutputRouter::default()));
        let main_descriptor = RuntimeOutput {
            id: "main-wasm".into(),
            kind: "main".into(),
            channel: Some(0x02),
            width: 800,
            height: 480,
            video_width: 800,
            video_height: 480,
            rotation: 0,
            touch_rotation: 0,
            touch_enabled: true,
            available: true,
        };
        let aux_descriptor = RuntimeOutput {
            id: "hdmi-1".into(),
            kind: "auxiliary".into(),
            channel: Some(0x01),
            width: 400,
            height: 1280,
            video_width: 800,
            video_height: 480,
            rotation: 270,
            touch_rotation: 90,
            touch_enabled: true,
            available: true,
        };

        {
            let mut router = main_router.lock().unwrap();
            router.register_guest_with_policy(
                "video-overlay-02",
                0,
                Some(&["main-wasm".to_string()]),
                Some("main-wasm"),
            );
            router.set_outputs([main_descriptor.clone()]);
            assert_eq!(router.bound_output("video-overlay-02"), Some("main-wasm"));
            assert_eq!(
                router
                    .bound_output_descriptor("video-overlay-02")
                    .map(|output| (output.width, output.height, output.rotation)),
                Some((800, 480, 0))
            );
        }
        {
            let mut router = aux_router.lock().unwrap();
            router.register_guest_on_output("hdmi-1", "hdmi-1", 0);
            router.set_outputs([aux_descriptor.clone()]);
            assert_eq!(router.bound_output("hdmi-1"), Some("hdmi-1"));
            assert_eq!(
                router.bound_output_descriptor("hdmi-1").map(|output| (
                    output.width,
                    output.height,
                    output.rotation
                )),
                Some((400, 1280, 270))
            );
        }

        let mut main_state = UiStateAdapter::default();
        let mut aux_state = UiStateAdapter::default();
        main_state.begin_call();
        main_state.apply(StateUpdate::SetStatusText(Some("main".into())));
        aux_state.begin_call();
        aux_state.apply(StateUpdate::SetStatusText(Some("aux".into())));
        assert_eq!(
            main_state.state_values().status_text.as_deref(),
            Some("main")
        );
        assert_eq!(aux_state.state_values().status_text.as_deref(), Some("aux"));
        assert_ne!(main_state.state_values(), aux_state.state_values());

        aux_router.lock().unwrap().set_outputs([RuntimeOutput {
            width: 400,
            height: 1280,
            ..aux_descriptor
        }]);
        let main_router = main_router.lock().unwrap();
        assert_eq!(
            main_router.bound_output("video-overlay-02"),
            Some("main-wasm")
        );
        assert_eq!(
            main_router
                .bound_output_descriptor("video-overlay-02")
                .map(|output| (output.width, output.height, output.rotation)),
            Some((800, 480, 0))
        );
    }

    #[test]
    fn output_resize_reinitializes_geometry_without_restarting_guest_state() {
        let output = RuntimeOutput {
            id: "main".into(),
            kind: "main".into(),
            channel: Some(1),
            width: 1280,
            height: 720,
            video_width: 1280,
            video_height: 720,
            rotation: 0,
            touch_rotation: 0,
            touch_enabled: true,
            available: true,
        };
        assert!(!output_binding_changed(None, None));
        assert!(!output_binding_changed(Some(&output), Some(&output)));
        let mut resized = output.clone();
        resized.width = 1920;
        resized.height = 1080;
        assert!(output_binding_changed(Some(&output), Some(&resized)));
        assert!(
            !output_identity_changed(Some(&output), Some(&resized)),
            "same output resize must not restart guest state"
        );
        let mut rebound = resized.clone();
        rebound.id = "auxiliary".into();
        assert!(output_identity_changed(Some(&output), Some(&rebound)));
    }

    #[test]
    fn widget_state_survives_output_rebind() {
        let Ok(guest) = std::env::var("WASM_UI_GUEST") else {
            return;
        };
        let router = Arc::new(Mutex::new(UiOutputRouter::default()));
        let mut script =
            WasmUiStateScript::load_with_router(&guest, router, "widget-state-regression")
                .expect("load WASM UI-state guest");
        let output = |id: &str, channel| RuntimeOutput {
            id: id.into(),
            kind: "main".into(),
            channel: Some(channel),
            width: 420,
            height: 132,
            video_width: 420,
            video_height: 132,
            rotation: 0,
            touch_rotation: 0,
            touch_enabled: true,
            available: true,
        };

        script.set_runtime_outputs([output("main", 1)]);
        script.on_tick(0).expect("initial guest tick");
        script
            .on_widget_event(&UiWidgetEvent {
                id: "button".into(),
                event: "clicked".into(),
                text: String::new(),
                value: 0.0,
                checked: false,
            })
            .expect("button widget event");

        script.set_runtime_outputs([output("aux", 2)]);
        script.on_tick(1).expect("rebound guest tick");
        script
            .on_widget_event(&UiWidgetEvent {
                id: "check-box".into(),
                event: "toggled".into(),
                text: String::new(),
                value: 0.0,
                checked: true,
            })
            .expect("checkbox widget event");

        let layout = script.state().layout.expect("layout after checkbox event");
        assert_eq!(
            layout
                .nodes()
                .iter()
                .find(|node| node.id == "button")
                .and_then(|node| node.text.as_deref()),
            Some("Button (1)")
        );
        assert_eq!(
            layout
                .nodes()
                .iter()
                .find(|node| node.id == "check-box")
                .and_then(|node| node.properties.checked),
            Some(true)
        );
    }

    #[test]
    fn first_render_1280x720_binds_guest_geometry_and_event_sequence() {
        let Ok(guest) = std::env::var("WASM_UI_GUEST") else {
            return;
        };
        let router = Arc::new(Mutex::new(UiOutputRouter::default()));
        let mut script =
            WasmUiStateScript::load_with_router(&guest, router, "first-render-regression")
                .expect("load WASM UI-state guest");
        script.set_runtime_outputs([RuntimeOutput {
            id: "main-wasm".into(),
            kind: "main".into(),
            channel: Some(1),
            width: 1280,
            height: 720,
            video_width: 1280,
            video_height: 720,
            rotation: 0,
            touch_rotation: 0,
            touch_enabled: true,
            available: true,
        }]);
        script.on_tick(0).expect("initial guest render");
        let layout = script.state().layout.expect("initial guest layout");
        let snapshot = layout.layout((1280, 720));
        assert_eq!((snapshot.root.width, snapshot.root.height), (1280.0, 720.0));
        let gallery = snapshot
            .placements
            .iter()
            .find(|placement| placement.id == "gallery")
            .expect("gallery placement");
        assert!(
            (gallery.rect.width - 640.0).abs() < 0.01,
            "first render must use the full 1280px runtime width: {:?}",
            gallery.rect
        );

        for (id, event, checked) in [
            ("button", "clicked", false),
            ("check-box", "toggled", true),
            ("switch", "toggled", true),
        ] {
            script
                .on_widget_event(&UiWidgetEvent {
                    id: id.into(),
                    event: event.into(),
                    text: String::new(),
                    value: 0.0,
                    checked,
                })
                .expect("guest widget event");
        }
        let layout = script.state().layout.expect("layout after event sequence");
        assert_eq!(
            layout
                .nodes()
                .iter()
                .find(|node| node.id == "button")
                .and_then(|node| node.text.as_deref()),
            Some("Button (1)")
        );
        assert_eq!(
            layout
                .nodes()
                .iter()
                .find(|node| node.id == "check-box")
                .and_then(|node| node.properties.checked),
            Some(true)
        );
        assert_eq!(
            layout
                .nodes()
                .iter()
                .find(|node| node.id == "switch")
                .and_then(|node| node.properties.checked),
            Some(true)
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
