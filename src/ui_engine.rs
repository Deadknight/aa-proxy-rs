//! Generic dual-WASM UI renderer.
//!
//! The UI-state guest owns layout and event decisions. This host lowers the
//! supported visible nodes into the dual-WASM draw-list transport. Unsupported
//! nodes are omitted while their supported siblings remain renderable; the
//! in-process rectangle renderer remains the fallback.

use crate::wasm_frame_transport::{
    ControlKind, DirtyRegion, DoubleFrameBuffer, DrawCommand, DrawListPublisher, FrameCache,
    FrameLease, MemoryDescriptor, Rect as TransportRect, SharedLinearMemory,
    FORMAT_PREMULTIPLIED_RGBA8, MAX_STRIDE, PROTOCOL_VERSION,
};
use std::cell::{Cell, RefCell};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UiState {
    /// Guest-owned layout tree. No layout means no overlay is rendered.
    pub layout: Option<crate::ui_layout::LayoutTree>,
    pub click_count: i32,
    pub debug_overlay: Option<UiDebugInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenderPath {
    DualWasmMinimal,
    DualWasmComponent(PathBuf),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RendererRuntimeInfo {
    pub configured_path: Option<PathBuf>,
    pub active_path: Option<PathBuf>,
    pub active_sha256: Option<String>,
    pub mode: &'static str,
    pub error: Option<String>,
}

pub struct RenderedFrame<'a> {
    pub width: u32,
    pub height: u32,
    pub dirty: DirtyRegion,
    bytes: &'a [u8],
    stride: usize,
}

impl RenderedFrame<'_> {
    pub fn rgba(&self, x: usize, y: usize) -> [u8; 4] {
        if x >= self.width as usize || y >= self.height as usize {
            return [0; 4];
        }
        let offset = y * self.stride + x * 4;
        self.bytes[offset..offset + 4].try_into().unwrap()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiPointerAction {
    Down,
    Move,
    Up,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UiPointerEvent {
    pub x: f32,
    pub y: f32,
    pub action: UiPointerAction,
    pub panel_x: f32,
    pub panel_y: f32,
    pub raw_x: i32,
    pub raw_y: i32,
    pub display_x: u32,
    pub display_y: u32,
}
/// Height of the optional guest text-input keyboard overlay.
pub(crate) const KEYBOARD_HEIGHT: f32 = 96.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UiDebugInfo {
    pub raw_x: i32,
    pub raw_y: i32,
    pub display_x: u32,
    pub display_y: u32,
    pub ui_x: f32,
    pub ui_y: f32,
    pub touch_rotation: u16,
    pub output_rotation: u16,
    pub has_pointer: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UiError {
    InvalidSize,
}

impl fmt::Display for UiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSize => {
                f.write_str("overlay dimensions must be non-zero and fit in memory")
            }
        }
    }
}

impl std::error::Error for UiError {}

/// Rust-owned click state used for touch-routing diagnostics.
#[derive(Debug, Default)]
pub(crate) struct ClickState {
    down: bool,
    count: i32,
}

impl ClickState {
    pub(crate) fn completed_click(&mut self, action: UiPointerAction) -> bool {
        match action {
            UiPointerAction::Down => {
                self.down = true;
                false
            }
            UiPointerAction::Up if self.down => {
                self.down = false;
                self.count = self.count.saturating_add(1);
                true
            }
            UiPointerAction::Up | UiPointerAction::Move => false,
        }
    }

    pub(crate) fn down(&self) -> bool {
        self.down
    }

    pub(crate) fn count(&self) -> i32 {
        self.count
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct UiWidgetEvent {
    pub id: String,
    pub event: String,
    pub text: String,
    pub value: f32,
    pub checked: bool,
}

struct DualWasmRenderState {
    memory: SharedLinearMemory,
    descriptor: MemoryDescriptor,
    publisher: DrawListPublisher,
    buffers: DoubleFrameBuffer,
    cache: FrameCache,
    current: Option<FrameLease>,
    state_key: u64,
    renderer_path: Option<PathBuf>,
    renderer_error: Option<String>,
    #[cfg(feature = "wasm-ui-state")]
    renderer: Option<crate::renderer_wasm::RendererWasm>,
    #[cfg(feature = "wasm-ui-state")]
    component_frame: Option<crate::renderer_wasm::RendererFrame>,
    #[cfg(feature = "wasm-ui-state")]
    component_state_key: Option<u64>,
}

impl DualWasmRenderState {
    fn new(width: u32, height: u32, renderer_path: Option<&Path>) -> Result<Self, UiError> {
        let stride = width.checked_mul(4).ok_or(UiError::InvalidSize)?;
        let draw_list_capacity = 1024 * 1024u32;
        let framebuffer_offset = draw_list_capacity;
        let framebuffer_len = stride
            .checked_mul(height)
            .and_then(|length| length.checked_mul(2))
            .ok_or(UiError::InvalidSize)?;
        let memory_len = framebuffer_offset
            .checked_add(framebuffer_len)
            .ok_or(UiError::InvalidSize)?;
        let descriptor = MemoryDescriptor {
            protocol_version: PROTOCOL_VERSION,
            memory_len,
            draw_list_offset: 0,
            draw_list_capacity,
            framebuffer_offset,
            framebuffer_stride: stride.min(MAX_STRIDE),
            width,
            height,
            framebuffer_count: 2,
            format: FORMAT_PREMULTIPLIED_RGBA8,
        };
        descriptor
            .validate(memory_len as usize)
            .map_err(|_| UiError::InvalidSize)?;
        #[cfg(feature = "wasm-ui-state")]
        let (renderer, renderer_error) = renderer_path.map_or((None, None), |path| {
            match crate::renderer_wasm::RendererWasm::load(path, descriptor) {
                Ok(renderer) => {
                    log::info!(
                        "dual-WASM renderer loaded path={} sha256={} descriptor={}x{} stride={} memory={} draw-capacity={}",
                        path.display(),
                        renderer.artifact_sha256(),
                        descriptor.width,
                        descriptor.height,
                        descriptor.framebuffer_stride,
                        descriptor.memory_len,
                        descriptor.draw_list_capacity
                    );
                    (Some(renderer), None)
                }
                Err(error) => {
                    let error = format!("{error:#}");
                    log::warn!(
                        "dual-WASM renderer unavailable path={} descriptor={}x{} stride={} memory={} draw-capacity={}; using minimal fallback: {}",
                        path.display(),
                        descriptor.width,
                        descriptor.height,
                        descriptor.framebuffer_stride,
                        descriptor.memory_len,
                        descriptor.draw_list_capacity,
                        error
                    );
                    (None, Some(error))
                }
            }
        });
        #[cfg(not(feature = "wasm-ui-state"))]
        let renderer_error =
            renderer_path.map(|_| "binary was built without the wasm-ui-state feature".to_string());
        Ok(Self {
            memory: SharedLinearMemory::new(memory_len as usize),
            descriptor,
            publisher: DrawListPublisher::default(),
            buffers: DoubleFrameBuffer::new(width, height, stride)
                .map_err(|_| UiError::InvalidSize)?,
            cache: FrameCache::default(),
            current: None,
            state_key: 0,
            renderer_path: renderer_path.map(Path::to_path_buf),
            renderer_error,
            #[cfg(feature = "wasm-ui-state")]
            renderer,
            #[cfg(feature = "wasm-ui-state")]
            component_frame: None,
            #[cfg(feature = "wasm-ui-state")]
            component_state_key: None,
        })
    }

    #[cfg(feature = "wasm-ui-state")]
    fn render_component(
        &mut self,
        state_key: u64,
        commands: &[DrawCommand],
        dirty: DirtyRegion,
    ) -> Result<crate::renderer_wasm::RendererFrame, anyhow::Error> {
        self.renderer
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("renderer component is unavailable"))?
            .render(state_key, commands, dirty)
    }

    #[cfg(feature = "wasm-ui-state")]
    fn active_renderer_sha256(&self) -> Option<String> {
        self.renderer
            .as_ref()
            .map(|renderer| renderer.artifact_sha256().to_string())
    }

    #[cfg(not(feature = "wasm-ui-state"))]
    fn active_renderer_sha256(&self) -> Option<String> {
        None
    }

    fn render(
        &mut self,
        state_key: u64,
        commands: &[DrawCommand],
        dirty: DirtyRegion,
    ) -> Option<FrameLease> {
        let changed = self
            .publisher
            .publish_if_changed(
                state_key,
                &mut self.memory,
                self.descriptor,
                commands,
                dirty,
            )
            .ok()
            .flatten()
            .is_some();
        self.state_key = state_key;
        if self.current.is_none() || changed || self.cache.should_composite(state_key) {
            let target = self.buffers.acquire_render_target()?;
            if changed || self.current.is_none() {
                let list = self
                    .memory
                    .region(
                        self.descriptor.draw_list_offset,
                        self.descriptor.draw_list_capacity as usize,
                    )
                    .ok()?;
                let length = u32::from_le_bytes(list[8..12].try_into().ok()?) as usize;
                let draw_list = &list[..length];
                let validated =
                    crate::wasm_frame_transport::validate_draw_list(draw_list, self.descriptor)
                        .ok()?;
                self.buffers.rasterize(target, draw_list, validated).ok()?;
            }
            let ready = self.buffers.submit(target, state_key, dirty).ok()?;
            let frame = self.buffers.acquire_ready()?;
            if let Some(previous) = self.current.replace(frame) {
                let _ = self.buffers.release(previous);
            }
            let _ = ready;
        }
        self.current
    }
}

pub struct WasmUiEngine {
    width: u32,
    height: u32,
    render_path: RenderPath,
    transport: DualWasmRenderState,
    transport_layout: RefCell<Option<crate::ui_layout::LayoutTree>>,
    transport_state_key: Cell<u64>,
    pointer_target: RefCell<Option<(String, crate::ui_layout::LayoutElement)>>,
    pointer_start_y: Cell<f32>,
    pointer_start_value: Cell<f32>,
    pointer_current_value: Cell<f32>,
    widget_events: RefCell<Vec<UiWidgetEvent>>,
    render_start_logged: bool,
    render_frame_logged: bool,
    render_failure_logged: bool,
}

fn layout_element_name(element: crate::ui_layout::LayoutElement) -> &'static str {
    match element {
        crate::ui_layout::LayoutElement::Window => "Window",
        crate::ui_layout::LayoutElement::HorizontalBox => "HorizontalBox",
        crate::ui_layout::LayoutElement::VerticalBox => "VerticalBox",
        crate::ui_layout::LayoutElement::Rectangle => "Rectangle",
        crate::ui_layout::LayoutElement::Text => "Text",
        crate::ui_layout::LayoutElement::Stretch => "Stretch",
        crate::ui_layout::LayoutElement::Button => "Button",
        crate::ui_layout::LayoutElement::CheckBox => "CheckBox",
        crate::ui_layout::LayoutElement::Switch => "Switch",
        crate::ui_layout::LayoutElement::ComboBox => "ComboBox",
        crate::ui_layout::LayoutElement::Slider => "Slider",
        crate::ui_layout::LayoutElement::SpinBox => "SpinBox",
        crate::ui_layout::LayoutElement::LineEdit => "LineEdit",
        crate::ui_layout::LayoutElement::TextEdit => "TextEdit",
        crate::ui_layout::LayoutElement::Image => "Image",
        crate::ui_layout::LayoutElement::TouchArea => "TouchArea",
        crate::ui_layout::LayoutElement::ScrollView => "ScrollView",
        crate::ui_layout::LayoutElement::ListView => "ListView",
        crate::ui_layout::LayoutElement::Path => "Path",
    }
}

fn transport_layout_key(layout: &crate::ui_layout::LayoutTree, output: (usize, usize)) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    output.hash(&mut hasher);
    for node in layout.nodes() {
        node.id.hash(&mut hasher);
        node.parent.hash(&mut hasher);
        node.order.hash(&mut hasher);
        layout_element_name(node.element).hash(&mut hasher);
        node.preferred_width.map(f32::to_bits).hash(&mut hasher);
        node.preferred_height.map(f32::to_bits).hash(&mut hasher);
        node.horizontal_stretch.to_bits().hash(&mut hasher);
        node.vertical_stretch.to_bits().hash(&mut hasher);
        node.interactive.hash(&mut hasher);
        node.z_index.hash(&mut hasher);
        node.text.hash(&mut hasher);
        node.properties.text.hash(&mut hasher);
        node.properties.fill.hash(&mut hasher);
        node.properties.visible.hash(&mut hasher);
        node.properties.enabled.hash(&mut hasher);
        node.properties.checked.hash(&mut hasher);
        node.properties.focused.hash(&mut hasher);
        node.properties.minimum.map(f32::to_bits).hash(&mut hasher);
        node.properties.maximum.map(f32::to_bits).hash(&mut hasher);
        node.properties.step.map(f32::to_bits).hash(&mut hasher);
        node.properties.current_index.hash(&mut hasher);
        node.properties.items.hash(&mut hasher);
        node.properties.multiline.hash(&mut hasher);
        node.properties.caret.hash(&mut hasher);
        node.properties
            .scroll_offset
            .map(f32::to_bits)
            .hash(&mut hasher);
        node.properties
            .content_height
            .map(f32::to_bits)
            .hash(&mut hasher);
        node.properties.value.map(f32::to_bits).hash(&mut hasher);
    }
    hasher.finish()
}

fn minimal_transport_commands(
    layout: &crate::ui_layout::LayoutTree,
    output: (u32, u32),
) -> Option<Vec<DrawCommand>> {
    let snapshot = layout.layout((output.0 as usize, output.1 as usize));
    let mut commands = Vec::new();
    for placement in &snapshot.placements {
        if !placement.properties.visible.unwrap_or(true)
            || placement.rect.width <= 0.0
            || placement.rect.height <= 0.0
        {
            continue;
        }
        let visible_rect = placement
            .clip
            .and_then(|clip| placement.rect.intersection(clip))
            .unwrap_or(placement.rect);
        let rect = TransportRect {
            x: visible_rect.left.max(0.0).floor() as u32,
            y: visible_rect.top.max(0.0).floor() as u32,
            width: visible_rect.width.floor() as u32,
            height: visible_rect.height.floor() as u32,
        };
        if rect.width == 0 || rect.height == 0 {
            continue;
        }
        let text = placement
            .text
            .clone()
            .or_else(|| placement.properties.text.clone())
            .unwrap_or_default();
        match placement.element {
            crate::ui_layout::LayoutElement::Window
            | crate::ui_layout::LayoutElement::HorizontalBox
            | crate::ui_layout::LayoutElement::VerticalBox
            | crate::ui_layout::LayoutElement::Stretch => {}
            crate::ui_layout::LayoutElement::Rectangle => {
                let color = placement.properties.fill.unwrap_or([37, 54, 74, 255]);
                if color[3] != 0 {
                    commands.push(DrawCommand::Rect { rect, color });
                }
            }
            crate::ui_layout::LayoutElement::Text => {
                commands.push(DrawCommand::Text { rect, text });
            }
            crate::ui_layout::LayoutElement::Button
            | crate::ui_layout::LayoutElement::CheckBox
            | crate::ui_layout::LayoutElement::Switch => {
                let kind = match placement.element {
                    crate::ui_layout::LayoutElement::Button => ControlKind::Button,
                    crate::ui_layout::LayoutElement::CheckBox => ControlKind::CheckBox,
                    crate::ui_layout::LayoutElement::Switch => ControlKind::Switch,
                    _ => unreachable!(),
                };
                commands.push(DrawCommand::Control {
                    rect,
                    kind,
                    text,
                    checked: placement.properties.checked.unwrap_or(false),
                    enabled: placement.properties.enabled.unwrap_or(true),
                });
            }
            crate::ui_layout::LayoutElement::ComboBox => {
                commands.push(DrawCommand::ComboBox {
                    rect,
                    text,
                    items: placement.properties.items.clone(),
                    current_index: placement.properties.current_index.unwrap_or(0),
                    enabled: placement.properties.enabled.unwrap_or(true),
                });
            }
            crate::ui_layout::LayoutElement::SpinBox => {
                commands.push(DrawCommand::SpinBox {
                    rect,
                    text,
                    value: placement
                        .properties
                        .value
                        .or_else(|| placement.properties.current_index.map(|index| index as f32))
                        .unwrap_or(0.0),
                    minimum: placement.properties.minimum.unwrap_or(0.0),
                    maximum: placement.properties.maximum.unwrap_or(100.0),
                    step: placement.properties.step.unwrap_or(1.0),
                    enabled: placement.properties.enabled.unwrap_or(true),
                });
            }
            crate::ui_layout::LayoutElement::Slider => {
                commands.push(DrawCommand::Slider {
                    rect,
                    value: placement.properties.value.unwrap_or(0.0),
                    minimum: placement.properties.minimum.unwrap_or(0.0),
                    maximum: placement.properties.maximum.unwrap_or(100.0),
                    enabled: placement.properties.enabled.unwrap_or(true),
                });
            }
            crate::ui_layout::LayoutElement::LineEdit
            | crate::ui_layout::LayoutElement::TextEdit => {
                commands.push(DrawCommand::TextField {
                    rect,
                    text,
                    focused: placement.properties.focused.unwrap_or(false),
                    multiline: placement
                        .properties
                        .multiline
                        .unwrap_or(placement.element == crate::ui_layout::LayoutElement::TextEdit),
                    caret: placement.properties.caret.unwrap_or(0),
                    enabled: placement.properties.enabled.unwrap_or(true),
                });
            }
            crate::ui_layout::LayoutElement::ScrollView
            | crate::ui_layout::LayoutElement::ListView => {
                commands.push(DrawCommand::ScrollView {
                    rect,
                    offset: placement.properties.scroll_offset.unwrap_or(0.0),
                    content_height: placement
                        .properties
                        .content_height
                        .unwrap_or_else(|| scroll_content_height(layout, &snapshot, placement)),
                    list_view: placement.element == crate::ui_layout::LayoutElement::ListView,
                });
            }
            _ => {}
        }
    }
    if snapshot.placements.iter().any(|placement| {
        matches!(
            placement.element,
            crate::ui_layout::LayoutElement::LineEdit | crate::ui_layout::LayoutElement::TextEdit
        ) && placement.properties.focused.unwrap_or(false)
    }) {
        commands.push(DrawCommand::Keyboard {
            rect: TransportRect {
                x: 0,
                y: output.1.saturating_sub(KEYBOARD_HEIGHT as u32),
                width: output.0,
                height: KEYBOARD_HEIGHT.min(output.1 as f32) as u32,
            },
            text: "Q W E R T Y U I O P  A S D F G H J K L  Z X C V B N M  SPACE".into(),
        });
    }
    Some(commands)
}

fn scroll_content_height(
    layout: &crate::ui_layout::LayoutTree,
    snapshot: &crate::ui_layout::LayoutSnapshot,
    scroll: &crate::ui_layout::LayoutPlacement,
) -> f32 {
    let mut max_bottom = scroll.rect.top + scroll.rect.height;
    for child in &snapshot.placements {
        let mut parent = layout
            .nodes()
            .iter()
            .find(|node| node.id == child.id)
            .and_then(|node| node.parent.as_deref());
        let mut descendant = false;
        while let Some(parent_id) = parent {
            if parent_id == scroll.id {
                descendant = true;
                break;
            }
            parent = layout
                .nodes()
                .iter()
                .find(|node| node.id == parent_id)
                .and_then(|node| node.parent.as_deref());
        }
        if descendant {
            max_bottom = max_bottom.max(child.rect.top + child.rect.height);
        }
    }
    (max_bottom - scroll.rect.top + scroll.properties.scroll_offset.unwrap_or(0.0))
        .max(scroll.rect.height)
}

fn draw_command_rect(command: &DrawCommand) -> TransportRect {
    match command {
        DrawCommand::Rect { rect, .. }
        | DrawCommand::Text { rect, .. }
        | DrawCommand::Control { rect, .. }
        | DrawCommand::Slider { rect, .. }
        | DrawCommand::TextField { rect, .. }
        | DrawCommand::ScrollView { rect, .. }
        | DrawCommand::ComboBox { rect, .. }
        | DrawCommand::SpinBox { rect, .. }
        | DrawCommand::Keyboard { rect, .. } => *rect,
    }
}

#[cfg(feature = "wasm-ui-state")]
fn renderer_frame_has_output(
    frame: &crate::renderer_wasm::RendererFrame,
    commands: &[DrawCommand],
) -> bool {
    if commands.is_empty() {
        return true;
    }
    if !frame.dirty.is_full_redraw() && frame.dirty.len() == 0 {
        return false;
    }
    commands.iter().any(|command| {
        let rect = draw_command_rect(command);
        (rect.y..rect.bottom().min(frame.height)).any(|y| {
            (rect.x..rect.right().min(frame.width)).any(|x| {
                let offset = y as usize * frame.stride + x as usize * 4;
                offset
                    .checked_add(4)
                    .is_some_and(|end| end <= frame.bytes.len() && frame.bytes[offset + 3] != 0)
            })
        })
    })
}

impl WasmUiEngine {
    pub fn new(width: u32, height: u32) -> Result<Self, UiError> {
        Self::new_with_renderer_path(width, height, None)
    }

    pub fn new_with_renderer_path(
        width: u32,
        height: u32,
        renderer_path: Option<&Path>,
    ) -> Result<Self, UiError> {
        if width == 0 || height == 0 {
            return Err(UiError::InvalidSize);
        }
        let transport = DualWasmRenderState::new(width, height, renderer_path)?;
        let render_path = if transport.renderer_path.is_some() && {
            #[cfg(feature = "wasm-ui-state")]
            {
                transport.renderer.is_some()
            }
            #[cfg(not(feature = "wasm-ui-state"))]
            {
                false
            }
        } {
            RenderPath::DualWasmComponent(
                renderer_path
                    .expect("renderer path checked above")
                    .to_path_buf(),
            )
        } else {
            RenderPath::DualWasmMinimal
        };
        Ok(Self {
            width,
            height,
            render_path,
            transport,
            transport_layout: RefCell::new(None),
            transport_state_key: Cell::new(0),
            pointer_target: RefCell::new(None),
            pointer_start_y: Cell::new(0.0),
            pointer_start_value: Cell::new(0.0),
            pointer_current_value: Cell::new(0.0),
            widget_events: RefCell::new(Vec::new()),
            render_start_logged: false,
            render_frame_logged: false,
            render_failure_logged: false,
        })
    }

    pub fn new_with_render_path(
        width: u32,
        height: u32,
        render_path: RenderPath,
    ) -> Result<Self, UiError> {
        match render_path {
            RenderPath::DualWasmMinimal => Self::new(width, height),
            RenderPath::DualWasmComponent(path) => {
                Self::new_with_renderer_path(width, height, Some(&path))
            }
        }
    }

    pub fn set_layout(&self, layout: &crate::ui_layout::LayoutTree, output: (usize, usize)) {
        *self.transport_layout.borrow_mut() = Some(layout.clone());
        self.transport_state_key
            .set(transport_layout_key(layout, output));
    }

    pub fn set_transport_state_key(&self, state_key: u64) {
        self.transport_state_key.set(state_key);
    }

    pub fn render_path(&self) -> RenderPath {
        self.render_path.clone()
    }
    pub fn renderer_runtime_info(&self) -> RendererRuntimeInfo {
        match &self.render_path {
            RenderPath::DualWasmMinimal => RendererRuntimeInfo {
                configured_path: self.transport.renderer_path.clone(),
                active_path: None,
                active_sha256: None,
                mode: "dual-wasm-minimal-fallback",
                error: self.transport.renderer_error.clone(),
            },
            RenderPath::DualWasmComponent(path) => RendererRuntimeInfo {
                configured_path: Some(path.clone()),
                active_path: Some(path.clone()),
                active_sha256: self.transport.active_renderer_sha256(),
                mode: "dual-wasm-component",
                error: None,
            },
        }
    }

    pub fn with_rendered_frame<R>(&mut self, f: impl FnOnce(RenderedFrame<'_>) -> R) -> Option<R> {
        let layout = self.transport_layout.borrow();
        let layout = layout.as_ref()?;
        let commands = minimal_transport_commands(layout, (self.width, self.height))?;
        let state_key = self.transport_state_key.get();
        if !self.render_start_logged {
            log::info!(
                "dual-WASM render started mode={} configured={} output={}x{} commands={} state-key={}",
                self.renderer_runtime_info().mode,
                self.transport
                    .renderer_path
                    .as_deref()
                    .map(Path::display)
                    .map(|display| display.to_string())
                    .unwrap_or_else(|| "<none>".into()),
                self.width,
                self.height,
                commands.len(),
                state_key
            );
            self.render_start_logged = true;
        }
        let mut dirty = DirtyRegion::empty();
        for command in &commands {
            if dirty.push(draw_command_rect(command)).is_err() {
                dirty = DirtyRegion::full();
                break;
            }
        }
        if commands.is_empty() {
            dirty = DirtyRegion::full();
        }
        if self.transport.current.is_none() || self.transport.state_key != state_key {
            dirty = DirtyRegion::full();
        }
        #[cfg(feature = "wasm-ui-state")]
        if self.transport.renderer.is_some() {
            if self.transport.component_state_key == Some(state_key) {
                if let Some(frame) = self.transport.component_frame.as_ref() {
                    return Some(f(RenderedFrame {
                        width: frame.width,
                        height: frame.height,
                        dirty: frame.dirty,
                        bytes: &frame.bytes,
                        stride: frame.stride,
                    }));
                }
            }
            match self.transport.render_component(state_key, &commands, dirty) {
                Ok(frame) if renderer_frame_has_output(&frame, &commands) => {
                    if !self.render_frame_logged {
                        log::info!(
                            "dual-WASM renderer frame ready path={} frame-id={} output={}x{} dirty-full={} dirty-rects={}",
                            self.transport
                                .renderer_path
                                .as_deref()
                                .map(Path::display)
                                .map(|display| display.to_string())
                                .unwrap_or_else(|| "<unknown>".into()),
                            frame.frame_id,
                            frame.width,
                            frame.height,
                            frame.dirty.is_full_redraw(),
                            frame.dirty.len()
                        );
                        self.render_frame_logged = true;
                    }
                    self.transport.component_state_key = Some(state_key);
                    self.transport.component_frame = Some(frame);
                    let frame = self
                        .transport
                        .component_frame
                        .as_ref()
                        .expect("cached component frame");
                    return Some(f(RenderedFrame {
                        width: frame.width,
                        height: frame.height,
                        dirty: frame.dirty,
                        bytes: &frame.bytes,
                        stride: frame.stride,
                    }));
                }
                Ok(frame) => {
                    let error = format!(
                        "renderer returned no visible output (frame_id={}, commands={}, dirty_full={}, dirty_rects={})",
                        frame.frame_id,
                        commands.len(),
                        frame.dirty.is_full_redraw(),
                        frame.dirty.len()
                    );
                    log::warn!(
                        "dual-WASM renderer {} failed validation; using minimal fallback: {}",
                        self.transport
                            .renderer_path
                            .as_deref()
                            .map(Path::display)
                            .map(|display| display.to_string())
                            .unwrap_or_else(|| "<unknown>".into()),
                        error
                    );
                    self.transport.renderer_error = Some(error);
                    self.transport.renderer = None;
                    self.transport.component_frame = None;
                    self.transport.component_state_key = None;
                    self.render_path = RenderPath::DualWasmMinimal;
                }
                Err(error) => {
                    let error = format!("{error:#}");
                    log::warn!(
                        "dual-WASM renderer {} failed; using minimal fallback: {}",
                        self.transport
                            .renderer_path
                            .as_deref()
                            .map(Path::display)
                            .map(|display| display.to_string())
                            .unwrap_or_else(|| "<unknown>".into()),
                        error
                    );
                    self.transport.renderer_error = Some(error);
                    self.transport.renderer = None;
                    self.transport.component_frame = None;
                    self.transport.component_state_key = None;
                    self.render_path = RenderPath::DualWasmMinimal;
                }
            }
        }
        let Some(lease) = self.transport.render(state_key, &commands, dirty) else {
            if !self.render_failure_logged {
                log::warn!(
                    "dual-WASM minimal renderer produced no frame mode={} output={}x{} commands={} state-key={}",
                    self.renderer_runtime_info().mode,
                    self.width,
                    self.height,
                    commands.len(),
                    state_key
                );
                self.render_failure_logged = true;
            }
            return None;
        };
        let bytes = match self.transport.buffers.pixels(lease) {
            Ok(bytes) => bytes,
            Err(error) => {
                if !self.render_failure_logged {
                    log::warn!(
                        "dual-WASM minimal renderer frame read failed mode={} output={}x{}: {}",
                        self.renderer_runtime_info().mode,
                        self.width,
                        self.height,
                        error
                    );
                    self.render_failure_logged = true;
                }
                return None;
            }
        };
        if !self.render_frame_logged {
            log::info!(
                "dual-WASM minimal renderer frame ready output={}x{} dirty-full={} dirty-rects={}",
                self.width,
                self.height,
                dirty.is_full_redraw(),
                dirty.len()
            );
            self.render_frame_logged = true;
        }
        Some(f(RenderedFrame {
            width: self.width,
            height: self.height,
            dirty,
            bytes,
            stride: self.width as usize * 4,
        }))
    }

    /// Pointer routing remains guest-owned, while basic control callbacks are normalized without
    /// depending on a native renderer.
    pub fn dispatch_pointer(&self, event: &UiPointerEvent) {
        let layout = self.transport_layout.borrow();
        let Some(layout) = layout.as_ref() else {
            return;
        };
        match event.action {
            UiPointerAction::Down => {
                let snapshot = layout.layout((self.width as usize, self.height as usize));
                let target = if self.keyboard_visible()
                    && event.y >= self.height as f32 - KEYBOARD_HEIGHT.min(self.height as f32)
                {
                    Some((
                        "__keyboard__".to_string(),
                        crate::ui_layout::LayoutElement::Text,
                    ))
                } else {
                    snapshot
                        .hit_test_placement(event.x, event.y)
                        .filter(|placement| {
                            placement.pointer_policy != crate::ui_layout::PointerPolicy::PassThrough
                        })
                        .map(|placement| {
                            let mut id = placement.id.clone();
                            let mut element = placement.element;
                            let mut parent = layout
                                .nodes()
                                .iter()
                                .find(|node| node.id == id)
                                .and_then(|node| node.parent.clone());
                            while let Some(parent_id) = parent {
                                let Some(parent_node) =
                                    layout.nodes().iter().find(|node| node.id == parent_id)
                                else {
                                    break;
                                };
                                if matches!(
                                    parent_node.element,
                                    crate::ui_layout::LayoutElement::ScrollView
                                        | crate::ui_layout::LayoutElement::ListView
                                ) {
                                    id = parent_node.id.clone();
                                    element = parent_node.element;
                                    break;
                                }
                                parent = parent_node.parent.clone();
                            }
                            (id, element)
                        })
                };
                if let Some((id, _)) = &target {
                    if let Some(placement) = snapshot
                        .placements
                        .iter()
                        .find(|placement| placement.id == *id)
                    {
                        self.pointer_start_value.set(
                            placement
                                .properties
                                .value
                                .or(placement.properties.scroll_offset)
                                .unwrap_or(0.0),
                        );
                        self.pointer_current_value
                            .set(self.pointer_start_value.get());
                    }
                }
                self.pointer_start_y.set(event.y);
                *self.pointer_target.borrow_mut() = target;
            }
            UiPointerAction::Move => {
                let Some((id, element)) = self.pointer_target.borrow().clone() else {
                    return;
                };
                let snapshot = layout.layout((self.width as usize, self.height as usize));
                let Some(placement) = snapshot
                    .placements
                    .iter()
                    .find(|placement| placement.id == id)
                else {
                    return;
                };
                let value = match element {
                    crate::ui_layout::LayoutElement::Slider => {
                        let minimum = placement.properties.minimum.unwrap_or(0.0);
                        let maximum = placement.properties.maximum.unwrap_or(100.0);
                        let span = placement.rect.width.max(1.0);
                        let raw = minimum
                            + ((event.x - placement.rect.left) / span).clamp(0.0, 1.0)
                                * (maximum - minimum);
                        let step = placement.properties.step.unwrap_or(0.0);
                        if step > 0.0 {
                            minimum + ((raw - minimum) / step).round() * step
                        } else {
                            raw
                        }
                    }
                    crate::ui_layout::LayoutElement::ScrollView
                    | crate::ui_layout::LayoutElement::ListView => {
                        let max_offset =
                            (placement.properties.content_height.unwrap_or_else(|| {
                                scroll_content_height(layout, &snapshot, placement)
                            }) - placement.rect.height)
                                .max(0.0);
                        (self.pointer_start_value.get() + self.pointer_start_y.get() - event.y)
                            .clamp(0.0, max_offset)
                    }
                    _ => return,
                };
                self.pointer_current_value.set(value);
                self.widget_events.borrow_mut().push(UiWidgetEvent {
                    id,
                    event: if matches!(element, crate::ui_layout::LayoutElement::Slider) {
                        "changed"
                    } else {
                        "scrolled"
                    }
                    .into(),
                    text: String::new(),
                    value,
                    checked: false,
                });
            }
            UiPointerAction::Up => {
                let target = self.pointer_target.borrow_mut().take();
                let Some((id, element)) = target else {
                    return;
                };
                if id == "__keyboard__" {
                    let key = if event.x < self.width as f32 * 0.12 {
                        " "
                    } else {
                        "a"
                    };
                    if let Some(field_id) = layout
                        .layout((self.width as usize, self.height as usize))
                        .placements
                        .into_iter()
                        .find(|placement| {
                            matches!(
                                placement.element,
                                crate::ui_layout::LayoutElement::LineEdit
                                    | crate::ui_layout::LayoutElement::TextEdit
                            ) && placement.properties.focused.unwrap_or(false)
                        })
                        .map(|placement| placement.id)
                    {
                        self.widget_events.borrow_mut().push(UiWidgetEvent {
                            id: field_id,
                            event: "text-input".into(),
                            text: key.into(),
                            value: 0.0,
                            checked: false,
                        });
                    }
                    return;
                }
                let snapshot = layout.layout((self.width as usize, self.height as usize));
                let Some(placement) = snapshot
                    .placements
                    .iter()
                    .find(|placement| placement.id == id)
                else {
                    return;
                };
                let (event_name, value) = match element {
                    crate::ui_layout::LayoutElement::Button => {
                        ("clicked", placement.properties.value.unwrap_or(0.0))
                    }
                    crate::ui_layout::LayoutElement::CheckBox
                    | crate::ui_layout::LayoutElement::Switch => {
                        ("toggled", placement.properties.value.unwrap_or(0.0))
                    }
                    crate::ui_layout::LayoutElement::ComboBox => {
                        let count = placement.properties.items.len() as i32;
                        let current = placement.properties.current_index.unwrap_or(0);
                        (
                            "selected",
                            if count > 0 {
                                ((current + 1).rem_euclid(count)) as f32
                            } else {
                                current as f32
                            },
                        )
                    }
                    crate::ui_layout::LayoutElement::SpinBox => {
                        let minimum = placement.properties.minimum.unwrap_or(f32::MIN);
                        let maximum = placement.properties.maximum.unwrap_or(f32::MAX);
                        let step = placement
                            .properties
                            .step
                            .unwrap_or(1.0)
                            .abs()
                            .max(f32::EPSILON);
                        let current = placement
                            .properties
                            .value
                            .or_else(|| {
                                placement.properties.current_index.map(|index| index as f32)
                            })
                            .unwrap_or(minimum);
                        ("edited", (current + step).clamp(minimum, maximum))
                    }
                    crate::ui_layout::LayoutElement::Slider => {
                        ("changed", self.pointer_current_value.get())
                    }
                    crate::ui_layout::LayoutElement::LineEdit
                    | crate::ui_layout::LayoutElement::TextEdit => {
                        ("focused", placement.properties.value.unwrap_or(0.0))
                    }
                    crate::ui_layout::LayoutElement::ScrollView
                    | crate::ui_layout::LayoutElement::ListView => {
                        ("scrolled", self.pointer_current_value.get())
                    }
                    _ => return,
                };
                self.widget_events.borrow_mut().push(UiWidgetEvent {
                    id,
                    event: event_name.into(),
                    text: String::new(),
                    value,
                    checked: !placement.properties.checked.unwrap_or(false),
                });
            }
        }
    }

    pub fn keyboard_visible(&self) -> bool {
        self.transport_layout
            .borrow()
            .as_ref()
            .is_some_and(|layout| {
                layout.nodes().iter().any(|node| {
                    matches!(
                        node.element,
                        crate::ui_layout::LayoutElement::LineEdit
                            | crate::ui_layout::LayoutElement::TextEdit
                    ) && node.properties.focused.unwrap_or(false)
                })
            })
    }

    pub fn drain_widget_events(&self) -> Vec<UiWidgetEvent> {
        std::mem::take(&mut *self.widget_events.borrow_mut())
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Result<(), UiError> {
        if width == 0 || height == 0 {
            return Err(UiError::InvalidSize);
        }
        if self.width == width && self.height == height {
            return Ok(());
        }
        self.width = width;
        self.height = height;
        let renderer_path = self.transport.renderer_path.clone();
        self.transport = DualWasmRenderState::new(width, height, renderer_path.as_deref())?;
        #[cfg(feature = "wasm-ui-state")]
        if let (Some(path), Some(_renderer)) =
            (renderer_path.as_ref(), self.transport.renderer.as_ref())
        {
            self.render_path = RenderPath::DualWasmComponent(path.clone());
        } else {
            self.render_path = RenderPath::DualWasmMinimal;
        }
        #[cfg(not(feature = "wasm-ui-state"))]
        {
            self.render_path = RenderPath::DualWasmMinimal;
        }
        self.transport_layout.borrow_mut().take();
        self.transport_state_key.set(0);
        self.pointer_target.borrow_mut().take();
        self.pointer_start_y.set(0.0);
        self.pointer_start_value.set(0.0);
        self.pointer_current_value.set(0.0);
        self.widget_events.borrow_mut().clear();
        self.render_start_logged = false;
        self.render_frame_logged = false;
        self.render_failure_logged = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui_layout::{LayoutElement, LayoutNode, LayoutTree};

    #[test]
    fn minimal_transport_is_the_only_render_path() {
        let engine = WasmUiEngine::new(32, 16).expect("create dual-WASM engine");
        assert_eq!(engine.render_path(), RenderPath::DualWasmMinimal);
    }

    #[test]
    fn supported_rectangles_render_without_native_fallback() {
        let mut engine = WasmUiEngine::new(32, 16).expect("create dual-WASM engine");
        let layout = LayoutTree::new(vec![
            LayoutNode::window("root"),
            LayoutNode {
                id: "rect".into(),
                parent: Some("root".into()),
                order: 0,
                element: LayoutElement::Rectangle,
                preferred_width: Some(8.0),
                preferred_height: Some(4.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: false,
                z_index: 0,
                text: None,
                properties: crate::ui_layout::LayoutProperties {
                    fill: Some([1, 2, 3, 255]),
                    ..Default::default()
                },
            },
        ])
        .expect("valid rectangle layout");
        engine.set_layout(&layout, (32, 16));
        engine.with_rendered_frame(|frame| {
            assert_eq!(frame.rgba(0, 0), [1, 2, 3, 255]);
            assert_eq!(frame.rgba(31, 15), [0, 0, 0, 0]);
        });
    }

    #[test]
    fn production_layout_nodes_lower_to_visible_rectangles() {
        let mut engine = WasmUiEngine::new(32, 16).expect("create dual-WASM engine");
        let layout = LayoutTree::new(vec![
            LayoutNode::window("root"),
            LayoutNode {
                id: "text".into(),
                parent: Some("root".into()),
                order: 0,
                element: LayoutElement::Text,
                preferred_width: Some(8.0),
                preferred_height: Some(4.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: false,
                z_index: 0,
                text: Some("production".into()),
                properties: Default::default(),
            },
            LayoutNode {
                id: "button".into(),
                parent: Some("root".into()),
                order: 1,
                element: LayoutElement::Button,
                preferred_width: Some(8.0),
                preferred_height: Some(4.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 1,
                text: Some("Apply".into()),
                properties: Default::default(),
            },
        ])
        .expect("valid production-like layout");
        engine.set_layout(&layout, (32, 16));
        assert!(engine
            .with_rendered_frame(|frame| {
                assert!((0..frame.height as usize)
                    .flat_map(|y| (0..frame.width as usize).map(move |x| frame.rgba(x, y)))
                    .any(|pixel| pixel[3] > 0));
            })
            .is_some());
    }

    #[test]
    fn rejects_empty_dimensions() {
        assert!(matches!(
            WasmUiEngine::new(0, 100),
            Err(UiError::InvalidSize)
        ));
        assert!(matches!(
            WasmUiEngine::new(100, 0),
            Err(UiError::InvalidSize)
        ));
    }

    #[test]
    fn interactive_widgets_route_slider_scroll_focus_and_keyboard() {
        let mut engine = WasmUiEngine::new(32, 32).expect("create engine");
        let slider = LayoutNode {
            id: "slider".into(),
            parent: Some("root".into()),
            order: 0,
            element: LayoutElement::Slider,
            preferred_width: Some(32.0),
            preferred_height: Some(8.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: None,
            properties: crate::ui_layout::LayoutProperties {
                value: Some(10.0),
                minimum: Some(0.0),
                maximum: Some(100.0),
                ..Default::default()
            },
        };
        let scroll = LayoutNode {
            id: "scroll".into(),
            parent: Some("root".into()),
            order: 1,
            element: LayoutElement::ScrollView,
            preferred_width: Some(32.0),
            preferred_height: Some(16.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: None,
            properties: crate::ui_layout::LayoutProperties {
                content_height: Some(48.0),
                ..Default::default()
            },
        };
        let row = LayoutNode {
            id: "row".into(),
            parent: Some("scroll".into()),
            order: 0,
            element: LayoutElement::Text,
            preferred_width: Some(32.0),
            preferred_height: Some(48.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: false,
            z_index: 0,
            text: Some("content".into()),
            properties: Default::default(),
        };
        let field = LayoutNode {
            id: "field".into(),
            parent: Some("root".into()),
            order: 2,
            element: LayoutElement::LineEdit,
            preferred_width: Some(32.0),
            preferred_height: Some(8.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 2,
            text: Some("edit".into()),
            properties: crate::ui_layout::LayoutProperties {
                focused: Some(true),
                ..Default::default()
            },
        };
        let layout = LayoutTree::new(vec![LayoutNode::window("root"), slider, scroll, row, field])
            .expect("valid interactive layout");
        engine.set_layout(&layout, (32, 32));
        let event = |x, y, action| UiPointerEvent {
            x,
            y,
            action,
            panel_x: 0.0,
            panel_y: 0.0,
            raw_x: 0,
            raw_y: 0,
            display_x: 0,
            display_y: 0,
        };
        engine.dispatch_pointer(&event(24.0, 4.0, UiPointerAction::Down));
        engine.dispatch_pointer(&event(24.0, 4.0, UiPointerAction::Move));
        assert!(engine
            .drain_widget_events()
            .iter()
            .any(|event| event.id == "slider" && event.event == "changed" && event.value > 50.0));
        engine.dispatch_pointer(&event(4.0, 12.0, UiPointerAction::Down));
        engine.dispatch_pointer(&event(4.0, 2.0, UiPointerAction::Move));
        assert!(engine
            .drain_widget_events()
            .iter()
            .any(|event| event.id == "scroll" && event.event == "scrolled" && event.value > 0.0));
        assert!(engine.keyboard_visible());
        assert!(engine
            .with_rendered_frame(|frame| frame.rgba(0, 31)[3] > 0)
            .unwrap_or(false));
    }

    #[test]
    fn click_state_counts_completed_taps_monotonically() {
        let mut state = ClickState::default();
        assert!(!state.completed_click(UiPointerAction::Up));
        for expected in 1..=3 {
            assert!(!state.completed_click(UiPointerAction::Down));
            assert!(!state.completed_click(UiPointerAction::Move));
            assert!(state.completed_click(UiPointerAction::Up));
            assert_eq!(state.count(), expected);
        }
    }

    #[test]
    fn widget_event_names_and_spin_state_match_guest_contract() {
        let mut engine = WasmUiEngine::new(32, 16).expect("create engine");
        let layout = LayoutTree::new(vec![
            LayoutNode::window("root"),
            LayoutNode {
                id: "combo".into(),
                parent: Some("root".into()),
                order: 0,
                element: LayoutElement::ComboBox,
                preferred_width: Some(16.0),
                preferred_height: Some(8.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 1,
                text: None,
                properties: crate::ui_layout::LayoutProperties {
                    items: vec!["One".into(), "Two".into()],
                    current_index: Some(0),
                    ..Default::default()
                },
            },
            LayoutNode {
                id: "spin".into(),
                parent: Some("root".into()),
                order: 1,
                element: LayoutElement::SpinBox,
                preferred_width: Some(16.0),
                preferred_height: Some(8.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 1,
                text: None,
                properties: crate::ui_layout::LayoutProperties {
                    minimum: Some(0.0),
                    maximum: Some(10.0),
                    step: Some(1.0),
                    current_index: Some(1),
                    ..Default::default()
                },
            },
        ])
        .expect("valid widget layout");
        engine.set_layout(&layout, (32, 16));
        let event = |x, y| UiPointerEvent {
            x,
            y,
            action: UiPointerAction::Down,
            panel_x: x,
            panel_y: y,
            raw_x: x as i32,
            raw_y: y as i32,
            display_x: x as u32,
            display_y: y as u32,
        };
        engine.dispatch_pointer(&event(4.0, 4.0));
        engine.dispatch_pointer(&UiPointerEvent {
            action: UiPointerAction::Up,
            ..event(4.0, 4.0)
        });
        engine.dispatch_pointer(&event(4.0, 12.0));
        engine.dispatch_pointer(&UiPointerEvent {
            action: UiPointerAction::Up,
            ..event(4.0, 12.0)
        });
        let events = engine.drain_widget_events();
        assert!(events
            .iter()
            .any(|event| event.id == "combo" && event.event == "selected" && event.value == 1.0));
        assert!(events
            .iter()
            .any(|event| event.id == "spin" && event.event == "edited" && event.value == 2.0));
    }

    #[test]
    fn focused_text_field_routes_keyboard_input_across_frames() {
        let mut engine = WasmUiEngine::new(64, 160).expect("create engine");
        let layout = LayoutTree::new(vec![
            LayoutNode::window("root"),
            LayoutNode {
                id: "field".into(),
                parent: Some("root".into()),
                order: 0,
                element: LayoutElement::LineEdit,
                preferred_width: Some(64.0),
                preferred_height: Some(32.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 1,
                text: Some(String::new()),
                properties: crate::ui_layout::LayoutProperties {
                    focused: Some(true),
                    caret: Some(0),
                    ..Default::default()
                },
            },
        ])
        .expect("valid text field layout");
        engine.set_layout(&layout, (64, 160));
        let keyboard_event = |x, action| UiPointerEvent {
            x,
            y: 120.0,
            action,
            panel_x: x,
            panel_y: 120.0,
            raw_x: x as i32,
            raw_y: 120,
            display_x: x as u32,
            display_y: 120,
        };
        engine.dispatch_pointer(&keyboard_event(32.0, UiPointerAction::Down));
        engine.dispatch_pointer(&keyboard_event(32.0, UiPointerAction::Up));
        assert!(engine
            .drain_widget_events()
            .iter()
            .any(|event| event.id == "field" && event.event == "text-input" && event.text == "a"));
        for _ in 0..3 {
            assert!(engine
                .with_rendered_frame(|frame| frame.rgba(0, 64)[3] > 0)
                .is_some());
        }
    }

    #[test]
    fn unavailable_renderer_uses_minimal_fallback_and_reports_configuration() {
        let path = std::env::temp_dir().join("aa-proxy-missing-renderer.wasm");
        let engine =
            WasmUiEngine::new_with_renderer_path(32, 16, Some(&path)).expect("fallback engine");
        assert_eq!(engine.render_path(), RenderPath::DualWasmMinimal);
        let info = engine.renderer_runtime_info();
        assert_eq!(info.configured_path, Some(path));
        assert_eq!(info.active_path, None);
        assert_eq!(info.mode, "dual-wasm-minimal-fallback");
        assert!(info
            .error
            .as_deref()
            .is_some_and(|error| error.contains("does not exist")));

        let layout = LayoutTree::new(vec![
            LayoutNode::window("root"),
            LayoutNode {
                id: "rect".into(),
                parent: Some("root".into()),
                order: 0,
                element: LayoutElement::Rectangle,
                preferred_width: Some(8.0),
                preferred_height: Some(4.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: false,
                z_index: 0,
                text: None,
                properties: crate::ui_layout::LayoutProperties {
                    fill: Some([1, 2, 3, 255]),
                    ..Default::default()
                },
            },
        ])
        .expect("valid fallback layout");
        let mut engine = engine;
        engine.set_layout(&layout, (32, 16));
        assert_eq!(
            engine.with_rendered_frame(|frame| frame.rgba(0, 0)),
            Some([1, 2, 3, 255])
        );
    }

    #[cfg(feature = "wasm-ui-state")]
    #[test]
    fn renderer_no_output_is_rejected_before_composition() {
        let frame = crate::renderer_wasm::RendererFrame {
            frame_id: 1,
            width: 8,
            height: 4,
            stride: 32,
            dirty: DirtyRegion::full(),
            bytes: vec![0; 8 * 4 * 4],
        };
        let commands = [DrawCommand::Rect {
            rect: TransportRect {
                x: 1,
                y: 1,
                width: 2,
                height: 2,
            },
            color: [1, 2, 3, 255],
        }];
        assert!(!renderer_frame_has_output(&frame, &commands));
        let mut visible = frame.clone();
        visible.bytes[visible.stride * 2 + 2 * 4 + 3] = 255;
        assert!(renderer_frame_has_output(&visible, &commands));
    }

    #[cfg(feature = "wasm-ui-state")]
    #[test]
    fn production_renderer_component_renders_production_layout() {
        let Some(path) = std::env::var_os("SLINT_WASM_RENDERER") else {
            return;
        };
        let path = PathBuf::from(path);
        let mut engine =
            WasmUiEngine::new_with_renderer_path(1280, 720, Some(&path)).expect("load renderer");
        assert_eq!(
            engine.render_path(),
            RenderPath::DualWasmComponent(path.clone())
        );
        let layout = LayoutTree::new(vec![
            LayoutNode::window("root"),
            LayoutNode {
                id: "unsupported-image".into(),
                parent: Some("root".into()),
                order: 0,
                element: LayoutElement::Image,
                preferred_width: Some(320.0),
                preferred_height: Some(64.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: false,
                z_index: 0,
                text: None,
                properties: Default::default(),
            },
            LayoutNode {
                id: "status".into(),
                parent: Some("root".into()),
                order: 1,
                element: LayoutElement::Text,
                preferred_width: Some(320.0),
                preferred_height: Some(48.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: false,
                z_index: 0,
                text: Some("Vehicle status".into()),
                properties: Default::default(),
            },
            LayoutNode {
                id: "apply".into(),
                parent: Some("root".into()),
                order: 2,
                element: LayoutElement::Button,
                preferred_width: Some(320.0),
                preferred_height: Some(48.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 1,
                text: Some("Apply".into()),
                properties: Default::default(),
            },
            LayoutNode {
                id: "check".into(),
                parent: Some("root".into()),
                order: 3,
                element: LayoutElement::CheckBox,
                preferred_width: Some(320.0),
                preferred_height: Some(48.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 2,
                text: Some("Check".into()),
                properties: crate::ui_layout::LayoutProperties {
                    checked: Some(true),
                    ..Default::default()
                },
            },
            LayoutNode {
                id: "switch".into(),
                parent: Some("root".into()),
                order: 4,
                element: LayoutElement::Switch,
                preferred_width: Some(320.0),
                preferred_height: Some(48.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 3,
                text: Some("Switch".into()),
                properties: crate::ui_layout::LayoutProperties {
                    checked: Some(true),
                    ..Default::default()
                },
            },
        ])
        .expect("valid production-like layout");
        engine.set_layout(&layout, (1280, 720));
        engine
            .with_rendered_frame(|frame| {
                assert_eq!((frame.width, frame.height), (1280, 720));
                let has_alpha = |x: usize, y: usize, width: usize, height: usize| {
                    (y..(y + height).min(frame.height as usize)).any(|row| {
                        (x..(x + width).min(frame.width as usize))
                            .any(|column| frame.rgba(column, row)[3] != 0)
                    })
                };
                assert!(has_alpha(0, 64, 320, 48), "text command must be visible");
                assert!(has_alpha(0, 112, 320, 48), "button command must be visible");
                assert!(
                    has_alpha(0, 160, 320, 48),
                    "checkbox command must be visible"
                );
                assert!(has_alpha(0, 208, 320, 48), "switch command must be visible");
                assert_eq!(frame.rgba(1279, 719), [0, 0, 0, 0]);
            })
            .expect("renderer must publish a visible frame");
        assert_eq!(engine.renderer_runtime_info().mode, "dual-wasm-component");
    }

    #[test]
    fn resize_recreates_renderer_transport_dimensions() {
        let mut engine = WasmUiEngine::new(32, 16).expect("create engine");
        let layout = LayoutTree::new(vec![LayoutNode::window("root")]).expect("valid layout");
        engine.set_layout(&layout, (32, 16));
        assert!(engine
            .with_rendered_frame(|frame| (frame.width, frame.height))
            .is_some());
        engine.resize(12, 7).expect("resize");
        engine.set_layout(&layout, (12, 7));
        assert_eq!(
            engine.with_rendered_frame(|frame| (frame.width, frame.height)),
            Some((12, 7))
        );
    }
}
