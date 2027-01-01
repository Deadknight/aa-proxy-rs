//! Generic Slint UI host for the optional WASM layout guest.
//!
//! The guest owns UI state and event logic. This module only renders the validated
//! layout model through Slint's software renderer; DRM/KMS, touch transport,
//! coordinate transforms, hit testing, and transparent pass-through stay native.

use crate::ui_assets::GuestAssetRegistry;
use i_slint_core::renderer::RendererSealed;
use slint::platform::software_renderer::{
    MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType,
};
use slint::platform::{Platform, PlatformError, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, ModelRc, PhysicalSize, VecModel};
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::rc::Rc;

slint::include_modules!();

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UiState {
    /// Guest-owned layout tree. No layout means no overlay is rendered.
    pub layout: Option<crate::ui_layout::LayoutTree>,
    pub click_count: i32,
    pub debug_overlay: Option<UiDebugInfo>,
}

/// One rendered offscreen frame. Pixels are premultiplied RGBA, row-major, in the same order as
/// Slint's software renderer (`red`, `green`, `blue`, `alpha` bytes).
#[derive(Clone, Debug)]
pub struct RenderedOverlay {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<PremultipliedRgbaColor>,
}

impl RenderedOverlay {
    pub fn rgba_premultiplied_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.pixels.len() * 4);
        for pixel in &self.pixels {
            bytes.extend_from_slice(&[pixel.red, pixel.green, pixel.blue, pixel.alpha]);
        }
        bytes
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
    Platform(String),
    Component(String),
    WindowAdapterUnavailable,
}

impl fmt::Display for UiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSize => {
                f.write_str("overlay dimensions must be non-zero and fit in memory")
            }
            Self::Platform(err) => write!(f, "Slint platform unavailable: {err}"),
            Self::Component(err) => write!(f, "failed to create Slint component: {err}"),
            Self::WindowAdapterUnavailable => {
                f.write_str("Slint did not create the offscreen software renderer window")
            }
        }
    }
}

impl std::error::Error for UiError {}

thread_local! {
    static LAST_WINDOW: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
    static PLATFORM_STATE: OnceCell<Result<(), String>> = const { OnceCell::new() };
}

struct OffscreenPlatform;

impl Platform for OffscreenPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        LAST_WINDOW.with(|slot| *slot.borrow_mut() = Some(window.clone()));
        Ok(window)
    }
}

fn ensure_platform() -> Result<(), UiError> {
    PLATFORM_STATE.with(|state| {
        let result = state.get_or_init(|| {
            slint::platform::set_platform(Box::new(OffscreenPlatform))
                .map_err(|err| err.to_string())
        });
        match result {
            Ok(()) => Ok(()),
            Err(err) => Err(UiError::Platform(err.clone())),
        }
    })
}

/// Rust-owned click state used by the host for touch routing diagnostics.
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

/// Generic Slint host driven by a guest-owned [`crate::ui_layout::LayoutTree`].
/// The root `Window` fills the output and the guest's item tree is rendered by Slint.
#[derive(Clone, Debug, PartialEq)]
pub struct UiWidgetEvent {
    pub id: String,
    pub event: String,
    pub text: String,
    pub value: f32,
    pub checked: bool,
}

pub struct WasmUiEngine {
    ui: WasmHost,
    window: Rc<MinimalSoftwareWindow>,
    width: u32,
    pixels: Vec<PremultipliedRgbaColor>,
    frame: RenderedOverlay,
    widget_events: Rc<RefCell<Vec<UiWidgetEvent>>>,
    loaded_font: Option<PathBuf>,
    attempted_font: Option<PathBuf>,
    image_cache: RefCell<HashMap<PathBuf, slint::Image>>,
    keyboard_targets: RefCell<Vec<(String, crate::ui_layout::LayoutRect, i32)>>,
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

fn color(value: [u8; 4]) -> slint::Color {
    slint::Color::from_argb_u8(value[3], value[0], value[1], value[2])
}

fn sort_render_placements(placements: &mut [crate::ui_layout::LayoutPlacement]) {
    placements.sort_by_key(|placement| placement.z_index);
}
pub(crate) const KEYBOARD_HEIGHT: f32 = 220.0;

fn keyboard_key_at(width: u32, height: u32, x: f32, y: f32) -> Option<&'static str> {
    let top = height as f32 - KEYBOARD_HEIGHT;
    if width == 0 || height == 0 || x < 0.0 || y < top || x >= width as f32 || y >= height as f32 {
        return None;
    }
    let row_height = KEYBOARD_HEIGHT / 5.0;
    let row = ((y - top) / row_height).floor() as usize;
    let (keys, count): (&[&str], usize) = match row {
        0 => (&["1", "2", "3", "4", "5", "6", "7", "8", "9", "0"], 10),
        1 => (&["q", "w", "e", "r", "t", "y", "u", "i", "o", "p"], 10),
        2 => (&["a", "s", "d", "f", "g", "h", "j", "k", "l"], 9),
        3 => (&["z", "x", "c", "v", "b", "n", "m"], 7),
        4 => (&["BACKSPACE", " ", "ENTER", "CLOSE"], 4),
        _ => return None,
    };
    let column = ((x / width as f32) * count as f32).floor() as usize;
    keys.get(column).copied()
}

impl WasmUiEngine {
    pub fn new(width: u32, height: u32) -> Result<Self, UiError> {
        if width == 0 || height == 0 {
            return Err(UiError::InvalidSize);
        }
        let pixel_count = (width as usize)
            .checked_mul(height as usize)
            .ok_or(UiError::InvalidSize)?;
        ensure_platform()?;
        let ui = WasmHost::new().map_err(|err| UiError::Component(err.to_string()))?;
        let window = LAST_WINDOW
            .with(|slot| slot.borrow_mut().take())
            .ok_or(UiError::WindowAdapterUnavailable)?;
        window.set_size(PhysicalSize::new(width, height));
        ui.show()
            .map_err(|err| UiError::Component(err.to_string()))?;
        let widget_events = Rc::new(RefCell::new(Vec::new()));
        let widget_events_for_callback = widget_events.clone();
        ui.on_widget_event(move |id, event, text, value, checked| {
            widget_events_for_callback.borrow_mut().push(UiWidgetEvent {
                id: id.to_string(),
                event: event.to_string(),
                text: text.to_string(),
                value,
                checked,
            });
        });
        Ok(Self {
            ui,
            window,
            width,
            pixels: vec![PremultipliedRgbaColor::default(); pixel_count],
            frame: RenderedOverlay {
                width,
                height,
                pixels: vec![PremultipliedRgbaColor::default(); pixel_count],
            },
            widget_events,
            loaded_font: None,
            attempted_font: None,
            image_cache: RefCell::new(HashMap::new()),
            keyboard_targets: RefCell::new(Vec::new()),
        })
    }

    /// Register the guest-requested font before rendering and select Arial when
    /// validation/registration failed. The Slint component always has a built-in
    /// Arial fallback, so this method cannot panic or leave a stale font family.
    pub fn set_assets(&mut self, assets: &GuestAssetRegistry) {
        let requested_family = assets.requested_font_family();
        let requested_path = assets.font_path();
        let loaded = match (requested_family, requested_path) {
            (Some(family), Some(path)) => {
                if self.attempted_font.as_deref() != Some(path) {
                    let mut result = None;
                    self.window.request_redraw();
                    self.window.draw_if_needed(|renderer| {
                        result = Some(RendererSealed::register_font_from_path(renderer, path));
                    });
                    self.attempted_font = Some(path.to_path_buf());
                    if result.as_ref().is_some_and(|result| result.is_ok()) {
                        self.loaded_font = Some(path.to_path_buf());
                    } else {
                        self.loaded_font = None;
                    }
                }
                self.loaded_font.is_some().then_some(family)
            }
            _ => None,
        };
        self.ui
            .set_requested_font_family(loaded.unwrap_or("Arial").into());
        self.window.request_redraw();
    }

    pub fn set_layout(&self, layout: &crate::ui_layout::LayoutTree, output: (usize, usize)) {
        self.set_layout_with_assets(layout, output, None);
    }

    pub fn set_layout_with_assets(
        &self,
        layout: &crate::ui_layout::LayoutTree,
        output: (usize, usize),
        assets: Option<&GuestAssetRegistry>,
    ) {
        let root_id = layout.root().id.as_str();
        let mut placements = layout.layout(output).placements;
        *self.keyboard_targets.borrow_mut() = placements
            .iter()
            .filter(|placement| {
                matches!(
                    placement.element,
                    crate::ui_layout::LayoutElement::LineEdit
                        | crate::ui_layout::LayoutElement::TextEdit
                ) && placement.properties.visible.unwrap_or(true)
                    && placement.properties.enabled.unwrap_or(true)
            })
            .map(|placement| (placement.id.clone(), placement.rect, placement.z_index))
            .collect();
        // Slint paints repeated `for` items in model order. Keep the guest's
        // placement order within each layer, but ensure higher z-index content
        // is painted after lower layers (for example Text over a Rectangle).
        sort_render_placements(&mut placements);
        let items = placements
            .into_iter()
            .filter(|placement| {
                placement.id != root_id
                    && !matches!(
                        placement.element,
                        crate::ui_layout::LayoutElement::HorizontalBox
                            | crate::ui_layout::LayoutElement::VerticalBox
                    )
            })
            .map(|placement| {
                let mut item = WasmLayoutItem::default();
                item.id = placement.id.as_str().into();
                item.left = placement.rect.left;
                item.top = placement.rect.top;
                item.text = placement.text.unwrap_or_default().as_str().into();
                item.kind = layout_element_name(placement.element).into();
                item.preferred_width = placement.rect.width;
                item.preferred_height = placement.rect.height;
                item.horizontal_stretch =
                    if placement.element == crate::ui_layout::LayoutElement::Stretch {
                        1.0
                    } else {
                        0.0
                    };
                item.vertical_stretch =
                    if placement.element == crate::ui_layout::LayoutElement::Stretch {
                        1.0
                    } else {
                        0.0
                    };
                item.interactive = placement.interactive;
                item.visible = placement.properties.visible.unwrap_or(true);
                item.enabled = placement.properties.enabled.unwrap_or(true);
                item.checked = placement.properties.checked.unwrap_or(false);
                item.value = placement.properties.value.unwrap_or(0.0);
                item.minimum = placement.properties.minimum.unwrap_or(0.0);
                item.maximum = placement.properties.maximum.unwrap_or(1.0);
                item.step = placement.properties.step.unwrap_or(0.1);
                item.integer_minimum = placement.properties.minimum.unwrap_or(0.0) as i32;
                item.integer_maximum = placement.properties.maximum.unwrap_or(100.0) as i32;
                item.integer_step = placement.properties.step.unwrap_or(1.0) as i32;
                item.current_index = placement.properties.current_index.unwrap_or(0);
                item.model = ModelRc::new(VecModel::from(
                    placement
                        .properties
                        .items
                        .iter()
                        .map(|item| item.as_str().into())
                        .collect::<Vec<slint::SharedString>>(),
                ));
                item.path_commands = placement
                    .properties
                    .path_commands
                    .unwrap_or_default()
                    .into();
                item.image = placement
                    .properties
                    .image_asset
                    .as_deref()
                    .and_then(|asset_id| assets.and_then(|assets| assets.image_path(asset_id)))
                    .map(|path| {
                        if let Some(image) = self.image_cache.borrow().get(path) {
                            return image.clone();
                        }
                        let image = slint::Image::load_from_path(path).unwrap_or_default();
                        self.image_cache
                            .borrow_mut()
                            .insert(path.to_path_buf(), image.clone());
                        image
                    })
                    .unwrap_or_default();
                let default_fill =
                    if placement.element == crate::ui_layout::LayoutElement::Rectangle {
                        [37, 54, 74, 255]
                    } else {
                        [0, 0, 0, 0]
                    };
                item.fill = color(placement.properties.fill.unwrap_or(default_fill));
                item.stroke = color(placement.properties.stroke.unwrap_or([245, 250, 255, 255]));
                item.stroke_width = placement.properties.stroke_width.unwrap_or(0.0);
                item
            })
            .collect::<Vec<_>>();
        self.ui.set_items(ModelRc::new(VecModel::from(items)));
    }

    pub fn dispatch_pointer(&self, event: &UiPointerEvent) {
        if self.keyboard_visible()
            && event.x >= 0.0
            && event.y >= self.frame.height as f32 - KEYBOARD_HEIGHT
        {
            if event.action == UiPointerAction::Up {
                if let Some(key) = keyboard_key_at(self.width, self.frame.height, event.x, event.y)
                {
                    let target = self.ui.get_keyboard_target_id().to_string();
                    let event_name = if key == "CLOSE" {
                        "keyboard-close"
                    } else {
                        "key-input"
                    };
                    let text = if key == "CLOSE" {
                        String::new()
                    } else {
                        key.to_string()
                    };
                    self.widget_events.borrow_mut().push(UiWidgetEvent {
                        id: target,
                        event: event_name.into(),
                        text,
                        value: 0.0,
                        checked: false,
                    });
                }
            }
            return;
        }
        if event.action == UiPointerAction::Down {
            if let Some((id, _, _)) = self
                .keyboard_targets
                .borrow()
                .iter()
                .filter(|(_, rect, _)| rect.contains(event.x, event.y))
                .max_by_key(|(_, _, z_index)| *z_index)
            {
                self.ui.set_keyboard_target_id(id.as_str().into());
                self.ui.set_keyboard_visible(true);
            }
        }
        let position = LogicalPosition::new(event.x, event.y);
        let event = match event.action {
            UiPointerAction::Down => WindowEvent::PointerPressed {
                position,
                button: slint::platform::PointerEventButton::Left,
            },
            UiPointerAction::Move => WindowEvent::PointerMoved { position },
            UiPointerAction::Up => WindowEvent::PointerReleased {
                position,
                button: slint::platform::PointerEventButton::Left,
            },
        };
        self.ui.window().dispatch_event(event);
    }

    pub fn keyboard_visible(&self) -> bool {
        self.ui.get_keyboard_visible()
    }

    pub fn drain_widget_events(&self) -> Vec<UiWidgetEvent> {
        let events = std::mem::take(&mut *self.widget_events.borrow_mut());
        if events.iter().any(|event| event.event == "keyboard-close") {
            self.ui.set_keyboard_visible(false);
        }
        events
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Result<(), UiError> {
        if width == 0 || height == 0 {
            return Err(UiError::InvalidSize);
        }
        let pixel_count = (width as usize)
            .checked_mul(height as usize)
            .ok_or(UiError::InvalidSize)?;
        if self.width == width && self.frame.height == height {
            return Ok(());
        }
        self.window.set_size(PhysicalSize::new(width, height));
        self.width = width;
        self.pixels = vec![PremultipliedRgbaColor::default(); pixel_count];
        self.frame = RenderedOverlay {
            width,
            height,
            pixels: vec![PremultipliedRgbaColor::default(); pixel_count],
        };
        Ok(())
    }

    pub fn render(&mut self) -> &RenderedOverlay {
        self.window.request_redraw();
        self.window.draw_if_needed(|renderer| {
            renderer.render(self.pixels.as_mut_slice(), self.width as usize);
        });
        self.frame.pixels.copy_from_slice(&self.pixels);
        &self.frame
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui_layout::{LayoutElement, LayoutNode, LayoutTree};

    #[test]
    fn renders_only_guest_layout_and_keeps_background_transparent() {
        let mut engine = WasmUiEngine::new(400, 1280).expect("create offscreen Slint host");
        let layout = LayoutTree::new(vec![
            LayoutNode::window("root"),
            LayoutNode {
                id: "label".into(),
                parent: Some("root".into()),
                order: 0,
                element: LayoutElement::Text,
                preferred_width: Some(100.0),
                preferred_height: Some(40.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: false,
                z_index: 0,
                text: Some("guest".into()),
                properties: crate::ui_layout::LayoutProperties::default(),
            },
        ])
        .expect("valid guest layout");
        engine.set_layout(&layout, (400, 1280));
        let frame = engine.render();
        assert_eq!((frame.width, frame.height), (400, 1280));
        assert_eq!(frame.pixels.len(), 400 * 1280);
        assert_eq!(frame.pixels[0].alpha, 0);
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
            assert!(!state.completed_click(UiPointerAction::Up));
        }
    }
    #[test]
    fn renders_rectangles_at_guest_positions_with_visible_background() {
        let mut engine = WasmUiEngine::new(100, 40).expect("create offscreen Slint host");
        let mut row = LayoutNode {
            id: "row".into(),
            parent: Some("root".into()),
            order: 0,
            element: LayoutElement::HorizontalBox,
            preferred_width: None,
            preferred_height: None,
            horizontal_stretch: 1.0,
            vertical_stretch: 1.0,
            interactive: false,
            z_index: 0,
            text: None,
            properties: crate::ui_layout::LayoutProperties::default(),
        };
        row.vertical_stretch = 1.0;
        let mut spacer = LayoutNode::stretch("spacer", "row", 0);
        spacer.horizontal_stretch = 1.0;
        let card = LayoutNode {
            id: "card".into(),
            parent: Some("row".into()),
            order: 1,
            element: LayoutElement::Rectangle,
            preferred_width: Some(30.0),
            preferred_height: Some(40.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: Some("card".into()),
            properties: crate::ui_layout::LayoutProperties::default(),
        };
        let layout = LayoutTree::new(vec![LayoutNode::window("root"), row, spacer, card])
            .expect("valid guest layout");

        engine.set_layout(&layout, (100, 40));
        let snapshot = layout.layout((100, 40));
        let card = snapshot
            .placements
            .iter()
            .find(|placement| placement.id == "card")
            .expect("card placement");
        assert_eq!(card.rect.left, 70.0);
        assert_eq!(card.rect.top, 0.0);

        let frame = engine.render();
        assert_eq!(frame.pixels[10 * 100 + 10].alpha, 0);
        assert!(frame.pixels[10 * 100 + 75].alpha > 0);
        assert!(
            frame.pixels.iter().any(|pixel| pixel.alpha > 0
                && pixel.red > 180
                && pixel.green > 180
                && pixel.blue > 180),
            "Rectangle text must remain visible above its background"
        );
    }

    #[test]
    fn higher_z_index_placements_paint_after_lower_layers() {
        let mut placements = vec![
            crate::ui_layout::LayoutPlacement {
                id: "text".into(),
                element: LayoutElement::Text,
                rect: crate::ui_layout::LayoutRect::default(),
                interactive: false,
                pointer_policy: crate::ui_layout::PointerPolicy::PassThrough,
                z_index: 5,
                text: Some("Vehicle status".into()),
                properties: crate::ui_layout::LayoutProperties::default(),
            },
            crate::ui_layout::LayoutPlacement {
                id: "card".into(),
                element: LayoutElement::Rectangle,
                rect: crate::ui_layout::LayoutRect::default(),
                interactive: false,
                pointer_policy: crate::ui_layout::PointerPolicy::PassThrough,
                z_index: 0,
                text: None,
                properties: crate::ui_layout::LayoutProperties::default(),
            },
        ];
        sort_render_placements(&mut placements);
        assert_eq!(
            placements
                .iter()
                .map(|placement| placement.id.as_str())
                .collect::<Vec<_>>(),
            ["card", "text"]
        );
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
    fn keyboard_overlay_dispatches_input_and_close_events() {
        let mut engine = WasmUiEngine::new(320, 320).expect("create keyboard host");
        let line_edit = LayoutNode {
            id: "input".into(),
            parent: Some("root".into()),
            order: 0,
            element: LayoutElement::LineEdit,
            preferred_width: Some(240.0),
            preferred_height: Some(48.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: Some("seed".into()),
            properties: Default::default(),
        };
        let layout = LayoutTree::new(vec![LayoutNode::window("root"), line_edit])
            .expect("valid input layout");
        engine.set_layout(&layout, (320, 320));
        let pointer = |x: f32, y: f32, action| UiPointerEvent {
            x,
            y,
            action,
            panel_x: x,
            panel_y: y,
            raw_x: x as i32,
            raw_y: y as i32,
            display_x: x as u32,
            display_y: y as u32,
        };

        engine.dispatch_pointer(&pointer(40.0, 20.0, UiPointerAction::Down));
        assert!(
            engine.keyboard_visible(),
            "input pointer hit must show keyboard"
        );
        engine.dispatch_pointer(&pointer(40.0, 20.0, UiPointerAction::Up));
        engine.render();

        let key_y = 320.0 - 220.0 + 20.0;
        engine.dispatch_pointer(&pointer(16.0, key_y, UiPointerAction::Down));
        engine.dispatch_pointer(&pointer(16.0, key_y, UiPointerAction::Up));
        let events = engine.drain_widget_events();
        assert!(events.iter().any(|event| {
            event.id == "input" && event.event == "key-input" && event.text == "1"
        }));
        engine.render();

        let close_x = 320.0 * 0.875;
        let close_y = 320.0 - 20.0;
        engine.dispatch_pointer(&pointer(close_x, close_y, UiPointerAction::Down));
        engine.dispatch_pointer(&pointer(close_x, close_y, UiPointerAction::Up));
        assert!(engine
            .drain_widget_events()
            .iter()
            .any(|event| event.event == "keyboard-close"));
        assert!(!engine.keyboard_visible());
    }

    #[test]
    fn pass_through_line_edit_can_still_receive_keyboard_focus() {
        let mut engine = WasmUiEngine::new(320, 320).expect("create keyboard host");
        let mut input = LayoutNode {
            id: "input".into(),
            parent: Some("root".into()),
            order: 0,
            element: LayoutElement::LineEdit,
            preferred_width: Some(240.0),
            preferred_height: Some(48.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: Some("seed".into()),
            properties: Default::default(),
        };
        input.properties.pointer_policy = crate::ui_layout::PointerPolicy::PassThrough;
        let layout = LayoutTree::new(vec![LayoutNode::window("root"), input]).unwrap();
        engine.set_layout(&layout, (320, 320));
        engine.dispatch_pointer(&UiPointerEvent {
            x: 40.0,
            y: 20.0,
            action: UiPointerAction::Down,
            panel_x: 40.0,
            panel_y: 20.0,
            raw_x: 40,
            raw_y: 20,
            display_x: 40,
            display_y: 20,
        });
        assert!(engine.keyboard_visible());
    }

    #[test]
    fn first_render_1280x720_keeps_full_surface_and_event_order() {
        let mut engine = WasmUiEngine::new(1280, 720).expect("create offscreen Slint host");
        let widgets = [
            ("button", LayoutElement::Button),
            ("check-box", LayoutElement::CheckBox),
            ("switch", LayoutElement::Switch),
            ("combo-box", LayoutElement::ComboBox),
            ("slider", LayoutElement::Slider),
            ("spin-box", LayoutElement::SpinBox),
        ];
        let mut nodes = vec![LayoutNode::window("root")];
        for (order, (id, element)) in widgets.iter().enumerate() {
            nodes.push(LayoutNode {
                id: (*id).into(),
                parent: Some("root".into()),
                order: order as u32,
                element: *element,
                preferred_width: Some(240.0),
                preferred_height: Some(96.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 1,
                text: Some((*id).into()),
                properties: crate::ui_layout::LayoutProperties::default(),
            });
        }
        let layout = LayoutTree::new(nodes).expect("valid 1280x720 event layout");
        engine.set_layout(&layout, (1280, 720));
        let frame = engine.render();
        assert_eq!((frame.width, frame.height), (1280, 720));
        assert_eq!(frame.pixels.len(), 1280 * 720);

        let snapshot = layout.layout((1280, 720));
        assert_eq!(snapshot.root.width, 1280.0);
        assert_eq!(snapshot.root.height, 720.0);
        let mut delivered = Vec::new();
        for (id, _) in widgets {
            let placement = snapshot
                .placements
                .iter()
                .find(|placement| placement.id == id)
                .expect("widget placement");
            let x = placement.rect.left + placement.rect.width * 0.5;
            let y = placement.rect.top + placement.rect.height * 0.5;
            assert_eq!(snapshot.hit_test(x, y), Some(id));
            engine.dispatch_pointer(&UiPointerEvent {
                x,
                y,
                action: UiPointerAction::Down,
                panel_x: x,
                panel_y: y,
                raw_x: x as i32,
                raw_y: y as i32,
                display_x: x as u32,
                display_y: y as u32,
            });
            engine.dispatch_pointer(&UiPointerEvent {
                x,
                y,
                action: UiPointerAction::Up,
                panel_x: x,
                panel_y: y,
                raw_x: x as i32,
                raw_y: y as i32,
                display_x: x as u32,
                display_y: y as u32,
            });
            delivered.extend(engine.drain_widget_events());
            let frame = engine.render();
            assert_eq!((frame.width, frame.height), (1280, 720));
        }
        let delivered_ids = delivered
            .iter()
            .map(|event| event.id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            delivered_ids,
            ["button", "check-box", "switch"],
            "first-render event sequence must preserve reliable widget callbacks"
        );
        assert_eq!(
            delivered
                .iter()
                .map(|event| (event.id.as_str(), event.event.as_str()))
                .collect::<Vec<_>>(),
            [
                ("button", "clicked"),
                ("check-box", "toggled"),
                ("switch", "toggled")
            ]
        );
        assert!(
            delivered
                .iter()
                .filter(|event| matches!(event.id.as_str(), "check-box" | "switch"))
                .all(|event| event.checked),
            "toggle callbacks must report the post-toggle checked state"
        );
    }

    #[test]
    fn keyboard_persists_across_key_layout_rebind_and_unrelated_controls() {
        let mut engine = WasmUiEngine::new(320, 600).expect("create keyboard host");
        let widget = |id: &str, order: u32, element: LayoutElement| LayoutNode {
            id: id.into(),
            parent: Some("root".into()),
            order,
            element,
            preferred_width: Some(240.0),
            preferred_height: Some(48.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: Some(id.into()),
            properties: Default::default(),
        };
        let initial = LayoutTree::new(vec![
            LayoutNode::window("root"),
            LayoutNode {
                id: "input".into(),
                parent: Some("root".into()),
                order: 0,
                element: LayoutElement::LineEdit,
                preferred_width: Some(240.0),
                preferred_height: Some(48.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 1,
                text: Some("seed".into()),
                properties: Default::default(),
            },
            widget("button", 1, LayoutElement::Button),
            widget("check-box", 2, LayoutElement::CheckBox),
            widget("switch", 3, LayoutElement::Switch),
        ])
        .expect("valid input/control layout");
        engine.set_layout(&initial, (320, 600));
        let pointer = |x: f32, y: f32, action| UiPointerEvent {
            x,
            y,
            action,
            panel_x: x,
            panel_y: y,
            raw_x: x as i32,
            raw_y: y as i32,
            display_x: x as u32,
            display_y: y as u32,
        };

        engine.dispatch_pointer(&pointer(80.0, 20.0, UiPointerAction::Down));
        engine.dispatch_pointer(&pointer(80.0, 20.0, UiPointerAction::Up));
        assert!(engine.keyboard_visible());
        engine.drain_widget_events();

        let key_y = 600.0 - KEYBOARD_HEIGHT + 20.0;
        engine.dispatch_pointer(&pointer(16.0, key_y, UiPointerAction::Down));
        engine.dispatch_pointer(&pointer(16.0, key_y, UiPointerAction::Up));
        let key_events = engine.drain_widget_events();
        assert!(key_events.iter().any(|event| {
            event.id == "input" && event.event == "key-input" && event.text == "1"
        }));
        assert!(
            engine.keyboard_visible(),
            "key input must not hide keyboard"
        );

        for (y, id, expected_event) in [
            (72.0, "button", "clicked"),
            (120.0, "check-box", "toggled"),
            (168.0, "switch", "toggled"),
        ] {
            engine.dispatch_pointer(&pointer(80.0, y, UiPointerAction::Down));
            engine.dispatch_pointer(&pointer(80.0, y, UiPointerAction::Up));
            let events = engine.drain_widget_events();
            assert!(
                events
                    .iter()
                    .any(|event| event.id == id && event.event == expected_event),
                "expected {id} event, got {events:?}"
            );
            assert!(
                engine.keyboard_visible(),
                "{id} event must not hide keyboard"
            );
        }

        let rebound = LayoutTree::new(
            initial
                .nodes()
                .iter()
                .cloned()
                .map(|mut node| {
                    match node.id.as_str() {
                        "input" => node.text = Some("seed1".into()),
                        "button" | "check-box" | "switch" => node.properties.checked = Some(true),
                        _ => {}
                    }
                    node
                })
                .collect(),
        )
        .expect("valid rebound layout");
        engine.set_layout(&rebound, (320, 600));
        assert!(
            engine.keyboard_visible(),
            "same-output layout apply must preserve keyboard visibility"
        );
        for (y, id, expected_event) in [
            (72.0, "button", "clicked"),
            (120.0, "check-box", "toggled"),
            (168.0, "switch", "toggled"),
        ] {
            engine.dispatch_pointer(&pointer(80.0, y, UiPointerAction::Down));
            engine.dispatch_pointer(&pointer(80.0, y, UiPointerAction::Up));
            let events = engine.drain_widget_events();
            let event = events
                .iter()
                .find(|event| event.id == id && event.event == expected_event)
                .unwrap_or_else(|| panic!("expected rebound {id} event: {events:?}"));
            assert!(
                !event.checked,
                "{id} must toggle once from the rebound checked state"
            );
            assert!(engine.keyboard_visible());
        }

        let close_x = 320.0 * 0.875;
        let close_y = 600.0 - 20.0;
        engine.dispatch_pointer(&pointer(close_x, close_y, UiPointerAction::Down));
        engine.dispatch_pointer(&pointer(close_x, close_y, UiPointerAction::Up));
        assert!(engine
            .drain_widget_events()
            .iter()
            .any(|event| event.event == "keyboard-close"));
        assert!(!engine.keyboard_visible());
    }

    #[test]
    fn default_widgets_route_and_line_edit_focuses_keyboard() {
        let mut engine = WasmUiEngine::new(320, 320).expect("create keyboard host");
        let widget = |id: &str, order: u32, element: LayoutElement| LayoutNode {
            id: id.into(),
            parent: Some("root".into()),
            order,
            element,
            preferred_width: Some(320.0),
            preferred_height: Some(48.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: Some(id.into()),
            properties: Default::default(),
        };
        let layout = LayoutTree::new(vec![
            LayoutNode::window("root"),
            widget("button", 0, LayoutElement::Button),
            widget("check-box", 1, LayoutElement::CheckBox),
            widget("switch", 2, LayoutElement::Switch),
            widget("line-edit", 3, LayoutElement::LineEdit),
        ])
        .expect("valid default interactive layout");
        let snapshot = layout.layout((320, 320));
        for id in ["button", "check-box", "switch", "line-edit"] {
            let placement = snapshot
                .placements
                .iter()
                .find(|placement| placement.id == id)
                .expect("widget placement");
            assert_eq!(
                placement.pointer_policy,
                crate::ui_layout::PointerPolicy::Consume,
                "{id} defaults to consume"
            );
        }
        engine.set_layout(&layout, (320, 320));
        let pointer = |x: f32, y: f32, action| UiPointerEvent {
            x,
            y,
            action,
            panel_x: x,
            panel_y: y,
            raw_x: x as i32,
            raw_y: y as i32,
            display_x: x as u32,
            display_y: y as u32,
        };

        for (y, id, expected_event) in [
            (24.0, "button", "clicked"),
            (72.0, "check-box", "toggled"),
            (120.0, "switch", "toggled"),
        ] {
            engine.dispatch_pointer(&pointer(160.0, y, UiPointerAction::Down));
            engine.dispatch_pointer(&pointer(160.0, y, UiPointerAction::Up));
            let events = engine.drain_widget_events();
            let event = events
                .iter()
                .find(|event| event.id == id && event.event == expected_event)
                .unwrap_or_else(|| panic!("expected {id} event, got {events:?}"));
            if matches!(id, "check-box" | "switch") {
                assert!(event.checked, "{id} toggles on its first tap");
            }
        }

        engine.dispatch_pointer(&pointer(160.0, 168.0, UiPointerAction::Down));
        assert!(
            engine.keyboard_visible(),
            "default LineEdit hit must focus and show keyboard"
        );
    }

    #[test]
    fn standard_widget_events_keep_overlay_dimensions() {
        let mut engine = WasmUiEngine::new(320, 180).expect("create offscreen Slint host");
        let widget = |id: &str, order: u32, element: LayoutElement| LayoutNode {
            id: id.into(),
            parent: Some("root".into()),
            order,
            element,
            preferred_width: Some(240.0),
            preferred_height: Some(48.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: Some(id.into()),
            properties: crate::ui_layout::LayoutProperties {
                minimum: (element == LayoutElement::Slider).then_some(0.0),
                maximum: (element == LayoutElement::Slider).then_some(100.0),
                step: (element == LayoutElement::Slider).then_some(1.0),
                ..Default::default()
            },
        };
        let layout = LayoutTree::new(vec![
            LayoutNode::window("root"),
            widget("checkbox", 0, LayoutElement::CheckBox),
            widget("switch", 1, LayoutElement::Switch),
            widget("slider", 2, LayoutElement::Slider),
        ])
        .expect("valid interactive layout");
        engine.set_layout(&layout, (320, 180));
        let snapshot = layout.layout((320, 180));
        let baseline = {
            let frame = engine.render();
            (frame.width, frame.height, frame.pixels.len())
        };

        for (id, y) in [("checkbox", 24.0), ("switch", 72.0), ("slider", 120.0)] {
            for action in [UiPointerAction::Down, UiPointerAction::Up] {
                engine.dispatch_pointer(&UiPointerEvent {
                    x: 80.0,
                    y,
                    action,
                    panel_x: 80.0,
                    panel_y: y,
                    raw_x: 80,
                    raw_y: y as i32,
                    display_x: 80,
                    display_y: y as u32,
                });
            }
            let events = engine.drain_widget_events();
            let event = events
                .iter()
                .find(|event| event.id == id)
                .unwrap_or_else(|| panic!("expected {id} widget callback: {events:?}"));
            if matches!(id, "checkbox" | "switch") {
                assert!(
                    event.checked,
                    "{id} toggle must report its post-toggle state"
                );
            }
            assert_eq!(snapshot.root.width, baseline.0 as f32);
            assert_eq!(snapshot.root.height, baseline.1 as f32);
            let frame = engine.render();
            assert_eq!((frame.width, frame.height, frame.pixels.len()), baseline);
        }
    }
}
