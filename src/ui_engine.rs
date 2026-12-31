//! Generic Slint UI host for the optional WASM layout guest.
//!
//! The guest owns UI state and event logic. This module only renders the validated
//! layout model through Slint's software renderer; DRM/KMS, touch transport,
//! coordinate transforms, hit testing, and transparent pass-through stay native.

use slint::platform::software_renderer::{
    MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType,
};
use slint::platform::{Platform, PlatformError, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, ModelRc, PhysicalSize, VecModel};
use std::cell::{OnceCell, RefCell};
use std::fmt;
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
        })
    }

    pub fn set_layout(&self, layout: &crate::ui_layout::LayoutTree, output: (usize, usize)) {
        let root_id = layout.root().id.as_str();
        let mut placements = layout.layout(output).placements;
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

    pub fn drain_widget_events(&self) -> Vec<UiWidgetEvent> {
        std::mem::take(&mut *self.widget_events.borrow_mut())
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
                z_index: 5,
                text: Some("Vehicle status".into()),
                properties: crate::ui_layout::LayoutProperties::default(),
            },
            crate::ui_layout::LayoutPlacement {
                id: "card".into(),
                element: LayoutElement::Rectangle,
                rect: crate::ui_layout::LayoutRect::default(),
                interactive: false,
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
}
