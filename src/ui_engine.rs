//! Optional Slint UI (feature `slint-ui`), rendered offscreen with the Slint software renderer.
//!
//! Feed vehicle status values into [`UiEngine`] / [`SlintOverlay`] and get a transparent,
//! premultiplied RGBA pixel buffer. [`crate::drm_output`] composites it over an HDMI output after
//! crop/rotation/scaling and routes local touchscreen input into the component.
//!
//! Slint components and its platform abstraction are thread-local, so [`UiEngine`] and
//! [`SlintOverlay`] must be created and used on the same thread (they are not `Send`).

use log::debug;
use slint::platform::software_renderer::{
    MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType,
};
use slint::platform::{Platform, PlatformError, PointerEventButton, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, PhysicalSize};
use std::cell::{OnceCell, RefCell};
use std::fmt;
use std::rc::Rc;

slint::include_modules!();

/// Logical dimensions of the vehicle-status card before its physical 270° rotation.
pub const VEHICLE_STATUS_SIZE: (u32, u32) = (420, 132);

/// Vehicle values shown by the minimal [`VehicleStatus`] Slint component.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VehicleStatusData {
    /// Speed in km/h; `None` shows `-- km/h`.
    pub speed_kph: Option<f32>,
    /// Engine speed in rpm; `None` shows `-- rpm`.
    pub rpm: Option<f32>,
    /// Gear number; `None` shows `Gear --`.
    pub gear: Option<i32>,
    pub parking_brake: bool,
    /// Optional title line; `None` keeps the component's default "Vehicle status".
    pub status_text: Option<String>,
}

/// One rendered offscreen frame. Pixels are premultiplied RGBA, row-major, in the same order as
/// Slint's software renderer (`red`, `green`, `blue`, `alpha` bytes) and ready for source-over
/// compositing. Pixels outside the card are fully transparent (`alpha == 0`).
#[derive(Clone, Debug)]
pub struct RenderedOverlay {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<PremultipliedRgbaColor>,
}

impl RenderedOverlay {
    /// Returns the frame as tightly packed premultiplied `R,G,B,A` bytes.
    pub fn rgba_premultiplied_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.pixels.len() * 4);
        for pixel in &self.pixels {
            bytes.extend_from_slice(&[pixel.red, pixel.green, pixel.blue, pixel.alpha]);
        }
        bytes
    }
}

/// Pointer action delivered to the Slint UI from a local touchscreen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiPointerAction {
    Down,
    Move,
    Up,
}

/// Rust-owned click state; the Slint `click-count` property is a display-only mirror.
/// This state is stored by the DRM UI queue, not by a thread-local Slint overlay.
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

    pub(crate) fn count(&self) -> i32 {
        self.count
    }

    pub(crate) fn down(&self) -> bool {
        self.down
    }
}

/// One pointer event in Slint logical (window) coordinates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UiPointerEvent {
    /// Overlay-local coordinates in the rotated Slint frame.
    pub x: f32,
    pub y: f32,
    pub action: UiPointerAction,
    /// Physical panel coordinates before subtracting the shared scanout origin.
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
    /// The window adapter created by [`OffscreenPlatform::create_window_adapter`] for the next
    /// component. Slint's platform abstraction is thread-local, so this is too.
    static LAST_WINDOW: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
    static PLATFORM_STATE: OnceCell<Result<(), String>> = const { OnceCell::new() };
}

/// Minimal Slint platform: no event loop, no OS window, just a [`MinimalSoftwareWindow`] using
/// Slint's software renderer that the caller renders into its own pixel buffer.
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

fn format_optional_float(value: Option<f32>, suffix: &str, empty: &str) -> String {
    match value {
        Some(value) if value.is_finite() => format!("{value:.0}{suffix}"),
        _ => empty.to_string(),
    }
}

impl VehicleStatusData {
    fn speed_text(&self) -> String {
        format_optional_float(self.speed_kph, " km/h", "-- km/h")
    }

    fn rpm_text(&self) -> String {
        format_optional_float(self.rpm, " rpm", "-- rpm")
    }

    fn gear_text(&self) -> String {
        match self.gear {
            Some(gear) => format!("Gear {gear}"),
            None => "Gear --".to_string(),
        }
    }
}

/// Owns the compiled Slint component and its offscreen software-renderer window.
pub struct SlintOverlay {
    ui: VehicleStatus,
    window: Rc<MinimalSoftwareWindow>,
    width: u32,
    height: u32,
    logical_width: u32,
    logical_height: u32,
    logical_pixels: Vec<PremultipliedRgbaColor>,
    frame: RenderedOverlay,
}

impl SlintOverlay {
    /// Creates a Slint overlay with an offscreen software-renderer window of `width` x `height`
    /// pixels. Installs the minimal offscreen Slint platform on the current thread on first use;
    /// if another Slint platform was already installed on this thread, this returns an error.
    pub fn new(width: u32, height: u32) -> Result<Self, UiError> {
        Self::new_with_surface(
            width,
            height,
            (
                VEHICLE_STATUS_SIZE.0 as usize,
                VEHICLE_STATUS_SIZE.1 as usize,
            ),
            (
                12,
                12,
                (VEHICLE_STATUS_SIZE.0 as usize).saturating_sub(24),
                (VEHICLE_STATUS_SIZE.1 as usize).saturating_sub(24),
            ),
        )
    }

    pub fn new_with_surface(
        width: u32,
        height: u32,
        logical_size: (usize, usize),
        card: (usize, usize, usize, usize),
    ) -> Result<Self, UiError> {
        let pixel_count = (width as usize)
            .checked_mul(height as usize)
            .ok_or(UiError::InvalidSize)?;
        if width == 0 || height == 0 {
            return Err(UiError::InvalidSize);
        }

        ensure_platform()?;
        let ui = VehicleStatus::new().map_err(|err| UiError::Component(err.to_string()))?;
        let window = LAST_WINDOW
            .with(|slot| slot.borrow_mut().take())
            .ok_or(UiError::WindowAdapterUnavailable)?;
        let (logical_width, logical_height) = (logical_size.0 as u32, logical_size.1 as u32);
        let logical_pixel_count = (logical_width as usize)
            .checked_mul(logical_height as usize)
            .ok_or(UiError::InvalidSize)?;
        window.set_size(PhysicalSize::new(logical_width, logical_height));
        ui.set_card_x(card.0 as f32);
        ui.set_card_y(card.1 as f32);
        ui.set_card_width(card.2 as f32);
        ui.set_card_height(card.3 as f32);
        ui.show()
            .map_err(|err| UiError::Component(err.to_string()))?;

        Ok(Self {
            ui,
            window,
            width,
            height,
            logical_width,
            logical_height,
            logical_pixels: vec![PremultipliedRgbaColor::default(); logical_pixel_count],
            frame: RenderedOverlay {
                width,
                height,
                pixels: vec![PremultipliedRgbaColor::default(); pixel_count],
            },
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    /// Updates the values shown by the component. The new frame is produced by [`Self::render`].
    pub fn set_vehicle_status(&self, status: &VehicleStatusData) {
        self.ui.set_speed_text(status.speed_text().into());
        self.ui.set_rpm_text(status.rpm_text().into());
        self.ui.set_gear_text(status.gear_text().into());
        self.ui.set_parking_brake(status.parking_brake);
        if let Some(text) = &status.status_text {
            self.ui.set_status_text(text.as_str().into());
        }
    }

    /// Updates the optional on-screen debug diagnostics. Formatting happens once per rendered
    /// frame, not on the touchscreen reader thread.
    pub fn set_debug_overlay(&self, info: Option<UiDebugInfo>) {
        let Some(info) = info else {
            self.ui.set_debug_overlay(false);
            return;
        };
        self.ui.set_debug_overlay(true);
        let (ui_x, ui_y) = self.physical_to_logical(info.ui_x, info.ui_y);
        self.ui.set_debug_x(ui_x);
        self.ui.set_debug_y(ui_y);
        self.ui.set_debug_text(if info.has_pointer {
            format!(
                "raw=({}, {}) display=({}, {}) ui=({:.0}, {:.0}) touch_rot={} output_rot={}",
                info.raw_x,
                info.raw_y,
                info.display_x,
                info.display_y,
                info.ui_x,
                info.ui_y,
                info.touch_rotation,
                info.output_rotation
            )
            .into()
        } else {
            format!(
                "raw=(-, -) display=(-, -) ui=(-, -) touch_rot={} output_rot={}",
                info.touch_rotation, info.output_rotation
            )
            .into()
        });
    }

    /// Dispatches a pointer event in physical rotated-overlay coordinates (origin top-left).
    /// The 270° physical rotation is inverted before Slint hit-testing.
    pub fn dispatch_pointer(
        &mut self,
        x: f32,
        y: f32,
        action: UiPointerAction,
    ) -> Result<(), UiError> {
        self.dispatch_pointer_at_panel(x, y, action)
    }

    pub(crate) fn dispatch_pointer_event(&mut self, event: &UiPointerEvent) -> Result<(), UiError> {
        self.dispatch_pointer_at_panel(event.x, event.y, event.action)
    }

    fn dispatch_pointer_at_panel(
        &mut self,
        x: f32,
        y: f32,
        action: UiPointerAction,
    ) -> Result<(), UiError> {
        let (logical_x, logical_y) = self.physical_to_logical(x, y);
        let position = LogicalPosition::new(logical_x, logical_y);
        let window_event = match action {
            UiPointerAction::Down => WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Left,
            },
            UiPointerAction::Move => WindowEvent::PointerMoved { position },
            UiPointerAction::Up => WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            },
        };
        self.window
            .try_dispatch_event(window_event)
            .map_err(|err| UiError::Platform(err.to_string()))?;
        Ok(())
    }

    pub(crate) fn set_click_count(&self, rust_count: i32, source: &'static str) {
        let slint_count = self.ui.get_click_count();
        if slint_count != rust_count {
            debug!(
                "local UI click-count mirror source={source} rust_count={rust_count} \
                 slint_before={slint_count} slint_after={rust_count}"
            );
            self.ui.set_click_count(rust_count);
        }
    }

    fn physical_to_logical(&self, x: f32, y: f32) -> (f32, f32) {
        physical_to_logical(x, y, self.logical_width)
    }

    /// Renders the logical Slint card into a reusable physical 270°-rotated buffer.
    pub fn render(&mut self) -> &RenderedOverlay {
        let logical_stride = self.logical_width as usize;
        let logical_pixels = &mut self.logical_pixels;
        self.window.request_redraw();
        self.window.draw_if_needed(|renderer| {
            renderer.render(logical_pixels.as_mut_slice(), logical_stride);
        });

        let physical_width = self.width as usize;
        let physical_height = self.height as usize;
        for logical_y in 0..self.logical_height as usize {
            for logical_x in 0..self.logical_width as usize {
                let physical_x = logical_y;
                let physical_y = self.logical_width as usize - 1 - logical_x;
                if physical_x < physical_width && physical_y < physical_height {
                    self.frame.pixels[physical_y * physical_width + physical_x] =
                        self.logical_pixels[logical_y * logical_stride + logical_x];
                }
            }
        }
        &self.frame
    }
}

fn physical_to_logical(x: f32, y: f32, logical_width: u32) -> (f32, f32) {
    (logical_width as f32 - 1.0 - y, x)
}

/// Entry point for the future UI layer. For now it wraps a single offscreen [`SlintOverlay`];
/// later slices can add more screens and feed the rendered buffer into DRM/compositing.
pub struct UiEngine {
    overlay: SlintOverlay,
}

impl UiEngine {
    pub fn new(width: u32, height: u32) -> Result<Self, UiError> {
        Ok(Self {
            overlay: SlintOverlay::new(width, height)?,
        })
    }

    pub fn new_with_surface(
        width: u32,
        height: u32,
        logical_size: (usize, usize),
        card: (usize, usize, usize, usize),
    ) -> Result<Self, UiError> {
        Ok(Self {
            overlay: SlintOverlay::new_with_surface(width, height, logical_size, card)?,
        })
    }

    pub fn update_vehicle_status(&self, status: &VehicleStatusData) {
        self.overlay.set_vehicle_status(status);
    }

    pub fn set_debug_overlay(&self, info: Option<UiDebugInfo>) {
        self.overlay.set_debug_overlay(info);
    }

    pub fn render(&mut self) -> &RenderedOverlay {
        self.overlay.render()
    }

    pub fn overlay(&self) -> &SlintOverlay {
        &self.overlay
    }

    pub fn overlay_mut(&mut self) -> &mut SlintOverlay {
        &mut self.overlay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_transparent_overlay_offscreen() {
        let mut engine = UiEngine::new(132, 420).expect("create offscreen Slint overlay");
        engine.update_vehicle_status(&VehicleStatusData {
            speed_kph: Some(42.4),
            rpm: Some(1850.0),
            gear: Some(3),
            parking_brake: true,
            status_text: Some("Connected".to_string()),
        });

        let frame = engine.render();
        assert_eq!(frame.width, 132);
        assert_eq!(frame.height, 420);
        assert_eq!(frame.pixels.len(), 132 * 420);
        assert_eq!(
            frame.pixels[0].alpha, 0,
            "corner outside the card is transparent"
        );
        assert!(
            frame.pixels.iter().any(|pixel| pixel.alpha > 0),
            "the card should draw visible pixels"
        );
        assert_eq!(frame.rgba_premultiplied_bytes().len(), 132 * 420 * 4);
    }

    #[test]
    fn full_surface_layout_keeps_background_transparent() {
        let mut engine = UiEngine::new_with_surface(400, 1280, (1280, 400), (884, 0, 396, 108))
            .expect("create full-surface overlay");
        let frame = engine.render();
        assert_eq!((frame.width, frame.height), (400, 1280));
        assert_eq!(frame.pixels[0].alpha, 0);
        assert!(frame.pixels.iter().any(|pixel| pixel.alpha > 0));
    }

    #[test]
    fn physical_rotation_maps_hitbox_corners_back_to_logical_card() {
        assert_eq!(physical_to_logical(0.0, 0.0, 420), (419.0, 0.0));
        assert_eq!(physical_to_logical(131.0, 419.0, 420), (0.0, 131.0));
    }

    #[test]
    fn click_state_counts_multiple_completed_taps_monotonically() {
        let mut state = ClickState::default();
        assert!(!state.completed_click(UiPointerAction::Up));
        for expected in 1..=3 {
            assert!(!state.completed_click(UiPointerAction::Down));
            assert!(!state.completed_click(UiPointerAction::Move));
            assert!(state.completed_click(UiPointerAction::Up));
            assert_eq!(state.count, expected);
            assert!(!state.completed_click(UiPointerAction::Up));
            assert_eq!(state.count, expected);
        }
    }

    #[test]
    fn rejects_empty_dimensions() {
        assert!(matches!(UiEngine::new(0, 100), Err(UiError::InvalidSize)));
        assert!(matches!(UiEngine::new(100, 0), Err(UiError::InvalidSize)));
    }

    #[test]
    fn dispatches_pointer_events_to_the_ui() {
        let mut engine = UiEngine::new(132, 420).expect("create offscreen Slint overlay");
        engine
            .overlay_mut()
            .dispatch_pointer(50.0, 50.0, UiPointerAction::Down)
            .expect("pointer press");
        engine
            .overlay_mut()
            .dispatch_pointer(60.0, 55.0, UiPointerAction::Move)
            .expect("pointer move");
        engine
            .overlay_mut()
            .dispatch_pointer(60.0, 55.0, UiPointerAction::Up)
            .expect("pointer release");
        let frame = engine.render();
        assert_eq!(frame.pixels.len(), 132 * 420);
    }
}
