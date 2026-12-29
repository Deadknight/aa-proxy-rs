//! Optional Slint UI (feature `slint-ui`), rendered offscreen with the Slint software renderer.
//!
//! Feed vehicle status values into [`UiEngine`] / [`SlintOverlay`] and get a transparent,
//! premultiplied RGBA pixel buffer. [`crate::drm_output`] composites it over an HDMI output after
//! crop/rotation/scaling and routes local touchscreen input into the component.
//!
//! Slint components and its platform abstraction are thread-local, so [`UiEngine`] and
//! [`SlintOverlay`] must be created and used on the same thread (they are not `Send`).

use slint::platform::software_renderer::{
    MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType,
};
use slint::platform::{Platform, PlatformError, PointerEventButton, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, PhysicalSize};
use std::cell::{OnceCell, RefCell};
use std::fmt;
use std::rc::Rc;

slint::include_modules!();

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

/// One pointer event in Slint logical (window) coordinates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UiPointerEvent {
    pub x: f32,
    pub y: f32,
    pub action: UiPointerAction,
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
    frame: RenderedOverlay,
}

impl SlintOverlay {
    /// Creates a Slint overlay with an offscreen software-renderer window of `width` x `height`
    /// pixels. Installs the minimal offscreen Slint platform on the current thread on first use;
    /// if another Slint platform was already installed on this thread, this returns an error.
    pub fn new(width: u32, height: u32) -> Result<Self, UiError> {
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
        window.set_size(PhysicalSize::new(width, height));
        ui.show()
            .map_err(|err| UiError::Component(err.to_string()))?;

        Ok(Self {
            ui,
            window,
            width,
            height,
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

    /// Dispatches a pointer event in the logical coordinates of this overlay (origin top-left),
    /// so Slint can hit-test and update its interactive items.
    pub fn dispatch_pointer(&self, x: f32, y: f32, action: UiPointerAction) -> Result<(), UiError> {
        let position = LogicalPosition::new(x, y);
        let event = match action {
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
            .try_dispatch_event(event)
            .map_err(|err| UiError::Platform(err.to_string()))
    }

    /// Renders the current UI state offscreen into the reusable pixel buffer and returns it.
    /// The buffer holds premultiplied RGBA pixels, transparent where the card is not drawn.
    pub fn render(&mut self) -> &RenderedOverlay {
        let stride = self.width as usize;
        let pixels = &mut self.frame.pixels;
        self.window.request_redraw();
        self.window.draw_if_needed(|renderer| {
            renderer.render(pixels.as_mut_slice(), stride);
        });
        &self.frame
    }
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

    pub fn update_vehicle_status(&self, status: &VehicleStatusData) {
        self.overlay.set_vehicle_status(status);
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
        let mut engine = UiEngine::new(320, 140).expect("create offscreen Slint overlay");
        engine.update_vehicle_status(&VehicleStatusData {
            speed_kph: Some(42.4),
            rpm: Some(1850.0),
            gear: Some(3),
            parking_brake: true,
            status_text: Some("Connected".to_string()),
        });

        let frame = engine.render();
        assert_eq!(frame.width, 320);
        assert_eq!(frame.height, 140);
        assert_eq!(frame.pixels.len(), 320 * 140);
        assert_eq!(
            frame.pixels[0].alpha, 0,
            "corner outside the card is transparent"
        );
        assert!(
            frame.pixels.iter().any(|pixel| pixel.alpha > 0),
            "the card should draw visible pixels"
        );
        assert_eq!(frame.rgba_premultiplied_bytes().len(), 320 * 140 * 4);
    }

    #[test]
    fn rejects_empty_dimensions() {
        assert!(matches!(UiEngine::new(0, 100), Err(UiError::InvalidSize)));
        assert!(matches!(UiEngine::new(100, 0), Err(UiError::InvalidSize)));
    }

    #[test]
    fn dispatches_pointer_events_to_the_ui() {
        let mut engine = UiEngine::new(420, 132).expect("create offscreen Slint overlay");
        engine
            .overlay()
            .dispatch_pointer(50.0, 50.0, UiPointerAction::Down)
            .expect("pointer press");
        engine
            .overlay()
            .dispatch_pointer(60.0, 55.0, UiPointerAction::Move)
            .expect("pointer move");
        engine
            .overlay()
            .dispatch_pointer(60.0, 55.0, UiPointerAction::Up)
            .expect("pointer release");
        let frame = engine.render();
        assert_eq!(frame.pixels.len(), 420 * 132);
    }
}
