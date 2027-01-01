//! Direct DRM/KMS output for decoded Android Auto video frames.
//!
//! This is intentionally a small legacy-KMS path: each output uses one connected connector,
//! one CRTC and two dumb XRGB8888 framebuffers. It needs no X11/Wayland and the devices are open
//! only during a session with an output enabled.

use crate::wasm_frame_transport::DirtyRegion;
use rusty_h264::YuvFrame;
use simplelog::*;
#[cfg(feature = "wasm-ui-state")]
use std::cell::RefCell;
#[cfg(feature = "wasm-ui-state")]
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

// module name for logging engine
const NAME: &str = "<i><bright-black> drm-output: </>";

/// A page flip completes at the next vertical blank, so a missing event means a lost flip.
const FLIP_TIMEOUT_MS: libc::c_int = 500;

/// Tells the events of different flips apart, also between the outputs sharing a card.
static FLIP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

const DRM_MODE_CONNECTED: u32 = 1;
const DRM_MODE_TYPE_PREFERRED: u32 = 1 << 3;
const DRM_IOCTL_MODE_GETRESOURCES: libc::c_ulong = 0xc04064a0;
const DRM_IOCTL_MODE_SETCRTC: libc::c_ulong = 0xc06864a2;
const DRM_IOCTL_MODE_GETENCODER: libc::c_ulong = 0xc01464a6;
const DRM_IOCTL_MODE_GETCONNECTOR: libc::c_ulong = 0xc05064a7;
const DRM_IOCTL_MODE_GETCRTC: libc::c_ulong = 0xc06864a1;
const DRM_IOCTL_MODE_ADDFB: libc::c_ulong = 0xc01c64ae;
const DRM_IOCTL_MODE_RMFB: libc::c_ulong = 0xc00464af;
const DRM_IOCTL_MODE_CREATE_DUMB: libc::c_ulong = 0xc02064b2;
const DRM_IOCTL_MODE_MAP_DUMB: libc::c_ulong = 0xc01064b3;
const DRM_IOCTL_MODE_DESTROY_DUMB: libc::c_ulong = 0xc00464b4;
const DRM_IOCTL_MODE_PAGE_FLIP: libc::c_ulong = 0xc01864b0;
const DRM_MODE_PAGE_FLIP_EVENT: u32 = 1;

#[repr(C)]
#[derive(Default)]
struct CardResources {
    fb_id_ptr: u64,
    crtc_id_ptr: u64,
    connector_id_ptr: u64,
    encoder_id_ptr: u64,
    count_fbs: u32,
    count_crtcs: u32,
    count_connectors: u32,
    count_encoders: u32,
    min_width: u32,
    max_width: u32,
    min_height: u32,
    max_height: u32,
}

#[repr(C)]
#[derive(Default)]
struct Connector {
    encoders_ptr: u64,
    modes_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    count_modes: u32,
    count_props: u32,
    count_encoders: u32,
    encoder_id: u32,
    connector_id: u32,
    connector_type: u32,
    connector_type_id: u32,
    connection: u32,
    mm_width: u32,
    mm_height: u32,
    subpixel: u32,
}

#[repr(C)]
#[derive(Default)]
struct Encoder {
    encoder_id: u32,
    encoder_type: u32,
    crtc_id: u32,
    possible_crtcs: u32,
    possible_clones: u32,
}

#[repr(C)]
#[derive(Default, Copy, Clone, Debug)]
struct ModeInfo {
    clock: u32,
    hdisplay: u16,
    hsync_start: u16,
    hsync_end: u16,
    htotal: u16,
    hskew: u16,
    vdisplay: u16,
    vsync_start: u16,
    vsync_end: u16,
    vtotal: u16,
    vscan: u16,
    vrefresh: u32,
    flags: u32,
    type_: u32,
    name: [u8; 32],
}

#[repr(C)]
#[derive(Default)]
struct SetCrtc {
    connectors_ptr: u64,
    count_connectors: u32,
    crtc_id: u32,
    buffer_id: u32,
    x: u32,
    y: u32,
    gamma_size: u32,
    mode_valid: u32,
    mode: ModeInfo,
}

#[derive(Debug)]
struct SavedCrtc {
    crtc_id: u32,
    buffer_id: u32,
    x: u32,
    y: u32,
    mode_valid: u32,
    mode: ModeInfo,
    connectors: Vec<u32>,
}

#[repr(C)]
#[derive(Default)]
struct AddFb {
    fb_id: u32,
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    depth: u32,
    handle: u32,
}

#[repr(C)]
#[derive(Default)]
struct DumbBuffer {
    height: u32,
    width: u32,
    bpp: u32,
    flags: u32,
    handle: u32,
    pitch: u32,
    size: u64,
}

#[repr(C)]
#[derive(Default)]
struct MapDumb {
    handle: u32,
    pad: u32,
    offset: u64,
}

#[repr(C)]
#[derive(Default)]
struct PageFlip {
    crtc_id: u32,
    fb_id: u32,
    flags: u32,
    reserved: u32,
    user_data: u64,
}

#[derive(Debug)]
struct ScanoutBuffer {
    map: *mut u8,
    map_len: usize,
    fb_id: u32,
    handle: u32,
    pitch: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CropMode {
    #[default]
    Percent,
    Pixel,
}

impl CropMode {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "pixel" | "pixels" | "px" => Self::Pixel,
            _ => Self::Percent,
        }
    }
}

/// Whether `name` is a kernel HDMI connector name (HDMI-A-1, HDMI-B-2, ...).
pub fn connector_name_is_hdmi(name: &str) -> bool {
    let name = name.trim().to_ascii_uppercase();
    name.starts_with("HDMI-A-") || name.starts_with("HDMI-B-")
}

fn connector_type_is_hdmi(connector_type: u32) -> bool {
    matches!(connector_type, 11 | 12)
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct UiOverlayLayout {
    pub model: crate::ui_layout::LayoutTree,
    pub keyboard_visible: bool,
}

impl UiOverlayLayout {
    pub(crate) fn empty() -> Self {
        Self::from_model(
            crate::ui_layout::LayoutTree::new(vec![crate::ui_layout::LayoutNode::window("root")])
                .expect("empty UI layout is valid"),
        )
    }

    pub(crate) fn from_model(model: crate::ui_layout::LayoutTree) -> Self {
        Self {
            model,
            keyboard_visible: false,
        }
    }
}

/// Full output surface plus interactive child regions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UiOverlayGeometry {
    pub physical: Rect,
    pub scanout_origin: (usize, usize),
    pub interactive: [Rect; 16],
    pub interactive_scanout: [Rect; 16],
    pub interactive_count: usize,
}

/// Fits a full transparent UI surface to the DRM output.
pub fn overlay_size_for_output(output_width: usize, output_height: usize) -> (usize, usize) {
    (output_width, output_height)
}

fn physical_size_for_output(
    output_size: (usize, usize),
    transform: OutputTransform,
) -> (usize, usize) {
    match transform.rotation() {
        90 | 270 => (output_size.1, output_size.0),
        _ => output_size,
    }
}

fn map_physical_to_scanout(
    physical: Rect,
    output_size: (usize, usize),
    transform: OutputTransform,
) -> Rect {
    let (physical_width, physical_height) = physical_size_for_output(output_size, transform);
    let points = [
        (physical.left as f32, physical.top as f32),
        (
            (physical.left + physical.width) as f32,
            (physical.top + physical.height) as f32,
        ),
        ((physical.left + physical.width) as f32, physical.top as f32),
        (
            physical.left as f32,
            (physical.top + physical.height) as f32,
        ),
    ];
    let mut left = f32::INFINITY;
    let mut top = f32::INFINITY;
    let mut right = f32::NEG_INFINITY;
    let mut bottom = f32::NEG_INFINITY;
    for (x, y) in points {
        let (x, y) = match transform.rotation() {
            90 => (1.0 - y / physical_height as f32, x / physical_width as f32),
            180 => (
                1.0 - x / physical_width as f32,
                1.0 - y / physical_height as f32,
            ),
            270 => (y / physical_height as f32, 1.0 - x / physical_width as f32),
            _ => (x / physical_width as f32, y / physical_height as f32),
        };
        left = left.min(x * output_size.0 as f32);
        top = top.min(y * output_size.1 as f32);
        right = right.max(x * output_size.0 as f32);
        bottom = bottom.max(y * output_size.1 as f32);
    }
    Rect {
        left: left.round().max(0.0) as usize,
        top: top.round().max(0.0) as usize,
        width: (right - left).round().max(0.0) as usize,
        height: (bottom - top).round().max(0.0) as usize,
    }
}

/// Maps scanout coordinates back into the physical orientation used by the WASM surface.
pub(crate) fn scanout_to_physical(
    output_size: (usize, usize),
    transform: OutputTransform,
    x: f32,
    y: f32,
) -> (f32, f32) {
    let (physical_width, physical_height) = physical_size_for_output(output_size, transform);
    let output_width = output_size.0.max(1) as f32;
    let output_height = output_size.1.max(1) as f32;
    let physical_width = physical_width.max(1) as f32;
    let physical_height = physical_height.max(1) as f32;
    let x = x.clamp(0.0, output_width - 1.0);
    let y = y.clamp(0.0, output_height - 1.0);
    match transform.rotation() {
        90 => (
            (y * physical_width / output_height).min(physical_width - 1.0),
            ((output_width - 1.0 - x) * physical_height / output_width).min(physical_height - 1.0),
        ),
        180 => (
            (physical_width - 1.0 - x).max(0.0),
            (physical_height - 1.0 - y).max(0.0),
        ),
        270 => (
            ((output_height - 1.0 - y) * physical_width / output_height).min(physical_width - 1.0),
            (x * physical_height / output_width).min(physical_height - 1.0),
        ),
        _ => (x.min(physical_width - 1.0), y.min(physical_height - 1.0)),
    }
}

fn scanout_pixel_to_physical(
    output_size: (usize, usize),
    transform: OutputTransform,
    x: usize,
    y: usize,
) -> (usize, usize) {
    let (physical_width, physical_height) = physical_size_for_output(output_size, transform);
    let output_width = output_size.0.max(1);
    let output_height = output_size.1.max(1);
    let x = x.min(output_width.saturating_sub(1));
    let y = y.min(output_height.saturating_sub(1));
    match transform.rotation() {
        90 => (
            y.saturating_mul(physical_width) / output_height,
            (output_width.saturating_sub(1).saturating_sub(x)).saturating_mul(physical_height)
                / output_width,
        ),
        180 => (
            physical_width
                .saturating_sub(1)
                .saturating_sub(x.min(physical_width.saturating_sub(1))),
            physical_height
                .saturating_sub(1)
                .saturating_sub(y.min(physical_height.saturating_sub(1))),
        ),
        270 => (
            (output_height.saturating_sub(1).saturating_sub(y)).saturating_mul(physical_width)
                / output_height,
            x.saturating_mul(physical_height) / output_width,
        ),
        _ => (
            x.min(physical_width.saturating_sub(1)),
            y.min(physical_height.saturating_sub(1)),
        ),
    }
}

/// Derives full-surface geometry and child hit regions from the guest layout tree.
pub(crate) fn overlay_geometry_for_layout(
    output_size: (usize, usize),
    transform: OutputTransform,
    layout: &UiOverlayLayout,
) -> UiOverlayGeometry {
    let (physical_width, physical_height) = physical_size_for_output(output_size, transform);
    let physical = Rect {
        left: 0,
        top: 0,
        width: physical_width,
        height: physical_height,
    };
    let empty = Rect {
        left: 0,
        top: 0,
        width: 0,
        height: 0,
    };
    let mut interactive = [empty; 16];
    let mut interactive_scanout = [empty; 16];
    let snapshot = layout.model.layout((physical_width, physical_height));
    let mut interactive_count = 0;
    for placement in snapshot.placements.iter().filter(|placement| {
        placement.pointer_policy != crate::ui_layout::PointerPolicy::PassThrough
    }) {
        if interactive_count == interactive.len() {
            break;
        }
        let rect = placement.rect;
        let region_physical = Rect {
            left: rect.left.max(0.0).round() as usize,
            top: rect.top.max(0.0).round() as usize,
            width: rect.width.max(0.0).round() as usize,
            height: rect.height.max(0.0).round() as usize,
        };
        interactive[interactive_count] = region_physical;
        interactive_scanout[interactive_count] =
            map_physical_to_scanout(region_physical, output_size, transform);
        interactive_count += 1;
    }
    UiOverlayGeometry {
        physical,
        scanout_origin: (0, 0),
        interactive,
        interactive_scanout,
        interactive_count,
    }
}

pub(crate) fn overlay_geometry_for_output(
    output_size: (usize, usize),
    transform: OutputTransform,
) -> UiOverlayGeometry {
    overlay_geometry_for_layout(output_size, transform, &UiOverlayLayout::empty())
}

/// Returns true if a point in displayed-panel coordinates is inside the shared physical UI rectangle.
pub(crate) fn overlay_contains_for_output(
    output_size: (usize, usize),
    transform: OutputTransform,
    x: f32,
    y: f32,
) -> bool {
    let geometry = overlay_geometry_for_output(output_size, transform);
    (0..geometry.interactive_count).any(|index| {
        let physical = geometry.interactive[index];
        x >= physical.left as f32
            && y >= physical.top as f32
            && x < (physical.left + physical.width) as f32
            && y < (physical.top + physical.height) as f32
    })
}

/// Returns true if a point in the panel framebuffer (the touch mapping space) is inside
/// the scanout rectangle used to render the physical UI rectangle.
pub(crate) fn overlay_contains_in_scanout(
    output_size: (usize, usize),
    transform: OutputTransform,
    x: f32,
    y: f32,
) -> bool {
    overlay_contains_in_scanout_for_layout(output_size, transform, &UiOverlayLayout::empty(), x, y)
}

pub(crate) fn overlay_pointer_policy_in_scanout_for_layout(
    output_size: (usize, usize),
    transform: OutputTransform,
    layout: &UiOverlayLayout,
    x: f32,
    y: f32,
) -> Option<crate::ui_layout::PointerPolicy> {
    if x < 0.0 || y < 0.0 || x >= output_size.0 as f32 || y >= output_size.1 as f32 {
        return None;
    }
    let (physical_width, physical_height) = physical_size_for_output(output_size, transform);
    if layout.keyboard_visible {
        let keyboard_height = (crate::ui_engine::KEYBOARD_HEIGHT as usize).min(physical_height);
        let keyboard = map_physical_to_scanout(
            Rect {
                left: 0,
                top: physical_height.saturating_sub(keyboard_height),
                width: physical_width,
                height: keyboard_height,
            },
            output_size,
            transform,
        );
        if x >= keyboard.left as f32
            && y >= keyboard.top as f32
            && x < (keyboard.left + keyboard.width) as f32
            && y < (keyboard.top + keyboard.height) as f32
        {
            return Some(crate::ui_layout::PointerPolicy::Consume);
        }
    }
    let (physical_x, physical_y) = scanout_to_physical(output_size, transform, x, y);
    layout
        .model
        .layout((physical_width, physical_height))
        .pointer_policy_at(physical_x, physical_y)
}

pub(crate) fn overlay_contains_in_scanout_for_layout(
    output_size: (usize, usize),
    transform: OutputTransform,
    layout: &UiOverlayLayout,
    x: f32,
    y: f32,
) -> bool {
    overlay_pointer_policy_in_scanout_for_layout(output_size, transform, layout, x, y).is_some()
}

/// One premultiplied RGBA pixel read from a rendered overlay.
#[cfg_attr(not(feature = "wasm-ui-state"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PremultipliedRgba {
    pub red: u8,
    pub green: u8,
    pub blue: u8,
    pub alpha: u8,
}

/// Alpha-composites a premultiplied RGBA source over an opaque XRGB8888 target.
#[cfg_attr(not(feature = "wasm-ui-state"), allow(dead_code))]
pub fn composite_premultiplied_overlay(
    dst: &mut [u8],
    pitch: usize,
    screen_size: (usize, usize),
    origin: (usize, usize),
    source_size: (usize, usize),
    source: impl FnMut(usize, usize) -> PremultipliedRgba,
) {
    composite_premultiplied_overlay_dirty(
        dst,
        pitch,
        screen_size,
        origin,
        source_size,
        DirtyRegion::full(),
        source,
    );
}

/// Alpha-composites only dirty source pixels over an opaque XRGB8888 target.
#[cfg_attr(not(feature = "wasm-ui-state"), allow(dead_code))]
pub fn composite_premultiplied_overlay_dirty(
    dst: &mut [u8],
    pitch: usize,
    screen_size: (usize, usize),
    origin: (usize, usize),
    source_size: (usize, usize),
    dirty: DirtyRegion,
    mut source: impl FnMut(usize, usize) -> PremultipliedRgba,
) {
    let (screen_w, screen_h) = screen_size;
    let (origin_x, origin_y) = origin;
    let (source_w, source_h) = source_size;
    if source_w == 0 || source_h == 0 || origin_x >= screen_w || origin_y >= screen_h {
        return;
    }
    let copy_w = source_w.min(screen_w - origin_x);
    let copy_h = source_h.min(screen_h - origin_y);
    for y in 0..copy_h {
        let dst_row = (origin_y + y) * pitch + origin_x * 4;
        for x in 0..copy_w {
            if !dirty.contains(x as u32, y as u32) {
                continue;
            }
            let pixel = source(x, y);
            if pixel.alpha == 0 {
                continue;
            }
            let off = dst_row + x * 4;
            let dst_pixel = &mut dst[off..off + 4];
            if pixel.alpha == 255 {
                dst_pixel[0] = pixel.blue;
                dst_pixel[1] = pixel.green;
                dst_pixel[2] = pixel.red;
            } else {
                let inverse = 255 - u16::from(pixel.alpha);
                let blend = |src: u8, dst: u8| -> u8 {
                    (u16::from(src) + (u16::from(dst) * inverse + 127) / 255).min(255) as u8
                };
                dst_pixel[0] = blend(pixel.blue, dst_pixel[0]);
                dst_pixel[1] = blend(pixel.green, dst_pixel[1]);
                dst_pixel[2] = blend(pixel.red, dst_pixel[2]);
            }
            dst_pixel[3] = 0xff;
        }
    }
}

/// A rectangle of the decoded frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub left: usize,
    pub top: usize,
    pub width: usize,
    pub height: usize,
}

impl Rect {
    fn full(width: usize, height: usize) -> Self {
        Self {
            left: 0,
            top: 0,
            width: width.max(1),
            height: height.max(1),
        }
    }
}

/// Selects the part of the decoded frame to show. With `x`, `y`, `w` and `h` all zero the
/// protocol margins are removed and the rest is center-cropped to the aspect ratio of the output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Crop {
    pub mode: CropMode,
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
    pub width_margin: usize,
    pub height_margin: usize,
}

/// Returns the part of a `src` sized frame which an output of the size `dst` shows.
pub fn source_rect(
    crop: Option<&Crop>,
    src: (usize, usize),
    dst: (usize, usize),
    rotation: u16,
) -> Rect {
    match crop {
        Some(crop) => crop.rect(src, dst, rotation),
        None => Rect::full(src.0, src.1),
    }
}

impl Crop {
    fn rect(&self, src: (usize, usize), dst: (usize, usize), rotation: u16) -> Rect {
        let explicit = self.x > 0 || self.y > 0 || self.w > 0 || self.h > 0;
        match self.mode {
            CropMode::Percent if explicit => self.percent_rect(src),
            CropMode::Pixel if explicit => self.pixel_rect(src),
            _ => self.auto_rect(src, dst, rotation),
        }
    }

    fn auto_rect(
        &self,
        (src_w, src_h): (usize, usize),
        (dst_w, dst_h): (usize, usize),
        rotation: u16,
    ) -> Rect {
        let width_margin = self.width_margin.min(src_w.saturating_sub(1));
        let height_margin = self.height_margin.min(src_h.saturating_sub(1));
        let width = (src_w - width_margin).max(1);
        let height = (src_h - height_margin).max(1);
        // Compare in the orientation of the source.
        let (dst_w, dst_h) = if matches!(rotation, 90 | 270) {
            (dst_h, dst_w)
        } else {
            (dst_w, dst_h)
        };
        let (mut wanted_w, mut wanted_h) = (width, height);
        if dst_w != 0 && dst_h != 0 {
            if width * dst_h > height * dst_w {
                wanted_w = (height * dst_w / dst_h).max(1);
            } else {
                wanted_h = (width * dst_h / dst_w).max(1);
            }
        }
        Rect {
            left: width_margin / 2 + (width - wanted_w) / 2,
            top: height_margin / 2 + (height - wanted_h) / 2,
            width: wanted_w,
            height: wanted_h,
        }
    }

    fn percent_rect(&self, (src_w, src_h): (usize, usize)) -> Rect {
        let size = |src: usize, percent: usize| match percent {
            0 => src.max(1),
            percent => (src * percent.min(100) / 100).max(1),
        };
        let width = size(src_w, self.w);
        let height = size(src_h, self.h);
        Rect {
            left: (src_w * self.x.min(100) / 100).min(src_w.saturating_sub(width)),
            top: (src_h * self.y.min(100) / 100).min(src_h.saturating_sub(height)),
            width,
            height,
        }
    }

    fn pixel_rect(&self, (src_w, src_h): (usize, usize)) -> Rect {
        let left = self.x.min(src_w.saturating_sub(1));
        let top = self.y.min(src_h.saturating_sub(1));
        let size = |rest: usize, wanted: usize| match wanted {
            0 => rest.max(1),
            wanted => wanted.min(rest.max(1)),
        };
        Rect {
            left,
            top,
            width: size(src_w - left, self.w),
            height: size(src_h - top, self.h),
        }
    }
}

/// Shared clockwise output transform. It maps video coordinates into the DRM panel orientation
/// used by both frame rendering and local UI hit-testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OutputTransform {
    rotation: u16,
}

impl OutputTransform {
    pub(crate) fn new(rotation: u16) -> Self {
        Self {
            rotation: match rotation {
                90 | 180 | 270 => rotation,
                _ => 0,
            },
        }
    }

    pub(crate) fn rotation(self) -> u16 {
        self.rotation
    }

    /// Maps normalized video coordinates into normalized panel coordinates.
    pub(crate) fn video_to_panel(self, x: f32, y: f32) -> (f32, f32) {
        match self.rotation {
            90 => (1.0 - y, x),
            180 => (1.0 - x, 1.0 - y),
            270 => (y, 1.0 - x),
            _ => (x, y),
        }
    }

    /// Maps normalized panel coordinates back into normalized video coordinates.
    pub(crate) fn panel_to_video(self, x: f32, y: f32) -> (f32, f32) {
        match self.rotation {
            90 => (y, 1.0 - x),
            180 => (1.0 - x, 1.0 - y),
            270 => (1.0 - y, x),
            _ => (x, y),
        }
    }

    pub(crate) fn rotated_size(self, crop: Rect) -> (usize, usize) {
        if matches!(self.rotation, 90 | 270) {
            (crop.height, crop.width)
        } else {
            (crop.width, crop.height)
        }
    }

    /// Maps a panel pixel to the cropped source frame, preserving the existing integer sampling.
    pub(crate) fn panel_to_source(
        self,
        panel: (usize, usize),
        panel_size: (usize, usize),
        crop: Rect,
    ) -> (usize, usize) {
        let (rotated_width, rotated_height) = self.rotated_size(crop);
        let panel_width = panel_size.0.max(1);
        let panel_height = panel_size.1.max(1);
        let rotated = (
            panel.0.saturating_mul(rotated_width) / panel_width,
            panel.1.saturating_mul(rotated_height) / panel_height,
        );
        self.rotated_to_source(rotated, crop)
    }

    /// Maps a pixel in the rotated crop back into the decoded source frame.
    pub(crate) fn rotated_to_source(self, rotated: (usize, usize), crop: Rect) -> (usize, usize) {
        let (rotated_width, rotated_height) = self.rotated_size(crop);
        let x = rotated.0.min(rotated_width.saturating_sub(1));
        let y = rotated.1.min(rotated_height.saturating_sub(1));
        match self.rotation {
            90 => (
                crop.left + y,
                crop.top + crop.height.saturating_sub(1).saturating_sub(x),
            ),
            180 => (
                crop.left + crop.width.saturating_sub(1).saturating_sub(x),
                crop.top + crop.height.saturating_sub(1).saturating_sub(y),
            ),
            270 => (
                crop.left + crop.width.saturating_sub(1).saturating_sub(y),
                crop.top + x,
            ),
            _ => (crop.left + x, crop.top + y),
        }
    }
}

/// Limits the logging of failed page flips: a persistent error repeats with
/// every video frame.
#[derive(Debug, Default)]
struct FlipErrors {
    failed_frames: u64,
    last: Option<(&'static str, Option<i32>)>,
}

impl FlipErrors {
    /// Counts a failure. Returns true if it differs from the previous one and should be logged.
    fn failed(&mut self, stage: &'static str, errno: Option<i32>) -> bool {
        self.failed_frames += 1;
        self.last.replace((stage, errno)) != Some((stage, errno))
    }

    /// Returns the number of failed frames if the output has just started working again.
    fn succeeded(&mut self) -> Option<u64> {
        self.last.take()?;
        Some(std::mem::take(&mut self.failed_frames))
    }
}

#[derive(Debug)]
struct DrmDevice {
    /// Shared by all outputs of a card: only one open file can be the DRM master.
    file: Arc<File>,
    #[cfg_attr(not(feature = "wasm-ui-state"), allow(dead_code))]
    id: String,
    ui_only: bool,
    ui_debug_overlay: bool,
    ui_wasm_state: bool,
    ui_wasm_guest: PathBuf,
    ui_wasm_renderer: PathBuf,
    transform: OutputTransform,
    touch_rotation: u16,
    front: ScanoutBuffer,
    back: ScanoutBuffer,
    previous_crtc: SavedCrtc,
    active_front: bool,
    connector_id: u32,
    crtc_id: u32,
    width: usize,
    height: usize,
    pitch: usize,
    rotation: u16,
    scaling: bool,
    crop: Option<Crop>,
    last_unscaled_mismatch: Option<(usize, usize)>,
    flip_errors: FlipErrors,
}

fn create_scanout_buffer(
    fd: libc::c_int,
    width: usize,
    height: usize,
) -> std::io::Result<ScanoutBuffer> {
    let mut dumb = DumbBuffer {
        width: width as u32,
        height: height as u32,
        bpp: 32,
        ..DumbBuffer::default()
    };
    ioctl_fd(fd, DRM_IOCTL_MODE_CREATE_DUMB, &mut dumb)
        .map_err(|err| drm_error("CREATE_DUMB", err))?;

    let mut fb = AddFb {
        width: dumb.width,
        height: dumb.height,
        pitch: dumb.pitch,
        bpp: 32,
        depth: 24,
        handle: dumb.handle,
        ..AddFb::default()
    };
    if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_ADDFB, &mut fb) {
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dumb);
        return Err(drm_error("ADDFB", err));
    }

    let mut map_req = MapDumb {
        handle: dumb.handle,
        ..MapDumb::default()
    };
    if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_MAP_DUMB, &mut map_req) {
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_RMFB, &mut fb.fb_id);
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dumb);
        return Err(drm_error("MAP_DUMB", err));
    }

    let map = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            dumb.size as usize,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            map_req.offset as libc::off_t,
        )
    };
    if map == libc::MAP_FAILED {
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_RMFB, &mut fb.fb_id);
        let _ = ioctl_fd(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dumb);
        return Err(drm_error(
            &format!("mmap(size={}, offset={})", dumb.size, map_req.offset),
            std::io::Error::last_os_error(),
        ));
    }

    Ok(ScanoutBuffer {
        map: map.cast(),
        map_len: dumb.size as usize,
        fb_id: fb.fb_id,
        handle: dumb.handle,
        pitch: dumb.pitch as usize,
    })
}

fn destroy_scanout_buffer(fd: libc::c_int, buffer: &ScanoutBuffer) {
    unsafe { libc::munmap(buffer.map.cast(), buffer.map_len) };
    let mut fb_id = buffer.fb_id;
    let _ = ioctl_fd(fd, DRM_IOCTL_MODE_RMFB, &mut fb_id);
    let mut dumb = DumbBuffer {
        handle: buffer.handle,
        ..DumbBuffer::default()
    };
    let _ = ioctl_fd(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut dumb);
}

/// Returns the CRTC which currently drives the connector, if any.
fn connector_crtc(fd: RawFd, connector_id: u32) -> Option<u32> {
    // Asking with room for a mode avoids a slow forced probe of the connector.
    let mut mode = ModeInfo::default();
    let mut conn = Connector {
        connector_id,
        count_modes: 1,
        modes_ptr: &mut mode as *mut ModeInfo as u64,
        ..Connector::default()
    };
    ioctl_fd(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn).ok()?;
    if conn.encoder_id == 0 {
        return None;
    }
    let mut enc = Encoder {
        encoder_id: conn.encoder_id,
        ..Encoder::default()
    };
    ioctl_fd(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc).ok()?;
    (enc.crtc_id != 0).then_some(enc.crtc_id)
}

fn read_current_crtc(fd: RawFd, crtc_id: u32, connectors: &[u32]) -> std::io::Result<SavedCrtc> {
    let mut crtc = SetCrtc {
        crtc_id,
        ..SetCrtc::default()
    };
    ioctl_fd(fd, DRM_IOCTL_MODE_GETCRTC, &mut crtc).map_err(|err| drm_error("GETCRTC", err))?;

    // GETCRTC does not report the connectors, so look for those driven by this CRTC.
    let connectors = connectors
        .iter()
        .copied()
        .filter(|id| connector_crtc(fd, *id) == Some(crtc_id))
        .collect();

    Ok(SavedCrtc {
        crtc_id,
        buffer_id: crtc.buffer_id,
        x: crtc.x,
        y: crtc.y,
        mode_valid: crtc.mode_valid,
        mode: crtc.mode,
        connectors,
    })
}

impl SavedCrtc {
    /// Builds the request which restores this state. The kernel accepts a mode only together
    /// with a framebuffer and connectors, anything less means that the CRTC was off.
    /// The request points to `self.connectors`.
    fn restore_request(&self) -> SetCrtc {
        if self.mode_valid == 0 || self.buffer_id == 0 || self.connectors.is_empty() {
            return SetCrtc {
                crtc_id: self.crtc_id,
                ..SetCrtc::default()
            };
        }
        SetCrtc {
            connectors_ptr: self.connectors.as_ptr() as u64,
            count_connectors: self.connectors.len() as u32,
            crtc_id: self.crtc_id,
            buffer_id: self.buffer_id,
            x: self.x,
            y: self.y,
            mode_valid: 1,
            mode: self.mode,
            ..SetCrtc::default()
        }
    }
}

// The mapped dumb buffers are owned by this process and only touched by the pipeline worker.
unsafe impl Send for DrmDevice {}
unsafe impl Sync for DrmDevice {}

impl DrmDevice {
    /// `used` lists the (connector, CRTC) pairs taken by other outputs of the same card.
    fn open(
        file: Arc<File>,
        used: &[(u32, u32)],
        config: &OutputConfig,
        rotation: u16,
    ) -> std::io::Result<Self> {
        let fd = file.as_raw_fd();
        let connector_name = config.connector.trim();

        let mut res = CardResources::default();
        ioctl_fd(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)
            .map_err(|err| drm_error("GETRESOURCES(counts)", err))?;
        let mut fbs = vec![0u32; res.count_fbs as usize];
        let mut crtcs = vec![0u32; res.count_crtcs as usize];
        let mut connectors = vec![0u32; res.count_connectors as usize];
        let mut encoders = vec![0u32; res.count_encoders as usize];
        res.fb_id_ptr = fbs.as_mut_ptr() as u64;
        res.crtc_id_ptr = crtcs.as_mut_ptr() as u64;
        res.connector_id_ptr = connectors.as_mut_ptr() as u64;
        res.encoder_id_ptr = encoders.as_mut_ptr() as u64;
        ioctl_fd(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)
            .map_err(|err| drm_error("GETRESOURCES(data)", err))?;
        let mut selected = None;
        for connector_id in connectors.iter().copied() {
            if connector_id == 0 || used.iter().any(|(id, _)| *id == connector_id) {
                continue;
            }
            let mut conn = Connector {
                connector_id,
                ..Connector::default()
            };
            if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn) {
                if err.kind() == std::io::ErrorKind::NotFound {
                    continue;
                }
                return Err(drm_error(&format!("GETCONNECTOR(id={connector_id})"), err));
            }
            if conn.connection != DRM_MODE_CONNECTED || conn.count_modes == 0 {
                continue;
            }
            if !connector_name.is_empty()
                && !drm_connector_name(conn.connector_type, conn.connector_type_id)
                    .eq_ignore_ascii_case(connector_name)
            {
                continue;
            }
            let mut modes = vec![ModeInfo::default(); conn.count_modes as usize];
            let mut props = vec![0u32; conn.count_props as usize];
            let mut prop_values = vec![0u64; conn.count_props as usize];
            let mut encoder_ids = vec![0u32; conn.count_encoders as usize];
            conn.modes_ptr = modes.as_mut_ptr() as u64;
            conn.props_ptr = props.as_mut_ptr() as u64;
            conn.prop_values_ptr = prop_values.as_mut_ptr() as u64;
            conn.encoders_ptr = encoder_ids.as_mut_ptr() as u64;
            ioctl_fd(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn)
                .map_err(|err| drm_error(&format!("GETCONNECTOR(id={connector_id})"), err))?;
            let mode = modes
                .iter()
                .find(|m| m.type_ & DRM_MODE_TYPE_PREFERRED != 0)
                .copied()
                .or_else(|| {
                    modes
                        .iter()
                        .filter(|m| m.hdisplay >= m.vdisplay)
                        .max_by_key(|m| u32::from(m.hdisplay) * u32::from(m.vdisplay))
                        .copied()
                })
                .unwrap_or(modes[0]);
            // The current encoder goes first: its CRTC already drives this connector.
            let mut routes = Vec::new();
            for encoder_id in std::iter::once(conn.encoder_id).chain(encoder_ids) {
                let mut enc = Encoder {
                    encoder_id,
                    ..Encoder::default()
                };
                if encoder_id != 0 && ioctl_fd(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc).is_ok() {
                    let current = if encoder_id == conn.encoder_id {
                        enc.crtc_id
                    } else {
                        0
                    };
                    routes.push((current, enc.possible_crtcs));
                }
            }
            let Some(crtc_id) = pick_crtc(&routes, &crtcs, used) else {
                continue;
            };
            selected = Some((
                connector_id,
                crtc_id,
                mode,
                conn.connector_type,
                drm_connector_name(conn.connector_type, conn.connector_type_id),
            ));
            break;
        }
        let (connector_id, crtc_id, mode, connector_type, resolved_connector) = selected
            .ok_or_else(|| {
                let detail = match connector_name {
                    "" => String::new(),
                    name => format!(" named {name}"),
                };
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("no connected DRM connector{detail} with a free CRTC"),
                )
            })?;
        let mut ui_wasm_state = config.ui_wasm_state;
        if ui_wasm_state && !connector_type_is_hdmi(connector_type) {
            warn!(
                "{} output {}: ui_wasm_state requires an HDMI connector; {} is not HDMI, UI disabled",
                NAME, config.id, resolved_connector
            );
            ui_wasm_state = false;
        }
        #[cfg(not(feature = "wasm-ui-state"))]
        if ui_wasm_state {
            warn!(
                "{} output {} requested ui_wasm_state but this build has no wasm-ui-state feature; UI disabled",
                NAME, config.id
            );
            ui_wasm_state = false;
        }
        let width = mode.hdisplay as usize;
        let height = mode.vdisplay as usize;
        let previous_crtc = read_current_crtc(fd, crtc_id, &connectors)?;

        let front = create_scanout_buffer(fd, width, height)?;
        let back = match create_scanout_buffer(fd, width, height) {
            Ok(buffer) => buffer,
            Err(err) => {
                destroy_scanout_buffer(fd, &front);
                return Err(err);
            }
        };
        let mut set = SetCrtc {
            crtc_id,
            buffer_id: front.fb_id,
            count_connectors: 1,
            connectors_ptr: (&connector_id as *const u32) as u64,
            mode_valid: 1,
            mode,
            ..SetCrtc::default()
        };
        if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_SETCRTC, &mut set) {
            destroy_scanout_buffer(fd, &back);
            destroy_scanout_buffer(fd, &front);
            return Err(drm_error("SETCRTC", err));
        }
        let pitch = front.pitch;

        Ok(Self {
            file,
            id: config.id.clone(),
            ui_wasm_state,
            ui_wasm_guest: config.ui_wasm_guest.clone(),
            ui_wasm_renderer: config.ui_wasm_renderer.clone(),
            ui_only: config.ui_only,
            ui_debug_overlay: config.ui_debug_overlay,
            transform: OutputTransform::new(rotation),
            touch_rotation: config.touch_rotation,
            front,
            back,
            previous_crtc,
            active_front: true,
            connector_id,
            crtc_id,
            width,
            height,
            pitch,
            rotation,
            scaling: config.scaling,
            crop: config.crop,
            last_unscaled_mismatch: None,
            flip_errors: FlipErrors::default(),
        })
    }

    fn write_frame(&mut self, frame: &YuvFrame) {
        let src_w = frame.width;
        let src_h = frame.height;
        if src_w == 0 || src_h == 0 {
            return;
        }
        let y_stride = src_w;
        let uv_stride = src_w / 2;
        let crop = source_rect(
            self.crop.as_ref(),
            (src_w, src_h),
            (self.width, self.height),
            self.rotation,
        );
        let transform = self.transform;
        let (rotated_width, rotated_height) = transform.rotated_size(crop);
        let (
            unscaled_source_x,
            unscaled_target_x,
            unscaled_copy_width,
            unscaled_source_y,
            unscaled_target_y,
            unscaled_copy_height,
        ) = unscaled_copy_window(rotated_width, rotated_height, self.width, self.height);
        let scaling = self.scaling;
        let width = self.width;
        let height = self.height;
        let pitch = self.pitch;
        let unscaled_mismatch = !scaling && (rotated_width != width || rotated_height != height);
        if unscaled_mismatch {
            let dimensions = (rotated_width, rotated_height);
            if self.last_unscaled_mismatch != Some(dimensions) {
                warn!(
                    "{} scaling is off and the {}x{} image does not match the {}x{} screen: it is centered, clipped or surrounded by black",
                    NAME,
                    rotated_width,
                    rotated_height,
                    width,
                    height
                );
                self.last_unscaled_mismatch = Some(dimensions);
            }
        } else {
            self.last_unscaled_mismatch = None;
        }
        #[cfg(feature = "wasm-ui-state")]
        let ui_id = self.id.clone();
        #[cfg(feature = "wasm-ui-state")]
        let ui_enabled = ui_enabled_for(&ui_id);
        let target_fb_id = {
            let target = if self.active_front {
                &mut self.back
            } else {
                &mut self.front
            };
            let dst = unsafe { std::slice::from_raw_parts_mut(target.map, target.map_len) };
            for y in 0..height {
                let dst_row = y * pitch;
                for x in 0..width {
                    let coords = if scaling {
                        Some(transform.panel_to_source((x, y), (width, height), crop))
                    } else if x < unscaled_target_x
                        || x >= unscaled_target_x + unscaled_copy_width
                        || y < unscaled_target_y
                        || y >= unscaled_target_y + unscaled_copy_height
                    {
                        None
                    } else {
                        let rotated_x = x - unscaled_target_x + unscaled_source_x;
                        let rotated_y = y - unscaled_target_y + unscaled_source_y;
                        Some(transform.rotated_to_source((rotated_x, rotated_y), crop))
                    };
                    let off = dst_row + x * 4;
                    let pixel = if let Some((sx, sy)) = coords {
                        let yy = frame.y[sy * y_stride + sx] as i32;
                        let uu = frame.u[(sy / 2) * uv_stride + sx / 2] as i32 - 128;
                        let vv = frame.v[(sy / 2) * uv_stride + sx / 2] as i32 - 128;
                        let c = yy - 16;
                        let r = ((298 * c + 409 * vv + 128) >> 8).clamp(0, 255) as u8;
                        let g = ((298 * c - 100 * uu - 208 * vv + 128) >> 8).clamp(0, 255) as u8;
                        let b = ((298 * c + 516 * uu + 128) >> 8).clamp(0, 255) as u8;
                        [b, g, r, 0xff]
                    } else {
                        [0, 0, 0, 0xff]
                    };
                    dst[off..off + 4].copy_from_slice(&pixel);
                }
            }
            #[cfg(feature = "wasm-ui-state")]
            if ui_enabled {
                render_and_composite_ui(
                    &ui_id,
                    dst,
                    width,
                    height,
                    pitch,
                    self.transform,
                    self.touch_rotation,
                    self.ui_debug_overlay,
                    self.ui_wasm_state,
                    &self.ui_wasm_guest,
                    &self.ui_wasm_renderer,
                );
            }
            target.fb_id
        };

        self.flip_buffer(target_fb_id);
    }

    fn flip_buffer(&mut self, target_fb_id: u32) {
        let mut flip = PageFlip {
            crtc_id: self.crtc_id,
            fb_id: target_fb_id,
            flags: DRM_MODE_PAGE_FLIP_EVENT,
            user_data: FLIP_SEQUENCE.fetch_add(1, Ordering::Relaxed),
            ..PageFlip::default()
        };
        if let Err(err) = ioctl_fd(self.file.as_raw_fd(), DRM_IOCTL_MODE_PAGE_FLIP, &mut flip) {
            self.flip_failed("PAGE_FLIP", err);
            return;
        }

        // Never wait for the event forever: this thread also forwards the video to the car.
        let mut event = [0u8; 32]; // exactly one event
        loop {
            let mut pfd = libc::pollfd {
                fd: self.file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            match unsafe { libc::poll(&mut pfd, 1, FLIP_TIMEOUT_MS) } {
                0 => {
                    let err = std::io::Error::from_raw_os_error(libc::ETIMEDOUT);
                    self.flip_failed("page flip event", err);
                    return;
                }
                rc if rc < 0 => {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    self.flip_failed("page flip event", err);
                    return;
                }
                _ => {}
            }
            let read = unsafe {
                libc::read(
                    self.file.as_raw_fd(),
                    event.as_mut_ptr().cast(),
                    event.len(),
                )
            };
            // struct drm_event_vblank: type, length, user_data, ...
            if read >= 16 {
                if event[8..16] != flip.user_data.to_ne_bytes() {
                    continue; // a late event of a flip given up before
                }
                self.active_front = !self.active_front;
                if let Some(frames) = self.flip_errors.succeeded() {
                    info!("{} output works again after {} failed frames", NAME, frames);
                }
                break;
            }
            let err = if read < 0 {
                std::io::Error::last_os_error()
            } else {
                std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("short read ({read} bytes)"),
                )
            };
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            self.flip_failed("page flip event", err);
            break;
        }
    }

    #[cfg(feature = "wasm-ui-state")]
    fn render_ui_only_frame(&mut self) {
        if !self.ui_only || !ui_enabled_for(&self.id) {
            return;
        }
        let target_fb_id = {
            let target = if self.active_front {
                &mut self.back
            } else {
                &mut self.front
            };
            let dst = unsafe { std::slice::from_raw_parts_mut(target.map, target.map_len) };
            for y in 0..self.height {
                let row = y * self.pitch;
                for x in 0..self.width {
                    let off = row + x * 4;
                    dst[off..off + 4].copy_from_slice(&[8, 12, 18, 0xff]);
                }
            }
            let id = self.id.clone();
            render_and_composite_ui(
                &id,
                dst,
                self.width,
                self.height,
                self.pitch,
                self.transform,
                self.touch_rotation,
                self.ui_debug_overlay,
                self.ui_wasm_state,
                &self.ui_wasm_guest,
                &self.ui_wasm_renderer,
            );
            target.fb_id
        };
        self.flip_buffer(target_fb_id);
    }

    fn flip_failed(&mut self, stage: &'static str, err: std::io::Error) {
        if self.flip_errors.failed(stage, err.raw_os_error()) {
            warn!(
                "{} frame not displayed, {}: {} (logged once until the output recovers or the error changes)",
                NAME, stage, err
            );
        }
    }
}

impl Drop for DrmDevice {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();
        let mut restore = self.previous_crtc.restore_request();
        if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_SETCRTC, &mut restore) {
            warn!(
                "{} failed to restore CRTC {} framebuffer {}: {}",
                NAME, self.previous_crtc.crtc_id, self.previous_crtc.buffer_id, err
            );
        }
        destroy_scanout_buffer(fd, &self.back);
        destroy_scanout_buffer(fd, &self.front);
    }
}

/// Selects a CRTC not used by another output. `routes` holds the current CRTC (0 if none) and
/// the mask of possible CRTCs of each encoder.
fn pick_crtc(routes: &[(u32, u32)], crtcs: &[u32], used: &[(u32, u32)]) -> Option<u32> {
    let free = |id: u32| id != 0 && !used.iter().any(|(_, crtc)| *crtc == id);
    routes
        .iter()
        .map(|(current, _)| *current)
        .find(|id| free(*id))
        .or_else(|| {
            routes.iter().find_map(|(_, possible)| {
                crtcs
                    .iter()
                    .take(32)
                    .enumerate()
                    .find_map(|(idx, id)| (possible & (1 << idx) != 0 && free(*id)).then_some(*id))
            })
        })
}

fn open_card(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)
}

/// Builds the connector name used by the kernel, as listed in `/sys/class/drm`.
fn drm_connector_name(connector_type: u32, connector_type_id: u32) -> String {
    let prefix = match connector_type {
        1 => "VGA",
        2 => "DVI-I",
        3 => "DVI-D",
        4 => "DVI-A",
        5 => "Composite",
        6 => "SVIDEO",
        7 => "LVDS",
        8 => "Component",
        9 => "DIN",
        10 => "DP",
        11 => "HDMI-A",
        12 => "HDMI-B",
        13 => "TV",
        14 => "eDP",
        15 => "Virtual",
        16 => "DSI",
        17 => "DPI",
        18 => "Writeback",
        19 => "SPI",
        20 => "USB",
        _ => "Unknown",
    };
    format!("{prefix}-{connector_type_id}")
}

#[derive(Debug)]
struct ConfiguredOutput {
    channel: Option<u8>,
    device: DrmDevice,
}

fn drm_error(stage: &str, err: std::io::Error) -> std::io::Error {
    std::io::Error::new(err.kind(), format!("{stage}: {err}"))
}

/// Centers an unscaled image on the target. Returns the first source column, the first target
/// column and the number of columns to copy, then the same for the rows.
pub(crate) fn unscaled_copy_window(
    rotated_width: usize,
    rotated_height: usize,
    target_width: usize,
    target_height: usize,
) -> (usize, usize, usize, usize, usize, usize) {
    let copy_width = rotated_width.min(target_width);
    let copy_height = rotated_height.min(target_height);
    (
        (rotated_width - copy_width) / 2,
        (target_width - copy_width) / 2,
        copy_width,
        (rotated_height - copy_height) / 2,
        (target_height - copy_height) / 2,
        copy_height,
    )
}

fn ioctl_fd<T>(fd: RawFd, request: libc::c_ulong, data: &mut T) -> std::io::Result<()> {
    // `libc::Ioctl` is `c_ulong` on glibc but `c_int` on musl; the kernel only looks at the
    // lower 32 bits of the request, so the cast is lossless.
    #[allow(clippy::unnecessary_cast)]
    let rc = unsafe { libc::ioctl(fd, request as libc::Ioctl, data as *mut T) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

static DEVICES: LazyLock<Mutex<Vec<ConfiguredOutput>>> = LazyLock::new(|| Mutex::new(Vec::new()));

#[cfg(feature = "wasm-ui-state")]
static UI_GENERATION: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "wasm-ui-state")]
static UI_ONLY_RUNNING: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "wasm-ui-state")]
static UI_OUTPUTS: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
#[cfg(feature = "wasm-ui-state")]
static UI_OUTPUT_DESCRIPTORS: LazyLock<Mutex<HashMap<String, crate::ui_wasm::RuntimeOutput>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
#[cfg(feature = "wasm-ui-state")]
static UI_OUTPUT_ROUTER: LazyLock<Arc<Mutex<crate::ui_wasm::UiOutputRouter>>> =
    LazyLock::new(|| Arc::new(Mutex::new(crate::ui_wasm::UiOutputRouter::default())));

#[cfg(feature = "wasm-ui-state")]
pub(crate) fn ui_output_router() -> Arc<Mutex<crate::ui_wasm::UiOutputRouter>> {
    UI_OUTPUT_ROUTER.clone()
}

#[cfg(feature = "wasm-ui-state")]
pub(crate) fn runtime_outputs() -> Vec<crate::ui_wasm::RuntimeOutput> {
    UI_OUTPUT_DESCRIPTORS
        .lock()
        .map(|descriptors| descriptors.values().cloned().collect())
        .unwrap_or_default()
}

#[cfg(not(feature = "wasm-ui-state"))]
pub(crate) fn runtime_outputs() -> Vec<()> {
    Vec::new()
}
#[cfg(feature = "wasm-ui-state")]
static UI_LAYOUTS: LazyLock<Mutex<HashMap<String, UiOverlayLayout>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
#[cfg(feature = "wasm-ui-state")]
static UI_INPUT: LazyLock<Mutex<HashMap<String, VecDeque<QueuedUiPointer>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
#[cfg(feature = "wasm-ui-state")]
static UI_CLICK_STATES: LazyLock<Mutex<HashMap<String, crate::ui_engine::ClickState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(feature = "wasm-ui-state")]
#[derive(Clone, Copy, Debug)]
struct QueuedUiPointer {
    generation: u64,
    event: crate::ui_engine::UiPointerEvent,
}

#[cfg(feature = "wasm-ui-state")]
struct UiOverlayState {
    generation: u64,
    engine: Option<crate::ui_engine::WasmUiEngine>,
    last_pointer: Option<crate::ui_engine::UiPointerEvent>,
    #[cfg(feature = "wasm-ui-state")]
    wasm: Option<crate::ui_wasm::WasmUiStateScript>,
    #[cfg(feature = "wasm-ui-state")]
    wasm_tick: u32,
}

#[cfg(feature = "wasm-ui-state")]
thread_local! {
    static UI_OVERLAYS: RefCell<HashMap<String, UiOverlayState>> =
        RefCell::new(HashMap::new());
}

#[cfg(feature = "wasm-ui-state")]
fn clear_ui_state() {
    UI_ONLY_RUNNING.store(false, Ordering::Release);
    UI_GENERATION.fetch_add(1, Ordering::AcqRel);
    if let Ok(mut outputs) = UI_OUTPUTS.lock() {
        outputs.clear();
    }
    #[cfg(feature = "wasm-ui-state")]
    if let Ok(mut descriptors) = UI_OUTPUT_DESCRIPTORS.lock() {
        descriptors.clear();
    }
    #[cfg(feature = "wasm-ui-state")]
    if let Ok(mut router) = UI_OUTPUT_ROUTER.lock() {
        router.clear_guests();
        router.set_outputs(std::iter::empty());
    }
    if let Ok(mut layouts) = UI_LAYOUTS.lock() {
        layouts.clear();
    }
    if let Ok(mut input) = UI_INPUT.lock() {
        input.clear();
    }
    if let Ok(mut click_states) = UI_CLICK_STATES.lock() {
        click_states.clear();
    }
}

#[cfg(feature = "wasm-ui-state")]
fn start_ui_only_renderer() {
    if UI_ONLY_RUNNING.swap(true, Ordering::AcqRel) {
        return;
    }
    if let Err(err) = std::thread::Builder::new()
        .name("wasm-ui".to_string())
        .spawn(|| {
            while UI_ONLY_RUNNING.load(Ordering::Acquire) {
                if let Ok(mut devices) = DEVICES.lock() {
                    for output in &mut *devices {
                        output.device.render_ui_only_frame();
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(33));
            }
        })
    {
        UI_ONLY_RUNNING.store(false, Ordering::Release);
        warn!("{} failed to start standalone WASM renderer: {}", NAME, err);
    }
}

/// Returns whether the WASM UI is active on the output with this id.
#[cfg(feature = "wasm-ui-state")]
pub fn ui_enabled_for(id: &str) -> bool {
    if UI_OUTPUTS
        .lock()
        .map(|outputs| outputs.contains(id))
        .unwrap_or(false)
    {
        return true;
    }
    #[cfg(feature = "wasm-ui-state")]
    if let Ok(router) = UI_OUTPUT_ROUTER.lock() {
        return !router.compose_z_order(id).is_empty();
    }
    false
}

#[cfg(feature = "wasm-ui-state")]
fn ui_guest_for_output(id: &str) -> Option<String> {
    UI_OUTPUT_ROUTER.lock().ok().and_then(|router| {
        router
            .compose_z_order(id)
            .into_iter()
            .next()
            .map(str::to_string)
    })
}

/// Returns the latest validated guest layout for native touch hit-testing.
#[cfg(feature = "wasm-ui-state")]
pub(crate) fn ui_layout_for(id: &str) -> UiOverlayLayout {
    UI_LAYOUTS
        .lock()
        .ok()
        .and_then(|layouts| layouts.get(id).cloned())
        .unwrap_or_else(UiOverlayLayout::empty)
}

/// Queues a pointer event for the WASM UI of an output. It is dispatched on the video worker
/// thread that renders the UI.
#[cfg(feature = "wasm-ui-state")]
pub fn queue_ui_pointer(id: &str, event: crate::ui_engine::UiPointerEvent) {
    let generation = UI_GENERATION.load(Ordering::Acquire);
    let Ok(mut input) = UI_INPUT.lock() else {
        return;
    };
    let (before_down, before_count, incremented, after_down, after_count) =
        if let Ok(mut click_states) = UI_CLICK_STATES.lock() {
            let state = click_states.entry(id.to_string()).or_default();
            let before = (state.down(), state.count());
            let incremented = state.completed_click(event.action);
            let after = (state.down(), state.count());
            (before.0, before.1, incremented, after.0, after.1)
        } else {
            (false, 0, false, false, 0)
        };
    debug!(
        "{} output {} local UI {:?} accepted=true panel=({:.1}, {:.1}) overlay=({:.1}, {:.1}) \
         state_before=(down={}, count={}) state_after=(down={}, count={}) incremented={}",
        NAME,
        id,
        event.action,
        event.panel_x,
        event.panel_y,
        event.x,
        event.y,
        before_down,
        before_count,
        after_down,
        after_count,
        incremented
    );
    let queued = QueuedUiPointer { generation, event };
    if let Some(events) = input.get_mut(id) {
        events.push_back(queued);
    } else {
        let mut events = VecDeque::new();
        events.push_back(queued);
        input.insert(id.to_string(), events);
    }
}

#[cfg(feature = "wasm-ui-state")]
fn ui_click_count(id: &str) -> i32 {
    UI_CLICK_STATES
        .lock()
        .ok()
        .and_then(|states| states.get(id).map(crate::ui_engine::ClickState::count))
        .unwrap_or(0)
}

#[cfg(feature = "wasm-ui-state")]
fn render_and_composite_ui(
    id: &str,
    dst: &mut [u8],
    width: usize,
    height: usize,
    pitch: usize,
    transform: OutputTransform,
    touch_rotation: u16,
    debug_overlay: bool,
    wasm_state: bool,
    wasm_guest: &Path,
    wasm_renderer: &Path,
) {
    let generation = UI_GENERATION.load(Ordering::Acquire);
    #[cfg(feature = "wasm-ui-state")]
    let guest_id = ui_guest_for_output(id);
    #[cfg(not(feature = "wasm-ui-state"))]
    let guest_id = Some(id.to_string());
    let Some(guest_id) = guest_id else {
        if let Ok(mut layouts) = UI_LAYOUTS.lock() {
            layouts.remove(id);
        }
        return;
    };
    let events: Vec<crate::ui_engine::UiPointerEvent> = UI_INPUT
        .lock()
        .ok()
        .and_then(|mut input| input.remove(id))
        .map(|queued| {
            queued
                .into_iter()
                .filter(|queued| queued.generation == generation)
                .map(|queued| queued.event)
                .collect()
        })
        .unwrap_or_default();

    UI_OVERLAYS.with(|overlays| {
        let mut overlays = overlays.borrow_mut();
        overlays.retain(|_, state| state.generation == generation);
        let state = overlays.entry(guest_id.clone()).or_insert_with(|| {
            #[cfg(feature = "wasm-ui-state")]
            let wasm = if wasm_state && !wasm_guest.as_os_str().is_empty() {
                match crate::ui_wasm::WasmUiStateScript::load_with_router(
                    wasm_guest,
                    UI_OUTPUT_ROUTER.clone(),
                    guest_id.clone(),
                ) {
                    Ok(script) => Some(script),
                    Err(err) => {
                        warn!(
                            "{} output {}: failed to load UI WASM guest {}: {}; overlay disabled",
                            NAME, id, wasm_guest.display(), err
                        );
                        #[cfg(feature = "wasm-ui-state")]
                        if let Ok(mut router) = UI_OUTPUT_ROUTER.lock() {
                            router.remove_guest(&guest_id);
                        }
                        None
                    }
                }
            } else {
                if wasm_state {
                    warn!(
                        "{} output {} enabled ui_wasm_state without ui_wasm_guest; overlay disabled",
                        NAME, id
                    );
                }
                None
            };
            #[cfg(not(feature = "wasm-ui-state"))]
            let wasm = {
                let _ = (wasm_state, wasm_guest);
                None
            };
            let physical_size = physical_size_for_output((width, height), transform);
            let engine = wasm.as_ref().and_then(|_| {
                match crate::ui_engine::WasmUiEngine::new_with_renderer_path(
                    physical_size.0 as u32,
                    physical_size.1 as u32,
                    (!wasm_renderer.as_os_str().is_empty()).then_some(wasm_renderer),
                ) {
                    Ok(engine) => Some(engine),
                    Err(err) => {
                        warn!(
                            "{} output {}: failed to create dual-WASM UI: {}; overlay disabled",
                            NAME, id, err
                        );
                        None
                    }
                }
            });
            if wasm.is_none() || engine.is_none() {
                if let Ok(mut outputs) = UI_OUTPUTS.lock() {
                    outputs.remove(&guest_id);
                }
            }
            UiOverlayState {
                generation,
                engine,
                last_pointer: None,
                #[cfg(feature = "wasm-ui-state")]
                wasm,
                #[cfg(feature = "wasm-ui-state")]
                wasm_tick: 0,
            }
        });

        let physical_size = physical_size_for_output((width, height), transform);
        if let Some(engine) = state.engine.as_mut() {
            if let Err(err) = engine.resize(physical_size.0 as u32, physical_size.1 as u32) {
                warn!(
                    "{} output {}: failed to resize dual-WASM UI to {}x{}: {}; overlay disabled",
                    NAME, id, physical_size.0, physical_size.1, err
                );
                if let Ok(mut outputs) = UI_OUTPUTS.lock() {
                    outputs.remove(&guest_id);
                }
                if let Ok(mut layouts) = UI_LAYOUTS.lock() {
                    layouts.remove(id);
                }
                return;
            }
        }
        state.last_pointer = events.last().copied().or(state.last_pointer);
        #[cfg(feature = "wasm-ui-state")]
        if let Some(script) = state.wasm.as_mut() {
            let outputs = UI_OUTPUT_DESCRIPTORS
                .lock()
                .map(|descriptors| descriptors.values().cloned().collect::<Vec<_>>())
                .unwrap_or_default();
            script.set_runtime_outputs(outputs);
            let mut failed = false;
            for event in events {
                if let Err(err) = script.on_pointer(&event) {
                    warn!(
                        "{} output {}: UI WASM pointer handler failed: {}; overlay disabled",
                        NAME, id, err
                    );
                    failed = true;
                    break;
                }
                if let Some(engine) = state.engine.as_ref() {
                    engine.dispatch_pointer(&event);
                    for widget_event in engine.drain_widget_events() {
                        if let Err(err) = script.on_widget_event(&widget_event) {
                            warn!(
                                "{} output {}: UI WASM widget event handler failed: {}; overlay disabled",
                                NAME, id, err
                            );
                            failed = true;
                            break;
                        }
                    }
                }
                if failed {
                    break;
                }
            }
            if !failed {
                if let Err(err) = script.on_tick(state.wasm_tick) {
                    warn!(
                        "{} output {}: UI WASM guest failed: {}; overlay disabled",
                        NAME, id, err
                    );
                    failed = true;
                } else {
                    state.wasm_tick = state.wasm_tick.wrapping_add(1);
                }
            }
            if failed {
                state.wasm = None;
                state.engine = None;
                #[cfg(feature = "wasm-ui-state")]
                if let Ok(mut router) = UI_OUTPUT_ROUTER.lock() {
                    router.remove_guest(&guest_id);
                }
                if let Ok(mut outputs) = UI_OUTPUTS.lock() {
                    outputs.remove(&guest_id);
                }
            }
        }

        #[cfg(feature = "wasm-ui-state")]
        if UI_OUTPUT_ROUTER
            .lock()
            .ok()
            .and_then(|router| router.bound_output(&guest_id).map(str::to_string))
            .as_deref()
            != Some(id)
        {
            if let Ok(mut layouts) = UI_LAYOUTS.lock() {
                layouts.remove(id);
            }
            return;
        }

        let Some(engine) = state.engine.as_mut() else {
            if let Ok(mut layouts) = UI_LAYOUTS.lock() {
                layouts.remove(id);
            }
            return;
        };
        #[cfg(feature = "wasm-ui-state")]
        let layout = state.wasm.as_ref().and_then(|script| script.state().layout);
        #[cfg(not(feature = "wasm-ui-state"))]
        let layout: Option<crate::ui_layout::LayoutTree> = None;
        let Some(layout) = layout else {
            if let Ok(mut layouts) = UI_LAYOUTS.lock() {
                layouts.remove(id);
            }
            return;
        };
        let mut active_layout = UiOverlayLayout::from_model(layout);
        engine.set_layout(&active_layout.model, physical_size);
        #[cfg(feature = "wasm-ui-state")]
        if let Some(script) = state.wasm.as_ref() {
            engine.set_transport_state_key(script.render_state_key());
        }
        active_layout.keyboard_visible = engine.keyboard_visible();
        if let Ok(mut layouts) = UI_LAYOUTS.lock() {
            layouts.insert(id.to_string(), active_layout);
        }
        let geometry = overlay_geometry_for_layout(
            (width, height),
            transform,
            &UI_LAYOUTS
                .lock()
                .ok()
                .and_then(|layouts| layouts.get(id).cloned())
                .unwrap_or_else(UiOverlayLayout::empty),
        );
        if engine
            .with_rendered_frame(|rendered| {
                let source_size = (rendered.width as usize, rendered.height as usize);
                debug_assert_eq!(source_size, physical_size);
                let dirty = (transform.rotation() == 0)
                    .then_some(rendered.dirty)
                    .unwrap_or_else(DirtyRegion::full);
                composite_premultiplied_overlay_dirty(
                    dst,
                    pitch,
                    (width, height),
                    geometry.scanout_origin,
                    (width, height),
                    dirty,
                    |x, y| {
                        let (source_x, source_y) =
                            scanout_pixel_to_physical((width, height), transform, x, y);
                        let [red, green, blue, alpha] = rendered.rgba(source_x, source_y);
                        PremultipliedRgba {
                            red,
                            green,
                            blue,
                            alpha,
                        }
                    },
                );
            })
            .is_none()
        {
            if let Ok(mut layouts) = UI_LAYOUTS.lock() {
                layouts.remove(id);
            }
        }
        let _ = (debug_overlay, touch_rotation);
    });
}

#[derive(Debug, Clone)]
pub struct OutputConfig {
    /// Name used in the logs.
    pub id: String,
    /// DRM card node.
    pub path: PathBuf,
    /// Connector name, e.g. `HDMI-A-1`; the first connected one if empty.
    pub connector: String,
    /// Video channel to show. `None` renders a standalone local UI.
    pub channel: Option<u8>,
    /// Canonical Android Auto media role for the channel.
    pub display_kind: String,
    /// Source video dimensions, or `(0, 0)` for a standalone local UI.
    pub video_size: (usize, usize),
    /// Whether a configured touchscreen is available for this output.
    pub touch_enabled: bool,
    /// Clockwise, in degrees.
    pub rotation: u16,
    pub scaling: bool,
    pub crop: Option<Crop>,
    /// Optional WASM UI composited over the video (HDMI outputs only).
    /// Render the generic WASM UI without requiring a video channel.
    pub ui_only: bool,
    /// Draw touch/debug diagnostics on a standalone local UI output.
    pub ui_debug_overlay: bool,
    /// Let the production-gated WASM guest provide the layout tree, state, and event logic.
    pub ui_wasm_state: bool,
    /// WASM component path; an empty path disables the guest at runtime.
    pub ui_wasm_guest: PathBuf,
    /// Optional renderer component path; unavailable paths use the in-process fallback.
    pub ui_wasm_renderer: PathBuf,
    /// Compose the guest into the decoded video frame instead of this DRM scanout.
    pub ui_wasm_video_overlay: bool,
    /// Touchscreen rotation used for local UI diagnostics.
    pub touch_rotation: u16,
}

#[cfg(feature = "wasm-ui-state")]
fn video_overlay_runtime_descriptor(
    config: &OutputConfig,
) -> Option<crate::ui_wasm::RuntimeOutput> {
    let channel = config.channel?;
    let (width, height) = config.video_size;
    (config.ui_wasm_video_overlay && width != 0 && height != 0).then(|| {
        crate::ui_wasm::RuntimeOutput {
            id: config.id.clone(),
            kind: config.display_kind.clone(),
            channel: Some(channel),
            width: width as u32,
            height: height as u32,
            video_width: width as u32,
            video_height: height as u32,
            rotation: 0,
            touch_rotation: config.touch_rotation,
            touch_enabled: config.touch_enabled,
            available: true,
        }
    })
}

/// Replaces the active outputs. Returns the screen size of each one, `None` if it does not work.
pub fn configure(configs: Vec<OutputConfig>) -> Vec<Option<(usize, usize)>> {
    let Ok(mut devices) = DEVICES.lock() else {
        return vec![None; configs.len()];
    };
    devices.clear();
    #[cfg(feature = "wasm-ui-state")]
    clear_ui_state();
    let mut sizes = Vec::with_capacity(configs.len());
    let mut cards: Vec<(PathBuf, Arc<File>)> = Vec::new();
    #[cfg(feature = "wasm-ui-state")]
    let mut standalone_ui = false;
    for config in configs {
        let rotation = match config.rotation {
            0 | 90 | 180 | 270 => config.rotation,
            invalid => {
                warn!(
                    "{} output {} has unsupported rotation {}; using 0 degrees",
                    NAME, config.id, invalid
                );
                0
            }
        };
        #[cfg(feature = "wasm-ui-state")]
        if let Some(descriptor) = video_overlay_runtime_descriptor(&config) {
            let size = (descriptor.width as usize, descriptor.height as usize);
            info!(
                "{} video overlay {}: registered {}x{} runtime output without local DRM scanout",
                NAME, config.id, size.0, size.1
            );
            if let Ok(mut descriptors) = UI_OUTPUT_DESCRIPTORS.lock() {
                descriptors.insert(config.id.clone(), descriptor);
            }
            sizes.push(Some(size));
            continue;
        }
        // Different paths may lead to the same card, e.g. /dev/dri/by-path links.
        let card_path = std::fs::canonicalize(&config.path).unwrap_or(config.path.clone());
        let card = match cards.iter().find(|(path, _)| *path == card_path) {
            Some((_, file)) => Ok(file.clone()),
            None => open_card(&card_path).map(|file| {
                let file = Arc::new(file);
                cards.push((card_path, file.clone()));
                file
            }),
        };
        let device = card.and_then(|file| {
            let used: Vec<(u32, u32)> = devices
                .iter()
                .filter(|output| Arc::ptr_eq(&output.device.file, &file))
                .map(|output| (output.device.connector_id, output.device.crtc_id))
                .collect();
            DrmDevice::open(file, &used, &config, rotation)
        });
        match device {
            Ok(device) => {
                info!(
                    "{} <green>output {}</>: {}x{} rotation={} scaling={} crop={} on {}",
                    NAME,
                    config.id,
                    device.width,
                    device.height,
                    device.rotation,
                    device.scaling,
                    device.crop.is_some(),
                    config.path.display()
                );
                sizes.push(Some((device.width, device.height)));
                #[cfg(feature = "wasm-ui-state")]
                if let Ok(mut descriptors) = UI_OUTPUT_DESCRIPTORS.lock() {
                    descriptors.insert(
                        config.id.clone(),
                        crate::ui_wasm::RuntimeOutput {
                            id: config.id.clone(),
                            kind: config.display_kind.clone(),
                            channel: config.channel,
                            width: device.width as u32,
                            height: device.height as u32,
                            video_width: config.video_size.0 as u32,
                            video_height: config.video_size.1 as u32,
                            rotation: device.rotation,
                            touch_rotation: config.touch_rotation,
                            touch_enabled: config.touch_enabled,
                            available: true,
                        },
                    );
                }
                #[cfg(feature = "wasm-ui-state")]
                if device.ui_wasm_state
                    && !config.ui_wasm_video_overlay
                    && !device.ui_wasm_guest.as_os_str().is_empty()
                {
                    if let Ok(mut outputs) = UI_OUTPUTS.lock() {
                        outputs.insert(config.id.clone());
                    }
                    #[cfg(feature = "wasm-ui-state")]
                    if let Ok(mut router) = UI_OUTPUT_ROUTER.lock() {
                        router.register_guest_on_output(config.id.clone(), config.id.clone(), 0);
                    }
                    info!(
                        "{} output {}: generic WASM UI composited on {}",
                        NAME, config.id, device.id
                    );
                    standalone_ui |= device.ui_only;
                }
                devices.push(ConfiguredOutput {
                    channel: config.channel,
                    device,
                });
            }
            Err(err) => {
                sizes.push(None);
                warn!(
                    "{} failed to initialize output {} on {}: {}; output disabled for this session",
                    NAME,
                    config.id,
                    config.path.display(),
                    err
                );
            }
        }
    }
    #[cfg(feature = "wasm-ui-state")]
    if let (Ok(descriptors), Ok(mut router)) =
        (UI_OUTPUT_DESCRIPTORS.lock(), UI_OUTPUT_ROUTER.lock())
    {
        router.set_outputs(descriptors.values().cloned());
    }
    #[cfg(feature = "wasm-ui-state")]
    if standalone_ui {
        start_ui_only_renderer();
    }
    sizes
}

/// Closes all outputs and gives the screens back to the console.
pub fn disable() {
    if let Ok(mut devices) = DEVICES.lock() {
        devices.clear();
        #[cfg(feature = "wasm-ui-state")]
        clear_ui_state();
    }
}

/// Shows a decoded frame on the outputs of `channel`. Blocks until the frame is on the screen.
pub fn submit_frame(channel: u8, frame: &YuvFrame) {
    if let Ok(mut devices) = DEVICES.lock() {
        for output in devices.iter_mut() {
            if output.channel == Some(channel) {
                output.device.write_frame(frame);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_struct_sizes() {
        fn size(request: libc::c_ulong) -> usize {
            ((request >> 16) & 0x3fff) as usize
        }
        use std::mem::size_of;
        assert_eq!(
            size(DRM_IOCTL_MODE_GETRESOURCES),
            size_of::<CardResources>()
        );
        assert_eq!(size(DRM_IOCTL_MODE_GETCRTC), size_of::<SetCrtc>());
        assert_eq!(size(DRM_IOCTL_MODE_SETCRTC), size_of::<SetCrtc>());
        assert_eq!(size(DRM_IOCTL_MODE_GETENCODER), size_of::<Encoder>());
        assert_eq!(size(DRM_IOCTL_MODE_GETCONNECTOR), size_of::<Connector>());
        assert_eq!(size(DRM_IOCTL_MODE_ADDFB), size_of::<AddFb>());
        assert_eq!(size(DRM_IOCTL_MODE_CREATE_DUMB), size_of::<DumbBuffer>());
        assert_eq!(size(DRM_IOCTL_MODE_MAP_DUMB), size_of::<MapDumb>());
        assert_eq!(size(DRM_IOCTL_MODE_PAGE_FLIP), size_of::<PageFlip>());
    }

    #[test]
    fn outputs_of_one_card_get_different_crtcs() {
        let crtcs = [10, 11, 12];
        // the CRTC already driving the connector is kept
        assert_eq!(pick_crtc(&[(11, 0b111)], &crtcs, &[]), Some(11));
        // unless another output has taken it
        assert_eq!(pick_crtc(&[(11, 0b111)], &crtcs, &[(1, 11)]), Some(10));
        // an inactive connector gets the first possible free one
        assert_eq!(pick_crtc(&[(0, 0b110)], &crtcs, &[(1, 11)]), Some(12));
        assert_eq!(pick_crtc(&[(0, 0b010)], &crtcs, &[(1, 11)]), None);
        assert_eq!(pick_crtc(&[], &crtcs, &[]), None);
    }

    #[test]
    fn restore_sets_a_mode_only_with_framebuffer_and_connectors() {
        let mut saved = SavedCrtc {
            crtc_id: 7,
            buffer_id: 5,
            x: 0,
            y: 0,
            mode_valid: 1,
            mode: ModeInfo::default(),
            connectors: vec![32],
        };
        let request = saved.restore_request();
        assert_eq!((request.mode_valid, request.count_connectors), (1, 1));
        assert_eq!((request.crtc_id, request.buffer_id), (7, 5));

        saved.connectors.clear();
        let request = saved.restore_request();
        assert_eq!((request.mode_valid, request.count_connectors), (0, 0));
        assert_eq!((request.crtc_id, request.buffer_id), (7, 0));
    }

    #[test]
    fn repeated_flip_errors_are_logged_once() {
        let mut errors = FlipErrors::default();
        assert_eq!(errors.succeeded(), None);
        assert!(errors.failed("PAGE_FLIP", Some(libc::EBUSY)));
        assert!(!errors.failed("PAGE_FLIP", Some(libc::EBUSY)));
        assert!(errors.failed("PAGE_FLIP", Some(libc::EACCES)));
        assert_eq!(errors.succeeded(), Some(3));
        assert_eq!(errors.succeeded(), None);
        assert!(errors.failed("PAGE_FLIP", Some(libc::EACCES)));
    }

    #[test]
    fn yuv_conversion_constants_are_bt601_limited_range() {
        let c = 235 - 16;
        assert_eq!(((298 * c + 128) >> 8).clamp(0, 255), 255);
        assert_eq!(((298 * 0 + 128) >> 8).clamp(0, 255), 0);
    }

    #[test]
    fn connector_names_match_the_kernel() {
        assert_eq!(drm_connector_name(11, 2), "HDMI-A-2");
        assert_eq!(drm_connector_name(16, 1), "DSI-1");
        assert_eq!(drm_connector_name(10, 1), "DP-1");
    }

    fn rect(left: usize, top: usize, width: usize, height: usize) -> Rect {
        Rect {
            left,
            top,
            width,
            height,
        }
    }

    #[test]
    fn empty_crop_removes_margins_and_keeps_the_output_aspect_ratio() {
        let crop = Crop {
            width_margin: 270,
            height_margin: 344,
            ..Crop::default()
        };
        assert_eq!(
            crop.rect((1920, 1080), (400, 1280), 270),
            rect(135, 282, 1650, 515)
        );
        // the same image on an unrotated output
        assert_eq!(
            crop.rect((1920, 1080), (1280, 400), 0),
            rect(135, 282, 1650, 515)
        );
        // an image too wide for the output loses its sides
        assert_eq!(
            Crop::default().rect((1920, 1080), (1000, 1000), 0),
            rect(420, 0, 1080, 1080)
        );
    }

    #[test]
    fn explicit_crop_matches_map_album_art_semantics() {
        let mut crop = Crop {
            mode: CropMode::Percent,
            x: 25,
            y: 25,
            w: 50,
            h: 50,
            ..Crop::default()
        };
        assert_eq!(
            crop.rect((800, 480), (400, 240), 0),
            rect(200, 120, 400, 240)
        );
        crop = Crop {
            mode: CropMode::Pixel,
            x: 275,
            y: 115,
            w: 250,
            h: 230,
            ..Crop::default()
        };
        assert_eq!(
            crop.rect((800, 480), (400, 240), 0),
            rect(275, 115, 250, 230)
        );
        // never outside of the frame
        crop.w = 9999;
        crop.y = 9999;
        assert_eq!(crop.rect((800, 480), (400, 240), 0), rect(275, 479, 525, 1));
    }

    #[test]
    fn output_transform_round_trips_all_rotations() {
        let points = [(0.0, 0.0), (0.2, 0.7), (1.0, 1.0)];
        for rotation in [0, 90, 180, 270] {
            let transform = OutputTransform::new(rotation);
            for (x, y) in points {
                let panel = transform.video_to_panel(x, y);
                let video = transform.panel_to_video(panel.0, panel.1);
                assert!(
                    (video.0 - x).abs() < 0.001 && (video.1 - y).abs() < 0.001,
                    "rotation {rotation}: ({x}, {y}) -> {panel:?} -> {video:?}"
                );
            }
        }
    }

    #[test]
    fn output_transform_preserves_rotated_source_corners() {
        let crop = rect(100, 200, 640, 360);
        for rotation in [0, 90, 180, 270] {
            let transform = OutputTransform::new(rotation);
            let (rotated_width, rotated_height) = transform.rotated_size(crop);
            assert_eq!(
                transform.rotated_to_source((0, 0), crop),
                match rotation {
                    90 => (100, 559),
                    180 => (739, 559),
                    270 => (739, 200),
                    _ => (100, 200),
                }
            );
            assert_eq!(
                transform.rotated_to_source(
                    (
                        rotated_width.saturating_sub(1),
                        rotated_height.saturating_sub(1)
                    ),
                    crop
                ),
                match rotation {
                    90 => (739, 200),
                    180 => (100, 200),
                    270 => (100, 559),
                    _ => (739, 559),
                }
            );
        }
    }

    #[test]
    fn scanout_to_physical_round_trips_surface_corners() {
        for rotation in [0, 90, 180, 270] {
            let output = (400, 1280);
            let transform = OutputTransform::new(rotation);
            let physical = physical_size_for_output(output, transform);
            for (x, y) in [
                (0.0, 0.0),
                ((output.0 - 1) as f32, 0.0),
                (0.0, (output.1 - 1) as f32),
                ((output.0 - 1) as f32, (output.1 - 1) as f32),
            ] {
                let (physical_x, physical_y) = scanout_to_physical(output, transform, x, y);
                let (scanout_x, scanout_y) = match rotation {
                    90 => (
                        (output.0 - 1) as f32 - physical_y * output.0 as f32 / physical.1 as f32,
                        physical_x * output.1 as f32 / physical.0 as f32,
                    ),
                    180 => (
                        (physical.0 - 1) as f32 - physical_x,
                        (physical.1 - 1) as f32 - physical_y,
                    ),
                    270 => (
                        physical_y * output.0 as f32 / physical.1 as f32,
                        (output.1 - 1) as f32 - physical_x * output.1 as f32 / physical.0 as f32,
                    ),
                    _ => (physical_x, physical_y),
                };
                assert!((scanout_x - x).abs() < 0.01);
                assert!((scanout_y - y).abs() < 0.01);
            }
        }
    }

    #[test]
    fn full_frame_without_crop() {
        assert_eq!(
            source_rect(None, (1920, 1080), (400, 1280), 270),
            rect(0, 0, 1920, 1080)
        );
    }

    #[test]
    fn unscaled_copy_leaves_black_remainder_for_smaller_crop() {
        assert_eq!(
            unscaled_copy_window(380, 1260, 400, 1280),
            (0, 10, 380, 0, 10, 1260)
        );
    }

    #[test]
    fn unscaled_copy_clips_larger_crop_to_target() {
        assert_eq!(
            unscaled_copy_window(420, 1300, 400, 1280),
            (10, 0, 400, 10, 0, 1280)
        );
    }

    #[test]
    fn generic_ui_requires_hdmi_connectors() {
        assert!(connector_name_is_hdmi("HDMI-A-1"));
        assert!(connector_name_is_hdmi("hdmi-b-2"));
        assert!(!connector_name_is_hdmi("DSI-1"));
        assert!(!connector_name_is_hdmi("HDMI-A"));
        assert!(connector_type_is_hdmi(11));
        assert!(connector_type_is_hdmi(12));
        assert!(!connector_type_is_hdmi(16));
    }

    #[cfg(feature = "wasm-ui-state")]
    fn test_output_config(ui_wasm_video_overlay: bool, channel: Option<u8>) -> OutputConfig {
        OutputConfig {
            id: if ui_wasm_video_overlay {
                "main-wasm".into()
            } else {
                "hdmi-1".into()
            },
            path: PathBuf::from("/definitely/missing/drm-card"),
            connector: "HDMI-A-1".into(),
            channel,
            display_kind: "main".into(),
            video_size: (1920, 1080),
            touch_enabled: true,
            rotation: 0,
            scaling: true,
            crop: None,
            ui_only: false,
            ui_debug_overlay: false,
            ui_wasm_state: true,
            ui_wasm_guest: PathBuf::from("/definitely/missing/ui.wasm"),
            ui_wasm_renderer: PathBuf::new(),
            ui_wasm_video_overlay,
            touch_rotation: 90,
        }
    }

    #[cfg(feature = "wasm-ui-state")]
    #[test]
    fn video_overlay_registers_descriptor_without_drm_and_physical_output_still_requires_open() {
        let overlay = test_output_config(true, Some(0x01));
        assert_eq!(
            video_overlay_runtime_descriptor(&overlay),
            Some(crate::ui_wasm::RuntimeOutput {
                id: "main-wasm".into(),
                kind: "main".into(),
                channel: Some(0x01),
                width: 1920,
                height: 1080,
                video_width: 1920,
                video_height: 1080,
                rotation: 0,
                touch_rotation: 90,
                touch_enabled: true,
                available: true,
            })
        );
        assert_eq!(configure(vec![overlay]), vec![Some((1920, 1080))]);
        assert_eq!(
            runtime_outputs(),
            vec![crate::ui_wasm::RuntimeOutput {
                id: "main-wasm".into(),
                kind: "main".into(),
                channel: Some(0x01),
                width: 1920,
                height: 1080,
                video_width: 1920,
                video_height: 1080,
                rotation: 0,
                touch_rotation: 90,
                touch_enabled: true,
                available: true,
            }]
        );

        let physical = test_output_config(false, Some(0x01));
        assert!(video_overlay_runtime_descriptor(&physical).is_none());
        assert_eq!(configure(vec![physical]), vec![None]);
        assert!(runtime_outputs().is_empty());
        disable();
    }

    #[test]
    fn overlay_layout_uses_window_fill_and_native_stretch() {
        let output = (400, 1280);
        let transform = OutputTransform::new(270);
        assert_eq!(overlay_size_for_output(output.0, output.1), output);
        let geometry = overlay_geometry_for_output(output, transform);
        assert_eq!(geometry.physical, rect(0, 0, 1280, 400));
        assert_eq!(geometry.interactive_count, 0);
        assert!(!overlay_contains_for_output(
            output, transform, 1279.0, 107.0
        ));
    }

    #[test]
    fn missing_guest_layout_has_no_interactive_overlay() {
        let output = (400, 1280);
        let transform = OutputTransform::new(270);
        let layout = UiOverlayLayout::empty();
        let geometry = overlay_geometry_for_layout(output, transform, &layout);
        assert_eq!(geometry.interactive_count, 0);
        assert!(!overlay_contains_in_scanout_for_layout(
            output, transform, &layout, 10.0, 10.0
        ));
    }

    #[cfg(feature = "wasm-ui-state")]
    #[test]
    fn visible_keyboard_captures_only_its_bottom_region() {
        let output = (320, 600);
        let transform = OutputTransform::new(0);
        let mut layout = UiOverlayLayout::empty();
        assert!(!overlay_contains_in_scanout_for_layout(
            output, transform, &layout, 160.0, 500.0,
        ));
        layout.keyboard_visible = true;
        assert!(!overlay_contains_in_scanout_for_layout(
            output, transform, &layout, 160.0, 379.0,
        ));
        assert!(overlay_contains_in_scanout_for_layout(
            output, transform, &layout, 160.0, 380.0,
        ));
        assert!(overlay_contains_in_scanout_for_layout(
            output, transform, &layout, 319.0, 599.0,
        ));
    }

    #[test]
    fn guest_layout_hit_testing_keeps_noninteractive_surface_transparent() {
        use crate::ui_layout::{LayoutElement, LayoutNode, LayoutTree};
        let mut row = LayoutNode {
            id: "row".into(),
            parent: Some("root".into()),
            order: 0,
            element: LayoutElement::HorizontalBox,
            preferred_width: None,
            preferred_height: Some(80.0),
            horizontal_stretch: 1.0,
            vertical_stretch: 0.0,
            interactive: false,
            z_index: 0,
            text: None,
            properties: crate::ui_layout::LayoutProperties::default(),
        };
        row.horizontal_stretch = 1.0;
        let mut spacer = LayoutNode::stretch("spacer", "row", 0);
        spacer.horizontal_stretch = 1.0;
        let mut button = LayoutNode {
            id: "button".into(),
            parent: Some("row".into()),
            order: 1,
            element: LayoutElement::Rectangle,
            preferred_width: Some(120.0),
            preferred_height: Some(80.0),
            horizontal_stretch: 0.0,
            vertical_stretch: 0.0,
            interactive: true,
            z_index: 1,
            text: None,
            properties: crate::ui_layout::LayoutProperties::default(),
        };
        button.interactive = true;
        let layout = UiOverlayLayout::from_model(
            LayoutTree::new(vec![LayoutNode::window("root"), row, spacer, button]).unwrap(),
        );
        let snapshot = layout.model.layout((640, 480));
        assert_eq!(snapshot.root.width, 640.0);
        assert_eq!(snapshot.hit_test(10.0, 10.0), None);
        assert_eq!(snapshot.hit_test(550.0, 20.0), Some("button"));
    }

    #[cfg(feature = "wasm-ui-state")]
    #[test]
    fn local_ui_click_state_survives_render_lifecycle() {
        let id = "click-state-lifecycle-test";
        UI_CLICK_STATES.lock().unwrap().remove(id);
        UI_INPUT.lock().unwrap().remove(id);
        let event = |action| crate::ui_engine::UiPointerEvent {
            x: 8.0,
            y: 12.0,
            action,
            panel_x: 268.0,
            panel_y: 12.0,
            raw_x: 0,
            raw_y: 0,
            display_x: 0,
            display_y: 0,
        };

        queue_ui_pointer(id, event(crate::ui_engine::UiPointerAction::Down));
        assert_eq!(ui_click_count(id), 0);
        queue_ui_pointer(id, event(crate::ui_engine::UiPointerAction::Up));
        assert_eq!(ui_click_count(id), 1);
        queue_ui_pointer(id, event(crate::ui_engine::UiPointerAction::Down));
        queue_ui_pointer(id, event(crate::ui_engine::UiPointerAction::Up));
        assert_eq!(ui_click_count(id), 2);

        UI_CLICK_STATES.lock().unwrap().remove(id);
        UI_INPUT.lock().unwrap().remove(id);
    }

    #[test]
    fn premultiplied_overlay_blends_over_opaque_xrgb() {
        let src = [
            PremultipliedRgba {
                red: 10,
                green: 20,
                blue: 30,
                alpha: 0,
            },
            PremultipliedRgba {
                red: 100,
                green: 50,
                blue: 25,
                alpha: 128,
            },
            PremultipliedRgba {
                red: 200,
                green: 100,
                blue: 50,
                alpha: 255,
            },
            PremultipliedRgba {
                red: 0,
                green: 0,
                blue: 0,
                alpha: 0,
            },
        ];
        let mut dst = vec![10, 20, 30, 0xff].repeat(4);
        composite_premultiplied_overlay(&mut dst, 8, (2, 2), (0, 0), (2, 2), |x, y| src[y * 2 + x]);
        // transparent pixel is untouched
        assert_eq!(&dst[0..4], &[10, 20, 30, 0xff]);
        // source-over with premultiplied source over opaque destination
        assert_eq!(&dst[4..8], &[40, 60, 105, 0xff]);
        assert_eq!(&dst[8..12], &[50, 100, 200, 0xff]);
        assert_eq!(&dst[12..16], &[10, 20, 30, 0xff]);
    }

    #[test]
    fn overlay_compositing_clips_to_the_screen_and_honors_pitch() {
        let mut dst = vec![0u8; 3 * 16]; // 3x2 pixels, pitch 16 (4 bytes padding)
        composite_premultiplied_overlay(&mut dst, 16, (3, 2), (2, 1), (4, 4), |_, _| {
            PremultipliedRgba {
                red: 255,
                green: 128,
                blue: 64,
                alpha: 255,
            }
        });
        // only the bottom-right screen pixel (2, 1) is inside both screen and overlay
        assert_eq!(&dst[16 + 8..16 + 12], &[64, 128, 255, 0xff]);
        assert!(dst[0..16].iter().all(|&b| b == 0));
        assert_eq!(&dst[16 + 12..16 + 16], &[0, 0, 0, 0]);
        // an overlay completely off-screen changes nothing
        let mut untouched = vec![1u8; 16];
        composite_premultiplied_overlay(&mut untouched, 8, (2, 2), (2, 0), (2, 2), |_, _| {
            PremultipliedRgba {
                red: 255,
                green: 0,
                blue: 0,
                alpha: 255,
            }
        });
        assert!(untouched.iter().all(|&b| b == 1));
    }
}
