//! Sends the touches of a touchscreen connected to this device to the injected display shown on
//! the screen behind it (see `drm_output`).

use crate::drm_output::{source_rect, unscaled_copy_window, OutputTransform};
use crate::mitm::protos::{touch_event, InputMessageId, InputReport, PointerAction, TouchEvent};
use crate::mitm::{Packet, ENCRYPTED, FRAME_TYPE_FIRST, FRAME_TYPE_LAST};
use crate::overlay::{self, ActiveOutput};
use evdev::{Device, EventType};
use protobuf::Message;
use simplelog::*;
use std::collections::{HashMap, HashSet};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc::Sender;

// module name for logging engine
const NAME: &str = "<i><bright-black> touch: </>";

/// How often an idle reader checks whether the session is still running.
const POLL_TIMEOUT_MS: libc::c_int = 1000;

const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const ABS_MT_SLOT: u16 = 0x2f;
const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;
const ABS_MT_TRACKING_ID: u16 = 0x39;
const BTN_TOOL_FINGER: u16 = 0x145;
const BTN_TOUCH: u16 = 0x14a;
const SYN_REPORT: u16 = 0;
const SYN_DROPPED: u16 = 3;

/// One axis, already rotated to the orientation of the video: maps a position from 0 to 1 on the
/// touchscreen to a position in the display content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Axis {
    /// First pixel of the frame shown on the screen.
    first: usize,
    /// Number of the shown pixels.
    count: usize,
    /// Pixels of the screen before the image and in the whole screen. Only without scaling.
    unscaled: Option<(usize, usize)>,
    /// Android Auto expects coordinates in the display content, without the centered margin.
    margin_before: usize,
    content: usize,
}

impl Axis {
    fn map(&self, position: f32) -> u32 {
        let last = self.count.saturating_sub(1);
        let offset = match self.unscaled {
            None => (position * last as f32).round() as usize,
            Some((before, screen)) => {
                let pixel = (position * screen.saturating_sub(1) as f32).round() as usize;
                pixel.saturating_sub(before).min(last)
            }
        };
        (self.first + offset)
            .saturating_sub(self.margin_before)
            .min(self.content.saturating_sub(1)) as u32
    }
}

#[derive(Clone, Debug, PartialEq)]
struct TouchTransform {
    /// Clockwise, in degrees.
    rotation: u16,
    /// Shared output transform from video orientation into panel orientation.
    output_transform: OutputTransform,
    screen_size: (usize, usize),
    source_crop: crate::drm_output::Rect,
    scaling: bool,
    ui_layout: crate::drm_output::UiOverlayLayout,
    x: Axis,
    y: Axis,
}

impl TouchTransform {
    fn new(output: &ActiveOutput) -> Self {
        let profile = &output.profile;
        let crop = profile.crop(output.margins);
        let shown = source_rect(
            crop.as_ref(),
            output.video_size,
            output.screen_size,
            profile.rotation,
        );
        let rotation = match profile.touch_rotation {
            rotation @ (90 | 180 | 270) => rotation,
            _ => 0,
        };
        let output_transform = OutputTransform::new(profile.rotation);
        let (screen_w, screen_h) = match profile.rotation {
            90 | 270 => (output.screen_size.1, output.screen_size.0),
            _ => output.screen_size,
        };
        let (skip_x, before_x, count_x, skip_y, before_y, count_y) =
            unscaled_copy_window(shown.width, shown.height, screen_w, screen_h);
        let axis = |first, size, skip, before, count, screen, video: usize, margin: usize| {
            let margin = margin.min(video.saturating_sub(1));
            let (first, count, unscaled) = if profile.scaling {
                (first, size, None)
            } else {
                (first + skip, count, Some((before, screen)))
            };
            Axis {
                first,
                count,
                unscaled,
                margin_before: margin / 2,
                content: video - margin,
            }
        };
        Self {
            rotation,
            output_transform,
            screen_size: output.screen_size,
            source_crop: source_rect(
                crop.as_ref(),
                output.video_size,
                output.screen_size,
                profile.rotation,
            ),
            scaling: profile.scaling,
            ui_layout: crate::drm_output::UiOverlayLayout::empty(),
            x: axis(
                shown.left,
                shown.width,
                skip_x,
                before_x,
                count_x,
                screen_w,
                output.video_size.0,
                output.margins.0,
            ),
            y: axis(
                shown.top,
                shown.height,
                skip_y,
                before_y,
                count_y,
                screen_h,
                output.video_size.1,
                output.margins.1,
            ),
        }
    }

    /// `x` and `y` are positions on the touchscreen from 0 to 1.
    fn map(&self, x: f32, y: f32) -> (u32, u32) {
        let (x, y) = match self.rotation {
            90 => (1.0 - y, x),
            180 => (1.0 - x, 1.0 - y),
            270 => (y, 1.0 - x),
            _ => (x, y),
        };
        (self.x.map(x), self.y.map(y))
    }

    /// Maps a touchscreen position from 0 to 1 into panel framebuffer coordinates, using the
    /// shared output transform. The caller must use the overlay scanout origin in this space;
    /// `overlay_geometry_for_output().physical` is in displayed-panel coordinates.
    fn map_to_panel(&self, x: f32, y: f32) -> (f32, f32) {
        let (video_x, video_y) = match self.rotation {
            90 => (1.0 - y, x),
            180 => (1.0 - x, 1.0 - y),
            270 => (y, 1.0 - x),
            _ => (x, y),
        };
        let (panel_x, panel_y) = self.output_transform.video_to_panel(video_x, video_y);
        let (width, height) = self.screen_size;
        let x = panel_x.clamp(0.0, 1.0) * width.saturating_sub(1) as f32;
        let y = panel_y.clamp(0.0, 1.0) * height.saturating_sub(1) as f32;
        (x, y)
    }

    /// Maps a physical touchscreen position into source-frame coordinates for the per-channel
    /// video guest, using the inverse of the shared output transform.
    fn map_to_video_overlay(&self, x: f32, y: f32) -> Option<(f32, f32)> {
        let (panel_x, panel_y) = self.map_to_panel(x, y);
        let (panel_width, panel_height) = self.screen_size;
        let panel = (panel_x.round() as usize, panel_y.round() as usize);
        let crop = self.source_crop;
        let (rotated_width, rotated_height) = self.output_transform.rotated_size(crop);
        let source = if self.scaling {
            self.output_transform
                .panel_to_source(panel, (panel_width, panel_height), crop)
        } else {
            let (source_x, target_x, copy_width, source_y, target_y, copy_height) =
                unscaled_copy_window(rotated_width, rotated_height, panel_width, panel_height);
            if panel.0 < target_x
                || panel.0 >= target_x + copy_width
                || panel.1 < target_y
                || panel.1 >= target_y + copy_height
            {
                return None;
            }
            let rotated = (panel.0 - target_x + source_x, panel.1 - target_y + source_y);
            self.output_transform.rotated_to_source(rotated, crop)
        };
        Some((source.0 as f32, source.1 as f32))
    }
}

/// Maps an absolute HU/DHU pointer report into the source-frame coordinates used by a
/// per-channel WASM video overlay.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct HuInputTransform {
    output_transform: OutputTransform,
    screen_size: (usize, usize),
    source_crop: crate::drm_output::Rect,
    scaling: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct HuOverlayPosition {
    video: (f32, f32),
    panel: (f32, f32),
}

impl HuInputTransform {
    pub(crate) fn new(output: &ActiveOutput) -> Self {
        let profile = &output.profile;
        let output_transform = OutputTransform::new(profile.rotation);
        let crop = profile.crop(output.margins);
        Self {
            output_transform,
            screen_size: output.screen_size,
            source_crop: source_rect(
                crop.as_ref(),
                output.video_size,
                output.screen_size,
                profile.rotation,
            ),
            scaling: profile.scaling,
        }
    }

    fn map(&self, x: u32, y: u32, input_size: (u32, u32)) -> Option<HuOverlayPosition> {
        let (input_width, input_height) = input_size;
        if input_width < 2
            || input_height < 2
            || x >= input_width
            || y >= input_height
            || self.screen_size.0 == 0
            || self.screen_size.1 == 0
        {
            return None;
        }
        // HU input coordinates are in the displayed panel's coordinate space. Convert the
        // normalized panel position through the shared inverse transform; applying
        // `video_to_panel` here would rotate the coordinates twice for non-zero output rotation.
        let panel = (
            x as f32 / (input_width - 1) as f32 * self.screen_size.0.saturating_sub(1) as f32,
            y as f32 / (input_height - 1) as f32 * self.screen_size.1.saturating_sub(1) as f32,
        );
        let panel_pixel = (panel.0.round() as usize, panel.1.round() as usize);
        let (rotated_width, rotated_height) = self.output_transform.rotated_size(self.source_crop);
        let source = if self.scaling {
            self.output_transform
                .panel_to_source(panel_pixel, self.screen_size, self.source_crop)
        } else {
            let (source_x, target_x, copy_width, source_y, target_y, copy_height) =
                unscaled_copy_window(
                    rotated_width,
                    rotated_height,
                    self.screen_size.0,
                    self.screen_size.1,
                );
            if panel_pixel.0 < target_x
                || panel_pixel.0 >= target_x + copy_width
                || panel_pixel.1 < target_y
                || panel_pixel.1 >= target_y + copy_height
            {
                return None;
            }
            self.output_transform.rotated_to_source(
                (
                    panel_pixel.0 - target_x + source_x,
                    panel_pixel.1 - target_y + source_y,
                ),
                self.source_crop,
            )
        };
        Some(HuOverlayPosition {
            video: (source.0 as f32, source.1 as f32),
            panel,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct HuInputRoute {
    pub(crate) video_channel: u8,
    pub(crate) input_size: (u32, u32),
    pub(crate) transform: HuInputTransform,
}

/// Routes absolute HU/DHU touch or absolute-touchpad reports to a selected WASM video overlay.
///
/// Returns `true` when the captured gesture has `consume` policy and the caller must drop the
/// report. `observe` gestures are queued while remaining on the normal forwarding path;
/// pass-through and transparent regions are not queued. Later MOVE/UP packets stay with the
/// initial gesture policy even if the pointer leaves it. Relative input is deliberately
/// unsupported.
#[cfg(feature = "slint-ui-wasm-state")]
pub(crate) fn route_hu_input_to_wasm_overlay(
    pkt: &Packet,
    routes: &HashMap<u8, HuInputRoute>,
    active: &mut HashMap<u8, bool>,
    last_position: &mut HashMap<u8, HuOverlayPosition>,
    warned: &mut HashSet<u8>,
) -> bool {
    let message_id = (InputMessageId::INPUT_MESSAGE_INPUT_REPORT as u16).to_be_bytes();
    if !pkt.payload.starts_with(&message_id) {
        return false;
    }
    let Some(route) = routes.get(&pkt.channel) else {
        return false;
    };
    let Ok(report) = InputReport::parse_from_bytes(&pkt.payload[2..]) else {
        if warned.insert(pkt.channel) {
            warn!(
                "{} HU input channel {:#04x} has an unusable INPUT_REPORT; WASM video overlay input disabled",
                NAME, pkt.channel
            );
        }
        return false;
    };
    let Some(pointer) = report
        .touch_event
        .as_ref()
        .or(report.touchpad_event.as_ref())
    else {
        if warned.insert(pkt.channel) {
            warn!(
                "{} HU input channel {:#04x} has no absolute touch/touchpad pointer source; \
                 relative/mouse deltas are not mapped to WASM video overlays",
                NAME, pkt.channel
            );
        }
        return false;
    };
    let action = match pointer.action() {
        PointerAction::ACTION_DOWN => crate::ui_engine::UiPointerAction::Down,
        PointerAction::ACTION_MOVED => crate::ui_engine::UiPointerAction::Move,
        PointerAction::ACTION_UP => crate::ui_engine::UiPointerAction::Up,
        _ => {
            if warned.insert(pkt.channel) {
                warn!(
                    "{} HU input channel {:#04x} uses unsupported multi-pointer action {:?}; \
                     WASM video overlay input disabled for that report source",
                    NAME,
                    pkt.channel,
                    pointer.action()
                );
            }
            return false;
        }
    };
    let pointer_index = pointer.action_index() as usize;
    let pointer_data = pointer.pointer_data.get(pointer_index);
    let mapped = pointer_data.and_then(|pointer_data| {
        route
            .transform
            .map(pointer_data.x(), pointer_data.y(), route.input_size)
    });
    match action {
        crate::ui_engine::UiPointerAction::Down => {
            let Some(position) = mapped else {
                if warned.insert(pkt.channel) {
                    warn!(
                        "{} HU input channel {:#04x} has no mapped DOWN pointer at action_index={}; \
                         WASM video overlay input disabled for that report source",
                        NAME, pkt.channel, pointer_index
                    );
                }
                active.remove(&pkt.channel);
                last_position.remove(&pkt.channel);
                return false;
            };
            let target = overlay::wasm_video_overlay_touch_target_and_policy(
                route.video_channel,
                position.video.0,
                position.video.1,
            );
            let policy = target.as_ref().map(|(_, _, policy)| *policy);
            let hit = target.is_some();
            if matches!(
                action,
                crate::ui_engine::UiPointerAction::Down | crate::ui_engine::UiPointerAction::Up
            ) {
                if let Some((id, rect, _)) = target.as_ref() {
                    debug!(
                        "{} HU pointer input={:#04x} video={:#04x} action={:?} raw=({}, {}) panel=({:.1},{:.1}) source=({:.1},{:.1}) target={} rect=({:.1},{:.1},{:.1},{:.1})",
                        NAME,
                        pkt.channel,
                        route.video_channel,
                        action,
                        pointer_data.map(|pointer| pointer.x()).unwrap_or_default(),
                        pointer_data.map(|pointer| pointer.y()).unwrap_or_default(),
                        position.panel.0,
                        position.panel.1,
                        position.video.0,
                        position.video.1,
                        id,
                        rect.left,
                        rect.top,
                        rect.width,
                        rect.height
                    );
                } else {
                    debug!(
                        "{} HU pointer input={:#04x} video={:#04x} action={:?} raw=({}, {}) panel=({:.1},{:.1}) source=({:.1},{:.1}) target=<pass-through>",
                        NAME,
                        pkt.channel,
                        route.video_channel,
                        action,
                        pointer_data.map(|pointer| pointer.x()).unwrap_or_default(),
                        pointer_data.map(|pointer| pointer.y()).unwrap_or_default(),
                        position.panel.0,
                        position.panel.1,
                        position.video.0,
                        position.video.1
                    );
                }
            }
            if hit {
                active.insert(
                    pkt.channel,
                    policy == Some(crate::ui_layout::PointerPolicy::Consume),
                );
                last_position.insert(pkt.channel, position);
                let (raw_x, raw_y) = pointer_data
                    .map(|pointer_data| {
                        (
                            pointer_data.x().min(i32::MAX as u32) as i32,
                            pointer_data.y().min(i32::MAX as u32) as i32,
                        )
                    })
                    .unwrap_or((
                        position.panel.0.round() as i32,
                        position.panel.1.round() as i32,
                    ));
                overlay::queue_wasm_video_pointer(
                    route.video_channel,
                    crate::ui_engine::UiPointerEvent {
                        x: position.video.0,
                        y: position.video.1,
                        action,
                        panel_x: position.panel.0,
                        panel_y: position.panel.1,
                        raw_x,
                        raw_y,
                        display_x: position.video.0.round().max(0.0) as u32,
                        display_y: position.video.1.round().max(0.0) as u32,
                    },
                );
            } else {
                active.remove(&pkt.channel);
                last_position.remove(&pkt.channel);
            }
            policy == Some(crate::ui_layout::PointerPolicy::Consume)
        }
        crate::ui_engine::UiPointerAction::Move | crate::ui_engine::UiPointerAction::Up => {
            let Some(consumes) = active.get(&pkt.channel).copied() else {
                if action == crate::ui_engine::UiPointerAction::Up {
                    active.remove(&pkt.channel);
                    last_position.remove(&pkt.channel);
                }
                return false;
            };
            // `active` presence captures the gesture; its value controls only whether the
            // original HU report is consumed. Observe gestures must still deliver MOVE/UP to the
            // guest even though their reports continue through the normal forwarding path.
            let position = mapped.or_else(|| last_position.get(&pkt.channel).copied());
            if let Some(position) = position {
                last_position.insert(pkt.channel, position);
                let (raw_x, raw_y) = pointer_data
                    .map(|pointer_data| {
                        (
                            pointer_data.x().min(i32::MAX as u32) as i32,
                            pointer_data.y().min(i32::MAX as u32) as i32,
                        )
                    })
                    .unwrap_or((
                        position.panel.0.round() as i32,
                        position.panel.1.round() as i32,
                    ));
                overlay::queue_wasm_video_pointer(
                    route.video_channel,
                    crate::ui_engine::UiPointerEvent {
                        x: position.video.0,
                        y: position.video.1,
                        action,
                        panel_x: position.panel.0,
                        panel_y: position.panel.1,
                        raw_x,
                        raw_y,
                        display_x: position.video.0.round().max(0.0) as u32,
                        display_y: position.video.1.round().max(0.0) as u32,
                    },
                );
            }
            if action == crate::ui_engine::UiPointerAction::Up {
                active.remove(&pkt.channel);
                last_position.remove(&pkt.channel);
            }
            consumes
        }
    }
}

#[cfg(not(feature = "slint-ui-wasm-state"))]
pub(crate) fn route_hu_input_to_wasm_overlay(
    _pkt: &Packet,
    _routes: &HashMap<u8, HuInputRoute>,
    _active: &mut HashMap<u8, bool>,
    _last_position: &mut HashMap<u8, HuOverlayPosition>,
    _warned: &mut HashSet<u8>,
) -> bool {
    false
}

/// Where a touch gesture is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum TouchTarget {
    #[default]
    Phone,
    Overlay,
    VideoOverlay(u8),
}

/// Routes a whole touch gesture (down to up) either to the local Slint UI or to the phone. The
/// decision is made on the press so that dragging off the overlay does not leak the gesture to
/// Android Auto.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TouchRouting {
    active: Option<TouchTarget>,
    observing: bool,
}

impl TouchRouting {
    fn route(&mut self, action: PointerAction, in_overlay: bool) -> TouchTarget {
        self.route_target_with_policy(
            action,
            in_overlay.then_some(crate::ui_layout::PointerPolicy::Consume),
            None,
        )
        .0
    }

    fn route_target(
        &mut self,
        action: PointerAction,
        in_overlay: bool,
        video_overlay: Option<(u8, bool)>,
    ) -> TouchTarget {
        self.route_target_with_policy(
            action,
            in_overlay.then_some(crate::ui_layout::PointerPolicy::Consume),
            video_overlay.map(|(channel, hit)| {
                (
                    channel,
                    hit.then_some(crate::ui_layout::PointerPolicy::Consume),
                )
            }),
        )
        .0
    }

    fn route_target_with_policy(
        &mut self,
        action: PointerAction,
        local_policy: Option<crate::ui_layout::PointerPolicy>,
        video_overlay: Option<(u8, Option<crate::ui_layout::PointerPolicy>)>,
    ) -> (TouchTarget, bool) {
        match action {
            PointerAction::ACTION_DOWN => {
                let (target, policy) = if let Some((
                    channel,
                    Some(
                        policy @ (crate::ui_layout::PointerPolicy::Consume
                        | crate::ui_layout::PointerPolicy::Observe),
                    ),
                )) = video_overlay
                {
                    (TouchTarget::VideoOverlay(channel), policy)
                } else if let Some(
                    policy @ (crate::ui_layout::PointerPolicy::Consume
                    | crate::ui_layout::PointerPolicy::Observe),
                ) = local_policy
                {
                    (TouchTarget::Overlay, policy)
                } else {
                    (
                        TouchTarget::Phone,
                        crate::ui_layout::PointerPolicy::PassThrough,
                    )
                };
                self.active = Some(target);
                self.observing = policy == crate::ui_layout::PointerPolicy::Observe;
                (target, self.observing)
            }
            PointerAction::ACTION_UP => {
                let target = self.active.take().unwrap_or(TouchTarget::Phone);
                let observing = self.observing;
                self.observing = false;
                (target, observing)
            }
            _ => (self.active.unwrap_or(TouchTarget::Phone), self.observing),
        }
    }
}

fn mapped_video_overlay_channel(
    video_channel: Option<u8>,
    input_channel: Option<u8>,
    configured: bool,
    touch_enabled: bool,
) -> Option<u8> {
    (configured && touch_enabled && input_channel.is_some()).then_some(video_channel?)
}

fn normalize(value: i32, (minimum, maximum): (i32, i32)) -> f32 {
    if maximum <= minimum {
        return 0.0;
    }
    (value.clamp(minimum, maximum) - minimum) as f32 / (maximum - minimum) as f32
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TouchSample {
    x: i32,
    y: i32,
    action: PointerAction,
}

/// Follows a single finger: with multitouch the one in the first slot.
#[derive(Debug, Default)]
struct TouchState {
    x: i32,
    y: i32,
    down: bool,
    moved: bool,
    pending: Option<PointerAction>,
    slot: i32,
    /// The device reports the contacts in slots; the single touch events only repeat them.
    slots: bool,
    /// The kernel has lost events: skip the rest of the incomplete report.
    dropped: bool,
}

impl TouchState {
    fn handle_event(
        &mut self,
        event_type: EventType,
        code: u16,
        value: i32,
    ) -> Option<TouchSample> {
        match (event_type, code) {
            (EventType::SYNCHRONIZATION, SYN_DROPPED) => {
                // The end of the touch may be lost as well, so end it here.
                self.set_contact(false);
                self.dropped = true;
            }
            (EventType::SYNCHRONIZATION, SYN_REPORT) => {
                self.dropped = false;
                let moved = std::mem::take(&mut self.moved) && self.down;
                let action = self
                    .pending
                    .take()
                    .or(moved.then_some(PointerAction::ACTION_MOVED))?;
                return Some(TouchSample {
                    x: self.x,
                    y: self.y,
                    action,
                });
            }
            _ if self.dropped => {}
            (EventType::ABSOLUTE, ABS_MT_SLOT) => self.slot = value,
            (EventType::ABSOLUTE, ABS_MT_TRACKING_ID) => {
                self.slots = true;
                if self.slot == 0 {
                    self.set_contact(value >= 0);
                }
            }
            (EventType::ABSOLUTE, ABS_MT_POSITION_X) if self.slot == 0 => self.move_x(value),
            (EventType::ABSOLUTE, ABS_MT_POSITION_Y) if self.slot == 0 => self.move_y(value),
            (EventType::ABSOLUTE, ABS_X) if !self.slots => self.move_x(value),
            (EventType::ABSOLUTE, ABS_Y) if !self.slots => self.move_y(value),
            (EventType::KEY, BTN_TOUCH | BTN_TOOL_FINGER) if !self.slots => {
                self.set_contact(value != 0);
            }
            _ => {}
        }
        None
    }

    fn move_x(&mut self, value: i32) {
        self.x = value;
        self.moved = true;
    }

    fn move_y(&mut self, value: i32) {
        self.y = value;
        self.moved = true;
    }

    fn set_contact(&mut self, down: bool) {
        if self.down == down {
            return;
        }
        self.down = down;
        self.pending = match (down, self.pending) {
            (true, _) => Some(PointerAction::ACTION_DOWN),
            // the phone does not know about this touch yet
            (false, Some(PointerAction::ACTION_DOWN)) => None,
            (false, _) => Some(PointerAction::ACTION_UP),
        };
    }
}

/// Provides timestamps for the generated reports in the clock of the car, which is known from
/// its own reports; before the first one the system time is used.
#[derive(Debug, Default)]
pub(crate) struct TouchClock(Mutex<ClockState>);

#[derive(Debug, Default)]
struct ClockState {
    /// Last timestamp of the car and when it was received.
    car: Option<(u64, Instant)>,
    last: u64,
}

impl TouchClock {
    pub(crate) fn observe(&self, timestamp: u64) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.car = Some((timestamp, Instant::now()));
    }

    /// Returns the current time in nanoseconds, always later than the previous one.
    fn now(&self) -> u64 {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = match state.car {
            Some((timestamp, received)) => {
                timestamp.saturating_add(received.elapsed().as_nanos() as u64)
            }
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(1, |duration| duration.as_nanos() as u64),
        };
        state.last = now.max(state.last.saturating_add(1));
        state.last
    }
}

/// Starts a reader for the touchscreen of each output. `input_channels` maps the video channels
/// of the injected displays to their input channels. The readers stop when `tx` is closed.
pub(crate) fn spawn_for_session(
    outputs: &[ActiveOutput],
    input_channels: &HashMap<u8, u8>,
    tx: &Sender<Packet>,
    clock: &Arc<TouchClock>,
) {
    for output in outputs {
        let profile = &output.profile;
        if !profile.touch_enabled || profile.touch_device.as_os_str().is_empty() {
            continue;
        }
        let channel = output
            .channel
            .and_then(|video_channel| input_channels.get(&video_channel).copied());
        #[cfg(feature = "slint-ui")]
        let local_ui = crate::drm_output::ui_enabled_for(&profile.id);
        #[cfg(not(feature = "slint-ui"))]
        let local_ui = false;
        let video_overlay = mapped_video_overlay_channel(
            output.channel,
            channel,
            profile.ui_wasm_video_overlay,
            output
                .channel
                .is_some_and(overlay::wasm_video_overlay_touch_enabled),
        );
        if profile.ui_wasm_video_overlay && video_overlay.is_none() {
            warn!(
                "{} output {}: WASM video overlay touch unsupported for display {:?}; \
                 no mapped input source/channel is available",
                NAME, profile.id, profile.display
            );
        }
        if channel.is_none() && !local_ui && video_overlay.is_none() {
            warn!(
                "{} output {}: display {:?} is not an injected one with an input source",
                NAME, profile.id, profile.display
            );
            continue;
        }
        let device = match Device::open(&profile.touch_device) {
            Ok(device) => device,
            Err(err) => {
                warn!(
                    "{} output {}: failed to open {}: {}",
                    NAME,
                    profile.id,
                    profile.touch_device.display(),
                    err
                );
                continue;
            }
        };
        match (channel, local_ui, video_overlay) {
            (Some(channel), true, None) => info!(
                "{} output {}: sending the touches of {} ({}) to channel <b>{:#04x}</> and the local Slint UI",
                NAME,
                profile.id,
                profile.touch_device.display(),
                device.name().unwrap_or("unknown"),
                channel
            ),
            (Some(channel), false, None) => info!(
                "{} output {}: sending the touches of {} ({}) to channel <b>{:#04x}</>",
                NAME,
                profile.id,
                profile.touch_device.display(),
                device.name().unwrap_or("unknown"),
                channel
            ),
            (None, true, None) => info!(
                "{} output {}: sending the touches of {} ({}) to the local Slint UI only",
                NAME,
                profile.id,
                profile.touch_device.display(),
                device.name().unwrap_or("unknown"),
            ),
            (Some(channel), false, Some(video_channel)) => info!(
                "{} output {}: sending the touches of {} ({}) to channel <b>{:#04x}</> \
                 and WASM video overlay channel <b>{:#04x}</>",
                NAME,
                profile.id,
                profile.touch_device.display(),
                device.name().unwrap_or("unknown"),
                channel,
                video_channel
            ),
            (Some(channel), true, Some(video_channel)) => info!(
                "{} output {}: sending the touches of {} ({}) to channel <b>{:#04x}</>, \
                 local Slint UI, and WASM video overlay channel <b>{:#04x}</>",
                NAME,
                profile.id,
                profile.touch_device.display(),
                device.name().unwrap_or("unknown"),
                channel,
                video_channel
            ),
            (None, true, Some(video_channel)) => info!(
                "{} output {}: sending the touches of {} ({}) to local Slint UI and \
                 WASM video overlay channel <b>{:#04x}</>",
                NAME,
                profile.id,
                profile.touch_device.display(),
                device.name().unwrap_or("unknown"),
                video_channel
            ),
            (None, false, Some(_)) | (None, false, None) => unreachable!(),
        }
        let id = profile.id.clone();
        let transform = TouchTransform::new(output);
        let tx = tx.clone();
        let clock = clock.clone();
        let reader = move || match run_device(
            &device,
            channel,
            &id,
            transform,
            &tx,
            &clock,
            local_ui,
            video_overlay,
        ) {
            Ok(()) => debug!("{} output {}: reader stopped", NAME, id),
            Err(err) => warn!("{} output {}: reader stopped: {}", NAME, id, err),
        };
        // A thread of its own: a blocking task would delay the shutdown of the runtime.
        if let Err(err) = std::thread::Builder::new()
            .name("touch".to_string())
            .spawn(reader)
        {
            warn!(
                "{} output {}: failed to start a thread: {}",
                NAME, profile.id, err
            );
        }
    }
}

fn run_device(
    device: &Device,
    channel: Option<u8>,
    #[allow(unused_variables)] output_id: &str,
    transform: TouchTransform,
    tx: &Sender<Packet>,
    clock: &TouchClock,
    local_ui: bool,
    video_overlay: Option<u8>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let range_x = axis_range(device, ABS_MT_POSITION_X, ABS_X)?;
    let range_y = axis_range(device, ABS_MT_POSITION_Y, ABS_Y)?;
    let mut state = TouchState::default();
    let mut routing = TouchRouting::default();
    let mut last_ui_move: Option<(bool, i32, i32)> = None;
    let mut last_video_position: Option<(f32, f32)> = None;
    while !tx.is_closed() {
        let Some((event_type, code, value)) = read_event(device.as_raw_fd())? else {
            continue;
        };
        let Some(sample) = state.handle_event(event_type, code, value) else {
            continue;
        };
        let normalized_x = normalize(sample.x, range_x);
        let normalized_y = normalize(sample.y, range_y);
        let position = transform.map(normalized_x, normalized_y);
        let panel_position = (local_ui || video_overlay.is_some())
            .then(|| transform.map_to_panel(normalized_x, normalized_y));
        let video_position =
            video_overlay.and_then(|_| transform.map_to_video_overlay(normalized_x, normalized_y));
        #[cfg(feature = "slint-ui")]
        let ui_layout = crate::drm_output::ui_layout_for(output_id);
        #[cfg(not(feature = "slint-ui"))]
        let ui_layout = transform.ui_layout.clone();
        let geometry = local_ui.then(|| {
            crate::drm_output::overlay_geometry_for_layout(
                transform.screen_size,
                transform.output_transform,
                &ui_layout,
            )
        });
        let overlay_position = panel_position.zip(geometry).map(|((x, y), geometry)| {
            (
                x - geometry.scanout_origin.0 as f32,
                y - geometry.scanout_origin.1 as f32,
            )
        });
        let local_policy = panel_position.filter(|_| local_ui).and_then(|(x, y)| {
            crate::drm_output::overlay_pointer_policy_in_scanout_for_layout(
                transform.screen_size,
                transform.output_transform,
                &ui_layout,
                x,
                y,
            )
        });
        let video_policy = video_position
            .filter(|_| video_overlay.is_some())
            .and_then(|(x, y)| {
                overlay::wasm_video_overlay_touch_policy(video_overlay.unwrap(), x, y)
            });
        let (target, observe_underlying) = routing.route_target_with_policy(
            sample.action,
            local_policy,
            video_overlay.map(|channel| (channel, video_policy)),
        );
        let send_to_ui = target == TouchTarget::Overlay;
        let send_to_video = matches!(target, TouchTarget::VideoOverlay(_));
        if local_ui {
            let is_move = sample.action == PointerAction::ACTION_MOVED;
            let move_key =
                overlay_position.map(|(x, y)| (send_to_ui, x.round() as i32, y.round() as i32));
            let should_log = !is_move || move_key != last_ui_move;
            if should_log {
                let (panel_x, panel_y) = panel_position.unwrap_or((f32::NAN, f32::NAN));
                let (overlay_x, overlay_y) = overlay_position.unwrap_or((f32::NAN, f32::NAN));
                debug!(
                    "{} output {} local UI {:?} accepted={} panel=({panel_x:.1}, {panel_y:.1}) \
                     overlay=({overlay_x:.1}, {overlay_y:.1}) \
                     click_state_before/after=not-dispatched incremented=false",
                    NAME, output_id, sample.action, send_to_ui
                );
            }
            if is_move {
                last_ui_move = move_key;
            } else {
                last_ui_move = None;
            }
        }
        if send_to_ui {
            #[cfg(feature = "slint-ui")]
            if let (Some((panel_x, panel_y)), Some((overlay_x, overlay_y))) =
                (panel_position, overlay_position)
            {
                let action = match sample.action {
                    PointerAction::ACTION_DOWN => crate::ui_engine::UiPointerAction::Down,
                    PointerAction::ACTION_MOVED => crate::ui_engine::UiPointerAction::Move,
                    _ => crate::ui_engine::UiPointerAction::Up,
                };
                let (ui_x, ui_y) = crate::drm_output::scanout_to_physical(
                    transform.screen_size,
                    transform.output_transform,
                    overlay_x,
                    overlay_y,
                );
                crate::drm_output::queue_ui_pointer(
                    output_id,
                    crate::ui_engine::UiPointerEvent {
                        x: ui_x,
                        y: ui_y,
                        action,
                        panel_x,
                        panel_y,
                        raw_x: sample.x,
                        raw_y: sample.y,
                        display_x: position.0,
                        display_y: position.1,
                    },
                );
            }
            if !observe_underlying {
                continue;
            }
        }
        if send_to_video {
            if let TouchTarget::VideoOverlay(video_channel) = target {
                if let Some((video_x, video_y)) = video_position.or(last_video_position) {
                    last_video_position = Some((video_x, video_y));
                    #[cfg(feature = "slint-ui-wasm-state")]
                    if let Some((panel_x, panel_y)) = panel_position {
                        let action = match sample.action {
                            PointerAction::ACTION_DOWN => crate::ui_engine::UiPointerAction::Down,
                            PointerAction::ACTION_MOVED => crate::ui_engine::UiPointerAction::Move,
                            _ => crate::ui_engine::UiPointerAction::Up,
                        };
                        overlay::queue_wasm_video_pointer(
                            video_channel,
                            crate::ui_engine::UiPointerEvent {
                                x: video_x,
                                y: video_y,
                                action,
                                panel_x,
                                panel_y,
                                raw_x: sample.x,
                                raw_y: sample.y,
                                display_x: position.0,
                                display_y: position.1,
                            },
                        );
                    }
                }
                if sample.action == PointerAction::ACTION_UP {
                    last_video_position = None;
                }
            }
            if !observe_underlying {
                continue;
            }
        }
        let Some(channel) = channel else {
            continue;
        };
        let pkt = build_touch_packet(channel, position, sample.action, clock.now())?;
        if tx.blocking_send(pkt).is_err() {
            break;
        }
    }
    Ok(())
}

/// Reads one event. Returns `None` if there was none for [`POLL_TIMEOUT_MS`].
fn read_event(fd: RawFd) -> io::Result<Option<(EventType, u16, i32)>> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let interrupted_or = |err: io::Error| match err.kind() {
        io::ErrorKind::Interrupted => Ok(None),
        _ => Err(err),
    };
    match unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) } {
        0 => return Ok(None),
        rc if rc < 0 => return interrupted_or(io::Error::last_os_error()),
        _ => {}
    }
    let mut event = std::mem::MaybeUninit::<libc::input_event>::zeroed();
    let size = std::mem::size_of::<libc::input_event>();
    // The kernel returns only whole events.
    let read = unsafe { libc::read(fd, event.as_mut_ptr().cast(), size) };
    if read < 0 {
        return interrupted_or(io::Error::last_os_error());
    }
    if read as usize != size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let event = unsafe { event.assume_init() };
    Ok(Some((EventType(event.type_), event.code, event.value)))
}

fn axis_range(device: &Device, preferred: u16, fallback: u16) -> io::Result<(i32, i32)> {
    let axes: HashMap<u16, (i32, i32)> = device
        .get_absinfo()?
        .map(|(axis, info)| (axis.0, (info.minimum(), info.maximum())))
        .collect();
    axes.get(&preferred)
        .or_else(|| axes.get(&fallback))
        .copied()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a touchscreen"))
}

fn build_touch_packet(
    channel: u8,
    (x, y): (u32, u32),
    action: PointerAction,
    timestamp: u64,
) -> protobuf::Result<Packet> {
    let mut pointer = touch_event::Pointer::new();
    pointer.set_x(x);
    pointer.set_y(y);
    pointer.set_pointer_id(0);

    let mut touch = TouchEvent::new();
    touch.pointer_data.push(pointer);
    touch.set_action(action);
    touch.set_action_index(0);

    let mut report = InputReport::new();
    report.set_timestamp(timestamp);
    report.touch_event = protobuf::MessageField::some(touch);

    let msg_id = InputMessageId::INPUT_MESSAGE_INPUT_REPORT as u16;
    let mut payload = msg_id.to_be_bytes().to_vec();
    payload.extend(report.write_to_bytes()?);

    Ok(Packet {
        channel,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inject_displays::DrmOutputProfile;

    fn output(profile: DrmOutputProfile, screen_size: (usize, usize)) -> ActiveOutput {
        ActiveOutput {
            profile,
            channel: Some(1),
            video_size: (1920, 1080),
            margins: (0, 0),
            screen_size,
        }
    }

    #[test]
    fn clamps_raw_coordinates() {
        assert_eq!(normalize(-10, (0, 1000)), 0.0);
        assert_eq!(normalize(2000, (0, 1000)), 1.0);
        assert_eq!(normalize(300, (200, 400)), 0.5);
        assert_eq!(normalize(5, (0, 0)), 0.0);
    }

    #[test]
    fn rotates_touch_coordinates() {
        for (touch_rotation, top_left) in [
            (0, (0, 0)),
            (90, (1919, 0)),
            (180, (1919, 1079)),
            (270, (0, 1079)),
        ] {
            let profile = DrmOutputProfile {
                touch_rotation,
                ..DrmOutputProfile::default()
            };
            let transform = TouchTransform::new(&output(profile, (1080, 1920)));
            assert_eq!(transform.map(0.0, 0.0), top_left);
        }
    }

    #[test]
    fn crop_maps_touch_to_the_shown_part_of_the_video() {
        let profile = DrmOutputProfile {
            rotation: 270,
            crop_enabled: true,
            crop_mode: "pixel".to_string(),
            crop_x: 330,
            crop_y: 350,
            crop_w: 1260,
            crop_h: 380,
            ..DrmOutputProfile::default()
        };
        let transform = TouchTransform::new(&output(profile, (400, 1280)));
        assert_eq!(transform.map(0.0, 0.0), (330, 350));
        assert_eq!(transform.map(1.0, 1.0), (1589, 729));
    }

    #[test]
    fn margins_are_not_part_of_the_display_content() {
        let mut output = output(
            DrmOutputProfile {
                crop_enabled: true,
                ..DrmOutputProfile::default()
            },
            (1260, 380),
        );
        output.margins = (660, 700);
        let transform = TouchTransform::new(&output);
        assert_eq!(transform.map(0.0, 0.0), (0, 0));
        assert_eq!(transform.map(1.0, 1.0), (1259, 379));

        // touches on the margins end up on the edge of the content
        output.profile.crop_enabled = false;
        let transform = TouchTransform::new(&output);
        assert_eq!(transform.map(0.0, 0.0), (0, 0));
        assert_eq!(transform.map(0.5, 0.5), (630, 190));
        assert_eq!(transform.map(1.0, 1.0), (1259, 379));
    }

    #[test]
    fn unscaled_image_is_centered_on_a_rotated_screen() {
        let mut output = output(
            DrmOutputProfile {
                rotation: 270,
                touch_rotation: 90,
                scaling: false,
                ..DrmOutputProfile::default()
            },
            (1200, 2120),
        );
        // In the orientation of the video the screen has 2120x1200 pixels: 100 of them are left
        // and right of the image, 60 above and below.
        let transform = TouchTransform::new(&output);
        assert_eq!(transform.map(0.5, 0.5), (960, 540));
        assert_eq!(transform.map(0.5, 1.0), (0, 540));
        assert_eq!(transform.map(0.5, 1.0 - 101.0 / 2119.0).0, 1);

        // a smaller screen shows only the center of the video
        output.screen_size = (1000, 1720);
        let transform = TouchTransform::new(&output);
        assert_eq!(transform.map(0.0, 1.0), (100, 40));
    }

    #[test]
    fn screen_mapping_follows_the_output_rotation() {
        let screen_size = (1280, 800);
        for rotation in [0, 90, 180, 270] {
            let profile = DrmOutputProfile {
                rotation,
                touch_rotation: (360 - rotation) % 360,
                ..DrmOutputProfile::default()
            };
            let transform = TouchTransform::new(&output(profile, screen_size));
            for (x, y) in [(0.0, 0.0), (0.25, 0.75), (1.0, 1.0)] {
                let (screen_x, screen_y) = transform.map_to_panel(x, y);
                assert!(
                    (screen_x - x * 1279.0).abs() < 0.01 && (screen_y - y * 799.0).abs() < 0.01,
                    "rotation {rotation}: ({x}, {y}) mapped to ({screen_x}, {screen_y})"
                );
            }
        }
    }

    #[test]
    fn crop_and_scaling_do_not_move_the_overlay_on_screen() {
        let profile = DrmOutputProfile {
            rotation: 270,
            touch_rotation: 90,
            scaling: false,
            crop_enabled: true,
            crop_mode: "pixel".to_string(),
            crop_x: 330,
            crop_y: 350,
            crop_w: 1260,
            crop_h: 380,
            ..DrmOutputProfile::default()
        };
        let transform = TouchTransform::new(&output(profile, (400, 1280)));
        let (x, y) = transform.map_to_panel(0.0, 0.0);
        assert!((x - 0.0).abs() < 0.01 && (y - 0.0).abs() < 0.01);
        let (x, y) = transform.map_to_panel(1.0, 0.0);
        assert!((x - 399.0).abs() < 0.01 && (y - 0.0).abs() < 0.01);
        let (x, y) = transform.map_to_panel(0.0, 1.0);
        assert!((x - 0.0).abs() < 0.01 && (y - 1279.0).abs() < 0.01);
    }

    #[test]
    fn local_ui_mapping_matches_rendered_screen_for_rotated_output() {
        let profile = DrmOutputProfile {
            rotation: 270,
            touch_rotation: 0,
            ..DrmOutputProfile::default()
        };
        let transform = TouchTransform::new(&output(profile, (400, 1280)));

        let top_left = transform.map_to_panel(0.0, 0.0);
        assert!((top_left.0 - 0.0).abs() < 0.01 && (top_left.1 - 1279.0).abs() < 0.01);
        let bottom_right = transform.map_to_panel(1.0, 1.0);
        assert!((bottom_right.0 - 399.0).abs() < 0.01 && (bottom_right.1 - 0.0).abs() < 0.01);

        let card_point = transform.map_to_panel(0.95, 0.05);
        assert!(crate::drm_output::overlay_contains_in_scanout(
            (400, 1280),
            transform.output_transform,
            card_point.0,
            card_point.1
        ));
    }

    #[test]
    fn physical_overlay_corners_follow_touch_path_into_scanout_hitbox() {
        let profile = DrmOutputProfile {
            rotation: 270,
            touch_rotation: 0,
            ..DrmOutputProfile::default()
        };
        let output_size = (400, 1280);
        let transform = TouchTransform::new(&output(profile, output_size));
        let geometry =
            crate::drm_output::overlay_geometry_for_output(output_size, transform.output_transform);
        let physical = geometry.interactive[0];
        let scanout = geometry.interactive_scanout[0];
        let physical_size = (geometry.physical.width, geometry.physical.height);
        let edge = 0.5;
        let physical_width = physical_size.0 as f32;
        let physical_height = physical_size.1 as f32;
        let raw_corners = [
            (
                (physical.left as f32 + edge) / physical_width,
                (physical.top as f32 + edge) / physical_height,
            ),
            (
                (physical.left + physical.width) as f32 / physical_width - edge / physical_width,
                (physical.top as f32 + edge) / physical_height,
            ),
            (
                (physical.left as f32 + edge) / physical_width,
                (physical.top + physical.height) as f32 / physical_height - edge / physical_height,
            ),
            (
                (physical.left + physical.width) as f32 / physical_width - edge / physical_width,
                (physical.top + physical.height) as f32 / physical_height - edge / physical_height,
            ),
        ];
        let expected_scanout_corners = [
            (
                scanout.left as f32 + edge,
                (scanout.top + scanout.height) as f32 - edge,
            ),
            (scanout.left as f32 + edge, scanout.top as f32 + edge),
            (
                (scanout.left + scanout.width) as f32 - edge,
                (scanout.top + scanout.height) as f32 - edge,
            ),
            (
                (scanout.left + scanout.width) as f32 - edge,
                scanout.top as f32 + edge,
            ),
        ];
        for ((raw_x, raw_y), (expected_x, expected_y)) in
            raw_corners.into_iter().zip(expected_scanout_corners)
        {
            let panel = transform.map_to_panel(raw_x, raw_y);
            assert!(
                crate::drm_output::overlay_contains_in_scanout(
                    output_size,
                    transform.output_transform,
                    panel.0,
                    panel.1,
                ),
                "raw ({raw_x}, {raw_y}) mapped outside scanout hitbox: {panel:?}"
            );
            assert!((panel.0 - expected_x).abs() < 1.0);
            assert!((panel.1 - expected_y).abs() < 1.0);
        }
    }

    #[test]
    fn starts_on_screen_coordinates_hit_the_overlay_region() {
        let profile = DrmOutputProfile::default();
        let transform = TouchTransform::new(&output(profile, (1280, 720)));
        let inside = transform.map_to_panel(0.9, 0.05);
        assert!(crate::drm_output::overlay_contains_in_scanout(
            (1280, 720),
            transform.output_transform,
            inside.0,
            inside.1
        ));
        let outside = transform.map_to_panel(0.5, 0.5);
        assert!(!crate::drm_output::overlay_contains_in_scanout(
            (1280, 720),
            transform.output_transform,
            outside.0,
            outside.1
        ));
    }

    #[test]
    fn overlay_gestures_are_consumed_locally() {
        let mut routing = TouchRouting::default();
        // press inside the overlay: moves and release stay local
        assert_eq!(routing.route(DOWN, true), TouchTarget::Overlay);
        assert_eq!(routing.route(MOVED, false), TouchTarget::Overlay);
        assert_eq!(routing.route(UP, false), TouchTarget::Overlay);
        // press outside: moves and release stay with the phone, even over the overlay
        assert_eq!(routing.route(DOWN, false), TouchTarget::Phone);
        assert_eq!(routing.route(MOVED, true), TouchTarget::Phone);
        assert_eq!(routing.route(UP, true), TouchTarget::Phone);
        // a new gesture starts fresh
        assert_eq!(routing.route(DOWN, true), TouchTarget::Overlay);
        assert_eq!(routing.route(UP, true), TouchTarget::Overlay);
        assert_eq!(routing.route(MOVED, true), TouchTarget::Phone);
    }

    #[test]
    fn observe_pointer_policy_forwards_and_delivers_to_overlay() {
        let mut routing = TouchRouting::default();
        let observe = Some(crate::ui_layout::PointerPolicy::Observe);
        assert_eq!(
            routing.route_target_with_policy(DOWN, observe, None),
            (TouchTarget::Overlay, true)
        );
        assert_eq!(
            routing.route_target_with_policy(MOVED, None, None),
            (TouchTarget::Overlay, true)
        );
        assert_eq!(
            routing.route_target_with_policy(UP, None, None),
            (TouchTarget::Overlay, true)
        );

        assert_eq!(
            routing.route_target_with_policy(
                DOWN,
                Some(crate::ui_layout::PointerPolicy::PassThrough),
                None,
            ),
            (TouchTarget::Phone, false)
        );
        assert_eq!(
            routing.route_target_with_policy(
                DOWN,
                Some(crate::ui_layout::PointerPolicy::Consume),
                None,
            ),
            (TouchTarget::Overlay, false),
            "default consume still captures the guest event without forwarding it"
        );
        assert_eq!(
            routing.route_target_with_policy(MOVED, None, None),
            (TouchTarget::Overlay, false)
        );
        assert_eq!(
            routing.route_target_with_policy(UP, None, None),
            (TouchTarget::Overlay, false)
        );
    }

    #[test]
    fn video_overlay_mapping_uses_inverse_output_transform() {
        let profile = DrmOutputProfile {
            rotation: 90,
            touch_rotation: 0,
            ..DrmOutputProfile::default()
        };
        let transform = TouchTransform::new(&output(profile, (1080, 1920)));
        assert_eq!(transform.map_to_video_overlay(0.0, 0.0), Some((0.0, 0.0)));
        assert_eq!(
            transform.map_to_video_overlay(1.0, 1.0),
            Some((1919.0, 1079.0))
        );
    }

    #[test]
    fn hu_input_mapping_uses_inverse_output_transform() {
        let profile = DrmOutputProfile {
            rotation: 90,
            scaling: true,
            ..DrmOutputProfile::default()
        };
        let transform = HuInputTransform::new(&output(profile, (1080, 1920)));
        let top_left = transform.map(0, 0, (1080, 1920)).unwrap();
        let bottom_right = transform.map(1079, 1919, (1080, 1920)).unwrap();
        assert_eq!(top_left.video, (0.0, 1079.0));
        assert_eq!(bottom_right.video, (1919.0, 0.0));
    }

    #[test]
    fn main_hu_coordinates_hit_guest_controls_in_source_space() {
        use crate::ui_layout::{LayoutElement, LayoutNode, LayoutTree};

        let mut main = output(DrmOutputProfile::default(), (1280, 720));
        main.video_size = (800, 480);
        let transform = HuInputTransform::new(&main);
        let map = |x, y| transform.map(x, y, (1280, 720)).unwrap().video;

        let layout = LayoutTree::new(vec![
            LayoutNode::window("root"),
            LayoutNode {
                id: "row".into(),
                parent: Some("root".into()),
                order: 0,
                element: LayoutElement::HorizontalBox,
                preferred_width: None,
                preferred_height: Some(48.0),
                horizontal_stretch: 1.0,
                vertical_stretch: 0.0,
                interactive: false,
                z_index: 0,
                text: None,
                properties: Default::default(),
            },
            LayoutNode {
                id: "spacer".into(),
                parent: Some("row".into()),
                order: 0,
                element: LayoutElement::Stretch,
                preferred_width: Some(560.0),
                preferred_height: Some(48.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: false,
                z_index: 0,
                text: None,
                properties: Default::default(),
            },
            LayoutNode {
                id: "button".into(),
                parent: Some("row".into()),
                order: 1,
                element: LayoutElement::Button,
                preferred_width: Some(80.0),
                preferred_height: Some(48.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 1,
                text: Some("Button".into()),
                properties: Default::default(),
            },
            LayoutNode {
                id: "check-box".into(),
                parent: Some("row".into()),
                order: 2,
                element: LayoutElement::CheckBox,
                preferred_width: Some(80.0),
                preferred_height: Some(48.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 1,
                text: Some("CheckBox".into()),
                properties: Default::default(),
            },
        ])
        .unwrap();
        let snapshot = layout.layout((800, 480));
        let button = map(936, 60);
        let checkbox = map(1096, 60);
        assert_eq!(snapshot.hit_test(button.0, button.1), Some("button"));
        assert_eq!(snapshot.hit_test(checkbox.0, checkbox.1), Some("check-box"));
    }

    #[test]
    fn hu_input_mapping_rejects_unscaled_letterbox_regions() {
        let profile = DrmOutputProfile {
            scaling: false,
            ..DrmOutputProfile::default()
        };
        let transform = HuInputTransform::new(&output(profile, (2560, 1440)));
        assert_eq!(transform.map(0, 720, (2560, 1440)), None);
        assert_eq!(
            transform.map(1280, 720, (2560, 1440)).unwrap().video,
            (960.0, 540.0)
        );
    }

    #[cfg(feature = "slint-ui-wasm-state")]
    #[test]
    fn main_video_default_consume_queues_input_report_and_drops_hu_packet() {
        let channel = 0x02;
        let input_channel = 0x03;
        let layout = crate::ui_layout::LayoutTree::new(vec![
            crate::ui_layout::LayoutNode::window("root"),
            crate::ui_layout::LayoutNode {
                id: "button".into(),
                parent: Some("root".into()),
                order: 0,
                element: crate::ui_layout::LayoutElement::Button,
                preferred_width: Some(1280.0),
                preferred_height: Some(720.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 1,
                text: Some("Button".into()),
                properties: Default::default(),
            },
        ])
        .expect("valid main guest layout");
        overlay::install_test_wasm_video_overlay_layout(channel, layout, (1280, 720));

        let output = output(
            DrmOutputProfile {
                ui_wasm_video_overlay: true,
                ..DrmOutputProfile::default()
            },
            (1280, 720),
        );
        let route = HuInputRoute {
            video_channel: channel,
            input_size: (1280, 720),
            transform: HuInputTransform::new(&output),
        };
        let routes = HashMap::from([(input_channel, route)]);
        let mut active = HashMap::new();
        let mut last_position = HashMap::new();
        let mut warned = HashSet::new();

        let down = build_touch_packet(input_channel, (935, 120), DOWN, 1).expect("DOWN packet");
        assert!(
            route_hu_input_to_wasm_overlay(
                &down,
                &routes,
                &mut active,
                &mut last_position,
                &mut warned,
            ),
            "default consume must drop the HU report after queueing it for the main guest"
        );
        assert_eq!(active.get(&input_channel), Some(&true));
        assert_eq!(
            overlay::take_test_wasm_video_pointer_events(channel).len(),
            1
        );

        let up = build_touch_packet(input_channel, (935, 120), UP, 2).expect("UP packet");
        assert!(
            route_hu_input_to_wasm_overlay(
                &up,
                &routes,
                &mut active,
                &mut last_position,
                &mut warned,
            ),
            "the captured main gesture remains consume through UP"
        );
        assert!(active.is_empty());
        assert_eq!(
            overlay::take_test_wasm_video_pointer_events(channel).len(),
            1
        );
        overlay::take_test_wasm_video_pointer_events(channel);
    }

    #[cfg(feature = "slint-ui-wasm-state")]
    #[test]
    fn observe_video_gesture_queues_move_and_up_without_consuming_hu_reports() {
        let channel = 0x7f;
        let input_channel = 0x7e;
        let mut properties = crate::ui_layout::LayoutProperties::default();
        properties.pointer_policy = crate::ui_layout::PointerPolicy::Observe;
        let layout = crate::ui_layout::LayoutTree::new(vec![
            crate::ui_layout::LayoutNode::window("root"),
            crate::ui_layout::LayoutNode {
                id: "button".into(),
                parent: Some("root".into()),
                order: 0,
                element: crate::ui_layout::LayoutElement::Button,
                preferred_width: Some(1280.0),
                preferred_height: Some(720.0),
                horizontal_stretch: 0.0,
                vertical_stretch: 0.0,
                interactive: true,
                z_index: 1,
                text: Some("Button".into()),
                properties,
            },
        ])
        .expect("valid observed guest layout");
        overlay::install_test_wasm_video_overlay_layout(channel, layout, (1280, 720));

        let output = output(
            DrmOutputProfile {
                ui_wasm_video_overlay: true,
                ..DrmOutputProfile::default()
            },
            (1280, 720),
        );
        let route = HuInputRoute {
            video_channel: channel,
            input_size: (1280, 720),
            transform: HuInputTransform::new(&output),
        };
        let routes = HashMap::from([(input_channel, route)]);
        let mut active = HashMap::new();
        let mut last_position = HashMap::new();
        let mut warned = HashSet::new();

        for (action, timestamp) in [(DOWN, 1), (MOVED, 2), (UP, 3)] {
            let pkt =
                build_touch_packet(input_channel, (935, 120), action, timestamp).expect("packet");
            assert!(
                !route_hu_input_to_wasm_overlay(
                    &pkt,
                    &routes,
                    &mut active,
                    &mut last_position,
                    &mut warned,
                ),
                "observe policy must forward the HU report"
            );
        }
        assert!(active.is_empty());
        assert_eq!(
            overlay::take_test_wasm_video_pointer_events(channel).len(),
            3,
            "observe must deliver the complete gesture to the guest"
        );
    }

    #[test]
    fn video_overlay_target_captures_gesture_and_unsupported_touch_stays_phone() {
        let mut routing = TouchRouting::default();
        assert_eq!(
            routing.route_target(DOWN, false, Some((0x22, true))),
            TouchTarget::VideoOverlay(0x22)
        );
        assert_eq!(
            routing.route_target(MOVED, false, Some((0x22, false))),
            TouchTarget::VideoOverlay(0x22)
        );
        assert_eq!(
            routing.route_target(UP, false, Some((0x22, false))),
            TouchTarget::VideoOverlay(0x22)
        );
        assert_eq!(
            routing.route_target(DOWN, false, Some((0x22, false))),
            TouchTarget::Phone
        );
        assert_eq!(routing.route_target(DOWN, false, None), TouchTarget::Phone);
    }

    #[test]
    fn main_video_overlay_requires_a_mapped_input_source() {
        assert_eq!(
            mapped_video_overlay_channel(Some(0x22), None, true, true),
            None
        );
        assert_eq!(
            mapped_video_overlay_channel(Some(0x22), Some(0x42), true, true),
            Some(0x22)
        );
        assert_eq!(
            mapped_video_overlay_channel(Some(0x22), Some(0x42), true, false),
            None
        );

        let mut routing = TouchRouting::default();
        assert_eq!(
            routing.route_target(DOWN, false, None),
            TouchTarget::Phone,
            "an unmapped main H264 touch must stay with Android Auto"
        );
    }

    #[test]
    fn mapped_aux_touch_stays_on_the_phone_when_video_overlay_misses() {
        assert_eq!(
            mapped_video_overlay_channel(Some(0x22), Some(0x42), false, true),
            None
        );
        let mut routing = TouchRouting::default();
        assert_eq!(
            routing.route_target(DOWN, false, Some((0x22, false))),
            TouchTarget::Phone
        );
        assert_eq!(
            routing.route_target(UP, false, Some((0x22, false))),
            TouchTarget::Phone
        );
    }

    const DOWN: PointerAction = PointerAction::ACTION_DOWN;
    const MOVED: PointerAction = PointerAction::ACTION_MOVED;
    const UP: PointerAction = PointerAction::ACTION_UP;
    const ABS: EventType = EventType::ABSOLUTE;
    const KEY: EventType = EventType::KEY;
    const SYN: EventType = EventType::SYNCHRONIZATION;

    /// Feeds one report and returns the resulting sample.
    fn report(
        state: &mut TouchState,
        events: &[(EventType, u16, i32)],
    ) -> Option<(i32, i32, PointerAction)> {
        for (event_type, code, value) in events {
            assert_eq!(state.handle_event(*event_type, *code, *value), None);
        }
        state
            .handle_event(SYN, SYN_REPORT, 0)
            .map(|sample| (sample.x, sample.y, sample.action))
    }

    #[test]
    fn single_touch_device() {
        let mut state = TouchState::default();
        // also with another order and unrelated events, as seen on a real device
        let events = [
            (EventType::MISC, 4, 0x90001),
            (KEY, BTN_TOUCH, 1),
            (ABS, ABS_X, 10),
            (ABS, ABS_Y, 20),
        ];
        assert_eq!(report(&mut state, &events), Some((10, 20, DOWN)));
        assert_eq!(report(&mut state, &[]), None);
        assert_eq!(
            report(&mut state, &[(ABS, ABS_X, 11)]),
            Some((11, 20, MOVED))
        );
        assert_eq!(
            report(&mut state, &[(KEY, BTN_TOUCH, 0)]),
            Some((11, 20, UP))
        );
        assert_eq!(report(&mut state, &[(ABS, ABS_X, 12)]), None);
    }

    #[test]
    fn multitouch_follows_only_the_first_slot() {
        let mut state = TouchState::default();
        let events = [
            (ABS, ABS_MT_TRACKING_ID, 42),
            (ABS, ABS_MT_POSITION_X, 100),
            (ABS, ABS_MT_POSITION_Y, 200),
            (KEY, BTN_TOUCH, 1),
            (ABS, ABS_X, 100),
            (ABS, ABS_Y, 200),
        ];
        assert_eq!(report(&mut state, &events), Some((100, 200, DOWN)));
        // a second finger
        let events = [
            (ABS, ABS_MT_SLOT, 1),
            (ABS, ABS_MT_TRACKING_ID, 43),
            (ABS, ABS_MT_POSITION_X, 900),
            (KEY, BTN_TOOL_FINGER, 0),
        ];
        assert_eq!(report(&mut state, &events), None);
        assert_eq!(report(&mut state, &[(ABS, ABS_MT_TRACKING_ID, -1)]), None);
        // the first one goes on
        let events = [(ABS, ABS_MT_SLOT, 0), (ABS, ABS_MT_POSITION_X, 120)];
        assert_eq!(report(&mut state, &events), Some((120, 200, MOVED)));
        assert_eq!(
            report(&mut state, &[(ABS, ABS_MT_TRACKING_ID, -1)]),
            Some((120, 200, UP))
        );
    }

    #[test]
    fn lost_events_end_the_touch() {
        let mut state = TouchState::default();
        let down = [(KEY, BTN_TOUCH, 1), (ABS, ABS_X, 10)];
        assert_eq!(report(&mut state, &down), Some((10, 0, DOWN)));
        let lost = [(SYN, SYN_DROPPED, 0), (ABS, ABS_X, 99), (KEY, BTN_TOUCH, 1)];
        assert_eq!(report(&mut state, &lost), Some((10, 0, UP)));
        assert_eq!(report(&mut state, &down), Some((10, 0, DOWN)));
        // nothing to end if the phone does not know about the touch
        let mut state = TouchState::default();
        let lost = [(KEY, BTN_TOUCH, 1), (SYN, SYN_DROPPED, 0)];
        assert_eq!(report(&mut state, &lost), None);
    }

    #[test]
    fn clock_follows_the_car_and_never_goes_back() {
        let clock = TouchClock::default();
        clock.observe(1_000);
        let first = clock.now();
        assert!(first >= 1_000);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = clock.now();
        assert!(second >= first + 2_000_000);
        clock.observe(500);
        assert!(clock.now() > second);
    }

    #[test]
    fn touch_packet_is_an_input_report() {
        let pkt = build_touch_packet(0x0a, (128, 144), DOWN, 1234).unwrap();
        assert_eq!(pkt.channel, 0x0a);
        assert_eq!(pkt.flags, ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST);
        assert_eq!(pkt.final_length, None);
        assert_eq!(
            pkt.payload[..2],
            (InputMessageId::INPUT_MESSAGE_INPUT_REPORT as u16).to_be_bytes()
        );
        let report = InputReport::parse_from_bytes(&pkt.payload[2..]).unwrap();
        assert_eq!(report.timestamp(), 1234);
        let touch = &report.touch_event;
        assert_eq!((touch.action(), touch.action_index()), (DOWN, 0));
        assert_eq!(touch.pointer_data.len(), 1);
        let pointer = &touch.pointer_data[0];
        assert_eq!((pointer.x(), pointer.y()), (128, 144));
        assert_eq!(pointer.pointer_id(), 0);
    }
}
