use crate::drm_output::{source_crop_rect, unscaled_copy_window};
use crate::inject_displays::{
    read_inject_displays_file_sync, video_resolution_dimensions, DrmOutputProfile,
    InjectDisplayProfile,
};
use crate::mitm::protos::DisplayType;
use crate::mitm::protos::{touch_event, InputMessageId, InputReport, PointerAction, TouchEvent};
use crate::mitm::{Packet, ENCRYPTED, FRAME_TYPE_FIRST, FRAME_TYPE_LAST};
use evdev::{Device, EventType};
use protobuf::Message;
use simplelog::*;
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc::Sender;

const NAME: &str = "<i><bright-black> touch: </>";
const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const ABS_MT_SLOT: u16 = 0x2f;
const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;
const ABS_MT_TRACKING_ID: u16 = 0x39;
#[cfg(test)]
const MSC_SCAN: u16 = 0x04;
const BTN_TOUCH: u16 = 0x14a;
const BTN_TOOL_FINGER: u16 = 0x145;
const SYN_REPORT: u16 = 0;
const SYN_MT_REPORT: u16 = 2;
const SYN_DROPPED: u16 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TouchTransform {
    source_width: u32,
    source_height: u32,
    content_width: u32,
    content_height: u32,
    content_left: u32,
    content_top: u32,
    touch_width: u32,
    touch_height: u32,
    touch_rotation: u16,
    scaling: bool,
    crop_left: u32,
    crop_top: u32,
    crop_width: u32,
    crop_height: u32,
}

impl TouchTransform {
    #[cfg(test)]
    fn legacy(width: u32, height: u32, rotation: u16) -> Self {
        Self {
            source_width: width,
            source_height: height,
            content_width: width,
            content_height: height,
            content_left: 0,
            content_top: 0,
            touch_width: width,
            touch_height: height,
            touch_rotation: rotation,
            scaling: true,
            crop_left: 0,
            crop_top: 0,
            crop_width: width,
            crop_height: height,
        }
    }

    fn map(
        &self,
        x: i32,
        y: i32,
        source_min_x: i32,
        source_max_x: i32,
        source_min_y: i32,
        source_max_y: i32,
    ) -> (u32, u32) {
        let nx = normalize(x, source_min_x, source_max_x);
        let ny = normalize(y, source_min_y, source_max_y);
        let (tx, ty) = match self.touch_rotation {
            90 => (1.0 - ny, nx),
            180 => (1.0 - nx, 1.0 - ny),
            270 => (ny, 1.0 - nx),
            _ => (nx, ny),
        };
        let target_max_x = self.touch_width.saturating_sub(1);
        let target_max_y = self.touch_height.saturating_sub(1);
        let target_x = (tx * target_max_x as f32).round() as usize;
        let target_y = (ty * target_max_y as f32).round() as usize;
        let rotated_width = self.crop_width;
        let rotated_height = self.crop_height;
        let (rotated_x, rotated_y) = if self.scaling {
            (
                (target_x as f32 * rotated_width.saturating_sub(1) as f32
                    / target_max_x.max(1) as f32)
                    .round() as usize,
                (target_y as f32 * rotated_height.saturating_sub(1) as f32
                    / target_max_y.max(1) as f32)
                    .round() as usize,
            )
        } else {
            let (source_x, target_origin_x, copy_width, source_y, target_origin_y, copy_height) =
                unscaled_copy_window(
                    rotated_width as usize,
                    rotated_height as usize,
                    self.touch_width as usize,
                    self.touch_height as usize,
                );
            (
                source_x
                    + target_x
                        .saturating_sub(target_origin_x)
                        .min(copy_width.saturating_sub(1)),
                source_y
                    + target_y
                        .saturating_sub(target_origin_y)
                        .min(copy_height.saturating_sub(1)),
            )
        };
        let rx = normalize(rotated_x as i32, 0, rotated_width.saturating_sub(1) as i32);
        let ry = normalize(rotated_y as i32, 0, rotated_height.saturating_sub(1) as i32);
        let (crop_x, crop_y) = (rx, ry);
        let source_max_x = self.source_width.saturating_sub(1);
        let source_max_y = self.source_height.saturating_sub(1);
        let source_x = (self.crop_left as f32 + crop_x * self.crop_width.saturating_sub(1) as f32)
            .round()
            .clamp(0.0, source_max_x as f32) as u32;
        let source_y = (self.crop_top as f32 + crop_y * self.crop_height.saturating_sub(1) as f32)
            .round()
            .clamp(0.0, source_max_y as f32) as u32;
        // Android Auto hit-tests projection windows in display-content coordinates,
        // not full codec coordinates. Remove the centered codec margin origin.
        let content_x = source_x
            .saturating_sub(self.content_left)
            .min(self.content_width.saturating_sub(1));
        let content_y = source_y
            .saturating_sub(self.content_top)
            .min(self.content_height.saturating_sub(1));
        (content_x, content_y)
    }
}

fn normalize(value: i32, minimum: i32, maximum: i32) -> f32 {
    if maximum <= minimum {
        return 0.0;
    }
    (value.clamp(minimum, maximum) - minimum) as f32 / (maximum - minimum) as f32
}

fn transform_for_output(
    output: &DrmOutputProfile,
    source_width: i32,
    source_height: i32,
    source_width_margin: usize,
    source_height_margin: usize,
) -> TouchTransform {
    let source_width = source_width.max(1) as usize;
    let source_height = source_height.max(1) as usize;
    let touch_width = output.touch_width.max(1) as usize;
    let touch_height = output.touch_height.max(1) as usize;
    let (crop_left, crop_top, crop_width, crop_height) = source_crop_rect(
        source_width,
        source_height,
        touch_width,
        touch_height,
        output.rotation,
        output.crop_enabled,
        &output.crop_mode,
        output.crop_x as usize,
        output.crop_y as usize,
        output.crop_w as usize,
        output.crop_h as usize,
        source_width_margin,
        source_height_margin,
    );
    let content_width_margin = source_width_margin.min(source_width.saturating_sub(1));
    let content_height_margin = source_height_margin.min(source_height.saturating_sub(1));
    TouchTransform {
        source_width: source_width as u32,
        source_height: source_height as u32,
        content_width: source_width.saturating_sub(content_width_margin).max(1) as u32,
        content_height: source_height.saturating_sub(content_height_margin).max(1) as u32,
        content_left: (content_width_margin / 2) as u32,
        content_top: (content_height_margin / 2) as u32,
        touch_width: touch_width as u32,
        touch_height: touch_height as u32,
        touch_rotation: match output.touch_rotation {
            90 | 180 | 270 => output.touch_rotation,
            _ => 0,
        },
        scaling: output.scaling,
        crop_left: crop_left as u32,
        crop_top: crop_top as u32,
        crop_width: crop_width as u32,
        crop_height: crop_height as u32,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TouchSample {
    x: i32,
    y: i32,
    action: PointerAction,
}

#[derive(Debug, Default)]
struct TouchState {
    x: i32,
    y: i32,
    down: bool,
    coordinates_changed: bool,
    pending_action: Option<PointerAction>,
}

impl TouchState {
    fn handle_event(
        &mut self,
        event_type: EventType,
        code: u16,
        value: i32,
    ) -> Option<TouchSample> {
        match (event_type, code) {
            (EventType::ABSOLUTE, ABS_X | ABS_MT_POSITION_X) => {
                self.x = value;
                self.coordinates_changed = true;
            }
            (EventType::ABSOLUTE, ABS_Y | ABS_MT_POSITION_Y) => {
                self.y = value;
                self.coordinates_changed = true;
            }
            (EventType::ABSOLUTE, ABS_MT_TRACKING_ID) => {
                self.set_contact(value >= 0);
            }
            (EventType::KEY, BTN_TOUCH | BTN_TOOL_FINGER) => {
                self.set_contact(value != 0);
            }
            (EventType::SYNCHRONIZATION, SYN_DROPPED) => {
                self.down = false;
                self.coordinates_changed = false;
                self.pending_action = None;
            }
            (EventType::SYNCHRONIZATION, SYN_REPORT) => {
                let action = self.pending_action.take().or_else(|| {
                    self.down
                        .then_some(self.coordinates_changed)
                        .filter(|changed| *changed)
                        .map(|_| PointerAction::ACTION_MOVED)
                });
                self.coordinates_changed = false;
                return action.map(|action| TouchSample {
                    x: self.x,
                    y: self.y,
                    action,
                });
            }
            // SYN_MT_REPORT delimits protocol-A contacts; this bridge exposes one pointer,
            // so the completed contact is emitted at the enclosing SYN_REPORT.
            (EventType::SYNCHRONIZATION, SYN_MT_REPORT) | (EventType::ABSOLUTE, ABS_MT_SLOT) => {}
            _ => {}
        }
        None
    }

    fn set_contact(&mut self, next: bool) {
        let action = match (self.down, next) {
            (false, true) => Some(PointerAction::ACTION_DOWN),
            (true, false) => Some(PointerAction::ACTION_UP),
            _ => None,
        };
        self.down = next;
        if action.is_some() {
            self.pending_action = action;
        }
    }
}

fn profile_for_output<'a>(
    profiles: &'a [InjectDisplayProfile],
    display: &str,
) -> Option<&'a InjectDisplayProfile> {
    profiles.iter().find(|profile| {
        profile.id.eq_ignore_ascii_case(display)
            || (display.eq_ignore_ascii_case("cluster")
                && profile.display_type == DisplayType::DISPLAY_TYPE_CLUSTER)
            || ((display.eq_ignore_ascii_case("aux") || display.eq_ignore_ascii_case("auxiliary"))
                && profile.display_type == DisplayType::DISPLAY_TYPE_AUXILIARY)
            || (display.eq_ignore_ascii_case("main")
                && profile.display_type == DisplayType::DISPLAY_TYPE_MAIN)
    })
}

fn touch_channel_for_output(
    profile: Option<&InjectDisplayProfile>,
    display: &str,
    input_channels: &HashMap<String, u8>,
) -> Option<u8> {
    profile
        .and_then(|profile| input_channels.get(&profile.id).copied())
        .or_else(|| input_channels.get(display).copied())
}
pub(crate) struct TouchTimestampState {
    latest: AtomicU64,
}

impl Default for TouchTimestampState {
    fn default() -> Self {
        Self {
            latest: AtomicU64::new(0),
        }
    }
}

impl TouchTimestampState {
    pub(crate) fn observe(&self, timestamp: u64) {
        let mut current = self.latest.load(Ordering::Acquire);
        while timestamp > current {
            match self.latest.compare_exchange_weak(
                current,
                timestamp,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }

    /// Returns the next timestamp in the HU InputReport clock domain.
    ///
    /// Before the first HU report arrives, use wall-clock nanoseconds as the
    /// protocol-compatible fallback. Once a HU watermark is observed, the
    /// atomic max keeps generated timestamps monotonic and never moves backward.
    pub(crate) fn next(&self) -> u64 {
        let mut current = self.latest.load(Ordering::Acquire);
        loop {
            let base = if current == 0 {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|duration| duration.as_nanos().min(u64::MAX as u128) as u64)
                    .unwrap_or(1)
                    .max(1)
            } else {
                current
            };
            let next = base.saturating_add(1);
            match self.latest.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }
}

pub(crate) fn spawn_for_session(
    inject_file: PathBuf,
    tx: Sender<Packet>,
    input_channels: HashMap<String, u8>,
    timestamp_state: Arc<TouchTimestampState>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let Ok(file) = read_inject_displays_file_sync(&inject_file) else {
        return Vec::new();
    };
    file.outputs
        .into_iter()
        .filter(|output| {
            output.enabled && output.touch_enabled && !output.touch_device.as_os_str().is_empty()
        })
        .filter_map(|output| {
            let profile = profile_for_output(&file.displays, &output.display);
            let channel = touch_channel_for_output(
                profile,
                &output.display,
                &input_channels,
            );
            let Some(channel) = channel else {
                warn!(
                    "{} output={} touch device={} has no compatible input-source channel for display={}",
                    NAME,
                    output.id,
                    output.touch_device.display(),
                    output.display
                );
                return None;
            };
            let (source_width, source_height, source_width_margin, source_height_margin) =
                profile
                    .map(|profile| {
                        let (source_width, source_height) =
                            video_resolution_dimensions(profile.codec_resolution);
                        (
                            source_width,
                            source_height,
                            profile.width_margin as usize,
                            profile.height_margin as usize,
                        )
                    })
                    .unwrap_or_else(|| {
                        (
                            output.touch_width.max(1),
                            output.touch_height.max(1),
                            0,
                            0,
                        )
                    });
            let transform = transform_for_output(
                &output,
                source_width,
                source_height,
                source_width_margin,
                source_height_margin,
            );
            Some(tokio::spawn(run_device(
                output.id,
                output.touch_device,
                channel,
                transform,
                tx.clone(),
                timestamp_state.clone(),
            )))
        })
        .collect()
}

async fn run_device(
    id: String,
    path: PathBuf,
    channel: u8,
    transform: TouchTransform,
    tx: Sender<Packet>,
    timestamp_state: Arc<TouchTimestampState>,
) {
    if let Err(err) = tokio::task::spawn_blocking(move || {
        run_device_blocking(id, path, channel, transform, tx, timestamp_state);
    })
    .await
    {
        warn!("{} event reader task join failed: {}", NAME, err);
    }
}

fn run_device_blocking(
    id: String,
    path: PathBuf,
    channel: u8,
    transform: TouchTransform,
    tx: Sender<Packet>,
    timestamp_state: Arc<TouchTimestampState>,
) {
    let device = match Device::open(&path) {
        Ok(device) => device,
        Err(err) => {
            warn!(
                "{} output={} event reader stopped: failed to open {}: {}",
                NAME,
                id,
                path.display(),
                err
            );
            return;
        }
    };
    let (min_x, max_x) = axis_range(&device, ABS_MT_POSITION_X, ABS_X);
    let (min_y, max_y) = axis_range(&device, ABS_MT_POSITION_Y, ABS_Y);
    info!(
        "{} output={} device={} channel={:#04x} source={}x{} touch_rotation={}",
        NAME,
        id,
        path.display(),
        channel,
        transform.source_width,
        transform.source_height,
        transform.touch_rotation
    );
    let mut touch_state = TouchState {
        x: min_x,
        y: min_y,
        ..TouchState::default()
    };
    let mut received_events = 0u64;
    let mut emitted_samples = 0u64;
    let mut logged_first_event = false;
    let mut logged_first_sample = false;
    info!(
        "{} output={} event reader started (blocking libc read; no poll)",
        NAME, id
    );
    loop {
        if tx.is_closed() {
            warn!(
                "{} output={} event reader stopped: packet receiver closed (events={}, samples={})",
                NAME, id, received_events, emitted_samples
            );
            return;
        }
        let (event_type, event_code, event_value) = match read_raw_input_event(device.as_raw_fd()) {
            Ok(event) => event,
            Err(err) => {
                warn!(
                    "{} output={} event reader stopped: evdev read failed after {} events/{} samples: {}",
                    NAME, id, received_events, emitted_samples, err
                );
                return;
            }
        };
        received_events += 1;
        if !logged_first_event {
            info!(
                "{} output={} received first evdev event type={:?} code={} value={}",
                NAME, id, event_type, event_code, event_value
            );
            logged_first_event = true;
        }
        debug!(
            "{} output={} evdev event #{} type={:?} code={} value={}",
            NAME, id, received_events, event_type, event_code, event_value
        );
        if let Some(sample) = touch_state.handle_event(event_type, event_code, event_value) {
            emitted_samples += 1;
            if !logged_first_sample {
                info!(
                    "{} output={} emitted first touch sample action={:?} raw=({}, {})",
                    NAME, id, sample.action, sample.x, sample.y
                );
                logged_first_sample = true;
            }
            debug!(
                "{} output={} touch sample #{} action={:?} raw=({}, {})",
                NAME, id, emitted_samples, sample.action, sample.x, sample.y
            );
            let timestamp = timestamp_state.next();
            let pkt = match build_touch_packet(
                channel,
                transform,
                sample.x,
                sample.y,
                min_x,
                max_x,
                min_y,
                max_y,
                sample.action,
                timestamp,
            ) {
                Ok(pkt) => pkt,
                Err(err) => {
                    warn!(
                        "{} output={} event reader stopped: failed to build touch packet after {} events/{} samples: {}",
                        NAME, id, received_events, emitted_samples, err
                    );
                    return;
                }
            };
            if let Err(err) = tx.blocking_send(pkt) {
                warn!(
                    "{} output={} event reader stopped: failed to send touch event after {} events/{} samples: {}",
                    NAME, id, received_events, emitted_samples, err
                );
                return;
            }
        }
    }
}

fn read_raw_input_event(fd: RawFd) -> io::Result<(EventType, u16, i32)> {
    let time_size = std::mem::size_of::<libc::timeval>();
    let mut bytes = [0u8; std::mem::size_of::<libc::timeval>() + 8];
    let mut offset = 0;
    loop {
        let result = unsafe {
            libc::read(
                fd,
                bytes[offset..].as_mut_ptr().cast(),
                bytes.len() - offset,
            )
        };
        if result < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if result == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "evdev read returned EOF",
            ));
        }
        offset += result as usize;
        if offset == bytes.len() {
            let event_type =
                u16::from_ne_bytes(bytes[time_size..time_size + 2].try_into().unwrap());
            let event_code =
                u16::from_ne_bytes(bytes[time_size + 2..time_size + 4].try_into().unwrap());
            let event_value =
                i32::from_ne_bytes(bytes[time_size + 4..time_size + 8].try_into().unwrap());
            return Ok((EventType(event_type), event_code, event_value));
        }
    }
}

fn axis_range(device: &Device, preferred: u16, fallback: u16) -> (i32, i32) {
    device
        .get_absinfo()
        .ok()
        .and_then(|mut axes| {
            axes.find(|(axis, _)| axis.0 == preferred || axis.0 == fallback)
                .map(|(_, info)| (info.minimum(), info.maximum()))
        })
        .unwrap_or((0, 1))
}

fn build_touch_packet(
    channel: u8,
    transform: TouchTransform,
    x: i32,
    y: i32,
    min_x: i32,
    max_x: i32,
    min_y: i32,
    max_y: i32,
    action: PointerAction,
    timestamp: u64,
) -> Result<Packet, Box<dyn std::error::Error + Send + Sync>> {
    let (x, y) = transform.map(x, y, min_x, max_x, min_y, max_y);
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

    let mut payload = report.write_to_bytes()?;
    let msg_id = InputMessageId::INPUT_MESSAGE_INPUT_REPORT as u16;
    payload.splice(0..0, [(msg_id >> 8) as u8, msg_id as u8]);

    Ok(Packet {
        channel,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        build_touch_packet, profile_for_output, transform_for_output, InjectDisplayProfile,
        TouchState, TouchTransform, ABS_MT_POSITION_X, ABS_MT_POSITION_Y, ABS_MT_TRACKING_ID,
        ABS_X, ABS_Y, BTN_TOUCH, MSC_SCAN, SYN_REPORT,
    };
    use crate::inject_displays::{DrmOutputProfile, InjectDisplaysFile};
    use crate::mitm::protos::{DisplayType, InputMessageId, InputReport, PointerAction};
    use crate::mitm::{ENCRYPTED, FRAME_TYPE_FIRST, FRAME_TYPE_LAST};
    use evdev::EventType;
    use protobuf::Message;
    use std::collections::HashMap;

    #[test]
    fn secondary_touch_uses_matching_input_channel() {
        let mut profile = InjectDisplayProfile::default();
        profile.id = "aux-1".to_string();
        profile.display_type = DisplayType::DISPLAY_TYPE_AUXILIARY;
        let input_channels = HashMap::from([("aux-1".to_string(), 0x0f)]);

        assert_eq!(
            super::touch_channel_for_output(Some(&profile), "aux-1", &input_channels,),
            Some(0x0f)
        );
        assert_eq!(
            super::touch_channel_for_output(None, "auxiliary", &input_channels),
            None
        );
    }

    #[test]
    fn main_touch_keeps_injected_input_channel() {
        let mut profile = InjectDisplayProfile::default();
        profile.id = "main-1".to_string();
        profile.display_type = DisplayType::DISPLAY_TYPE_MAIN;
        let input_channels = HashMap::from([("main-1".to_string(), 0x0a)]);

        assert_eq!(
            super::touch_channel_for_output(Some(&profile), "main-1", &input_channels),
            Some(0x0a)
        );
    }

    #[test]
    fn touch_timestamp_state_falls_back_before_hu_watermark() {
        let state = super::TouchTimestampState::default();
        let first = state.next();
        assert!(first > 0);
        assert_eq!(state.next(), first + 1);
    }

    #[test]
    fn touch_timestamp_state_uses_hu_watermark_and_monotonic_increments() {
        let state = super::TouchTimestampState::default();
        state.observe(1_000);
        assert_eq!(state.next(), 1_001);
        assert_eq!(state.next(), 1_002);
        state.observe(900);
        assert_eq!(state.next(), 1_003);
        state.observe(2_000);
        assert_eq!(state.next(), 2_001);
    }

    #[test]
    fn clamps_and_rotates_touch_coordinates() {
        let transform = TouchTransform::legacy(1280, 720, 90);
        assert_eq!(transform.map(-10, 2000, 0, 1000, 0, 1000), (0, 0));
        assert_eq!(transform.map(0, 0, 0, 1000, 0, 1000), (1279, 0));
        assert_eq!(transform.map(1000, 1000, 0, 1000, 0, 1000), (0, 719));
    }

    #[test]
    fn drm_rotation_and_crop_map_touch_to_source_video_coordinates() {
        let output = DrmOutputProfile {
            rotation: 270,
            scaling: true,
            crop_enabled: true,
            crop_mode: "pixel".to_string(),
            crop_x: 330,
            crop_y: 350,
            crop_w: 1260,
            crop_h: 380,
            touch_width: 1280,
            touch_height: 400,
            ..DrmOutputProfile::default()
        };
        let transform = transform_for_output(&output, 1920, 1080, 0, 0);
        assert_eq!(transform.map(0, 0, 0, 1279, 0, 399), (330, 350));
        assert_eq!(transform.map(1279, 399, 0, 1279, 0, 399), (1589, 729));
    }

    #[test]
    fn margins_map_touch_to_display_content_space() {
        let output = DrmOutputProfile {
            crop_enabled: true,
            touch_width: 1260,
            touch_height: 380,
            ..DrmOutputProfile::default()
        };
        let transform = transform_for_output(&output, 1920, 1080, 660, 700);
        assert_eq!(transform.content_width, 1260);
        assert_eq!(transform.content_height, 380);
        assert_eq!(transform.map(0, 0, 0, 1259, 0, 379), (0, 0));
        assert_eq!(transform.map(1259, 379, 0, 1259, 0, 379), (1259, 379));
    }

    #[test]
    fn touch_rotation_is_independent_of_drm_scanout_rotation() {
        let output = DrmOutputProfile {
            rotation: 270,
            touch_rotation: 90,
            touch_width: 1024,
            touch_height: 600,
            ..DrmOutputProfile::default()
        };
        let transform = transform_for_output(&output, 1280, 720, 0, 0);
        assert_eq!(transform.touch_rotation, 90);
        assert_eq!(transform.touch_width, 1024);
        assert_eq!(transform.touch_height, 600);
    }

    #[test]
    fn tracks_multitouch_tracking_id_without_btn_touch() {
        let mut state = TouchState {
            x: 0,
            y: 0,
            ..TouchState::default()
        };

        assert_eq!(
            state.handle_event(EventType::ABSOLUTE, ABS_MT_TRACKING_ID, 42),
            None
        );
        assert_eq!(
            state.handle_event(EventType::ABSOLUTE, ABS_MT_POSITION_X, 100),
            None
        );
        assert_eq!(
            state.handle_event(EventType::ABSOLUTE, ABS_MT_POSITION_Y, 200),
            None
        );
        assert_eq!(
            state.handle_event(EventType::SYNCHRONIZATION, SYN_REPORT, 0),
            Some(super::TouchSample {
                x: 100,
                y: 200,
                action: PointerAction::ACTION_DOWN,
            })
        );

        assert_eq!(
            state.handle_event(EventType::ABSOLUTE, ABS_MT_POSITION_X, 120),
            None
        );
        assert_eq!(
            state.handle_event(EventType::SYNCHRONIZATION, SYN_REPORT, 0),
            Some(super::TouchSample {
                x: 120,
                y: 200,
                action: PointerAction::ACTION_MOVED,
            })
        );

        assert_eq!(
            state.handle_event(EventType::ABSOLUTE, ABS_MT_TRACKING_ID, -1),
            None
        );
        assert_eq!(
            state.handle_event(EventType::SYNCHRONIZATION, SYN_REPORT, 0),
            Some(super::TouchSample {
                x: 120,
                y: 200,
                action: PointerAction::ACTION_UP,
            })
        );
    }

    #[test]
    fn classic_btn_touch_and_syn_report_emits_down_and_up() {
        let mut state = TouchState::default();
        state.handle_event(EventType::ABSOLUTE, ABS_X, 10);
        state.handle_event(EventType::ABSOLUTE, ABS_Y, 20);
        assert_eq!(state.handle_event(EventType::KEY, BTN_TOUCH, 1), None);
        assert_eq!(
            state.handle_event(EventType::SYNCHRONIZATION, SYN_REPORT, 0),
            Some(super::TouchSample {
                x: 10,
                y: 20,
                action: PointerAction::ACTION_DOWN,
            })
        );
        state.handle_event(EventType::KEY, BTN_TOUCH, 0);
        assert_eq!(
            state.handle_event(EventType::SYNCHRONIZATION, SYN_REPORT, 0),
            Some(super::TouchSample {
                x: 10,
                y: 20,
                action: PointerAction::ACTION_UP,
            })
        );
    }

    #[test]
    fn observed_msc_btn_abs_syn_sequence_emits_touch_down() {
        let mut state = TouchState::default();
        assert_eq!(state.handle_event(EventType::MISC, MSC_SCAN, 0x90001), None);
        state.handle_event(EventType::KEY, BTN_TOUCH, 1);
        state.handle_event(EventType::ABSOLUTE, ABS_X, 100);
        state.handle_event(EventType::ABSOLUTE, ABS_Y, 200);
        assert_eq!(
            state.handle_event(EventType::SYNCHRONIZATION, SYN_REPORT, 0),
            Some(super::TouchSample {
                x: 100,
                y: 200,
                action: PointerAction::ACTION_DOWN,
            })
        );
    }

    #[test]
    fn output_alias_resolves_to_injected_profile_channel_key() {
        let mut file = InjectDisplaysFile::default();
        let mut profile = InjectDisplayProfile::default();
        profile.id = "auxiliary-1".to_string();
        profile.display_type = DisplayType::DISPLAY_TYPE_AUXILIARY;
        file.displays.push(profile);
        let profile = profile_for_output(&file.displays, "aux");
        assert_eq!(
            profile.map(|profile| profile.id.as_str()),
            Some("auxiliary-1")
        );
    }

    #[test]
    fn touch_packet_serializes_on_input_source_channel() {
        let pkt = build_touch_packet(
            0x0a,
            TouchTransform::legacy(1280, 720, 0),
            100,
            200,
            0,
            1000,
            0,
            1000,
            PointerAction::ACTION_DOWN,
            1234,
        )
        .expect("touch packet should serialize");

        assert_eq!(pkt.channel, 0x0a);
        assert_eq!(pkt.flags, ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST);
        assert_eq!(pkt.final_length, None);
        assert_eq!(
            u16::from_be_bytes([pkt.payload[0], pkt.payload[1]]),
            InputMessageId::INPUT_MESSAGE_INPUT_REPORT as u16
        );
        let report = InputReport::parse_from_bytes(&pkt.payload[2..]).expect("InputReport");
        assert_eq!(report.timestamp(), 1234);
        let touch = report.touch_event.as_ref().expect("touch event");
        assert_eq!(touch.action(), PointerAction::ACTION_DOWN);
        assert_eq!(touch.action_index(), 0);
        assert_eq!(touch.pointer_data.len(), 1);
        assert_eq!(touch.pointer_data[0].x(), 128);
        assert_eq!(touch.pointer_data[0].y(), 144);
        assert_eq!(touch.pointer_data[0].pointer_id(), 0);
    }
}
