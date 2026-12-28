//! Direct DRM/KMS output for decoded Android Auto video frames.
//!
//! This is intentionally a small legacy-KMS path: one connected connector, one CRTC,
//! and one dumb XRGB8888 framebuffer. It avoids X11/Wayland and only exists when the
//! HDMI output option is enabled.

use rusty_h264::YuvFrame;
use simplelog::*;
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

const DRM_MODE_CONNECTED: u32 = 1;
const DRM_MODE_TYPE_PREFERRED: u32 = 1 << 3;
const DRM_IOCTL_MODE_GETRESOURCES: libc::c_ulong = 0xc04064a0;
const DRM_IOCTL_MODE_SETCRTC: libc::c_ulong = 0xc06864a2;
const DRM_IOCTL_MODE_GETENCODER: libc::c_ulong = 0xc01464a6;
const DRM_IOCTL_MODE_GETCONNECTOR: libc::c_ulong = 0xc05064a7;
const DRM_IOCTL_MODE_GETCRTC: libc::c_ulong = 0xc05064a1;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CropMode {
    Percent,
    Pixel,
}

impl CropMode {
    fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "pixel" | "pixels" | "px" => Self::Pixel,
            _ => Self::Percent,
        }
    }
}

#[derive(Debug)]
struct DrmDevice {
    file: File,
    front: ScanoutBuffer,
    back: ScanoutBuffer,
    previous_crtc: SavedCrtc,
    active_front: bool,
    crtc_id: u32,
    width: usize,
    height: usize,
    pitch: usize,
    rotation: u16,
    scaling: bool,
    crop_enabled: bool,
    crop_mode: CropMode,
    crop_x: usize,
    crop_y: usize,
    crop_w: usize,
    crop_h: usize,
    source_width_margin: usize,
    source_height_margin: usize,
    last_unscaled_mismatch: Option<(usize, usize)>,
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

fn read_current_crtc(fd: RawFd, crtc_id: u32) -> std::io::Result<SavedCrtc> {
    let mut crtc = SetCrtc {
        crtc_id,
        ..SetCrtc::default()
    };
    ioctl_fd(fd, DRM_IOCTL_MODE_GETCRTC, &mut crtc).map_err(|err| drm_error("GETCRTC", err))?;

    let mut connectors = vec![0u32; crtc.count_connectors as usize];
    if !connectors.is_empty() {
        crtc.connectors_ptr = connectors.as_mut_ptr() as u64;
        ioctl_fd(fd, DRM_IOCTL_MODE_GETCRTC, &mut crtc)
            .map_err(|err| drm_error("GETCRTC(connectors)", err))?;
    }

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

// The mapped dumb buffers are owned by this process and only touched by the pipeline worker.
unsafe impl Send for DrmDevice {}
unsafe impl Sync for DrmDevice {}

impl DrmDevice {
    fn open(
        path: &Path,
        connector_name: Option<&str>,
        rotation: u16,
        scaling: bool,
        crop_enabled: bool,
        crop_mode: CropMode,
        crop_x: usize,
        crop_y: usize,
        crop_w: usize,
        crop_h: usize,
        source_width_margin: usize,
        source_height_margin: usize,
    ) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(path)?;
        let fd = file.as_raw_fd();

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
            if connector_id == 0 {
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
            if let Some(expected) = connector_name.filter(|name| !name.trim().is_empty()) {
                let actual = drm_connector_name(conn.connector_type, conn.connector_type_id);
                if !actual.eq_ignore_ascii_case(expected.trim()) {
                    continue;
                }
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
            let mut crtc_id = 0;
            if conn.encoder_id != 0 {
                let mut enc = Encoder {
                    encoder_id: conn.encoder_id,
                    ..Encoder::default()
                };
                if ioctl_fd(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc).is_ok() {
                    crtc_id = enc.crtc_id;
                    if crtc_id == 0 {
                        crtc_id = crtcs
                            .iter()
                            .enumerate()
                            .find_map(|(idx, id)| {
                                (enc.possible_crtcs & (1 << idx) != 0).then_some(*id)
                            })
                            .unwrap_or(0);
                    }
                }
            }
            if crtc_id == 0 {
                continue;
            }
            selected = Some((connector_id, crtc_id, mode));
            break;
        }
        let (connector_id, crtc_id, mode) = selected.ok_or_else(|| {
            let detail = connector_name
                .filter(|name| !name.trim().is_empty())
                .map(|name| format!(" named {name}"))
                .unwrap_or_default();
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no connected DRM connector{detail}"),
            )
        })?;
        let width = mode.hdisplay as usize;
        let height = mode.vdisplay as usize;
        let previous_crtc = read_current_crtc(fd, crtc_id)?;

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
            front,
            back,
            previous_crtc,
            active_front: true,
            crtc_id,
            width,
            height,
            pitch,
            rotation,
            scaling,
            crop_enabled,
            crop_mode,
            crop_x,
            crop_y,
            crop_w,
            crop_h,
            source_width_margin,
            source_height_margin,
            last_unscaled_mismatch: None,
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
        let (crop_left, crop_top, crop_w, crop_h) = crop_rect(
            src_w,
            src_h,
            self.width,
            self.height,
            self.rotation,
            self.crop_enabled,
            self.crop_mode,
            self.crop_x,
            self.crop_y,
            self.crop_w,
            self.crop_h,
            self.source_width_margin,
            self.source_height_margin,
        );
        let rotated_width = if matches!(self.rotation, 90 | 270) {
            crop_h
        } else {
            crop_w
        };
        let rotated_height = if matches!(self.rotation, 90 | 270) {
            crop_w
        } else {
            crop_h
        };
        let (
            unscaled_source_x,
            unscaled_target_x,
            unscaled_copy_width,
            unscaled_source_y,
            unscaled_target_y,
            unscaled_copy_height,
        ) = unscaled_copy_window(rotated_width, rotated_height, self.width, self.height);
        let rotation = self.rotation;
        let scaling = self.scaling;
        let width = self.width;
        let height = self.height;
        let pitch = self.pitch;
        let unscaled_mismatch = !scaling && (rotated_width != width || rotated_height != height);
        if unscaled_mismatch {
            let dimensions = (rotated_width, rotated_height);
            if self.last_unscaled_mismatch != Some(dimensions) {
                warn!(
                    "<yellow>HDMI DRM/KMS:</> hdmi_output_scaling=false is copying the rotated crop 1:1 centered in the target; crop={}x{} rotates to {}x{}, target={}x{}. Excess crop pixels are center-clipped and the remaining target area is black",
                    crop_w,
                    crop_h,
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
                        Some(match rotation {
                            90 => (
                                crop_left + y * crop_w / height,
                                crop_top + crop_h - 1 - x * crop_h / width,
                            ),
                            180 => (
                                crop_left + crop_w - 1 - x * crop_w / width,
                                crop_top + crop_h - 1 - y * crop_h / height,
                            ),
                            270 => (
                                crop_left + crop_w - 1 - y * crop_w / height,
                                crop_top + x * crop_h / width,
                            ),
                            _ => (
                                crop_left + x * crop_w / width,
                                crop_top + y * crop_h / height,
                            ),
                        })
                    } else if x < unscaled_target_x
                        || x >= unscaled_target_x + unscaled_copy_width
                        || y < unscaled_target_y
                        || y >= unscaled_target_y + unscaled_copy_height
                    {
                        None
                    } else {
                        let rotated_x = x - unscaled_target_x + unscaled_source_x;
                        let rotated_y = y - unscaled_target_y + unscaled_source_y;
                        Some(match rotation {
                            90 => (crop_left + rotated_y, crop_top + crop_h - 1 - rotated_x),
                            180 => (
                                crop_left + crop_w - 1 - rotated_x,
                                crop_top + crop_h - 1 - rotated_y,
                            ),
                            270 => (crop_left + crop_w - 1 - rotated_y, crop_top + rotated_x),
                            _ => (crop_left + rotated_x, crop_top + rotated_y),
                        })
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
            target.fb_id
        };

        let mut flip = PageFlip {
            crtc_id: self.crtc_id,
            fb_id: target_fb_id,
            flags: DRM_MODE_PAGE_FLIP_EVENT,
            ..PageFlip::default()
        };
        if ioctl_fd(self.file.as_raw_fd(), DRM_IOCTL_MODE_PAGE_FLIP, &mut flip).is_err() {
            return;
        }

        let mut event = [0u8; 32];
        loop {
            let read = unsafe {
                libc::read(
                    self.file.as_raw_fd(),
                    event.as_mut_ptr().cast(),
                    event.len(),
                )
            };
            if read >= 8 {
                self.active_front = !self.active_front;
                break;
            }
            if read < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            break;
        }
    }
}

impl Drop for DrmDevice {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();
        let mut connectors = self.previous_crtc.connectors.clone();
        let mut restore = SetCrtc {
            connectors_ptr: if connectors.is_empty() {
                0
            } else {
                connectors.as_mut_ptr() as u64
            },
            count_connectors: connectors.len() as u32,
            crtc_id: self.previous_crtc.crtc_id,
            buffer_id: self.previous_crtc.buffer_id,
            x: self.previous_crtc.x,
            y: self.previous_crtc.y,
            mode_valid: self.previous_crtc.mode_valid,
            mode: self.previous_crtc.mode,
            ..SetCrtc::default()
        };
        if let Err(err) = ioctl_fd(fd, DRM_IOCTL_MODE_SETCRTC, &mut restore) {
            warn!(
                "<yellow>DRM/KMS:</> failed to restore CRTC {} framebuffer {}: {}",
                self.previous_crtc.crtc_id, self.previous_crtc.buffer_id, err
            );
        }
        destroy_scanout_buffer(fd, &self.back);
        destroy_scanout_buffer(fd, &self.front);
    }
}

fn drm_connector_name(connector_type: u32, connector_type_id: u32) -> String {
    let prefix = match connector_type {
        11 => "HDMI-A",
        16 => "DSI",
        10 => "DVI-I",
        12 => "HDMI-B",
        13 => "VGA",
        14 => "DisplayPort",
        15 => "TV",
        _ => "DRM",
    };
    format!("{prefix}-{}", connector_type_id.max(1))
}

#[derive(Debug)]
struct ConfiguredOutput {
    channels: HashSet<u8>,
    device: DrmDevice,
}

fn drm_error(stage: &str, err: std::io::Error) -> std::io::Error {
    std::io::Error::new(err.kind(), format!("{stage}: {err}"))
}

pub(crate) fn source_crop_rect(
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    rotation: u16,
    enabled: bool,
    crop_mode: &str,
    crop_x: usize,
    crop_y: usize,
    crop_w: usize,
    crop_h: usize,
    source_width_margin: usize,
    source_height_margin: usize,
) -> (usize, usize, usize, usize) {
    crop_rect(
        src_w,
        src_h,
        dst_w,
        dst_h,
        rotation,
        enabled,
        CropMode::parse(crop_mode),
        crop_x,
        crop_y,
        crop_w,
        crop_h,
        source_width_margin,
        source_height_margin,
    )
}

fn crop_rect(
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    rotation: u16,
    enabled: bool,
    mode: CropMode,
    crop_x: usize,
    crop_y: usize,
    crop_w: usize,
    crop_h: usize,
    source_width_margin: usize,
    source_height_margin: usize,
) -> (usize, usize, usize, usize) {
    if !enabled {
        return (0, 0, src_w.max(1), src_h.max(1));
    }

    let explicit_crop = crop_x > 0 || crop_y > 0 || crop_w > 0 || crop_h > 0;
    if explicit_crop {
        return match mode {
            CropMode::Percent => percent_crop_rect(src_w, src_h, crop_x, crop_y, crop_w, crop_h),
            CropMode::Pixel => pixel_crop_rect(src_w, src_h, crop_x, crop_y, crop_w, crop_h),
        };
    }

    let (mut left, mut top, mut width, mut height) =
        margin_crop_rect(src_w, src_h, source_width_margin, source_height_margin);
    if dst_w == 0 || dst_h == 0 {
        return (left, top, width, height);
    }

    let (rotated_w, rotated_h) = if matches!(rotation, 90 | 270) {
        (height, width)
    } else {
        (width, height)
    };
    let source_ratio = (rotated_w as u128) * (dst_h as u128);
    let target_ratio = (rotated_h as u128) * (dst_w as u128);
    if source_ratio > target_ratio {
        let wanted_w = ((rotated_h as u128) * (dst_w as u128) / (dst_h as u128))
            .max(1)
            .min(rotated_w as u128) as usize;
        let trim = rotated_w.saturating_sub(wanted_w);
        if matches!(rotation, 90 | 270) {
            let before = trim / 2;
            top = top.saturating_add(before);
            height = height.saturating_sub(trim);
        } else {
            let before = trim / 2;
            left = left.saturating_add(before);
            width = width.saturating_sub(trim);
        }
    } else if source_ratio < target_ratio {
        let wanted_h = ((rotated_w as u128) * (dst_h as u128) / (dst_w as u128))
            .max(1)
            .min(rotated_h as u128) as usize;
        let trim = rotated_h.saturating_sub(wanted_h);
        if matches!(rotation, 90 | 270) {
            let before = trim / 2;
            left = left.saturating_add(before);
            width = width.saturating_sub(trim);
        } else {
            let before = trim / 2;
            top = top.saturating_add(before);
            height = height.saturating_sub(trim);
        }
    }

    (left, top, width.max(1), height.max(1))
}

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

fn margin_crop_rect(
    src_w: usize,
    src_h: usize,
    width_margin: usize,
    height_margin: usize,
) -> (usize, usize, usize, usize) {
    let width_margin = width_margin.min(src_w.saturating_sub(1));
    let height_margin = height_margin.min(src_h.saturating_sub(1));
    let left = width_margin / 2;
    let top = height_margin / 2;
    (
        left,
        top,
        src_w.saturating_sub(width_margin).max(1),
        src_h.saturating_sub(height_margin).max(1),
    )
}

fn percent_crop_rect(
    src_w: usize,
    src_h: usize,
    crop_x: usize,
    crop_y: usize,
    crop_w: usize,
    crop_h: usize,
) -> (usize, usize, usize, usize) {
    let width = if crop_w == 0 {
        src_w.max(1)
    } else {
        (src_w.saturating_mul(crop_w.min(100)) / 100)
            .max(1)
            .min(src_w.max(1))
    };
    let height = if crop_h == 0 {
        src_h.max(1)
    } else {
        (src_h.saturating_mul(crop_h.min(100)) / 100)
            .max(1)
            .min(src_h.max(1))
    };
    let left = (src_w.saturating_mul(crop_x.min(100)) / 100).min(src_w.saturating_sub(width));
    let top = (src_h.saturating_mul(crop_y.min(100)) / 100).min(src_h.saturating_sub(height));
    (left, top, width, height)
}

fn pixel_crop_rect(
    src_w: usize,
    src_h: usize,
    crop_x: usize,
    crop_y: usize,
    crop_w: usize,
    crop_h: usize,
) -> (usize, usize, usize, usize) {
    let left = crop_x.min(src_w.saturating_sub(1));
    let top = crop_y.min(src_h.saturating_sub(1));
    let max_w = src_w.saturating_sub(left).max(1);
    let max_h = src_h.saturating_sub(top).max(1);
    let width = if crop_w == 0 {
        max_w
    } else {
        crop_w.min(max_w).max(1)
    };
    let height = if crop_h == 0 {
        max_h
    } else {
        crop_h.min(max_h).max(1)
    };
    (left, top, width, height)
}

fn ioctl_fd<T>(fd: RawFd, request: libc::c_ulong, data: &mut T) -> std::io::Result<()> {
    let rc = unsafe { libc::ioctl(fd, request, data as *mut T) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

static DEVICES: LazyLock<Mutex<Vec<ConfiguredOutput>>> = LazyLock::new(|| Mutex::new(Vec::new()));

#[derive(Debug, Clone)]
pub struct OutputConfig {
    pub id: String,
    pub path: PathBuf,
    pub connector: String,
    pub channels: HashSet<u8>,
    pub rotation: u16,
    pub scaling: bool,
    pub crop_enabled: bool,
    pub crop_mode: String,
    pub crop_x: usize,
    pub crop_y: usize,
    pub crop_w: usize,
    pub crop_h: usize,
    pub source_width_margin: usize,
    pub source_height_margin: usize,
}

pub fn configure(
    path: &Path,
    channels: impl IntoIterator<Item = u8>,
    rotation: u16,
    scaling: bool,
    crop_enabled: bool,
    crop_mode: &str,
    crop_x: usize,
    crop_y: usize,
    crop_w: usize,
    crop_h: usize,
    source_width_margin: usize,
    source_height_margin: usize,
) -> bool {
    configure_outputs(vec![OutputConfig {
        id: "legacy-hdmi".to_string(),
        path: path.to_path_buf(),
        connector: String::new(),
        channels: channels.into_iter().collect(),
        rotation,
        scaling,
        crop_enabled,
        crop_mode: crop_mode.to_string(),
        crop_x,
        crop_y,
        crop_w,
        crop_h,
        source_width_margin,
        source_height_margin,
    }])
}

pub fn configure_outputs(configs: Vec<OutputConfig>) -> bool {
    let Ok(mut devices) = DEVICES.lock() else {
        return false;
    };
    devices.clear();
    let mut initialized = 0usize;
    for config in configs {
        let rotation = match config.rotation {
            0 | 90 | 180 | 270 => config.rotation,
            invalid => {
                warn!(
                    "<yellow>DRM/KMS:</> output {} has unsupported rotation {invalid}; using 0 degrees",
                    config.id
                );
                0
            }
        };
        match DrmDevice::open(
            &config.path,
            (!config.connector.trim().is_empty()).then_some(config.connector.as_str()),
            rotation,
            config.scaling,
            config.crop_enabled,
            CropMode::parse(&config.crop_mode),
            config.crop_x,
            config.crop_y,
            config.crop_w,
            config.crop_h,
            config.source_width_margin,
            config.source_height_margin,
        ) {
            Ok(device) => {
                info!(
                    "<green>DRM/KMS:</> output={} connector={} {}x{} rotation={} scaling={} crop={} on {}",
                    config.id,
                    if config.connector.trim().is_empty() { "<auto>" } else { config.connector.trim() },
                    device.width,
                    device.height,
                    device.rotation,
                    device.scaling,
                    device.crop_enabled,
                    config.path.display()
                );
                devices.push(ConfiguredOutput {
                    channels: config.channels,
                    device,
                });
                initialized += 1;
            }
            Err(err) => warn!(
                "<yellow>DRM/KMS:</> failed to initialize output {} on {} ({}): {}; output disabled for this session",
                config.id,
                config.path.display(),
                config.connector,
                err
            ),
        }
    }
    initialized > 0
}

pub fn disable() {
    if let Ok(mut devices) = DEVICES.lock() {
        devices.clear();
    }
}

pub fn submit_frame(channel: u8, frame: &YuvFrame) {
    if let Ok(mut devices) = DEVICES.lock() {
        for output in devices.iter_mut() {
            if output.channels.contains(&channel) {
                output.device.write_frame(frame);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{crop_rect, drm_connector_name, unscaled_copy_window, CropMode};

    #[test]
    fn connector_names_select_explicit_physical_outputs() {
        assert_eq!(drm_connector_name(11, 1), "HDMI-A-1");
        assert_eq!(drm_connector_name(16, 1), "DSI-1");
    }

    #[test]
    fn yuv_conversion_constants_are_bt601_limited_range() {
        let c = 235 - 16;
        assert_eq!(((298 * c + 128) >> 8).clamp(0, 255), 255);
        assert_eq!(((298 * 0 + 128) >> 8).clamp(0, 255), 0);
    }

    #[test]
    fn source_crop_rect_matches_internal_crop_rect() {
        assert_eq!(
            super::source_crop_rect(
                1920, 1080, 1280, 400, 270, true, "pixel", 330, 350, 1260, 380, 0, 0,
            ),
            (330, 350, 1260, 380)
        );
    }

    fn crop_rect_uses_centered_protocol_margins_and_target_aspect_ratio() {
        let (left, top, width, height) = crop_rect(
            1920,
            1080,
            400,
            1280,
            270,
            true,
            CropMode::Percent,
            0,
            0,
            0,
            0,
            270,
            344,
        );
        assert_eq!((left, top, width, height), (135, 282, 1650, 515));
    }

    #[test]
    fn crop_rect_percent_matches_map_album_art_semantics() {
        assert_eq!(
            crop_rect(
                800,
                480,
                400,
                240,
                0,
                true,
                CropMode::Percent,
                25,
                25,
                50,
                50,
                0,
                0,
            ),
            (200, 120, 400, 240)
        );
    }

    #[test]
    fn crop_rect_pixel_matches_map_album_art_semantics() {
        assert_eq!(
            crop_rect(
                800,
                480,
                400,
                240,
                0,
                true,
                CropMode::Pixel,
                275,
                115,
                250,
                230,
                0,
                0,
            ),
            (275, 115, 250, 230)
        );
    }

    #[test]
    fn crop_rect_disabled_preserves_full_frame() {
        assert_eq!(
            crop_rect(
                1920,
                1080,
                400,
                1280,
                270,
                false,
                CropMode::Percent,
                25,
                25,
                50,
                50,
                270,
                344,
            ),
            (0, 0, 1920, 1080)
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
}
