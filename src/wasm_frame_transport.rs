//! Performance-first dual-WASM transport primitives.
//!
//! The UI guest writes one validated draw-list into a host-visible linear-memory
//! region when state/layout changes. A separate renderer consumes that list
//! directly into one of two host-visible premultiplied RGBA buffers. The host
//! receives ownership of a ready buffer, composites only bounded dirty regions,
//! then releases the buffer. No frame-sized `Vec` copies occur on this path.

use std::fmt;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_WIDTH: u32 = 4096;
pub const MAX_HEIGHT: u32 = 4096;
pub const BYTES_PER_PIXEL: u32 = 4;
pub const MAX_STRIDE: u32 = MAX_WIDTH * BYTES_PER_PIXEL;
pub const FORMAT_PREMULTIPLIED_RGBA8: u32 = 1;
pub const MAX_DIRTY_RECTS: usize = 8;
pub const DRAW_LIST_MAGIC: u32 = 0x5452_4441; // "ADRT" little-endian.
pub const DRAW_LIST_HEADER_LEN: usize = 16;
/// Fixed-width command records keep the shared draw-list allocation bounded while
/// retaining enough typed payload for the host fallback renderer.
pub const DRAW_COMMAND_LEN: usize = 64;
pub const DIRTY_RECT_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryDescriptor {
    pub protocol_version: u32,
    pub memory_len: u32,
    pub draw_list_offset: u32,
    pub draw_list_capacity: u32,
    pub framebuffer_offset: u32,
    pub framebuffer_stride: u32,
    pub width: u32,
    pub height: u32,
    pub framebuffer_count: u32,
    pub format: u32,
}

impl MemoryDescriptor {
    pub fn validate(self, memory_len: usize) -> Result<(), TransportError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(TransportError::UnsupportedVersion(self.protocol_version));
        }
        if self.memory_len as usize > memory_len {
            return Err(TransportError::MemoryTooSmall);
        }
        if self.width == 0
            || self.height == 0
            || self.width > MAX_WIDTH
            || self.height > MAX_HEIGHT
            || self.framebuffer_count != 2
            || self.format != FORMAT_PREMULTIPLIED_RGBA8
        {
            return Err(TransportError::InvalidDescriptor);
        }
        let minimum_stride = self
            .width
            .checked_mul(BYTES_PER_PIXEL)
            .ok_or(TransportError::InvalidDescriptor)?;
        if self.framebuffer_stride < minimum_stride || self.framebuffer_stride > MAX_STRIDE {
            return Err(TransportError::InvalidStride);
        }
        let frame_len = (self.framebuffer_stride as usize)
            .checked_mul(self.height as usize)
            .ok_or(TransportError::InvalidDescriptor)?;
        let frames_len = frame_len
            .checked_mul(self.framebuffer_count as usize)
            .ok_or(TransportError::InvalidDescriptor)?;
        checked_region(self.framebuffer_offset, frames_len, memory_len)?;
        checked_region(
            self.draw_list_offset,
            self.draw_list_capacity as usize,
            memory_len,
        )?;
        Ok(())
    }

    pub fn framebuffer_len(self) -> usize {
        self.framebuffer_stride as usize * self.height as usize
    }
}

fn checked_region(offset: u32, len: usize, memory_len: usize) -> Result<(), TransportError> {
    (offset as usize)
        .checked_add(len)
        .filter(|end| *end <= memory_len)
        .ok_or(TransportError::RegionOutOfBounds)
        .map(|_| ())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    pub fn right(self) -> u32 {
        self.x.saturating_add(self.width)
    }

    pub fn bottom(self) -> u32 {
        self.y.saturating_add(self.height)
    }

    pub fn bounded(self, width: u32, height: u32) -> Option<Self> {
        let x1 = self.x.min(width);
        let y1 = self.y.min(height);
        let x2 = self.right().min(width);
        let y2 = self.bottom().min(height);
        (x2 > x1 && y2 > y1).then_some(Self {
            x: x1,
            y: y1,
            width: x2 - x1,
            height: y2 - y1,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirtyRegion {
    rects: [Rect; MAX_DIRTY_RECTS],
    len: u8,
    full_redraw: bool,
}

impl DirtyRegion {
    pub const fn full() -> Self {
        Self {
            rects: [Rect {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            }; MAX_DIRTY_RECTS],
            len: 0,
            full_redraw: true,
        }
    }

    pub const fn empty() -> Self {
        Self {
            rects: [Rect {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            }; MAX_DIRTY_RECTS],
            len: 0,
            full_redraw: false,
        }
    }

    pub fn push(&mut self, rect: Rect) -> Result<(), TransportError> {
        if rect.width == 0 || rect.height == 0 {
            return Ok(());
        }
        if self.full_redraw || self.len as usize == MAX_DIRTY_RECTS {
            return Err(TransportError::TooManyDirtyRects);
        }
        self.rects[self.len as usize] = rect;
        self.len += 1;
        Ok(())
    }

    pub fn is_full_redraw(self) -> bool {
        self.full_redraw
    }

    pub fn len(self) -> usize {
        self.len as usize
    }

    pub fn get(self, index: usize) -> Option<Rect> {
        (index < self.len as usize).then_some(self.rects[index])
    }

    pub fn iter(self) -> impl Iterator<Item = Rect> {
        self.rects.into_iter().take(self.len as usize)
    }

    pub fn contains(self, x: u32, y: u32) -> bool {
        self.is_full_redraw()
            || self
                .iter()
                .any(|rect| x >= rect.x && y >= rect.y && x < rect.right() && y < rect.bottom())
    }

    fn bounded(self, width: u32, height: u32) -> Self {
        if self.full_redraw {
            return Self::full();
        }
        let mut bounded = Self::empty();
        for rect in self.iter() {
            if let Some(rect) = rect.bounded(width, height) {
                let _ = bounded.push(rect);
            }
        }
        bounded
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlKind {
    Button,
    CheckBox,
    Switch,
    ComboBox,
    SpinBox,
}

#[derive(Clone, Debug, PartialEq)]
pub enum DrawCommand {
    Rect {
        rect: Rect,
        color: [u8; 4],
    },
    Text {
        rect: Rect,
        text: String,
    },
    Control {
        rect: Rect,
        kind: ControlKind,
        text: String,
        checked: bool,
        enabled: bool,
    },
    Slider {
        rect: Rect,
        value: f32,
        minimum: f32,
        maximum: f32,
        enabled: bool,
    },
    TextField {
        rect: Rect,
        text: String,
        focused: bool,
        multiline: bool,
        caret: u32,
        enabled: bool,
    },
    ScrollView {
        rect: Rect,
        offset: f32,
        content_height: f32,
        list_view: bool,
    },
    ComboBox {
        rect: Rect,
        text: String,
        items: Vec<String>,
        current_index: i32,
        enabled: bool,
    },
    SpinBox {
        rect: Rect,
        text: String,
        value: f32,
        minimum: f32,
        maximum: f32,
        step: f32,
        enabled: bool,
    },
    Keyboard {
        rect: Rect,
        text: String,
    },
}

impl DrawCommand {
    fn encode(&self, dst: &mut [u8]) -> Result<(), TransportError> {
        if dst.len() != DRAW_COMMAND_LEN {
            return Err(TransportError::InvalidDrawCommand);
        }
        dst.fill(0);
        let (tag, rect) = match self {
            Self::Rect { rect, .. } => (1, *rect),
            Self::Text { rect, .. } => (2, *rect),
            Self::Control { rect, .. } => (3, *rect),
            Self::Slider { rect, .. } => (4, *rect),
            Self::TextField { rect, .. } => (5, *rect),
            Self::ScrollView { rect, .. } => (6, *rect),
            Self::ComboBox { rect, .. } => (8, *rect),
            Self::SpinBox { rect, .. } => (9, *rect),
            Self::Keyboard { rect, .. } => (7, *rect),
        };
        dst[0] = tag;
        dst[4..8].copy_from_slice(&rect.x.to_le_bytes());
        dst[8..12].copy_from_slice(&rect.y.to_le_bytes());
        dst[12..16].copy_from_slice(&rect.width.to_le_bytes());
        dst[16..20].copy_from_slice(&rect.height.to_le_bytes());
        match self {
            Self::Rect { color, .. } => {
                dst[20..24].copy_from_slice(&u32::from_le_bytes(*color).to_le_bytes())
            }
            Self::Text { text, .. } => Self::encode_text(dst, text),
            Self::Control {
                kind,
                text,
                checked,
                enabled,
                ..
            } => {
                dst[1] = match kind {
                    ControlKind::Button => 1,
                    ControlKind::CheckBox => 2,
                    ControlKind::Switch => 3,
                    ControlKind::ComboBox => 4,
                    ControlKind::SpinBox => 5,
                };
                dst[2] = u8::from(*checked) | (u8::from(*enabled) << 1);
                Self::encode_text(dst, text);
            }
            Self::Slider {
                value,
                minimum,
                maximum,
                enabled,
                ..
            } => {
                Self::encode_f32(dst, 24, *value);
                Self::encode_f32(dst, 28, *minimum);
                Self::encode_f32(dst, 32, *maximum);
                dst[2] = u8::from(*enabled);
            }
            Self::TextField {
                text,
                focused,
                multiline,
                caret,
                enabled,
                ..
            } => {
                dst[1] =
                    u8::from(*focused) | (u8::from(*multiline) << 1) | (u8::from(*enabled) << 2);
                dst[36..40].copy_from_slice(&caret.to_le_bytes());
                Self::encode_text(dst, text);
            }
            Self::ScrollView {
                offset,
                content_height,
                list_view,
                ..
            } => {
                dst[1] = u8::from(*list_view);
                Self::encode_f32(dst, 24, *offset);
                Self::encode_f32(dst, 28, *content_height);
            }
            Self::ComboBox {
                text,
                current_index,
                enabled,
                ..
            } => {
                dst[1] = u8::from(*enabled);
                dst[36..40].copy_from_slice(&current_index.to_le_bytes());
                Self::encode_text(dst, text);
            }
            Self::SpinBox {
                text,
                value,
                minimum,
                maximum,
                step,
                enabled,
                ..
            } => {
                dst[1] = u8::from(*enabled);
                Self::encode_f32(dst, 24, *value);
                Self::encode_f32(dst, 28, *minimum);
                Self::encode_f32(dst, 32, *maximum);
                dst[36..40].copy_from_slice(&step.to_bits().to_le_bytes());
                Self::encode_text(dst, text);
            }
            Self::Keyboard { text, .. } => Self::encode_text(dst, text),
        }
        Ok(())
    }

    fn encode_f32(dst: &mut [u8], offset: usize, value: f32) {
        dst[offset..offset + 4].copy_from_slice(&value.to_bits().to_le_bytes());
    }

    fn encode_text(dst: &mut [u8], text: &str) {
        let bytes = text.as_bytes();
        let len = bytes.len().min(dst.len() - 44);
        dst[40..44].copy_from_slice(&(len as u32).to_le_bytes());
        dst[44..44 + len].copy_from_slice(&bytes[..len]);
    }

    fn decode(src: &[u8]) -> Result<Self, TransportError> {
        if src.len() != DRAW_COMMAND_LEN || !(1..=9).contains(&src[0]) {
            return Err(TransportError::InvalidDrawCommand);
        }
        let rect = Rect {
            x: u32::from_le_bytes(src[4..8].try_into().unwrap()),
            y: u32::from_le_bytes(src[8..12].try_into().unwrap()),
            width: u32::from_le_bytes(src[12..16].try_into().unwrap()),
            height: u32::from_le_bytes(src[16..20].try_into().unwrap()),
        };
        let read_f32 = |offset: usize| {
            f32::from_bits(u32::from_le_bytes(
                src[offset..offset + 4].try_into().unwrap(),
            ))
        };
        let text = || {
            let len = u32::from_le_bytes(src[40..44].try_into().unwrap()) as usize;
            let len = len.min(src.len() - 44);
            String::from_utf8_lossy(&src[44..44 + len]).into_owned()
        };
        Ok(match src[0] {
            1 => Self::Rect {
                rect,
                color: u32::from_le_bytes(src[20..24].try_into().unwrap()).to_le_bytes(),
            },
            2 => Self::Text { rect, text: text() },
            3 => {
                let kind = match src[1] {
                    1 => ControlKind::Button,
                    2 => ControlKind::CheckBox,
                    3 => ControlKind::Switch,
                    4 => ControlKind::ComboBox,
                    5 => ControlKind::SpinBox,
                    _ => return Err(TransportError::InvalidDrawCommand),
                };
                Self::Control {
                    rect,
                    kind,
                    text: text(),
                    checked: src[2] & 1 != 0,
                    enabled: src[2] & 2 != 0,
                }
            }
            4 => Self::Slider {
                rect,
                value: read_f32(24),
                minimum: read_f32(28),
                maximum: read_f32(32),
                enabled: src[2] != 0,
            },
            5 => Self::TextField {
                rect,
                text: text(),
                focused: src[1] & 1 != 0,
                multiline: src[1] & 2 != 0,
                caret: u32::from_le_bytes(src[36..40].try_into().unwrap()),
                enabled: src[1] & 4 != 0,
            },
            6 => Self::ScrollView {
                rect,
                offset: read_f32(24),
                content_height: read_f32(28),
                list_view: src[1] != 0,
            },
            7 => Self::Keyboard { rect, text: text() },
            8 => Self::ComboBox {
                rect,
                text: text(),
                items: Vec::new(),
                current_index: i32::from_le_bytes(src[36..40].try_into().unwrap()),
                enabled: src[1] != 0,
            },
            9 => Self::SpinBox {
                rect,
                text: text(),
                value: read_f32(24),
                minimum: read_f32(28),
                maximum: read_f32(32),
                step: read_f32(36),
                enabled: src[1] != 0,
            },
            _ => unreachable!(),
        })
    }
}

#[derive(Debug)]
pub struct SharedLinearMemory {
    bytes: Vec<u8>,
}

impl SharedLinearMemory {
    pub fn new(len: usize) -> Self {
        Self {
            bytes: vec![0; len],
        }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    pub fn region(&self, offset: u32, len: usize) -> Result<&[u8], TransportError> {
        checked_region(offset, len, self.bytes.len())?;
        Ok(&self.bytes[offset as usize..offset as usize + len])
    }

    pub fn region_mut(&mut self, offset: u32, len: usize) -> Result<&mut [u8], TransportError> {
        checked_region(offset, len, self.bytes.len())?;
        Ok(&mut self.bytes[offset as usize..offset as usize + len])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedDrawList {
    pub offset: u32,
    pub length: u32,
    pub command_count: u16,
    pub dirty: DirtyRegion,
}

pub fn write_draw_list(
    dst: &mut [u8],
    commands: &[DrawCommand],
    dirty: DirtyRegion,
) -> Result<usize, TransportError> {
    if commands.len() > u16::MAX as usize || dirty.len() > u16::MAX as usize {
        return Err(TransportError::DrawListTooLarge);
    }
    let command_bytes = commands
        .len()
        .checked_mul(DRAW_COMMAND_LEN)
        .ok_or(TransportError::DrawListTooLarge)?;
    let dirty_bytes = if dirty.is_full_redraw() {
        0
    } else {
        dirty
            .len()
            .checked_mul(DIRTY_RECT_LEN)
            .ok_or(TransportError::DrawListTooLarge)?
    };
    let total = DRAW_LIST_HEADER_LEN
        .checked_add(command_bytes)
        .and_then(|size| size.checked_add(dirty_bytes))
        .ok_or(TransportError::DrawListTooLarge)?;
    if dst.len() < total {
        return Err(TransportError::DrawListTooLarge);
    }
    dst[0..4].copy_from_slice(&DRAW_LIST_MAGIC.to_le_bytes());
    dst[4..6].copy_from_slice(&(PROTOCOL_VERSION as u16).to_le_bytes());
    dst[6..8].copy_from_slice(&(commands.len() as u16).to_le_bytes());
    dst[8..12].copy_from_slice(&(total as u32).to_le_bytes());
    let flags = u32::from(dirty.is_full_redraw());
    dst[12..16].copy_from_slice(&flags.to_le_bytes());
    let mut offset = DRAW_LIST_HEADER_LEN;
    for command in commands {
        command.encode(&mut dst[offset..offset + DRAW_COMMAND_LEN])?;
        offset += DRAW_COMMAND_LEN;
    }
    if !dirty.is_full_redraw() {
        for rect in dirty.iter() {
            dst[offset..offset + 4].copy_from_slice(&rect.x.to_le_bytes());
            dst[offset + 4..offset + 8].copy_from_slice(&rect.y.to_le_bytes());
            dst[offset + 8..offset + 12].copy_from_slice(&rect.width.to_le_bytes());
            dst[offset + 12..offset + 16].copy_from_slice(&rect.height.to_le_bytes());
            offset += DIRTY_RECT_LEN;
        }
    }
    Ok(total)
}

pub fn validate_draw_list(
    bytes: &[u8],
    descriptor: MemoryDescriptor,
) -> Result<ValidatedDrawList, TransportError> {
    descriptor.validate(descriptor.memory_len as usize)?;
    if bytes.len() < DRAW_LIST_HEADER_LEN
        || u32::from_le_bytes(bytes[0..4].try_into().unwrap()) != DRAW_LIST_MAGIC
        || u16::from_le_bytes(bytes[4..6].try_into().unwrap()) as u32 != PROTOCOL_VERSION
    {
        return Err(TransportError::InvalidDrawList);
    }
    let command_count = u16::from_le_bytes(bytes[6..8].try_into().unwrap());
    let total = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let flags = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    if total != bytes.len() || flags & !1 != 0 {
        return Err(TransportError::InvalidDrawList);
    }
    let command_bytes = (command_count as usize)
        .checked_mul(DRAW_COMMAND_LEN)
        .ok_or(TransportError::InvalidDrawList)?;
    if DRAW_LIST_HEADER_LEN + command_bytes > total {
        return Err(TransportError::InvalidDrawList);
    }
    for index in 0..command_count as usize {
        let start = DRAW_LIST_HEADER_LEN + index * DRAW_COMMAND_LEN;
        let command = DrawCommand::decode(&bytes[start..start + DRAW_COMMAND_LEN])?;
        let rect = match command {
            DrawCommand::Rect { rect, .. }
            | DrawCommand::Text { rect, .. }
            | DrawCommand::Control { rect, .. }
            | DrawCommand::Slider { rect, .. }
            | DrawCommand::TextField { rect, .. }
            | DrawCommand::ScrollView { rect, .. }
            | DrawCommand::ComboBox { rect, .. }
            | DrawCommand::SpinBox { rect, .. }
            | DrawCommand::Keyboard { rect, .. } => rect,
        };
        if rect.width == 0
            || rect.height == 0
            || rect.right() > descriptor.width
            || rect.bottom() > descriptor.height
        {
            return Err(TransportError::DrawCommandOutOfBounds);
        }
    }
    let mut dirty = if flags & 1 != 0 {
        DirtyRegion::full()
    } else {
        DirtyRegion::empty()
    };
    let mut offset = DRAW_LIST_HEADER_LEN + command_bytes;
    while offset < total {
        if offset + DIRTY_RECT_LEN > total {
            return Err(TransportError::InvalidDrawList);
        }
        let rect = Rect {
            x: u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()),
            y: u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()),
            width: u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()),
            height: u32::from_le_bytes(bytes[offset + 12..offset + 16].try_into().unwrap()),
        };
        if rect.width == 0
            || rect.height == 0
            || rect.right() > descriptor.width
            || rect.bottom() > descriptor.height
        {
            return Err(TransportError::DirtyRectOutOfBounds);
        }
        dirty.push(rect)?;
        offset += DIRTY_RECT_LEN;
    }
    Ok(ValidatedDrawList {
        offset: 0,
        length: total as u32,
        command_count,
        dirty,
    })
}

#[derive(Debug, Default)]
pub struct DrawListPublisher {
    last_state_key: Option<u64>,
}

impl DrawListPublisher {
    pub fn publish_if_changed(
        &mut self,
        state_key: u64,
        memory: &mut SharedLinearMemory,
        descriptor: MemoryDescriptor,
        commands: &[DrawCommand],
        dirty: DirtyRegion,
    ) -> Result<Option<ValidatedDrawList>, TransportError> {
        if self.last_state_key == Some(state_key) {
            return Ok(None);
        }
        descriptor.validate(memory.len())?;
        let dst = memory.region_mut(
            descriptor.draw_list_offset,
            descriptor.draw_list_capacity as usize,
        )?;
        let length = write_draw_list(dst, commands, dirty)?;
        let mut view = validate_draw_list(&dst[..length], descriptor)?;
        view.offset = descriptor.draw_list_offset;
        self.last_state_key = Some(state_key);
        Ok(Some(view))
    }

    pub fn invalidate(&mut self) {
        self.last_state_key = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BufferToken {
    index: usize,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BufferState {
    Free,
    Rendering,
    Ready,
    Scanning,
}

struct BufferSlot {
    bytes: Vec<u8>,
    state: BufferState,
    generation: u64,
    frame_id: u64,
    dirty: DirtyRegion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameReady {
    token: BufferToken,
    pub frame_id: u64,
    pub dirty: DirtyRegion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameLease {
    token: BufferToken,
    pub frame_id: u64,
    pub dirty: DirtyRegion,
}

pub struct DoubleFrameBuffer {
    width: u32,
    height: u32,
    stride: u32,
    slots: [BufferSlot; 2],
}

impl DoubleFrameBuffer {
    pub fn new(width: u32, height: u32, stride: u32) -> Result<Self, TransportError> {
        let descriptor = MemoryDescriptor {
            protocol_version: PROTOCOL_VERSION,
            memory_len: 0,
            draw_list_offset: 0,
            draw_list_capacity: 0,
            framebuffer_offset: 0,
            framebuffer_stride: stride,
            width,
            height,
            framebuffer_count: 2,
            format: FORMAT_PREMULTIPLIED_RGBA8,
        };
        descriptor.validate(usize::MAX)?;
        let len = descriptor.framebuffer_len();
        Ok(Self {
            width,
            height,
            stride,
            slots: [
                BufferSlot {
                    bytes: vec![0; len],
                    state: BufferState::Free,
                    generation: 0,
                    frame_id: 0,
                    dirty: DirtyRegion::full(),
                },
                BufferSlot {
                    bytes: vec![0; len],
                    state: BufferState::Free,
                    generation: 0,
                    frame_id: 0,
                    dirty: DirtyRegion::full(),
                },
            ],
        })
    }

    pub fn acquire_render_target(&mut self) -> Option<RenderTarget> {
        let index = self
            .slots
            .iter()
            .position(|slot| slot.state == BufferState::Free)?;
        let slot = &mut self.slots[index];
        slot.state = BufferState::Rendering;
        slot.generation = slot.generation.wrapping_add(1);
        Some(RenderTarget {
            token: BufferToken {
                index,
                generation: slot.generation,
            },
        })
    }

    pub fn pixels_mut(&mut self, target: RenderTarget) -> Result<&mut [u8], TransportError> {
        let slot = self.slot_mut(target.token)?;
        if slot.state != BufferState::Rendering {
            return Err(TransportError::InvalidBufferState);
        }
        Ok(&mut slot.bytes)
    }

    pub fn rasterize(
        &mut self,
        target: RenderTarget,
        draw_list: &[u8],
        validated: ValidatedDrawList,
    ) -> Result<(), TransportError> {
        let (width, height, stride) = (self.width, self.height, self.stride);
        let slot = self.slot_mut(target.token)?;
        if slot.state != BufferState::Rendering {
            return Err(TransportError::InvalidBufferState);
        }
        if validated.length as usize != draw_list.len() {
            return Err(TransportError::InvalidDrawList);
        }
        let clear = validated.dirty.bounded(width, height);
        if clear.is_full_redraw() {
            slot.bytes.fill(0);
        } else {
            for rect in clear.iter() {
                clear_rect(&mut slot.bytes, stride, rect);
            }
        }
        for index in 0..validated.command_count as usize {
            let start = DRAW_LIST_HEADER_LEN + index * DRAW_COMMAND_LEN;
            let command = DrawCommand::decode(&draw_list[start..start + DRAW_COMMAND_LEN])?;
            rasterize_command(&mut slot.bytes, stride, command);
        }
        Ok(())
    }

    pub fn submit(
        &mut self,
        target: RenderTarget,
        frame_id: u64,
        dirty: DirtyRegion,
    ) -> Result<FrameReady, TransportError> {
        let (width, height) = (self.width, self.height);
        let slot = self.slot_mut(target.token)?;
        if slot.state != BufferState::Rendering {
            return Err(TransportError::InvalidBufferState);
        }
        slot.state = BufferState::Ready;
        slot.frame_id = frame_id;
        slot.dirty = dirty.bounded(width, height);
        Ok(FrameReady {
            token: target.token,
            frame_id,
            dirty: slot.dirty,
        })
    }

    pub fn acquire_ready(&mut self) -> Option<FrameLease> {
        let index = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.state == BufferState::Ready)
            .min_by_key(|(_, slot)| slot.frame_id)
            .map(|(index, _)| index)?;
        let slot = &mut self.slots[index];
        slot.state = BufferState::Scanning;
        Some(FrameLease {
            token: BufferToken {
                index,
                generation: slot.generation,
            },
            frame_id: slot.frame_id,
            dirty: slot.dirty,
        })
    }

    pub fn pixels(&self, frame: FrameLease) -> Result<&[u8], TransportError> {
        Ok(&self.slot(frame.token)?.bytes)
    }

    pub fn release(&mut self, frame: FrameLease) -> Result<(), TransportError> {
        let slot = self.slot_mut(frame.token)?;
        if slot.state != BufferState::Scanning {
            return Err(TransportError::InvalidBufferState);
        }
        slot.state = BufferState::Free;
        Ok(())
    }

    pub fn dimensions(&self) -> (u32, u32, u32) {
        (self.width, self.height, self.stride)
    }

    fn slot(&self, token: BufferToken) -> Result<&BufferSlot, TransportError> {
        let slot = self
            .slots
            .get(token.index)
            .ok_or(TransportError::InvalidBuffer)?;
        (slot.generation == token.generation)
            .then_some(slot)
            .ok_or(TransportError::StaleBuffer)
    }

    fn slot_mut(&mut self, token: BufferToken) -> Result<&mut BufferSlot, TransportError> {
        let slot = self
            .slots
            .get_mut(token.index)
            .ok_or(TransportError::InvalidBuffer)?;
        (slot.generation == token.generation)
            .then_some(slot)
            .ok_or(TransportError::StaleBuffer)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenderTarget {
    token: BufferToken,
}

fn clear_rect(dst: &mut [u8], stride: u32, rect: Rect) {
    for y in rect.y..rect.bottom() {
        let start = y as usize * stride as usize + rect.x as usize * 4;
        let end = start + rect.width as usize * 4;
        dst[start..end].fill(0);
    }
}

fn fill_rect(dst: &mut [u8], stride: u32, rect: Rect, color: [u8; 4]) {
    for y in rect.y..rect.bottom() {
        let start = y as usize * stride as usize + rect.x as usize * 4;
        for pixel in dst[start..start + rect.width as usize * 4].chunks_exact_mut(4) {
            pixel.copy_from_slice(&color);
        }
    }
}
fn stroke_rect(dst: &mut [u8], stride: u32, rect: Rect, color: [u8; 4], thickness: u32) {
    let thickness = thickness
        .min(rect.width.min(rect.height).saturating_div(2).max(1))
        .max(1);
    fill_rect(
        dst,
        stride,
        Rect {
            x: rect.x,
            y: rect.y,
            width: rect.width,
            height: thickness,
        },
        color,
    );
    fill_rect(
        dst,
        stride,
        Rect {
            x: rect.x,
            y: rect.bottom().saturating_sub(thickness),
            width: rect.width,
            height: thickness,
        },
        color,
    );
    fill_rect(
        dst,
        stride,
        Rect {
            x: rect.x,
            y: rect.y,
            width: thickness,
            height: rect.height,
        },
        color,
    );
    fill_rect(
        dst,
        stride,
        Rect {
            x: rect.right().saturating_sub(thickness),
            y: rect.y,
            width: thickness,
            height: rect.height,
        },
        color,
    );
}

fn rasterize_command(dst: &mut [u8], stride: u32, command: DrawCommand) {
    match command {
        DrawCommand::Rect { rect, color } => fill_rect(dst, stride, rect, color),
        DrawCommand::Text { rect, .. } => {
            stroke_rect(dst, stride, rect, [220, 230, 240, 255], 1);
        }
        DrawCommand::Control {
            rect,
            checked,
            enabled,
            ..
        } => {
            let color = if !enabled {
                [90, 90, 90, 255]
            } else if checked {
                [45, 150, 220, 255]
            } else {
                [90, 120, 150, 255]
            };
            fill_rect(dst, stride, rect, color);
            stroke_rect(dst, stride, rect, [220, 235, 245, 255], 1);
        }
        DrawCommand::Slider {
            rect,
            value,
            minimum,
            maximum,
            enabled,
        } => {
            let track_y = rect.y + rect.height / 2;
            let track = Rect {
                x: rect.x,
                y: track_y.saturating_sub(2),
                width: rect.width,
                height: 4.min(rect.height),
            };
            fill_rect(
                dst,
                stride,
                track,
                if enabled {
                    [90, 110, 130, 255]
                } else {
                    [70, 70, 70, 255]
                },
            );
            let ratio = if maximum > minimum {
                ((value - minimum) / (maximum - minimum)).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let thumb_w = rect.height.min(rect.width).max(4);
            let thumb_x =
                rect.x + ((rect.width.saturating_sub(thumb_w)) as f32 * ratio).round() as u32;
            fill_rect(
                dst,
                stride,
                Rect {
                    x: thumb_x,
                    y: rect.y,
                    width: thumb_w,
                    height: rect.height,
                },
                if enabled {
                    [245, 175, 55, 255]
                } else {
                    [100, 100, 100, 255]
                },
            );
        }
        DrawCommand::TextField {
            rect,
            focused,
            enabled,
            caret,
            ..
        } => {
            let color = if !enabled {
                [80, 80, 80, 255]
            } else if focused {
                [70, 130, 200, 255]
            } else {
                [120, 140, 160, 255]
            };
            stroke_rect(dst, stride, rect, color, 2);
            if focused && rect.width > 4 {
                let x = rect.x + 2 + (caret % rect.width.saturating_sub(2));
                fill_rect(
                    dst,
                    stride,
                    Rect {
                        x,
                        y: rect.y + 2,
                        width: 2,
                        height: rect.height.saturating_sub(4),
                    },
                    [255, 255, 255, 255],
                );
            }
        }
        DrawCommand::ScrollView {
            rect,
            offset,
            content_height,
            list_view,
        } => {
            stroke_rect(
                dst,
                stride,
                rect,
                if list_view {
                    [120, 190, 240, 255]
                } else {
                    [100, 150, 190, 255]
                },
                2,
            );
            if content_height > rect.height as f32 {
                let thumb_h =
                    ((rect.height as f32 * rect.height as f32) / content_height).max(4.0) as u32;
                let max_offset = (content_height - rect.height as f32).max(1.0);
                let thumb_y = rect.y
                    + ((rect.height.saturating_sub(thumb_h)) as f32
                        * (offset / max_offset).clamp(0.0, 1.0))
                    .round() as u32;
                fill_rect(
                    dst,
                    stride,
                    Rect {
                        x: rect.right().saturating_sub(5),
                        y: thumb_y,
                        width: 4.min(rect.width),
                        height: thumb_h.min(rect.height),
                    },
                    [210, 210, 220, 255],
                );
            }
        }
        DrawCommand::ComboBox {
            rect,
            current_index,
            enabled,
            ..
        } => {
            let color = if enabled {
                [80, 145, 195, 255]
            } else {
                [80, 80, 80, 255]
            };
            fill_rect(dst, stride, rect, color);
            stroke_rect(dst, stride, rect, [230, 240, 250, 255], 1);
            let marker = rect.x + 4 + (current_index.max(0) as u32 % rect.width.max(1));
            fill_rect(
                dst,
                stride,
                Rect {
                    x: marker.min(rect.right().saturating_sub(2)),
                    y: rect.y + 2,
                    width: 2,
                    height: rect.height.saturating_sub(4),
                },
                [255, 255, 255, 255],
            );
        }
        DrawCommand::SpinBox {
            rect,
            value,
            minimum,
            maximum,
            enabled,
            ..
        } => {
            let color = if enabled {
                [95, 145, 185, 255]
            } else {
                [80, 80, 80, 255]
            };
            fill_rect(dst, stride, rect, color);
            stroke_rect(dst, stride, rect, [230, 240, 250, 255], 1);
            let ratio = if maximum > minimum {
                ((value - minimum) / (maximum - minimum)).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let marker = rect.x + ((rect.width.saturating_sub(3)) as f32 * ratio).round() as u32;
            fill_rect(
                dst,
                stride,
                Rect {
                    x: marker.min(rect.right().saturating_sub(2)),
                    y: rect.y + 2,
                    width: 2,
                    height: rect.height.saturating_sub(4),
                },
                [255, 255, 255, 255],
            );
        }
        DrawCommand::Keyboard { rect, .. } => {
            fill_rect(dst, stride, rect, [25, 30, 38, 240]);
            let key_w = (rect.width / 10).max(1);
            let key_h = (rect.height / 3).max(1);
            for row in 0..3 {
                for col in 0..10 {
                    stroke_rect(
                        dst,
                        stride,
                        Rect {
                            x: rect.x + col * key_w,
                            y: rect.y + row * key_h,
                            width: key_w.saturating_sub(2),
                            height: key_h.saturating_sub(2),
                        },
                        [180, 190, 205, 255],
                        1,
                    );
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct FrameCache {
    last_frame_id: Option<u64>,
}

impl FrameCache {
    pub fn should_composite(&mut self, frame_id: u64) -> bool {
        if self.last_frame_id == Some(frame_id) {
            false
        } else {
            self.last_frame_id = Some(frame_id);
            true
        }
    }

    pub fn last_frame_id(self) -> Option<u64> {
        self.last_frame_id
    }
}

pub fn composite_dirty_rgba(
    dst: &mut [u8],
    dst_stride: usize,
    dst_size: (u32, u32),
    src: &[u8],
    src_stride: usize,
    src_size: (u32, u32),
    origin: (i32, i32),
    dirty: DirtyRegion,
) -> Result<(), TransportError> {
    let dst_len = dst_stride
        .checked_mul(dst_size.1 as usize)
        .ok_or(TransportError::InvalidStride)?;
    let src_len = src_stride
        .checked_mul(src_size.1 as usize)
        .ok_or(TransportError::InvalidStride)?;
    if dst.len() < dst_len
        || src.len() < src_len
        || dst_stride < dst_size.0 as usize * 4
        || src_stride < src_size.0 as usize * 4
    {
        return Err(TransportError::InvalidStride);
    }
    let region = if dirty.is_full_redraw() {
        let mut region = DirtyRegion::empty();
        region.push(Rect {
            x: 0,
            y: 0,
            width: src_size.0,
            height: src_size.1,
        })?;
        region
    } else {
        dirty
    };
    for rect in region.iter() {
        for y in 0..rect.height {
            let sy = rect.y + y;
            let dy = origin.1 + sy as i32;
            if dy < 0 || dy >= dst_size.1 as i32 || sy >= src_size.1 {
                continue;
            }
            for x in 0..rect.width {
                let sx = rect.x + x;
                let dx = origin.0 + sx as i32;
                if dx < 0 || dx >= dst_size.0 as i32 || sx >= src_size.0 {
                    continue;
                }
                let src_offset = sy as usize * src_stride + sx as usize * 4;
                let dst_offset = dy as usize * dst_stride + dx as usize * 4;
                let alpha = src[src_offset + 3] as u16;
                if alpha == 0 {
                    continue;
                }
                if alpha == 255 {
                    dst[dst_offset..dst_offset + 4]
                        .copy_from_slice(&src[src_offset..src_offset + 4]);
                    continue;
                }
                let inverse = 255 - alpha;
                for channel in 0..3 {
                    dst[dst_offset + channel] = (src[src_offset + channel] as u16
                        + (dst[dst_offset + channel] as u16 * inverse + 127) / 255)
                        .min(255) as u8;
                }
                dst[dst_offset + 3] = 255;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    UnsupportedVersion(u32),
    MemoryTooSmall,
    InvalidDescriptor,
    InvalidStride,
    RegionOutOfBounds,
    DrawListTooLarge,
    InvalidDrawList,
    InvalidDrawCommand,
    DrawCommandOutOfBounds,
    DirtyRectOutOfBounds,
    TooManyDirtyRects,
    InvalidBuffer,
    StaleBuffer,
    InvalidBufferState,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TransportError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor() -> MemoryDescriptor {
        MemoryDescriptor {
            protocol_version: PROTOCOL_VERSION,
            memory_len: 64 * 1024,
            draw_list_offset: 0,
            draw_list_capacity: 4096,
            framebuffer_offset: 4096,
            framebuffer_stride: 64,
            width: 16,
            height: 8,
            framebuffer_count: 2,
            format: FORMAT_PREMULTIPLIED_RGBA8,
        }
    }

    #[test]
    fn descriptor_rejects_bad_stride_and_bounds() {
        let mut value = descriptor();
        value.framebuffer_stride = 63;
        assert_eq!(
            value.validate(64 * 1024),
            Err(TransportError::InvalidStride)
        );
        value = descriptor();
        value.draw_list_capacity = 100_000;
        assert_eq!(
            value.validate(64 * 1024),
            Err(TransportError::RegionOutOfBounds)
        );
    }

    #[test]
    fn draw_list_is_validated_before_renderer_consumes_it() {
        let mut memory = SharedLinearMemory::new(64 * 1024);
        let mut publisher = DrawListPublisher::default();
        let mut dirty = DirtyRegion::empty();
        dirty
            .push(Rect {
                x: 2,
                y: 1,
                width: 4,
                height: 2,
            })
            .unwrap();
        let command = DrawCommand::Rect {
            rect: Rect {
                x: 2,
                y: 1,
                width: 4,
                height: 2,
            },
            color: [10, 20, 30, 255],
        };
        let list = publisher
            .publish_if_changed(1, &mut memory, descriptor(), &[command.clone()], dirty)
            .unwrap()
            .unwrap();
        {
            let bytes = memory.region(list.offset, list.length as usize).unwrap();
            assert_eq!(
                validate_draw_list(bytes, descriptor())
                    .unwrap()
                    .command_count,
                1
            );
        }
        assert!(publisher
            .publish_if_changed(1, &mut memory, descriptor(), &[command.clone()], dirty)
            .unwrap()
            .is_none());
        let mut invalid = memory
            .region(list.offset, list.length as usize)
            .unwrap()
            .to_vec();
        invalid[4] = 2;
        assert!(validate_draw_list(&invalid, descriptor()).is_err());
    }

    #[test]
    fn double_buffer_ownership_has_no_frame_copy() {
        let mut pool = DoubleFrameBuffer::new(16, 8, 64).unwrap();
        let target = pool.acquire_render_target().unwrap();
        let mut dirty = DirtyRegion::empty();
        dirty
            .push(Rect {
                x: 2,
                y: 1,
                width: 4,
                height: 2,
            })
            .unwrap();
        let mut bytes = vec![0; 1024];
        let list_len = write_draw_list(
            &mut bytes,
            &[DrawCommand::Rect {
                rect: Rect {
                    x: 2,
                    y: 1,
                    width: 4,
                    height: 2,
                },
                color: [1, 2, 3, 255],
            }],
            dirty,
        )
        .unwrap();
        let validated = validate_draw_list(&bytes[..list_len], descriptor()).unwrap();
        pool.rasterize(target, &bytes[..list_len], validated)
            .unwrap();
        let ready = pool.submit(target, 7, dirty).unwrap();
        assert!(pool.acquire_render_target().is_some());
        let frame = pool.acquire_ready().unwrap();
        assert_eq!(frame.frame_id, ready.frame_id);
        let pixels = pool.pixels(frame).unwrap();
        assert_eq!(
            &pixels[64 + 8..64 + 24],
            &[1, 2, 3, 255, 1, 2, 3, 255, 1, 2, 3, 255, 1, 2, 3, 255]
        );
        pool.release(frame).unwrap();
    }

    #[test]
    fn typed_commands_round_trip_and_rasterize() {
        let mut bytes = vec![0; 8 * 1024];
        let commands = vec![
            DrawCommand::Slider {
                rect: Rect {
                    x: 1,
                    y: 1,
                    width: 8,
                    height: 3,
                },
                value: 75.0,
                minimum: 0.0,
                maximum: 100.0,
                enabled: true,
            },
            DrawCommand::TextField {
                rect: Rect {
                    x: 1,
                    y: 5,
                    width: 8,
                    height: 2,
                },
                text: "abc".into(),
                focused: true,
                multiline: false,
                caret: 2,
                enabled: true,
            },
            DrawCommand::ScrollView {
                rect: Rect {
                    x: 10,
                    y: 1,
                    width: 5,
                    height: 6,
                },
                offset: 3.0,
                content_height: 12.0,
                list_view: true,
            },
            DrawCommand::ComboBox {
                rect: Rect {
                    x: 1,
                    y: 8,
                    width: 8,
                    height: 3,
                },
                text: "one".into(),
                items: vec!["one".into(), "two".into()],
                current_index: 1,
                enabled: true,
            },
            DrawCommand::SpinBox {
                rect: Rect {
                    x: 10,
                    y: 8,
                    width: 5,
                    height: 3,
                },
                text: "2".into(),
                value: 2.0,
                minimum: 0.0,
                maximum: 4.0,
                step: 1.0,
                enabled: true,
            },
            DrawCommand::Keyboard {
                rect: Rect {
                    x: 0,
                    y: 12,
                    width: 16,
                    height: 4,
                },
                text: "a b".into(),
            },
        ];
        let length = write_draw_list(&mut bytes, &commands, DirtyRegion::full()).unwrap();
        let descriptor = MemoryDescriptor {
            width: 16,
            height: 16,
            framebuffer_stride: 64,
            framebuffer_count: 2,
            memory_len: 64 * 1024,
            draw_list_offset: 0,
            draw_list_capacity: 8 * 1024,
            framebuffer_offset: 8 * 1024,
            protocol_version: PROTOCOL_VERSION,
            format: FORMAT_PREMULTIPLIED_RGBA8,
        };
        let validated = validate_draw_list(&bytes[..length], descriptor).unwrap();
        assert_eq!(validated.command_count, commands.len() as u16);
        let mut pool = DoubleFrameBuffer::new(16, 16, 64).unwrap();
        let target = pool.acquire_render_target().unwrap();
        pool.rasterize(target, &bytes[..length], validated).unwrap();
        let ready = pool.submit(target, 1, DirtyRegion::full()).unwrap();
        let frame = pool.acquire_ready().unwrap();
        assert_eq!(frame.frame_id, ready.frame_id);
        assert!(pool.pixels(frame).unwrap().iter().any(|byte| *byte != 0));
        pool.release(frame).unwrap();
    }

    #[test]
    fn frame_cache_skips_repeated_video_frames() {
        let mut cache = FrameCache::default();
        assert!(cache.should_composite(9));
        assert!(!cache.should_composite(9));
        assert!(cache.should_composite(10));
    }

    #[test]
    fn compositor_clips_dirty_region_to_destination() {
        let mut dst = vec![0; 4 * 4 * 4];
        let mut src = vec![0; 4 * 4 * 4];
        src[..4].copy_from_slice(&[10, 20, 30, 255]);
        let mut dirty = DirtyRegion::empty();
        dirty
            .push(Rect {
                x: 0,
                y: 0,
                width: 2,
                height: 1,
            })
            .unwrap();
        composite_dirty_rgba(&mut dst, 16, (4, 4), &src, 16, (4, 4), (3, 3), dirty).unwrap();
        assert_eq!(&dst[0..4], &[0; 4]);
        assert_eq!(&dst[3 * 4 + 3 * 16..3 * 4 + 3 * 16 + 4], &[10, 20, 30, 255]);
    }
}
