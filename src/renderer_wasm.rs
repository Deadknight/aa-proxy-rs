//! Optional generic renderer component adapter for the dual-WASM ABI.
//!
//! This module owns only the renderer component lifecycle. UI state remains in
//! `ui_wasm`; the in-process rectangle renderer is still the fallback when this
//! component cannot be loaded, configured, or rendered.

use crate::wasm_frame_transport::{ControlKind, DirtyRegion, DrawCommand, MemoryDescriptor, Rect};
use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

mod bindings {
    wasmtime::component::bindgen!({
        path: "wit/dual-render/v1",
        world: "dual-wasm-render",
    });
}

use bindings::aa_proxy::dual_render::protocol::{
    ControlKind as WitControlKind, DirtyRect, DrawCommand as WitDrawCommand, DrawList, FrameReady,
    MemoryDescriptor as WitDescriptor, PixelFormat, ProtocolLimits, Rect as WitRect,
};
use bindings::DualWasmRender;

const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

struct RendererHostState {
    wasi_ctx: WasiCtx,
    resource_table: ResourceTable,
}

impl WasiView for RendererHostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi_ctx,
            table: &mut self.resource_table,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RendererFrame {
    pub frame_id: u64,
    pub width: u32,
    pub height: u32,
    pub stride: usize,
    pub dirty: DirtyRegion,
    pub bytes: Vec<u8>,
}

pub struct RendererWasm {
    path: PathBuf,
    artifact_sha256: String,
    store: Store<RendererHostState>,
    instance: DualWasmRender,
    descriptor: MemoryDescriptor,
}

fn to_wit_descriptor(value: MemoryDescriptor) -> WitDescriptor {
    WitDescriptor {
        protocol_version: value.protocol_version,
        memory_len: value.memory_len,
        draw_list_offset: value.draw_list_offset,
        draw_list_capacity: value.draw_list_capacity,
        framebuffer_offset: value.framebuffer_offset,
        framebuffer_stride: value.framebuffer_stride,
        width: value.width,
        height: value.height,
        framebuffer_count: value.framebuffer_count,
        format: PixelFormat::PremultipliedRgba8,
        limits: ProtocolLimits {
            max_width: crate::wasm_frame_transport::MAX_WIDTH,
            max_height: crate::wasm_frame_transport::MAX_HEIGHT,
            max_stride: crate::wasm_frame_transport::MAX_STRIDE,
            max_dirty_rects: crate::wasm_frame_transport::MAX_DIRTY_RECTS as u32,
        },
    }
}

fn to_wit_rect(value: Rect) -> WitRect {
    WitRect {
        x: value.x,
        y: value.y,
        width: value.width,
        height: value.height,
    }
}

fn to_wit_draw_list(state_key: u64, commands: &[DrawCommand], dirty: DirtyRegion) -> DrawList {
    let full_redraw = dirty.is_full_redraw();
    let commands = commands
        .iter()
        .map(|command| match command {
            DrawCommand::Rect { rect, .. } => WitDrawCommand::Rect(to_wit_rect(*rect)),
            DrawCommand::Text { rect, text } => {
                WitDrawCommand::Text(bindings::aa_proxy::dual_render::protocol::TextCommand {
                    rect: to_wit_rect(*rect),
                    text: text.clone(),
                })
            }
            DrawCommand::Control {
                rect,
                kind,
                text,
                checked,
                enabled,
            } => {
                WitDrawCommand::Control(bindings::aa_proxy::dual_render::protocol::ControlCommand {
                    rect: to_wit_rect(*rect),
                    kind: match kind {
                        ControlKind::Button => WitControlKind::Button,
                        ControlKind::CheckBox => WitControlKind::CheckBox,
                        ControlKind::Switch => WitControlKind::Switch,
                        ControlKind::ComboBox => WitControlKind::ComboBox,
                        ControlKind::SpinBox => WitControlKind::SpinBox,
                    },
                    text: text.clone(),
                    checked: *checked,
                    enabled: *enabled,
                })
            }
            DrawCommand::Slider {
                rect,
                value,
                minimum,
                maximum,
                enabled,
            } => WitDrawCommand::Slider(bindings::aa_proxy::dual_render::protocol::SliderCommand {
                rect: to_wit_rect(*rect),
                value: *value,
                minimum: *minimum,
                maximum: *maximum,
                enabled: *enabled,
            }),
            DrawCommand::TextField {
                rect,
                text,
                focused,
                multiline,
                caret,
                enabled,
            } => WitDrawCommand::TextField(
                bindings::aa_proxy::dual_render::protocol::TextFieldCommand {
                    rect: to_wit_rect(*rect),
                    text: text.clone(),
                    focused: *focused,
                    multiline: *multiline,
                    caret: *caret,
                    enabled: *enabled,
                },
            ),
            DrawCommand::ScrollView {
                rect,
                offset,
                content_height,
                list_view,
            } => WitDrawCommand::Scroll(bindings::aa_proxy::dual_render::protocol::ScrollCommand {
                rect: to_wit_rect(*rect),
                offset: *offset,
                content_height: *content_height,
                list_view: *list_view,
            }),
            DrawCommand::ComboBox {
                rect,
                text,
                items,
                current_index,
                enabled,
            } => WitDrawCommand::ComboBox(
                bindings::aa_proxy::dual_render::protocol::ComboBoxCommand {
                    rect: to_wit_rect(*rect),
                    text: text.clone(),
                    items: items.clone(),
                    current_index: *current_index,
                    enabled: *enabled,
                },
            ),
            DrawCommand::SpinBox {
                rect,
                text,
                value,
                minimum,
                maximum,
                step,
                enabled,
            } => {
                WitDrawCommand::SpinBox(bindings::aa_proxy::dual_render::protocol::SpinBoxCommand {
                    rect: to_wit_rect(*rect),
                    text: text.clone(),
                    value: *value,
                    minimum: *minimum,
                    maximum: *maximum,
                    step: *step,
                    enabled: *enabled,
                })
            }
            DrawCommand::Keyboard { rect, text } => WitDrawCommand::Keyboard(
                bindings::aa_proxy::dual_render::protocol::KeyboardCommand {
                    rect: to_wit_rect(*rect),
                    text: text.clone(),
                },
            ),
        })
        .collect();
    let dirty = if full_redraw {
        Vec::new()
    } else {
        dirty
            .iter()
            .map(|rect| DirtyRect {
                rect: to_wit_rect(rect),
            })
            .collect()
    };
    DrawList {
        state_key,
        commands,
        dirty,
        full_redraw,
    }
}

fn from_wit_dirty(frame: &FrameReady, width: u32, height: u32) -> Result<DirtyRegion> {
    if frame.full_redraw {
        return Ok(DirtyRegion::full());
    }
    let mut dirty = DirtyRegion::empty();
    for item in &frame.dirty {
        let rect = Rect {
            x: item.rect.x,
            y: item.rect.y,
            width: item.rect.width,
            height: item.rect.height,
        };
        if rect.bounded(width, height) != Some(rect) {
            return Err(anyhow!("renderer returned out-of-bounds dirty rectangle"));
        }
        dirty.push(rect).map_err(|error| anyhow!(error))?;
    }
    Ok(dirty)
}

impl RendererWasm {
    pub fn load(path: impl AsRef<Path>, descriptor: MemoryDescriptor) -> Result<Self> {
        descriptor
            .validate(descriptor.memory_len as usize)
            .map_err(|error| anyhow!(error))?;
        let path = path.as_ref().to_path_buf();
        if !path.is_file() {
            return Err(anyhow!(
                "renderer component does not exist: {}",
                path.display()
            ));
        }
        let artifact_sha256 = sha256_file(&path)?;
        let mut config = Config::new();
        config.wasm_component_model(true);
        let engine = Engine::new(&config)
            .map_err(|error| anyhow!("create renderer WASM engine: {error}"))?;
        let component = Component::from_file(&engine, &path)
            .map_err(|error| anyhow!("load renderer component {}: {error}", path.display()))?;
        let mut linker = Linker::<RendererHostState>::new(&engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker)
            .map_err(|error| anyhow!("link renderer WASI: {error}"))?;
        let mut store = Store::new(
            &engine,
            RendererHostState {
                wasi_ctx: WasiCtxBuilder::new().build(),
                resource_table: ResourceTable::new(),
            },
        );
        let instance = DualWasmRender::instantiate(&mut store, &component, &linker)
            .map_err(|error| anyhow!("instantiate renderer component: {error}"))?;
        instance
            .aa_proxy_dual_render_renderer_module()
            .call_configure(&mut store, to_wit_descriptor(descriptor))
            .map_err(|error| anyhow!("configure renderer component: {error}"))?;
        Ok(Self {
            path,
            artifact_sha256,
            store,
            instance,
            descriptor,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    pub fn render(
        &mut self,
        state_key: u64,
        commands: &[DrawCommand],
        dirty: DirtyRegion,
    ) -> Result<RendererFrame> {
        let draw = to_wit_draw_list(state_key, commands, dirty);
        let frame = self
            .instance
            .aa_proxy_dual_render_renderer_module()
            .call_render(&mut self.store, &draw)
            .map_err(|error| anyhow!("renderer component render: {error}"))?
            .map_err(|error| anyhow!(error))?;
        if frame.buffer_index >= self.descriptor.framebuffer_count {
            let _ = self
                .instance
                .aa_proxy_dual_render_renderer_module()
                .call_release(&mut self.store, &frame);
            return Err(anyhow!(
                "renderer returned invalid framebuffer index {} (count {})",
                frame.buffer_index,
                self.descriptor.framebuffer_count
            ));
        }
        let bytes = match self
            .instance
            .aa_proxy_dual_render_renderer_module()
            .call_read_frame(&mut self.store, &frame)
        {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(error)) => {
                let _ = self
                    .instance
                    .aa_proxy_dual_render_renderer_module()
                    .call_release(&mut self.store, &frame);
                return Err(anyhow!("renderer rejected framebuffer read: {error}"));
            }
            Err(error) => {
                let _ = self
                    .instance
                    .aa_proxy_dual_render_renderer_module()
                    .call_release(&mut self.store, &frame);
                return Err(anyhow!("read renderer framebuffer: {error}"));
            }
        };
        let frame_len = self.descriptor.framebuffer_len();
        if bytes.len() != frame_len || bytes.len() > MAX_FRAME_BYTES {
            let _ = self
                .instance
                .aa_proxy_dual_render_renderer_module()
                .call_release(&mut self.store, &frame);
            return Err(anyhow!(
                "renderer returned {} bytes, expected {}",
                bytes.len(),
                frame_len
            ));
        }
        let dirty = from_wit_dirty(&frame, self.descriptor.width, self.descriptor.height);
        self.instance
            .aa_proxy_dual_render_renderer_module()
            .call_release(&mut self.store, &frame)
            .map_err(|error| anyhow!("release renderer framebuffer: {error}"))?;
        let dirty = dirty?;
        Ok(RendererFrame {
            frame_id: frame.frame_id,
            width: self.descriptor.width,
            height: self.descriptor.height,
            stride: self.descriptor.framebuffer_stride as usize,
            dirty,
            bytes,
        })
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)
        .map_err(|error| anyhow!("open renderer artifact {}: {error}", path.display()))?;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| anyhow!("read renderer artifact {}: {error}", path.display()))?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(hex::encode(digest.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_conversion_preserves_protocol_limits() {
        let descriptor = MemoryDescriptor {
            protocol_version: crate::wasm_frame_transport::PROTOCOL_VERSION,
            memory_len: 64 * 1024,
            draw_list_offset: 0,
            draw_list_capacity: 4096,
            framebuffer_offset: 4096,
            framebuffer_stride: 64,
            width: 16,
            height: 8,
            framebuffer_count: 2,
            format: crate::wasm_frame_transport::FORMAT_PREMULTIPLIED_RGBA8,
        };
        let converted = to_wit_descriptor(descriptor);
        assert_eq!(converted.width, 16);
        assert_eq!(converted.limits.max_dirty_rects, 8);
    }

    #[test]
    fn renderer_component_loads_renders_reads_and_releases_frame() {
        let Some(path) = std::env::var_os("SLINT_WASM_RENDERER") else {
            return;
        };
        let descriptor = MemoryDescriptor {
            protocol_version: crate::wasm_frame_transport::PROTOCOL_VERSION,
            memory_len: 64 * 1024,
            draw_list_offset: 0,
            draw_list_capacity: 4096,
            framebuffer_offset: 4096,
            framebuffer_stride: 64,
            width: 16,
            height: 8,
            framebuffer_count: 2,
            format: crate::wasm_frame_transport::FORMAT_PREMULTIPLIED_RGBA8,
        };
        let mut renderer = RendererWasm::load(path, descriptor).expect("load renderer");
        assert_eq!(renderer.artifact_sha256().len(), 64);
        let command = DrawCommand::Rect {
            rect: Rect {
                x: 2,
                y: 1,
                width: 4,
                height: 2,
            },
            color: [1, 2, 3, 255],
        };
        let frame = renderer
            .render(1, &[command], DirtyRegion::full())
            .expect("render/read/release frame");
        assert_eq!(frame.bytes.len(), descriptor.framebuffer_len());
        assert!(
            frame.bytes.chunks_exact(4).any(|pixel| pixel[3] != 0),
            "renderer frame must contain visible pixels"
        );
    }
}
