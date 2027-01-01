# WASM UI layout architecture

The `wasm-ui-state` path uses one shared layout protocol and the dual-WASM draw-list transport.

## Ownership

- **WASM guest:** owns the layout tree, preferred sizes, stretch factors, z-order, widget properties,
  UI state, and event decisions.
- **Native host:** owns DRM/KMS scanout, output transforms, touch-coordinate mapping, hit testing,
  transparent source-over composition, and pass-through to Android Auto. Pointer routing is per
  widget: `consume` sends the gesture only to WASM, `pass-through` draws but skips host hit testing,
  and `observe` sends it to both. Transparent/noninteractive regions remain pass-through.
- **Renderer guest:** consumes the dual-WASM draw-list and renders the guest-owned UI artifact.
  aa-proxy does not compile or embed a native UI renderer.

If the guest is missing, traps, or has not submitted a valid layout, the overlay is absent and the
output continues with native video/black scanout behavior. Once a layout is valid, every visible
guest node is lowered to a bounded rectangle command; renderer failures use the minimal rectangle
fallback instead of silently dropping the frame.

## Guest assets and media contract

The host derives one bounded asset namespace per guest from the sibling `assets/` directory next to
the component file. Guests request fonts or image/video assets through WIT and receive only a
boolean acceptance result. IDs must remain below the guest asset root, use an expected extension,
and stay under host byte/count limits. Video assets are validation-only in this renderer; Android
Auto/video decode remains native.

## Runtime outputs and guests

Each guest gets the current runtime output list through `wit/ui-state/world.wit` and may request an
output by id. Descriptors include physical scanout size, source video size, canonical role, video
channel, rotations, and touch capability. Unknown, unavailable, or policy-disallowed ids are
rejected. Selection activates the guest but never reroutes DRM video. Output availability is host
truth; guests are rebound when outputs change.

`ui_wasm_video_overlay = true` opts a decoded video channel into composition for any canonical
display role (`main`, `cluster`, or `auxiliary`) or injected display id selected by `display`.
Until selection and a valid layout exist, the original H.264 is forwarded unchanged. Runtime and
WASM state are isolated per channel. Rotation or crop is rejected for source-frame composition.

## Touch and pass-through

Native touch code applies configured touch/output transforms, computes guest hit regions, dispatches
pointer events to the selected WASM instance, and routes `pass-through` plus transparent regions
to Android Auto. A gesture is captured on its initial hit-test so dragging outside an interactive
region cannot leak or steal a `consume`/`observe` gesture; `observe` remains forwarded for every
report. Main, cluster, auxiliary, and unmapped channels retain their existing routing policies.

## Dual-WASM transport

`wit/dual-render/v1/world.wit` and `src/wasm_frame_transport.rs` define the render contract. The
host keeps a versioned, bounds-checked draw-list and framebuffer descriptor; the component renderer
consumes the draw-list and returns one owned premultiplied RGBA8 framebuffer at the component
boundary. `DoubleFrameBuffer` enforces rendering → ready → scanning → free ownership for the
in-process path; the host composites only clipped dirty rectangles and `FrameCache` skips repeated
`frame_id`s. Width, height, stride, format, draw-list capacity, and asset/font handles are explicit
protocol fields.

`WasmUiEngine` accepts an optional `ui_wasm_renderer` path independently of `ui_wasm_guest`.
`/data/wasm-ui/dual_wasm_slint_renderer.wasm` is the production Slint component path. The host
validates the dual-render ABI before activating it, configures it on every output resize, passes
the versioned draw-list, reads the ready framebuffer, and releases the frame before composition.
Missing, invalid, or trapping renderer components switch to `RenderPath::DualWasmMinimal`; this
fallback remains the bounded in-process rectangle renderer. `renderer_runtime_info()` reports
`configured_path`, `active_path`, and mode (`dual-wasm-component` or
`dual-wasm-minimal-fallback`) for runtime/status APIs.

The host transport still uses `DoubleFrameBuffer` for fallback ownership and validates every
component frame's dimensions, stride, dirty rectangles, buffer token, and release lifecycle.
Visible layout elements, including controls and text nodes, are lowered to bounded rectangle
commands for the renderer ABI. Main/AUX routing, output selection, touch, key, pointer, and
pass-through policy remain unchanged. The sibling `../slint-wasm-test` project remains an
external, separately supplied WASM artifact and is not built by aa-proxy.

## Focused checks

`src/ui_layout.rs` covers layout geometry and pointer policy. `src/ui_engine.rs` covers rectangle
transport selection, renderer lifecycle, fallback, and production-like visible output. `src/ui_wasm.rs` covers typed
properties, output validation, selection activation, allowlists, ownership conflicts, isolation,
and guest lifecycle. The external sibling artifact exercises the same WIT protocol.
