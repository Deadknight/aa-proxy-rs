# WASM UI layout architecture

The optional `slint-ui-wasm-state` path uses one shared layout protocol. It is not a second Compose-like UI system.

## Ownership

- **WASM guest:** owns the Slint element tree (`Window`, `HorizontalBox`, `VerticalBox`, `Rectangle`, `Text`, `Stretch`, `Button`, `CheckBox`, `Switch`, `ComboBox`, `Slider`, `SpinBox`, `LineEdit`, `TextEdit`, `Image`, `TouchArea`, `ScrollView`, and `ListView`), preferred sizes, stretch factors, z-index, generic widget properties, UI state, and click/event decisions.
- **Generic Slint host:** renders the guest model using Slint-native elements, standard widgets, and layout semantics. `Window` fills the current output; `HorizontalBox`/`VerticalBox`, preferred sizes, and stretch spacers determine placement. Widget properties are carried as typed WIT property values, and widget callbacks are normalized to `widget-event` records. The host does not contain a vehicle-specific layout contract.
- **Native Rust:** owns DRM/KMS scanout, output transforms, touch-coordinate mapping, hit-testing dispatch, transparent source-over composition, and pass-through to Android Auto. Pointer routing is per widget: `consume` (the default for interactive nodes) sends the gesture only to WASM, `pass-through` draws but skips native hit-testing so Android Auto receives the gesture, and `observe` sends it to both. Focus is separate from pointer consumption, so a pass-through input can still be keyboard-focused. Transparent/noninteractive regions remain pass-through.

There is no native UI profile or fallback. If the guest is missing, traps during lifecycle/pointer/tick processing, or has not submitted a valid layout, the overlay is absent and the output continues with native video/black scanout behavior. A widget-event trap disables later widget callbacks but retains the last valid layout, so a Checkbox, Switch, Slider, or other widget cannot remove the video overlay. The generic model has no physical anchor or fixed device-specific surface; output dimensions are runtime inputs.

The WIT protocol also names `Path` for future canvas-compatible drawing. Slint 1.13's software renderer reports `Path` as unsupported, so the host keeps such nodes transparent rather than claiming a rendering fallback. Image nodes instantiate Slint `Image`; loading arbitrary guest-provided image files is intentionally not enabled.

## Guest assets and media contract

The host derives one bounded asset namespace per guest from the sibling `assets/` directory next to
the component file. Guests request `request-font(family, asset-id)` or
`request-asset(image|video, asset-id)` through WIT; they receive only a boolean acceptance result,
never a filesystem path. IDs must be relative normal path components, stay below the guest asset
root, use the expected extension (`ttf`/`otf`, common image formats, or `mp4`/`webm`/`mkv`/`mov`),
and remain under the host byte/count limits. Absolute paths, `..`, symlink escapes, missing files,
unsupported extensions, and oversized files are rejected without a panic.

Accepted fonts are registered by the native software-renderer host before the next frame and are
selected by family. Registration or decode failure keeps the embedded Arial/default family.
Accepted image IDs may be referenced by an Image node's `image-asset` property; the host resolves
and decodes the bytes itself, so WASM cannot open host files. Video IDs are validation-only in this
renderer: Android Auto/video decode remains native, and a future host frame/texture API may expose
decoded frames without giving WASM a path or pretending Slint's software renderer can play video.

## Runtime outputs and guests

Each guest gets the current runtime output list through the existing `wit/ui-state/world.wit` interface and may request an output by id. Descriptors include the physical scanout size, source video size, canonical `main`/`cluster`/`auxiliary` role, video channel when present, output rotation, touch rotation, and touch capability. The host rejects unknown, unavailable, or policy-disallowed ids. A configured default may bind before guest selection; without one, an unbound guest remains inactive until `select-output` succeeds. Ownership conflicts are rejected deterministically (lexicographic guest id wins during rebind), and guest stores remain isolated. Selection only activates the guest; it does not reroute DRM video. Output availability is host truth; guests never access DRM/KMS.

The host validates each layout tree before applying it: one root `Window`, unique ids, existing container parents, finite non-negative preferred sizes/stretch values, and no cycles. A failed guest load/trap/invalid model disables the overlay without substituting a native profile. `ui_wasm_state` is opt-in; native video/output behavior remains the default.
LineEdit and TextEdit nodes get an optional Slint-native on-screen keyboard after a native pointer hit. Keyboard keys are delivered through the normal `widget-event` callback as `key-input` events (letters, digits, backspace, space, and enter); `keyboard-close` hides it. The guest remains responsible for applying the resulting text to its layout state, and non-input layouts never allocate or paint the keyboard.

`ui_wasm_video_overlay = true` opts a decoded video channel into composition for any canonical
display role (`main`, `cluster`, or `auxiliary`) or injected display id selected by `display`. The
host resolves the channel from the SDR role/id, exposes every available runtime output descriptor,
and applies the optional allowlist/default policy. The guest must call `select-output` unless a
configured default binds it; selection activates composition but never changes the channel selected
by the DRM output profile. Until selection and a valid layout exist, the original H.264 is forwarded
unchanged. Runtime and WASM state are isolated per channel, so two video channels cannot share guest
state or dimensions.
Video composition is source-frame based: non-zero rotation or any crop is rejected by configuration
validation instead of silently misrendering. A configured channel can still be processed when no DRM
output opens; external HDMI/AUX scanout remains a separate decoded-frame consumer.

## Touch and pass-through

Native touch code applies the configured touch/output transforms, computes the guest layout hit regions, dispatches the selected `consume` or `observe` element to Slint, and routes `pass-through` plus transparent regions to the Android Auto channel. A gesture is captured on its initial hit-test so dragging outside an interactive region cannot leak or steal a `consume`/`observe` gesture; an `observe` gesture remains forwarded to Android Auto for every report. The visible keyboard rectangle is always `consume`-only. For a decoded video guest, physical touch coordinates use the shared `OutputTransform` inverse mapping into source-frame coordinates; the event is queued only for that channel's WASM instance. Main, cluster, and channels without a mapped input source keep rendering but report touch unsupported and never consume the gesture. AUX DRM touch mapping remains the existing input-channel path. Standalone `ui_only` outputs have no Android Auto channel, so outside touches are ignored.

## Focused checks

The shared `src/ui_layout.rs` tests cover root fill, preferred-size placement by horizontal/vertical stretch, z-order, transparent pass-through, and `consume`/`pass-through`/`observe` policy selection. `src/ui_wasm.rs` tests cover typed standard-widget properties, output-list validation, selection activation, allowlist rejection, deterministic ownership conflicts, isolation, and guest removal lifecycle. The prototype guest imports the same typed `pointer-policy` WIT property. The isolated sibling `../slint-wasm-test` guest exercises the same WIT protocol and selects the first available runtime output. No deployment is part of these checks.
