# WASM UI layout architecture

The optional `slint-ui-wasm-state` path uses one shared layout protocol. It is not a second Compose-like UI system.

## Ownership

- **WASM guest:** owns the Slint element tree (`Window`, `HorizontalBox`, `VerticalBox`, `Rectangle`, `Text`, `Stretch`, `Button`, `CheckBox`, `Switch`, `ComboBox`, `Slider`, `SpinBox`, `LineEdit`, `TextEdit`, `Image`, `TouchArea`, `ScrollView`, and `ListView`), preferred sizes, stretch factors, z-index, generic widget properties, UI state, and click/event decisions.
- **Generic Slint host:** renders the guest model using Slint-native elements, standard widgets, and layout semantics. `Window` fills the current output; `HorizontalBox`/`VerticalBox`, preferred sizes, and stretch spacers determine placement. Widget properties are carried as typed WIT property values, and widget callbacks are normalized to `widget-event` records. The host does not contain a vehicle-specific layout contract.
- **Native Rust:** owns DRM/KMS scanout, output transforms, touch-coordinate mapping, hit-testing dispatch, transparent source-over composition, and pass-through to Android Auto. Only interactive guest elements consume a touch; transparent/noninteractive regions remain pass-through.

There is no native UI profile or fallback. If the guest is missing, traps, or has not submitted a valid layout, the overlay is absent and the output continues with native video/black scanout behavior. The generic model has no physical anchor or fixed device-specific surface; output dimensions are runtime inputs.

The WIT protocol also names `Path` for future canvas-compatible drawing. Slint 1.13's software renderer reports `Path` as unsupported, so the host keeps such nodes transparent rather than claiming a rendering fallback. Image nodes instantiate Slint `Image`; loading arbitrary guest-provided image files is intentionally not enabled.

## Runtime outputs and guests

Each guest gets the current runtime output list through the existing `wit/ui-state/world.wit` interface and may request an output by id. The host rejects unknown/unavailable ids, keeps the selected binding when possible, and rebinds guests to an available output after output changes. Multiple guests may bind one output; host composition sorts those guests by z-index before scanout. Output availability is host truth; guests never access DRM/KMS.

The host validates each layout tree before applying it: one root `Window`, unique ids, existing container parents, finite non-negative preferred sizes/stretch values, and no cycles. A failed guest load/trap/invalid model disables the overlay without substituting a native profile. `ui_wasm_state` is opt-in; native video/output behavior remains the default.

## Touch and pass-through

Native touch code applies the configured touch/output transforms, computes the guest layout hit regions, dispatches only the selected interactive element to Slint, and routes the rest to the Android Auto channel. A gesture is captured on its initial hit-test so dragging outside an interactive region cannot leak or steal the gesture. Standalone `ui_only` outputs have no Android Auto channel, so outside touches are ignored.

## Focused checks

The shared `src/ui_layout.rs` tests cover root fill, preferred-size placement by horizontal/vertical stretch, z-order, and noninteractive pass-through. `src/ui_wasm.rs` tests cover typed standard-widget properties, output-list validation, selection, z-order composition, and rebinding when an output disappears. The isolated sibling `../slint-wasm-test` guest exercises the same WIT protocol and selects the first available runtime output. No deployment is part of these checks.
