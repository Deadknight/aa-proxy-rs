//! Prototype-only demo: run the WASM UI-state guest, apply its deterministic
//! updates through the narrow host adapter, and render the existing
//! `ui/vehicle_status.slint` component offscreen with Slint's software renderer.

use anyhow::{anyhow, Context, Result};
use slint_wasm_test_host::ui_engine::UiEngine;
use slint_wasm_test_host::{WasmUiStateScript, DEFAULT_GUEST_WASM};
use std::path::PathBuf;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut guest: Option<PathBuf> = None;
    let mut ticks: u32 = 3;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--ticks" => {
                let value = args
                    .next()
                    .ok_or_else(|| anyhow!("--ticks needs a value"))?;
                ticks = value.parse().context("invalid --ticks value")?;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: slint-wasm-test-host [--ticks N] [guest.wasm]\n\
                     Default guest: {DEFAULT_GUEST_WASM}\n\
                     PROTOTYPE ONLY: no production WASM/UI bridge is installed."
                );
                return Ok(());
            }
            other => guest = Some(PathBuf::from(other)),
        }
    }

    let guest = guest.unwrap_or_else(|| PathBuf::from(DEFAULT_GUEST_WASM));
    println!(
        "[prototype] loading WASM UI-state guest: {}",
        guest.display()
    );

    let mut script = WasmUiStateScript::load(&guest)
        .with_context(|| format!("load guest component {}", guest.display()))?;
    let mut ui = UiEngine::new(420, 132).context("create offscreen Slint overlay")?;

    script.on_create().context("call guest on-create")?;
    apply_and_report("on-create", &script, &mut ui)?;

    for tick in 0..ticks {
        script.on_tick(tick).context("call guest on-tick")?;
        apply_and_report(&format!("tick {tick}"), &script, &mut ui)?;
    }

    script.on_destroy().context("call guest on-destroy")?;
    let adapter = script.adapter();
    println!(
        "[prototype] on-destroy reset state: speed={:?} rpm={:?} temp={:?} gear={:?} park={} updates={}",
        adapter.speed_kph(),
        adapter.rpm(),
        adapter.temperature_c(),
        adapter.gear(),
        adapter.parking_brake(),
        adapter.applied_updates(),
    );

    println!("[prototype] done (test harness only; production paths untouched)");
    Ok(())
}

fn apply_and_report(label: &str, script: &WasmUiStateScript, ui: &mut UiEngine) -> Result<()> {
    let adapter = script.adapter();
    adapter.apply_to(ui);
    let frame = ui.render();
    let pixels = frame.rgba_premultiplied_bytes();
    let visible = pixels.chunks_exact(4).filter(|pixel| pixel[3] != 0).count();

    println!(
        "[prototype] {label}: speed={:?} rpm={:?} temp={:?} gear={:?} park={} status={:?} updates={} frame={}x{} visible_pixels={}",
        adapter.speed_kph(),
        adapter.rpm(),
        adapter.temperature_c(),
        adapter.gear(),
        adapter.parking_brake(),
        adapter.status_text(),
        adapter.applied_updates(),
        frame.width,
        frame.height,
        visible,
    );
    if visible == 0 {
        return Err(anyhow!(
            "Slint rendered no visible pixels for state {label}"
        ));
    }
    Ok(())
}
