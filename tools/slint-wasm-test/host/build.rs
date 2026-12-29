use std::path::PathBuf;

fn main() {
    let ui = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../ui/vehicle_status.slint");
    let config = slint_build::CompilerConfiguration::new()
        .embed_resources(slint_build::EmbedResourcesKind::EmbedForSoftwareRenderer);
    slint_build::compile_with_config(ui, config)
        .expect("failed to compile ui/vehicle_status.slint");
    println!("cargo:rerun-if-changed=../../../ui/vehicle_status.slint");
    println!("cargo:rerun-if-changed=../wit/ui-state.wit");
}
