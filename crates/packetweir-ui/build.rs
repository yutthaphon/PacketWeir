fn main() {
    println!("cargo:rerun-if-changed=../../ui/dist");
    if std::env::var_os("CARGO_FEATURE_CUSTOM_PROTOCOL").is_some() {
        let dist_index = std::path::Path::new("../../ui/dist/index.html");
        assert!(
            dist_index.exists(),
            "Missing frontend bundle at '../../ui/dist/index.html'. Run 'pnpm --dir ui build' before building packetweir-ui with custom-protocol."
        );
    }
    tauri_build::build();
}
