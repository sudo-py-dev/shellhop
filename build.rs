fn main() {
    let config = slint_build::CompilerConfiguration::new()
        .with_edition((1, 19))
        .with_style("fluent".into())
        .with_bundled_translations("translations")
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    // The UI tests find controls by their accessibility labels, which needs debug info.
    let config = if std::env::var("PROFILE").as_deref() == Ok("debug") {
        config.with_debug_info(true)
    } else {
        config
    };
    println!("cargo:rerun-if-changed=translations");
    slint_build::compile_with_config("ui/main.slint", config).expect("compile Shellhop interface");
}
