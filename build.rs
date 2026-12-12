fn main() {
    let config = slint_build::CompilerConfiguration::new()
        .with_edition((1, 19))
        .with_style("fluent".into())
        .with_bundled_translations("translations")
        .embed_resources(slint_build::EmbedResourcesKind::EmbedFiles);
    println!("cargo:rerun-if-changed=translations");
    slint_build::compile_with_config("ui/main.slint", config).expect("compile SSH Snap interface");
}
