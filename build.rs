fn main() {
    let manifest = std::path::Path::new("app.manifest")
        .canonicalize()
        .expect("app.manifest missing");
    let manifest_str = manifest.to_string_lossy();
    let clean = manifest_str.strip_prefix("\\\\?\\").unwrap_or(&manifest_str);
    println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}", clean);
    println!("cargo:rerun-if-changed=app.manifest");
}
