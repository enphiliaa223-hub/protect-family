fn main() {
    slint_build::compile("ui/app.slint").expect("Slint UI build failed");
    println!("cargo:rerun-if-changed=ui");
}
