//! Fix the host triple at build time. The dependency-free build script emits
//! `XQUA_HOST_TRIPLE` so channel validation never guesses the host.

fn main() {
    let target = std::env::var("TARGET").expect("cargo sets TARGET for build scripts");
    println!("cargo:rustc-env=XQUA_HOST_TRIPLE={target}");
    println!("cargo:rerun-if-changed=build.rs");
}
