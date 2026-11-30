use std::env;

// irulescan links the patched Tcl library (see files/irulescan_tcl8.4.6.patch) into the binary.
//   IRULESCAN_TCL_LIB_DIR   directory that holds libtcl-irulescan.a; .cargo/config.toml points it
//                           at the output of files/build-libtcl.sh
//   IRULESCAN_TCL_SHARED    set to 1 to link libtcl-irulescan.so dynamically instead
fn main() {
    for var in ["IRULESCAN_TCL_LIB_DIR", "IRULESCAN_TCL_SHARED"] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    if let Ok(lib_dir) = env::var("IRULESCAN_TCL_LIB_DIR") {
        println!("cargo:rustc-link-search=native={lib_dir}");
        println!("cargo:rerun-if-changed={lib_dir}/libtcl-irulescan.a");
    }
    let shared = env::var("IRULESCAN_TCL_SHARED").map(|v| !v.is_empty() && v != "0").unwrap_or(false);
    if shared {
        println!("cargo:rustc-link-lib=dylib=tcl-irulescan");
    } else {
        println!("cargo:rustc-link-lib=static=tcl-irulescan");
        // what the Tcl objects themselves need. On macOS libm and dlopen are part of libSystem,
        // which is always linked, and files/build-libtcl.sh builds Tcl without CoreFoundation.
        // The target, not the host: this is a build script.
        if env::var("CARGO_CFG_TARGET_OS").map(|os| os != "macos").unwrap_or(true) {
            println!("cargo:rustc-link-lib=m");
            println!("cargo:rustc-link-lib=dl");
        }
    }
}
