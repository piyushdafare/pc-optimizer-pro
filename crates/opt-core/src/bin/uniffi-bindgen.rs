//! CLI binary target for generating UniFFI foreign-language bindings (e.g., Kotlin).

fn main() {
    uniffi::uniffi_bindgen_main();
}
