//! Generate the easyvm-agent protocol v2 Rust types from `proto/agent.proto`.
//!
//! The `.proto` is the guest agent's own definition (github.com/easydev-org/easyvm-agent), copied
//! verbatim so the wire matches byte-for-byte. prost-build turns it into typed structs; `agent_reverse`
//! uses them. Generate at build time so a `.proto` change is a single source of truth (no hand-edited
//! generated file drifting from the agent).
//!
//! Only the `kvm` (host VMM) build needs the guest-agent protocol; the backend-neutral easyos core
//! does not, so the codegen is skipped when the `kvm` feature is off (prost-build is optional).
fn main() {
    if std::env::var_os("CARGO_FEATURE_KVM").is_none() {
        return;
    }
    println!("cargo:rerun-if-changed=proto/agent.proto");
    prost_build::Config::new()
        .compile_protos(&["proto/agent.proto"], &["proto"])
        .expect("compile easyvm-agent protobuf");
}
