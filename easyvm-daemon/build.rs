//! Generate the easyvm-agent protocol v2 Rust types from `proto/agent.proto` (the guest agent's own
//! definition, copied verbatim so the wire matches byte-for-byte). `agent_reverse` uses the generated
//! structs to speak the reverse channel. protoc is vendored so no system protobuf-compiler is needed.
fn main() {
    println!("cargo:rerun-if-changed=proto/agent.proto");
    // Point prost-build at the vendored protoc binary instead of a system one.
    if std::env::var_os("PROTOC").is_none() {
        if let Ok(p) = protoc_bin_vendored::protoc_bin_path() {
            std::env::set_var("PROTOC", p);
        }
    }
    prost_build::Config::new()
        .compile_protos(&["proto/agent.proto"], &["proto"])
        .expect("compile easyvm-agent protobuf");
}
