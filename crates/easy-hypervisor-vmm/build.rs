//! Build script: no generated code. The reverse `easyvm-agent` protobuf protocol (and its
//! `agent-protocol` feature / prost-build dependency) was removed; guest control now runs over
//! evio-channel EVRP (see `src/evio_evrp.rs`).
fn main() {}
