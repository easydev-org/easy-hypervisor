//! x86_64 machine constructors: the `pc` (q35/i440fx, UEFI/BIOS) machine and the `microvm`/`firecracker`
//! direct-kernel machine. Re-exported as `crate::machine_pc` / `crate::machine_create` so the shared
//! code and the CLI keep their historical paths on x86_64 builds.

#[path = "create.rs"]
pub mod machine_create;
#[path = "pc.rs"]
pub mod machine_pc;
#[path = "ap.rs"]
pub mod ap;
#[path = "run.rs"]
pub mod run;
