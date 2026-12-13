//! Centralised, cached access to the `EASY_HYPERVISOR_*` environment switches.
//!
//! Why a module: env reads used to be scattered across ~10 files, most calling `std::env::var_os`
//! directly. `var_os` takes the process environment lock and walks the environment, which is far too
//! heavy to run on the I/O hot path (the UART is probed on every serial character, the CMOS on every
//! RTC access, ...). A couple of call sites already cached locally with their own `OnceLock`; the rest
//! did not, so the same switch was cheap in one place and expensive in another.
//!
//! This module makes the rule uniform: EVERY `EASY_HYPERVISOR_*` read goes through [`flag`] (boolean
//! presence) or [`get`] (string value), each memoised in a `OnceLock`. Call sites ask by name; the
//! cache is keyed by name, so repeated reads are a single atomic load and the environment is read at
//! most once per variable for the life of the process. This is also the single place to look to see
//! every debug/escape switch the VMM honours.
//!
//! These are DIAGNOSTIC escape hatches (e.g. `EASY_HYPERVISOR_NO_UART`, `EASY_HYPERVISOR_BLK_SYNC`)
//! used to A/B a hypothesis on one host. They are not the configuration surface — real options are
//! `MachineConfig` fields. See `dbg_env` in lib.rs for the debug-only subset.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Boolean presence of `name` (`var_os(name).is_some()`), cached for the process lifetime.
pub fn flag(name: &str) -> bool {
    static CACHE: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(name) {
        return *v;
    }
    let v = std::env::var_os(name).is_some();
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(name.to_string(), v);
    v
}

/// The string value of `name` (empty/missing -> `None`), cached for the process lifetime.
pub fn get(name: &str) -> Option<String> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(name) {
        return v.clone();
    }
    let v = std::env::var(name).ok();
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(name.to_string(), v.clone());
    v
}

// ---- named accessors for the switches read on hot paths or from several places ----------------

/// Disable the modelled 8250 UART on the PIO bus (diagnostic).
pub fn no_uart() -> bool {
    flag("EASY_HYPERVISOR_NO_UART")
}
/// Force a flush on every serial byte (slow; diagnostic for console ordering).
pub fn serial_flush() -> bool {
    flag("EASY_HYPERVISOR_SERIAL_FLUSH")
}
/// Trace CMOS index writes (diagnostic).
pub fn cmos_trace() -> bool {
    flag("EASY_HYPERVISOR_CMOSTR")
}
/// Trace CMOS data writes (diagnostic).
pub fn cmos_write_trace() -> bool {
    flag("EASY_HYPERVISOR_CMOSW")
}
/// Force virtio-blk to service requests inline (synchronous) instead of via the io_uring worker.
pub fn blk_sync() -> bool {
    flag("EASY_HYPERVISOR_BLK_SYNC")
}
/// Disable io_uring for virtio-blk entirely.
pub fn no_uring() -> bool {
    flag("EHYP_NO_URING")
}
/// Steady timer tick (ms) if the debugging escape hatch is set.
pub fn timer_tick() -> Option<String> {
    get("EASY_HYPERVISOR_TIMER_TICK")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_and_get_are_stable_and_cached() {
        // A name we set ourselves; presence flips the boolean, missing yields None for get().
        std::env::set_var("EHYP_ENVCFG_TEST_FLAG", "1");
        assert!(flag("EHYP_ENVCFG_TEST_FLAG"));
        assert_eq!(get("EHYP_ENVCFG_TEST_FLAG").as_deref(), Some("1"));
        // A name that is not set.
        std::env::remove_var("EHYP_ENVCFG_TEST_ABSENT");
        assert!(!flag("EHYP_ENVCFG_TEST_ABSENT"));
        assert_eq!(get("EHYP_ENVCFG_TEST_ABSENT"), None);
        // Second read is served from the cache (mutating the env does not change the answer).
        std::env::remove_var("EHYP_ENVCFG_TEST_FLAG");
        assert!(flag("EHYP_ENVCFG_TEST_FLAG"), "cached true despite removal");
    }
}
