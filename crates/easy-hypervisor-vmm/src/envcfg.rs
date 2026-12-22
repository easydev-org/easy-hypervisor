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
/// Uses a small thread-local cache in front of the global table: hot-path callers (UART THR,
/// serial_flush, CMOS trace) invoke this per guest access, and a global Mutex + String hash per call
/// was a measurable per-byte cost on the serial console.
pub fn flag(name: &str) -> bool {
    thread_local! {
        static TL: std::cell::RefCell<Vec<(&'static str, bool)>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    // Named switches are static strings at every call site; intern a leaked copy once per distinct
    // call site name so the TLS cache key is &'static str (no allocation per lookup).
    thread_local! {
        static INTERN: std::cell::RefCell<HashMap<String, &'static str>> = std::cell::RefCell::new(HashMap::new());
    }
    let key: &'static str = INTERN.with(|m| {
        let mut m = m.borrow_mut();
        if let Some(k) = m.get(name) {
            return *k;
        }
        let k: &'static str = Box::leak(name.to_string().into_boxed_str());
        m.insert(name.to_string(), k);
        k
    });
    if let Some(v) = TL.with(|c| c.borrow().iter().find(|(k, _)| *k == key).map(|(_, v)| *v)) {
        return v;
    }
    static CACHE: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let v = {
        // Scope the guard: the lookup and insert must not nest two locks on the same mutex.
        let found = cache.lock().unwrap_or_else(|e| e.into_inner()).get(name).copied();
        match found {
            Some(v) => v,
            None => {
                let v = std::env::var_os(name).is_some();
                cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(name.to_string(), v);
                v
            }
        }
    };
    TL.with(|c| c.borrow_mut().push((key, v)));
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

/// Force a flush on every serial byte (slow; diagnostic for console ordering).
/// Hot path (every console byte): cached in a `OnceLock` so this is one atomic load, not a TLS
/// borrow + linear scan of the thread-local flag table.
pub fn serial_flush() -> bool {
    static B: OnceLock<bool> = OnceLock::new();
    *B.get_or_init(|| flag("EASY_HYPERVISOR_SERIAL_FLUSH"))
}
/// Per-IRQ injection stats diagnostic (`EHYP_IRQ_STATS`). Read on every level assert in `inject_irq`,
/// so cache it in a `OnceLock` like `serial_flush`.
pub fn irq_stats() -> bool {
    static B: OnceLock<bool> = OnceLock::new();
    *B.get_or_init(|| flag("EHYP_IRQ_STATS"))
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
/// Directory holding the hugetlbfs mount used by `[memory] backend = "hugetlbfs"` (default /dev/hugepages).
pub fn hugetlbfs_dir() -> String {
    get("EHYP_HUGETLBFS").unwrap_or_else(|| "/dev/hugepages".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression guard: every environment-variable read in the VMM must go through `envcfg`, never a
    /// bare `std::env::var` / `env::var_os` on a hot path or in a device model. Diagnostics and
    /// escape hatches are enumerated in this one module (see the accessors above); the production code
    /// outside it reads configuration from `MachineConfig` instead.
    #[test]
    fn no_direct_env_reads_outside_envcfg() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        fn walk(d: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(d).unwrap() {
                let p = entry.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                    out.push(p);
                }
            }
        }
        walk(&dir, &mut files);
        let mut offenders = Vec::new();
        for path in files {
            if path.file_name().and_then(|n| n.to_str()) == Some("envcfg.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (sun, line) in text.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                if code.contains("std::env::var") || code.contains("env::var_os") || code.contains("env::var(") {
                    offenders.push(format!("{}:{}: {}", path.file_name().unwrap().to_string_lossy(), sun + 1, line.trim()));
                }
            }
        }
        assert!(offenders.is_empty(), "direct env reads found (route them through envcfg):\n{}", offenders.join("\n"));
    }

    /// Regression guard: the removed device-behaviour A/B switches must not come back as env reads.
    #[test]
    fn removed_behaviour_switches_absent() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let removed = [
            "EASY_HYPERVISOR_NET_LEGACY",
            "EASY_HYPERVISOR_NET_NO_MSIX",
            "EASY_HYPERVISOR_NET_NO_CTRL_VQ",
            "EASY_HYPERVISOR_BLK_LEGACY",
            "EASY_HYPERVISOR_XHCI_8PORTS",
            "EASY_HYPERVISOR_NO_UART",
            "EHYP_NO_COM2",
            "EHYP_NO_RTC_IRQ",
            "EHYP_AHCI_CAP",
            "EHYP_AHCI_VS",
            "EHYP_AHCI_PI",
            "EHYP_AHCI_GHC_AE",
            "EHYP_AHCI_OLD_CMD",
            "EHYP_AHCI_EDGE_IRQ",
            "EHYP_AHCI_TFD",
            "EHYP_AHCI_SSTS0",
        ];
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        walk(&p, out);
                    } else if p.extension().and_then(|x| x.to_str()) == Some("rs")
                        && p.file_name().and_then(|x| x.to_str()) != Some("envcfg.rs")
                    {
                        out.push(p);
                    }
                }
            }
        }
        let mut files = Vec::new();
        walk(&dir, &mut files);
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap_or_default();
            // Strip comment lines: historical comments may mention a removed switch.
            let code: String = text
                .lines()
                .map(|l| l.split("//").next().unwrap_or(""))
                .collect::<Vec<_>>()
                .join("\n");
            for name in removed {
                assert!(
                    !code.contains(name),
                    "{} still references removed switch {name}",
                    f.display()
                );
            }
        }
    }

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
