//! Declarative PCI device placement: ONE source of truth for slot, INTx pin and GSI.
//!
//! WHY THIS MODULE EXISTS (MEASURED BUG CLASS): device slot and ACPI `_PRT` used to be two
//! hand-written lists in different places — `br.add(0, N, 0, ..)` in the constructor and
//! `pci_irqs.push((N, 0, GSI))` further down. They drifted twice:
//!
//!   * commit 0ec385e moved the Bochs-VBE stdvga to PCI dev 2 and changed the GPU `_PRT` row to
//!     dev 2 for BOTH display devices, but virtio-gpu still lived at dev 1. BlissOS then logged
//!     `virtio-pci 0000:00:01.0: can't derive routing for PCI INT A / no GSI` and its DRM driver
//!     never got a completion interrupt (black screen).
//!   * the stdvga and the UEFI virtio-blk were both hard-coded at dev 2. Enabling both made the
//!     second `add` shadow the first, so the VGA disappeared from the guest entirely.
//!
//! A plan is built BEFORE any device object exists: every placement is checked once, slots cannot
//! collide, and the `_PRT` rows are DERIVED from the same records. A device therefore cannot be
//! added at a slot the interrupt table does not describe.

use crate::VmmError;

/// One PCI function placement (bus/device/function), e.g. `0:2.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Placement {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

impl Placement {
    pub const fn new(bus: u8, dev: u8, func: u8) -> Self {
        Placement { bus, dev, func }
    }
    /// `0:2.0` — for log/error messages.
    pub fn label(&self) -> String {
        format!("{}:{}.{}", self.bus, self.dev, self.func)
    }
}

/// One planned PCI function: what it is, where it goes, and the legacy INTx line it asserts.
#[derive(Debug, Clone)]
pub struct PlannedPci {
    /// Stable human name (`"virtio-gpu"`, `"ahci"`, `"host-bridge"`). Used in errors and logs.
    pub name: &'static str,
    pub placement: Placement,
    /// GSI for the INTx line, or `None` for MSI-X-only / bridge functions. The `_PRT` row is
    /// emitted only for `Some`, so a function with no line cannot claim a route.
    pub gsi: Option<u32>,
    /// PCI interrupt pin: 1 = INTA .. 4 = INTD (PCI config 0x3d). Only meaningful with `gsi`.
    pub pin: u8,
}

/// The complete PCI function plan for one machine.
#[derive(Debug, Default, Clone)]
pub struct DevicePlan {
    devices: Vec<PlannedPci>,
}

impl DevicePlan {
    pub fn new() -> Self {
        DevicePlan::default()
    }

    /// Plan a function at `placement`. Fails — loudly, with both names — if the slot is taken.
    /// A duplicate used to be a silent shadow (the first device won, the second vanished from the
    /// guest); it is now a construction error naming both devices.
    pub fn place(
        &mut self,
        name: &'static str,
        placement: Placement,
        gsi: Option<u32>,
        pin: u8,
    ) -> Result<(), VmmError> {
        if let Some(existing) = self.devices.iter().find(|d| d.placement == placement) {
            return Err(VmmError::Load(format!(
                "PCI placement conflict at {}: '{}' and '{}' both want this slot",
                placement.label(),
                existing.name,
                name
            )));
        }
        self.devices.push(PlannedPci {
            name,
            placement,
            gsi,
            pin,
        });
        Ok(())
    }

    /// Plan a function with a legacy INTx line (the common case).
    pub fn place_intx(
        &mut self,
        name: &'static str,
        placement: Placement,
        gsi: u32,
    ) -> Result<(), VmmError> {
        self.place(name, placement, Some(gsi), 1)
    }

    /// Drop every legacy INTx route (GSI + pin) from the plan. Used when the `[irq]` policy keeps
    /// INTx fallback disabled: no `_PRT` rows and no config 0x3c/0x3d lines are advertised.
    pub fn clear_intx(&mut self) {
        for d in self.devices.iter_mut() {
            d.gsi = None;
            d.pin = 0;
        }
    }

    /// The placement planned for `name`.
    pub fn find(&self, name: &str) -> Option<Placement> {
        self.devices
            .iter()
            .find(|d| d.name == name)
            .map(|d| d.placement)
    }

    /// The placement planned for `name`, or an error. Constructors call this right before they add
    /// the device object, so a plan that forgot the device fails at build time with a sentence
    /// instead of a guest that boots without it.
    pub fn require(&self, name: &str) -> Result<Placement, VmmError> {
        self.find(name).ok_or_else(|| {
            VmmError::Load(format!(
                "internal: no PCI placement planned for '{name}' (plan: {:?})",
                self.devices.iter().map(|d| d.name).collect::<Vec<_>>()
            ))
        })
    }

    /// ACPI `_PRT` rows derived from the plan: `(device, pin-1, gsi)` for every planned function
    /// that asserts a legacy line. This is the ONLY producer of the table, so the route can never
    /// name a slot the device does not occupy.
    pub fn prt(&self) -> Vec<(u8, u8, u32)> {
        self.devices
            .iter()
            .filter_map(|d| {
                let gsi = d.gsi?;
                // ACPI pins are 0-based (INTA = 0); PCI config 0x3d is 1-based.
                let pin = d.pin.saturating_sub(1).min(3);
                Some((d.placement.dev, pin, gsi))
            })
            .collect()
    }

    /// Every planned function, for logging/diagnostics.
    pub fn entries(&self) -> &[PlannedPci] {
        &self.devices
    }

    /// Slot numbers in use, so a constructor can pick a free one for an optional device.
    pub fn used_slots(&self) -> Vec<u8> {
        self.devices.iter().map(|d| d.placement.dev).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_slot_is_rejected_with_both_names() {
        let mut p = DevicePlan::new();
        p.place("virtio-blk", Placement::new(0, 2, 0), Some(15), 1)
            .expect("first placement");
        let err = p
            .place("vga", Placement::new(0, 2, 0), Some(16), 1)
            .expect_err("second placement on the same slot must fail");
        let msg = err.to_string();
        assert!(msg.contains("virtio-blk"), "names the occupant: {msg}");
        assert!(msg.contains("vga"), "names the newcomer: {msg}");
        assert!(msg.contains("0:2.0"), "names the slot: {msg}");
    }

    #[test]
    fn prt_is_derived_from_the_plan_only() {
        let mut p = DevicePlan::new();
        // A bridge with no INTx line must not produce a _PRT row.
        p.place("host-bridge", Placement::new(0, 0, 0), None, 0).unwrap();
        p.place_intx("virtio-gpu", Placement::new(0, 1, 0), 16).unwrap();
        p.place_intx("virtio-blk", Placement::new(0, 2, 0), 15).unwrap();
        let prt = p.prt();
        assert_eq!(prt, vec![(1, 0, 16), (2, 0, 15)], "pins are 0-based INTA");
        // The GPU row names the slot the GPU is actually planned at — the BlissOS bug was a row
        // that said dev 2 while virtio-gpu lived at dev 1.
        assert_eq!(p.require("virtio-gpu").unwrap(), Placement::new(0, 1, 0));
    }

    #[test]
    fn require_reports_a_missing_device() {
        let p = DevicePlan::new();
        let err = p.require("virtio-gpu").expect_err("nothing planned");
        assert!(err.to_string().contains("virtio-gpu"));
    }
}
