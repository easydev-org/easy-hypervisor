//! ICH9 / PIIX3 legacy PCI INTx (PIRQ) routing model, matching qemu's q35 and i440fx.
//!
//! WHY THIS MODULE EXISTS: PCI INTx on a PC is not a fixed GSI per device. Each function's INTx
//! pin is swizzled onto one of the south bridge's PIRQ lines (q35: PIRQ E-H for slots 0..24, PIRQ
//! A-D for slots 25..31; i440fx/PIIX: PIRQ A-D via `(slot - 1 + intx) & 3`), and the south bridge
//! then routes each PIRQ to:
//!   * the in-kernel IOAPIC / APIC as **GSI 16 + pirq** (q35: PIRQ A=16 .. H=23), and
//!   * the 8259 PIC as the ISA IRQ programmed in `PIRQ[A-D]_ROUT` (LPC config 0x60..0x63) and
//!     `PIRQ[E-H]_ROUT` (0x68..0x6B), with bit 7 = 1 disabling the PIC route.
//! ACPI `_PRT` mirrors this: `_PIC(0)` (PIC mode) returns LNK[A-H] link devices whose `_CRS`
//! reports the active ISA IRQ from those config bytes (and `_SRS` writes them back); `_PIC(1)`
//! (APIC mode) returns the static GSI 16..23. `0x3c` in PCI config is then a normal R/W register
//! whose firmware-written value matches the real PIC route.
//!
//! Before this model every device carried a static GSI constant (AHCI=11, GPU=16, ...). SeaBIOS
//! writes its own PIRQ table (AHCI -> ISA IRQ 10) into both LPC config and device config 0x3c, so
//! a guest that trusts 0x3c waited on IRQ 10 while the device actually raised GSI 11 (the PR #1
//! ReactOS/Hurd regression). Routing through the real PIRQ registers removes that mismatch.

/// Which south-bridge PIRQ scheme the machine uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// ICH9 LPC (q35): 8 PIRQ lines A-H, slots 0..24 swizzle to PIRQ E-H (`(slot + intx)%4+4`).
    Ich9,
    /// PIIX3/PIIX4 (i440fx): 4 PIRQ lines A-D, `(slot - 1 + intx) & 3`.
    Piix,
}

/// Number of PIRQ lines exposed by ICH9.
pub const MAX_PIRQS: usize = 8;
/// PIRQ 0 (A) maps to GSI 16 in APIC mode; PIRQ 7 (H) maps to GSI 23.
pub const APIC_GSI_BASE: u32 = 16;
/// `PIRQx_ROUT` bit 7: when set the PIC route for that PIRQ is disabled (qemu reset default).
pub const ROUT_DISABLED: u8 = 0x80;
/// `PIRQx_ROUT` low nibble: ISA IRQ number for PIC mode.
pub const ROUT_IRQ_MASK: u8 = 0x0f;

/// ICH9 q35 swizzle: which PIRQ (0..7 = A..H) a function's INTx pin (`intx` 0..3 = INTA..D) uses.
///
/// qemu `ich9_cc_init` initialises every slot to `(slot + intx) % 4 + 4` and `ich9_cc_update`
/// only overrides slots 25..31 from D25IR..D31IR (reset default 0x3210 -> A,B,C,D). Slots 0..24
/// therefore use PIRQ E-H, and slot 0x1f (LPC) lands on PIRQ E..H; our devices live in 2..18, all
/// on the `(slot + intx) % 4 + 4` path.
pub fn ich9_pirq(slot: u8, intx: u8) -> u8 {
    if slot >= 25 {
        // D25IR..D31IR reset value 0x3210 packs INTx0..3 as nibbles 0,1,2,3 (PIRQ A-D).
        intx & 3
    } else {
        (slot.wrapping_add(intx) % 4) + 4
    }
}

/// PIIX3/PIIX4 swizzle (`pc_pci_slot_get_pirq`): `(slot - 1 + intx) & 3`.
pub fn piix_pirq(slot: u8, intx: u8) -> u8 {
    slot.wrapping_sub(1).wrapping_add(intx) & 3
}

/// Swizzle with the selected south-bridge scheme.
pub fn pirq_for(scheme: Scheme, slot: u8, intx: u8) -> u8 {
    match scheme {
        Scheme::Ich9 => ich9_pirq(slot, intx),
        Scheme::Piix => piix_pirq(slot, intx),
    }
}

/// The PIRQ routing registers (`PIRQ[A-D]_ROUT` 0x60..=0x63 and `PIRQ[E-H]_ROUT` 0x68..=0x6B).
/// ICH9 has all 8; PIIX3/PIIX4 only A-D.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PirqRegs {
    pub route: [u8; MAX_PIRQS],
}

impl Default for PirqRegs {
    fn default() -> Self {
        Self::new()
    }
}

impl PirqRegs {
    /// qemu reset state: every route byte is `ICH9_LPC_PIRQ_ROUT_DEFAULT` (0x80), i.e. PIC routing
    /// disabled until firmware/OS programs the registers.
    pub const fn new() -> Self {
        PirqRegs {
            route: [ROUT_DISABLED; MAX_PIRQS],
        }
    }

    /// Read a routing register by PIRQ index (0..7 = A..H).
    pub fn get(&self, pirq: usize) -> Option<u8> {
        self.route.get(pirq).copied()
    }

    /// Write a routing register by PIRQ index.
    pub fn set(&mut self, pirq: usize, val: u8) -> bool {
        match self.route.get_mut(pirq) {
            Some(slot) => {
                *slot = val;
                true
            }
            None => false,
        }
    }

    /// ISA IRQ for PIC mode, or `None` when the route is disabled (bit 7 set).
    pub fn pic_irq(&self, pirq: usize) -> Option<u8> {
        let v = self.route.get(pirq).copied()?;
        if v & ROUT_DISABLED != 0 {
            None
        } else {
            Some(v & ROUT_IRQ_MASK)
        }
    }

    /// APIC-mode GSI for a PIRQ: always `16 + pirq` regardless of the PIC route byte.
    pub fn apic_gsi(pirq: usize) -> u32 {
        APIC_GSI_BASE + pirq as u32
    }

    pub fn snapshot(&self) -> [u8; MAX_PIRQS] {
        self.route
    }

    pub fn restore(&mut self, b: &[u8]) -> bool {
        if b.len() < MAX_PIRQS {
            return false;
        }
        self.route.copy_from_slice(&b[..MAX_PIRQS]);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn q35_swizzle_matches_qemu_cc_init_and_prt_rotation() {
        // qemu q35: slot2 INTA -> LNKE (PIRQ 4), slot3 INTA -> LNKF (5), slot4 INTA -> LNKG?... check
        // qemu build_q35_routing_table: slot i uses name[3]='E'+(i&3):
        //   slot0 -> E, slot1 -> F, slot2 -> G, slot3 -> H, slot4 -> E, ...
        // i.e. (slot + intx) % 4 + 4: slot2 INTA -> (2)%4+4 = 6 (G); slot4 INTA -> 4 (E).
        assert_eq!(ich9_pirq(2, 0), 6);
        assert_eq!(ich9_pirq(3, 0), 7);
        assert_eq!(ich9_pirq(4, 0), 4);
        assert_eq!(ich9_pirq(5, 0), 5);
        assert_eq!(ich9_pirq(6, 0), 6);
        assert_eq!(ich9_pirq(7, 0), 7);
        // Pin rotation: slot 2 INTB -> (2+1)%4+4 = 7 (H).
        assert_eq!(ich9_pirq(2, 1), 7);
        // Slot 0x1f (LPC, no INTx normally): qemu's PRT maps it to LNKA..D (PIRQ A-D).
        assert_eq!(ich9_pirq(0x1f, 0), 0);
        assert_eq!(ich9_pirq(0x1f, 3), 3);
    }

    #[test]
    fn piix_swizzle_matches_pc_pci_slot_get_pirq() {
        // qemu pc_piix: slot_addend = slot - 1; (intx + slot_addend) & 3.
        assert_eq!(piix_pirq(4, 0), 3); // AHCI on i440fx -> PIRQ D (SeaBIOS pci_irqs[3]=11)
        assert_eq!(piix_pirq(2, 0), 1); // transport slot 2 -> PIRQ B
        assert_eq!(piix_pirq(3, 0), 2);
        assert_eq!(piix_pirq(1, 0), 0);
    }

    #[test]
    fn route_defaults_disable_pic_and_mask_irq() {
        let mut r = PirqRegs::new();
        for p in 0..MAX_PIRQS {
            assert_eq!(r.get(p), Some(0x80));
            assert_eq!(r.pic_irq(p), None, "reset route disables PIC delivery");
        }
        // SeaBIOS q35 init writes 10,10,11,11 to A-D and E-H.
        for (p, v) in [10u8, 10, 11, 11, 10, 10, 11, 11].into_iter().enumerate() {
            assert!(r.set(p, v));
            assert_eq!(r.pic_irq(p), Some(v));
        }
        // Bit 7 disables; low nibble carries only the 4 valid ISA IRQ bits.
        r.set(0, 0x80 | 0x0b);
        assert_eq!(r.pic_irq(0), None);
        r.set(0, 0x1a);
        assert_eq!(r.pic_irq(0), Some(0x0a));
        assert!(!r.set(8, 0));
    }

    #[test]
    fn apic_gsi_is_pirq_plus_16() {
        assert_eq!(PirqRegs::apic_gsi(0), 16);
        assert_eq!(PirqRegs::apic_gsi(4), 20); // PIRQ E (AHCI slot 4 INTA on q35)
        assert_eq!(PirqRegs::apic_gsi(7), 23);
    }

    #[test]
    fn snapshot_roundtrip() {
        let mut r = PirqRegs::new();
        r.set(4, 10);
        let b = r.snapshot();
        let mut r2 = PirqRegs::new();
        assert!(r2.restore(&b));
        assert_eq!(r2.get(4), Some(10));
        assert!(!r2.restore(&b[..4]));
    }
}
