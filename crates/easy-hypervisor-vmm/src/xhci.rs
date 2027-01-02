//! A minimal but functional xHCI (USB 3.0) host controller with two USB HID devices behind its root
//! hub ports: a boot-protocol keyboard and an absolute-pointer tablet. This is the input path macOS
//! and Windows actually use — they load only USB HID drivers (IOHIDFamily / usbhid, USBXHCI.SYS) and
//! NOT PS/2 — so an emulated i8042 cannot deliver input to them. qemu's reference VM attaches
//! `usb-kbd` + `usb-tablet` to `qemu-xhci`; this module reproduces that device so ehyp can type into
//! a macOS login window / Windows OOBE.
//!
//! SCOPE (deliberately the qemu-xhci + usb-hid shape, not a general USB stack):
//!   * PCI identity: 1B36:000D (qemu-xhci), class 0C:03:30 (USB / xHCI / USB3 host). MSI capable.
//!   * BAR0: the xHCI MMIO register file (CAPLENGTH..), operational registers, port registers, and the
//!     doorbell array, laid out exactly as xHCI 1.1 §5 so Linux/macOS/Windows' xHCI drivers bind.
//!   * Command ring: Enable Slot, Disable Slot, Address Device, Configure Endpoint, Get Descriptor,
//!     Reset Device, Set Dequeue Pointer — enough to enumerate the two HID devices.
//!   * Event ring: Command Completion, Port Status Change, and Transfer events; MSI on the interrupter.
//!   * USB devices: a boot keyboard (EP0 control + EP1 interrupt-IN, HID boot subclass) and an absolute
//!     tablet (EP0 + EP1 interrupt-IN). Control GET_DESCRIPTOR returns real device/config/report
//!     descriptors; interrupt-IN transfers return queued HID reports.
//!
//! Input is fed from the neutral queue in `crate::input` (`input::XHCI_HID`): the daemon pushes
//! key/mouse events via `input::inject_hid_event`, the run loop drains them into the device through
//! `poll_hid`, and pending interrupt-IN TRBs are completed with the report bytes via DMA into guest
//! memory. This mirrors virtio-input's event flow but over xHCI.

use crate::hv::GuestMem;
use crate::virtio_pci_common::{MsixEntry, msix_bar_read, msix_bar_write};
use crate::pci::{Bar, PciDevice, PciDeviceInfo};

// --- PCI ---------------------------------------------------------------------------------------
const XHCI_VENDOR: u16 = 0x1B36; // Red Hat / qemu
const XHCI_DEVICE: u16 = 0x000D; // qemu-xhci

// --- Register offsets (xHCI 1.1 §5) ------------------------------------------------------------
const CAPLENGTH_OFF: u64 = 0x00;
const HCIVERSION_OFF: u64 = 0x02;
const HCSPARAMS1_OFF: u64 = 0x04;
const HCSPARAMS2_OFF: u64 = 0x08;
const HCSPARAMS3_OFF: u64 = 0x0c;
const HCCPARAMS1_OFF: u64 = 0x10;
const DBOFF_OFF: u64 = 0x14;
const RTSOFF_OFF: u64 = 0x18;
const HCCPARAMS2_OFF: u64 = 0x1c;

// Operational registers are at CAPLENGTH (0x40 here) from BAR0 base.
const OP_USBCMD: u64 = 0x00;
const OP_USBSTS: u64 = 0x04;
const OP_PAGESIZE: u64 = 0x08;
const OP_DNCTRL: u64 = 0x14;
const OP_CRCR: u64 = 0x18;
const OP_DCBAAP: u64 = 0x30;
const OP_CONFIG: u64 = 0x38;
const OP_PORTS: u64 = 0x400; // port register set base (relative to operational base)
const PORT_REGSZ: u64 = 0x10; // PORTSC..PORTPMSC..PORTLI..PORTHLPMC

const DBOFF_VALUE: u32 = 0x2000; // doorbell array offset from BAR0 base
// qemu-xhci reports RTSOFF = 0x1000 (traced: cap 0x18 reads 0x00001000). Ours used 0x3000; macOS reads
// this register and derives the runtime/interrupter window from it, so match qemu exactly.
const RTSOFF_VALUE: u32 = 0x1000; // runtime register space offset (qemu parity)

const CAPLENGTH_VALUE: u8 = 0x40;
const OP_BASE: u64 = CAPLENGTH_VALUE as u64;
// Stick with 2 ports: MEASURED, expanding to qemu's 8-root-port layout (HID on USB2 ports 5/6) raised
// macOS's enumeration-failure count 62 -> 140 because macOS then also walks the six EMPTY ports. The
// xECP caps below still describe a USB2/USB3 split like qemu, but the controller only implements the
// port window it actually populates.
// qemu-xhci exposes 8 root ports (4 USB3 + 4 USB2) and attaches its usb-kbd/usb-tablet to USB2
// ports 5 and 6. MEASURED from qemu's trace (q26-trace.log): its macOS walks ALL EIGHT ports
// (port_write 0x200 = Port Reset on ports 1..8), and only AFTER that second pass does it issue
// 'ep_kick slotid 1, epid 3' / 'ep_kick slotid 2, epid 3' and start the 14,604 EP3 transfers that
// make the HID pipe live. ehyp only implements 2 ports, so macOS only ever sees 2 and never runs
// that second pass. An earlier attempt at 8 ports raised 'enumeration failed' 62 -> 140, but that was
// BEFORE the xECP supported-protocol caps were corrected to qemu's traced values; with enumeration
// failures now at 0 the 8-port layout is being re-tested (EASY_HYPERVISOR_XHCI_8PORTS).
const MAX_PORTS_SLOTS: u8 = 8;

const MAX_SLOTS: u8 = 64; // qemu-xhci parity (macOS writes CONFIG MaxSlotsEn=0x40=64)
// qemu-xhci reports MaxIntrs = 16 (traced: HCSPARAMS1 = 0x08001040 -> MaxPorts 8 | MaxIntrs 16 |
// MaxSlots 64). Ours was 3 (just enough for AppleUSBXHCI's "3 are required" message); 16 is a superset
// and matches what macOS is told on qemu.
const MAX_INTRS: u8 = 16;

// USBCMD bits
const CMD_RUN: u32 = 1 << 0;
const CMD_HCRST: u32 = 1 << 1;
/// Command Ring Control Register bits (xHCI 1.1 §5.4.5).
    #[cfg(test)]
const CRCR_RCS: u64 = 1 << 0; // Ring Cycle State
const CRCR_CS: u64 = 1 << 1;  // Command Stop
const CRCR_CA: u64 = 1 << 2;  // Command Abort
const CRCR_CRR: u64 = 1 << 3; // Command Ring Running
/// Command Completion Event completion codes (xHCI 1.1 §6.4.1).
const CC_CMD_RING_STOP: u32 = 24;
const CC_CMD_ABORTED: u32 = 25;
// USBSTS bits
const STS_HCH: u32 = 1 << 0; // halted
const STS_HSE: u32 = 1 << 2; // host system error
const STS_EINT: u32 = 1 << 3; // event interrupt
const STS_PCD: u32 = 1 << 4; // port change detect

// PORTSC bits
const PORTSC_CCS: u32 = 1 << 0; // current connect status
const PORTSC_PED: u32 = 1 << 1; // port enabled
const PORTSC_PR: u32 = 1 << 4; // port reset
const PORTSC_PLS_SHIFT: u32 = 5; // port link state (bits 5..8)
const PORTSC_PP: u32 = 1 << 9; // port power
const PORTSC_SPEED_SHIFT: u32 = 10; // port speed (bits 10..13)
const PORTSC_CSC: u32 = 1 << 17; // connect status change
const PORTSC_PEC: u32 = 1 << 18; // port enabled change
const PORTSC_WRC: u32 = 1 << 19; // warm port reset change
const PORTSC_OCC: u32 = 1 << 20; // over-current change
const PORTSC_PRC: u32 = 1 << 21; // port reset change
const PORTSC_PLC: u32 = 1 << 22; // port link state change
const PORTSC_CEC: u32 = 1 << 23; // config error change
// Wake-on-* enable bits: read/write, guest writes them (qemu keeps them across writes). Traced from
// qemu 10.2: macOS reads PORTSC 0x0e200e03 and writes 0x0e200e01 / 0x0e000e11, i.e. bits 25-27 are set.
const PORTSC_WCE: u32 = 1 << 25; // wake on connect enable
const PORTSC_WDE: u32 = 1 << 26; // wake on disconnect enable
const PORTSC_WOE: u32 = 1 << 27; // wake on over-current enable
// qemu's exact W1C set (xhci_port_write): CSC|PEC|WRC|OCC|PRC|PLC|CEC.
const PORTSC_W1C: u32 = PORTSC_CSC | PORTSC_PEC | PORTSC_WRC | PORTSC_OCC
    | PORTSC_PRC | PORTSC_PLC | PORTSC_CEC;
// Read/write bits qemu keeps: PP|WCE|WDE|WOE.
const PORTSC_RW: u32 = PORTSC_PP | PORTSC_WCE | PORTSC_WDE | PORTSC_WOE;

// TRB types (xHCI 1.1 §6.4.6)
const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_LINK: u32 = 6;
const TRB_EVENT_DATA: u32 = 7;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_DISABLE_SLOT: u32 = 10;
const TRB_ADDRESS_DEV: u32 = 11;
const TRB_CONFIG_EP: u32 = 12;
const TRB_EVALUATE: u32 = 13;
const TRB_RESET_EP: u32 = 14;
const TRB_STOP_EP: u32 = 15;
const TRB_SET_DEQUEUE: u32 = 16;
const TRB_RESET_DEV: u32 = 17;
const TRB_CMD_COMPLETION: u32 = 33;
const TRB_PORT_STATUS: u32 = 34;
const TRB_TRANSFER: u32 = 32;


// USB descriptor / request constants
const USB_DT_DEVICE: u8 = 1;
const USB_DT_CONFIG: u8 = 2;
const USB_DT_STRING: u8 = 3;
const USB_DT_INTERFACE: u8 = 4;
const USB_DT_ENDPOINT: u8 = 5;
const USB_DT_HID: u8 = 0x21;
const USB_DT_REPORT: u8 = 0x22;

/// One USB HID device behind a root port.
#[derive(Clone, Copy, PartialEq, Debug)]
enum HidKind {
    Keyboard,
    Tablet,
}

/// The device attached to a root port / slot: either a HID keyboard/tablet or a USB mass-storage
/// device (index into `Xhci::msds`).
#[derive(Clone, Copy, PartialEq, Debug)]
enum SlotDev {
    Keyboard,
    Tablet,
    Msd(usize),
}

impl SlotDev {
    fn hid(self) -> Option<HidKind> {
        match self {
            SlotDev::Keyboard => Some(HidKind::Keyboard),
            SlotDev::Tablet => Some(HidKind::Tablet),
            SlotDev::Msd(_) => None,
        }
    }
}

pub use crate::input::HidEvent;

/// Per-endpoint ring state (we keep just enough to move TRBs).
struct Endpoint {
    ep_id: u8,     // 1 = EP1 IN (DCI = ep_id*2+1)
    tr_dequeue: u64,
    dcs: bool,     // dequeue cycle state
    #[allow(dead_code)]
    ep_type: u8,
    /// Set by Stop/Reset Endpoint; a Set TR Dequeue is only valid while stopped (qemu
    /// xhci_set_ep_dequeue requires EP_STOPPED). Cleared when the ring is re-armed.
    stopped: bool,
    /// The NORMAL TRB currently armed and NAK'd (qemu's XHCIEPContext::retry / running_retry xfer).
    /// qemu reports it with CC_STOPPED when Stop Endpoint nukes the transfer; Windows waits for that
    /// Transfer Event before re-arming the endpoint (MEASURED: without it Windows abandons the
    /// controller 6 s after Configure Endpoint and never issues Set TR Dequeue).
    pending_trb: Option<(u64, [u32; 4])>,
}

struct Slot {
    enabled: bool,
    addressed: bool,
    dev: SlotDev,
    ep0_dequeue: u64,
    ep0_dcs: bool,
    /// EP0 ring base (set at Address Device and refined from observed TRB layout). Used to wrap when the
    /// advance walks one slot past the last valid TRB.
    ep0_ring_base: u64,
    /// Address of the SETUP TRB of a transfer we have not completed yet (0 = none). Used to emulate
    /// qemu's xhci_ep_nuke_xfers on Stop Endpoint: the killed transfer must be reported with a
    /// completion event (CC_STOPPED), otherwise a guest that is waiting on it never sees the outcome
    /// and abandons the device (measured: macOS Stop-Endpoints EP0 ~3.4 s after Configure and then
    /// Disable-Slots, ep_in cleared, EP_IN deliver 0).
    ep0_pending_setup: u64,
    ep0_stopped: bool,
    ep_in: Option<Endpoint>,
    /// Bulk-OUT endpoint (USB mass-storage CBW/data-out), DCI 2 for EP1 OUT / DCI 4 for EP2 OUT.
    ep_out: Option<Endpoint>,
}

pub struct Xhci {
    // PCI / MMIO
    usbcmd: u32,
    usbsts: u32,
    config: u8,
    crcr: u64,   // command ring dequeue pointer + flags
    dcbaap: u64, // device context base address array pointer
    portsc: [u32; MAX_PORTS_SLOTS as usize],
    /// How many of `portsc` are actually exposed right now (2 by default, 8 with
    /// EASY_HYPERVISOR_XHCI_8PORTS to match qemu-xhci's root-port layout).
    port_count: u8,
    /// Bounded per-port read counters for diagnostics (only the first 40 reads of each port are logged).
    port_read_count: [std::cell::Cell<u32>; 8],
    /// Ports whose Port Status Change Event still has to be delivered after an HCRST. qemu's
    /// xhci_reset -> xhci_port_update -> xhci_port_notify(PORTSC_CSC) posts one event per attached port;
    /// reset() has no guest-memory handle, so the events are queued here and flushed on the next write
    /// that does have one (USBCMD / port / doorbell paths).
    pending_port_events: [bool; 8],
    /// Bounded USBSTS read counter for diagnostics.
    usbsts_read_count: std::cell::Cell<u32>,
    /// Bounded counter for 'cmd ring empty (cycle mismatch)' diagnostics.
    cmd_empty_count: std::cell::Cell<u32>,
    /// Bounded counter for the command trace.
    cmd_trace_count: std::cell::Cell<u32>,
    /// Bounded counter for 'EP0 doorbell but ring head not a live SETUP'.
    ep0_kick_bad: std::cell::Cell<u32>,
    /// Bounded counter for rejected commands (non-success completion codes).
    cmd_fail_count: std::cell::Cell<u32>,
    /// Bounded counter for HID-wake diagnostics.
    hid_wake_diag: std::cell::Cell<u32>,
    /// Bounded counter for runtime interrupter register writes (ERSTBA/ERDP).
    rt_write_count: std::cell::Cell<u32>,
    /// Last EP_IN dequeue logged in HID report state diagnostics (EASY_HYPERVISOR_HIDTR).
    last_hid_log_deq: u64,
    /// HID SET_IDLE delay per device kind, in 4 ms units (qemu hid.c `hs->idle`). When non-zero qemu
    /// arms a timer that sets `idle_pending` every `idle*4ms`, so a report (last state) is emitted even
    /// without new input. macOS issues SET_IDLE wValue=0x0600 (idle=6) right after configuring each
    /// HID interface.
    hid_idle: [u8; 2], // [keyboard, tablet]
    hid_idle_next_us: [u64; 2],
    hid_idle_pending: [bool; 2],
    /// Bounded counter for the operational-register write trace.
    oper_write_count: std::cell::Cell<u32>,
    /// Bounded counter for the EP_IN empty-ring nearby scan.
    ep_in_scan_diag: std::cell::Cell<u32>,
    /// Bounded counter for the USB mass-storage trace.
    msd_trace_count: std::cell::Cell<u32>,
    /// Bounded counter for the MSD "IN ring empty" trace.
    msd_empty_trace: std::cell::Cell<u32>,
    slots: Vec<Slot>,
    /// USB mass-storage devices attached behind the root ports after the two HID devices.
    msds: Vec<crate::usb_msd::UsbMsd>,
    // Runtime / interrupter 0 (single interrupter)
    // Per-interrupter event ring state (xHCI allows up to MAX_INTRS = 3). macOS programs interrupters
    // 0/1/2; a command completion must land on the interrupter that issued it, so track each ERSTBA/
    // ERDP independently (a single shared eRDp misroutes events and times out the driver).
    erstba: [u64; MAX_INTRS as usize],
    erdp: [u64; MAX_INTRS as usize],
    int_ersz: [u32; MAX_INTRS as usize],
    evt_cycle: [bool; MAX_INTRS as usize],
    /// Controller PRODUCER dequeue pointer per interrupter (xHCI 1.1 §4.9.4): the address where the NEXT
    /// event TRB is written. Independent of the guest's ERDP (the consumer). The controller advances THIS
    /// and flips `evt_cycle` on wrap; it must NOT move ERDP. Conflating producer/consumer (writing at and
    /// advancing ERDP) makes the guest miss events -> AppleUSBXHCI never proceeds to EP0/Configure Endpoint
    /// (MEASURED: only slot-0 doorbells, no slot-1/2).
    evt_prod: [u64; MAX_INTRS as usize],
    evt_seg_base: [u64; MAX_INTRS as usize],
    evt_seg_size: [u32; MAX_INTRS as usize],
    /// Per-interrupter IE (interrupt enable) bitmap, bit i = interrupter i's IMAN.IE.
    int_enable_ir: u32,
    /// Per-interrupter IMAN.IP latch (qemu xhci->intr[v].iman & IMAN_IP). Set by post_event_ir /
    /// xhci_intr_raise, cleared when the guest writes IMAN with IP=1. The INTx line is asserted only
    /// while the selected interrupter has IP && IE and USBCMD.INTE (qemu xhci_intr_update) — NOT
    /// for as long as USBSTS.EINT stays set. MEASURED on Windows 10 xHCI: ehyp's old irq_actions
    /// held INTx asserted forever after the first event (USBSTS.EINT is only cleared by a USBSTS W1C,
    /// which Windows never does), so the guest's xHCI ISR never re-armed and the USB HID stack
    /// stopped after the SET_REPORT probes (no EP_IN TRB ever posted; USBCMD=0 stop 2 s after
    /// Configure). qemu drops the line as soon as IMAN.IP is acked.
    intr_ip: u32,
    /// Port of qemu's interrupt-endpoint scheduler state (XHCIEPContext::interval / mfindex_last /
    /// mfindex_kick). qemu does NOT wait for a doorbell to service a HID interrupt-IN endpoint: it
    /// computes a kick microframe from the endpoint interval and submits the transfer on a host timer
    /// (xhci_submit -> xhci_calc_intr_kick -> xhci_check_intr_iso_kick). ehyp only reacted to doorbells,
    /// so once macOS had queued its first interrupt-IN TRB and stopped ringing, no report was ever
    /// delivered (EP_IN deliver stayed 0). This is the host-side scheduler that fixes that.
    intr_next_kick_us: u64,
    intr_interval_us: u64,
    last_enabled_slot: u8,
    kbd_assigned: bool,
    last_cmd_slot: u8,
    // Event ring cursor
    event_ring: Vec<[u32; 4]>,
    event_idx: usize,
    // Interrupt delivery: MSI-X only. ehyp deliberately has NO INTx pin and NO MSI capability: every
    // guest (Windows 10/11/LTSC/Server 2025, macOS AppleUSBXHCI, Linux, OVMF) enables MSI-X on
    // qemu-xhci, so a single MSI-X path is the modern, unified model. MSI-X capability at config 0x90,
    // table at BAR0+0x3000, PBA at BAR0+0x3800 — qemu-xhci's exact layout.
    msix_enabled: bool,
    msix_function_mask: bool,
    msix_table: [MsixEntry; MAX_INTRS as usize],
    /// Pending MSI-X vectors, in raise order (qemu's msix_notify is called immediately; ehyp defers
    /// delivery to the run loop's drain_pci_msi, so a queue is needed to not lose back-to-back events
    /// on different interrupters).
    pending_msix: std::collections::VecDeque<u8>,
    /// Legacy MSI fallback state (qemu-xhci's MSI capability at config 0x70). Exposed and used only
    /// when `[irq] allow_msi = true`; MSI-X is always the primary tier.
    msi_addr: u64,
    msi_data: u32,
    msi_enabled: bool,
    pending_msi: bool,
    /// Interrupt fallback policy (`[irq]`): MSI / INTx are exposed and driven only when enabled.
    /// Default (both false) = MSI-X only, exactly like the rest of the PCI device set.
    irq: crate::pci::IrqPolicy,
    /// PCI Power Management Control/Status register (cap at config 0x80). Bits[1:0] = PowerState
    /// (0=D0). Always reports D0 so the guest's PM driver completes immediately instead of timing out
    /// with 'PM waiting on pmDriverCallout ... (2000 ms)'.
    pmcsr: u16,
    // Input queue
    hid_queue: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<HidEvent>>>,
    // Keyboard boot-report state (8 bytes: modifiers, reserved, 6 keycodes)
    kb_mod: u8,
    kb_keys: [u8; 6],
    ptr_x: u16,
    ptr_y: u16,
    ptr_buttons: u8,
    // BAR size
    bar_size: u64,
}

/// Device attached to root port `idx0` (0-based) for a controller with `port_count` ports and
/// `msd_len` mass-storage devices. 8-port layout mirrors qemu-xhci (HID on 5/6, storage on 7/8);
/// the compact layout uses ports 1/2 for HID and 3.. for storage.
fn port_dev(idx0: usize, port_count: u8, msd_len: usize) -> Option<SlotDev> {
    let p = idx0 + 1;
    if port_count == 8 {
        match p {
            5 => Some(SlotDev::Keyboard),
            6 => Some(SlotDev::Tablet),
            7 if msd_len >= 1 => Some(SlotDev::Msd(0)),
            8 if msd_len >= 2 => Some(SlotDev::Msd(1)),
            _ => None,
        }
    } else {
        match p {
            1 => Some(SlotDev::Keyboard),
            2 => Some(SlotDev::Tablet),
            n if n >= 3 && (n - 3) < msd_len => Some(SlotDev::Msd(n - 3)),
            _ => None,
        }
    }
}

impl Xhci {
    pub fn new() -> Self {
        Self::with_ports(2)
    }

    /// Build an xHCI controller with `ports` root ports (2 = compact layout, 8 = qemu-xhci parity).
    pub fn with_ports(ports: u8) -> Self {
        Self::with_storage(ports, Vec::new())
    }

    /// Build an xHCI controller with `ports` root ports and USB mass-storage devices attached.
    /// The compact 2-port layout expands to 2 + msds.len() ports (max 8) so the storage devices get
    /// their own root ports after the HID pair.
    pub fn with_storage(ports: u8, msds: Vec<crate::usb_msd::UsbMsd>) -> Self {
        let mut slots = Vec::with_capacity(MAX_SLOTS as usize);
        for _ in 0..MAX_SLOTS {
            slots.push(Slot {
                enabled: false,
                addressed: false,
                dev: SlotDev::Keyboard,
                ep0_dequeue: 0,
                ep0_dcs: true,
                ep0_ring_base: 0,
                ep0_pending_setup: 0,
                ep0_stopped: false,
                ep_in: None,
                ep_out: None,
            });
        }
        let msd_len = msds.len();
        // BAR0 must cover the doorbell array (DBOFF + 256*4) and runtime space (RTSOFF + 0x40).
        let bar_size = 0x8000;
        let port_count = if ports == 8 { 8 } else { (2 + msd_len).min(8) as u8 };
        let mut portsc = [0u32; MAX_PORTS_SLOTS as usize];
        // Each root port has a USB HID device permanently attached (keyboard on port 1, tablet on port 2),
        // mirroring qemu's `usb-kbd`/`usb-tablet` on qemu-xhci. Report: powered (PP), device connected
        // (CCS), port enabled (PED), high-speed (SPEED=3), U0 link state, and connect+enable CHANGE bits
        // set so the driver's port-status-change handling fires. Without CCS the driver waits forever for
        // a device and never rings a command doorbell (MEASURED: ehyp stalled after RUN with 0 doorbells).
        // Ports 1-4 are the USB3 bank (empty), 5-6 carry the HID devices, 7-8 empty USB2.
        for (i, p) in portsc.iter_mut().enumerate() {
            // qemu reports the attached device port as PED=1/PLS=U0/speed=3 after reset (0xe03). Report the
            // ports already ENABLED at U0 (high speed) so macOS's IOUSBHostFamily does not do a
            // suspend->resume power transition on them (MEASURED: a PM driver callout on
            // AppleUSB20XHCIPort timed out 2000ms when the port was left PED=0/RxDetect). With the xECP
            // supported-protocol caps present, macOS now enumerates ports; giving them in the ready state
            // matches qemu's post-reset PORTSC.
            // Fresh-attach state: powered + connected, link in RxDetect (PLS=5), connect-change pending,
            // NOT yet enabled (PED=0). macOS then runs port reset -> enable -> power-on, driving the
            // IOUSBHostFamily power state machine. Reporting a static PED=1/U0 port skips that transition
            // and its pmDriverCallout can time out (MEASURED createDevice 0xe00002bc). This matches qemu's
            // initial port read (0x...ee1: CCS + PLS=7/Polling, PED=0).
            // qemu attaches its two HID devices to USB2 ports 5 and 6; in the 2-port layout we use 1 and 2.
            let dev_port = port_dev(i, port_count, msd_len).is_some();
            *p = if dev_port {
                // qemu device-port read: 0x20ee1 = PP|CSC|CCS|PLS=7(Polling)|SPEED=3, PED=0.
                PORTSC_PP | PORTSC_CCS | (7 << PORTSC_PLS_SHIFT) | (3 << PORTSC_SPEED_SHIFT) | PORTSC_CSC
            } else {
                // EXACT qemu empty-port read as traced: 0x202a0 = PP(0x200) | PLS=5/RxDetect(0xa0) |
                // CEC(0x20000). MEASURED: ehyp previously also set CSC(0x10000) here (0x102a0), which
                // made macOS raise a Port Status Change for all six EMPTY ports; the resulting storm
                // drove 'enumeration failed' 0 -> 25. qemu leaves CSC clear on an empty port.
                0x0002_02a0
            };
        }
        Xhci {
            usbcmd: 0,
            usbsts: STS_HCH, // halted, but READY (CNR=0): macOS waits for CNR to clear
            config: 0,
            crcr: 0,
            dcbaap: 0,
            portsc,
            port_count,
            port_read_count: Default::default(),
            pending_port_events: [false; 8],
            usbsts_read_count: Default::default(),
            cmd_empty_count: Default::default(),
            cmd_trace_count: Default::default(),
            ep0_kick_bad: Default::default(),
            cmd_fail_count: Default::default(),
            hid_wake_diag: Default::default(),
            rt_write_count: Default::default(),
            last_hid_log_deq: 0,
            hid_idle: [0; 2],
            hid_idle_next_us: [0; 2],
            hid_idle_pending: [false; 2],
            oper_write_count: Default::default(),
            ep_in_scan_diag: Default::default(),
            msd_trace_count: Default::default(),
            msd_empty_trace: Default::default(),
            slots,
            msds,
            erstba: [0; MAX_INTRS as usize],
            erdp: [0; MAX_INTRS as usize],
            int_ersz: [0; MAX_INTRS as usize],
            evt_cycle: [true; MAX_INTRS as usize],
            evt_prod: [0; MAX_INTRS as usize],
            evt_seg_base: [0; MAX_INTRS as usize],
            evt_seg_size: [0; MAX_INTRS as usize],
            int_enable_ir: 0,
            intr_ip: 0,
            intr_next_kick_us: 0,
            intr_interval_us: 0,
            last_enabled_slot: 0,
            kbd_assigned: false,
            last_cmd_slot: 0,
            event_ring: Vec::new(),
            event_idx: 0,
            msix_enabled: false,
            msix_function_mask: false,
            msix_table: std::array::from_fn(|_| MsixEntry::default()),
            pending_msix: std::collections::VecDeque::new(),
            msi_addr: 0,
            msi_data: 0,
            msi_enabled: false,
            pending_msi: false,
            irq: crate::pci::IrqPolicy::default(),
            pmcsr: 0,
            hid_queue: std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
            kb_mod: 0,
            kb_keys: [0; 6],
            ptr_x: 0,
            ptr_y: 0,
            ptr_buttons: 0,
            bar_size,
        }
    }

    pub fn hid_queue(
        &self,
    ) -> std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<HidEvent>>> {
        self.hid_queue.clone()
    }

    fn op(&self, off: u64) -> u64 {
        OP_BASE + off
    }

    /// Read CAPLENGTH-relative capability + operational + port registers.
    fn read_reg(&self, offset: u64) -> u32 {
        // MSI-X table (BAR0+0x3000, 16 entries) and PBA (BAR0+0x3800).
        if (0x3000..0x3100).contains(&offset) {
            let mut b = [0u8; 4];
            msix_bar_read(&self.msix_table, offset - 0x3000, &mut b);
            return u32::from_le_bytes(b);
        }
        if (0x3800..0x3808).contains(&offset) {
            return 0;
        }
        match offset {
            // MEASURED qemu-xhci: cap 0x00 reads 0x01000040 (HCIVERSION 0x0100 = 1.00, CAPLENGTH 0x40).
            // Match qemu exactly so macOS's AppleUSBXHCI takes the same init path.
            CAPLENGTH_OFF => 0x0100_0000 | CAPLENGTH_VALUE as u32,
            HCIVERSION_OFF => 0x0100,
            // xHCI §5.3.2 HCSPARAMS1: MaxPorts[31:24], MaxIntrs[15:8], MaxSlots[7:0]. MEASURED qemu-xhci
            // reports 0x08001040 = MaxPorts 8 | MaxIntrs 16 | MaxSlots 64. ehyp had these fields SWAPPED
            // (MaxSlots in [31:24], MaxPorts in [7:0]) so macOS saw only 2 device slots and MaxPorts=64 ->
            // Address Device for slots>2 failed and AppleUSB20XHCIPort::createDevice timed out. Fixed order.
            HCSPARAMS1_OFF => ((self.port_count as u32) << 24) | ((MAX_INTRS as u32) << 8) | MAX_SLOTS as u32,
            HCSPARAMS2_OFF => 0x0000_000f, // qemu-xhci parity (ERST max / scratchpad fields)
            HCSPARAMS3_OFF => 0,
            // HCCPARAMS1 (match qemu-xhci's 0x00087001): AC64(bit0)=1, CSZ(bit2)=0 (32-byte contexts,
            // qemu parity — our context reads are 32-byte), PPC(bit3)=1, PAE(bit8)=1, xECP(bits31:16)
            // = 0x0008 -> extended capability list at BAR0 offset 0x08*4 = 0x20 (USB Supported Protocol).
            // MEASURED: qemu reports xECP->0x20 with a "USB " supported-protocol capability; ehyp had
            // xECP=0 (no ext caps), and macOS's AppleUSBXHCI needs the supported-protocol descriptor to
            // map ports and proceed past Address Device to EP0 (no slot-1 doorbell without it).
            HCCPARAMS1_OFF => 0x0008_7001,
            DBOFF_OFF => DBOFF_VALUE,
            RTSOFF_OFF => RTSOFF_VALUE,
            HCCPARAMS2_OFF => 0,
            // USB Supported Protocol extended capability (xECP -> 0x20), MEASURED verbatim from qemu-xhci
            // (0x20:02000402, 0x24:"USB ", 0x28:00000405, 0x2c:0, then a second protocol cap 0x30-0x3c).
            // macOS AppleUSBXHCI reads these to enumerate ports; without them it abandons after Address
            // Device. Values adjusted so ProtocolSlots covers our ports (2). qemu had slots at 0x28.
            // USB Supported Protocol extended capabilities — EXACT values from qemu v10.2
            // hcd-xhci.c xhci_cap_read (0x20..0x3c). qemu-xhci: numports_2 = 4, numports_3 = 4:
            //   0x20 = 0x02000402 : CapID=4 (USB2 protocol), next cap = 0x08*... (offset 2 -> 0x28)
            //   0x28 = (numports_2<<8) | (numports_3+1) = (4<<8)|5 = 0x0405 : USB2 covers ports 5..8
            //   0x30 = 0x03000002 : CapID=2 (USB3 protocol)
            //   0x38 = (numports_3<<8) | 1 = (4<<8)|1 = 0x0401 : USB3 covers ports 1..4
            // MEASURED BUG: ehyp previously declared a single USB2 protocol with PortOffset=1,
            // PortCount=2 (0x0201) and a bogus 0x01000003 second cap. qemu's trace shows macOS
            // enumerating the HID devices on PORT 5 and 6 -- i.e. the USB2 bank that starts at
            // PortOffset 5 -- so the old layout was inconsistent with the ports we actually report.
            // HID devices now sit on ports 5 and 6, matching qemu's trace exactly.
            // MEASURED BUG: these were hard-coded to qemu's 8-port split (USB3 = ports 1..4,
            // USB2 = ports 5..8) while the controller actually exposes only `port_count` ports. In the
            // default 2-port layout macOS therefore tried to enumerate USB3 ports 1..4 and USB2 ports
            // 7..8 that do not exist, and the guest log showed
            //     AppleUSB30XHCIPort@07100000/07200000: AppleUSBHostPort::disconnect:
            //         persistent enumeration failures
            // -- two such failures, while qemu's own log has zero. The protocol caps must describe
            // exactly the ports that exist, so they are derived from port_count here.
            0x20 => 0x0200_0402, // USB2 protocol cap: CapID=4, next=2 (-> 0x28), version 0x0200
            0x24 => 0x2042_5355, // "USB " (LE)
            0x28 => {
                if self.port_count == 8 {
                    0x0000_0405 // qemu parity: PortCount=4, PortOffset=5 (ports 5..8)
                } else {
                    // Single USB2 bank covering exactly the implemented ports (1..=port_count).
                    (((self.port_count as u32) << 8) | 1) & 0xffff
                }
            }
            0x2c => 0x0000_0000,
            0x30 => {
                if self.port_count == 8 {
                    0x0300_0002 // USB3 protocol cap: CapID=2, next=2 (-> 0x38), version 0x0300
                } else {
                    // No USB3 bank in the 2-port layout: terminate the capability chain.
                    0x0000_0000
                }
            }
            0x34 => {
                if self.port_count == 8 { 0x2042_5355 } else { 0 }
            }
            0x38 => {
                if self.port_count == 8 { 0x0000_0401 } else { 0 }
            }
            0x3c => 0x0000_0000,
            _ if offset == self.op(OP_USBCMD) => self.usbcmd,
            _ if offset == self.op(OP_USBSTS) => {
                // Bounded diagnostic: qemu's macOS polls USBSTS ~15k times and sees 0x8 (EINT) almost
                // always. Log the first 6000 reads so the histogram can be compared directly.
                let c = self.usbsts_read_count.get();
                if c < 6000 {
                    self.usbsts_read_count.set(c + 1);
                    tracing::debug!(v = format!("{:#x}", self.usbsts), n = c, "xhci: USBSTS read");
                }
                self.usbsts
            }
            _ if offset == self.op(OP_PAGESIZE) => 0x1, // 4 KiB
            _ if offset == self.op(OP_DNCTRL) => 0,
            // PORT OF qemu: 'ret = xhci->crcr_low & ~0xe;' -- CA/CS (bits 1-2) are write-only
            // command bits and read back as 0, but bit0 (RCS) and bit3 (CRR, Command Ring Running)
            // ARE real status bits. MEASURED on Win11: masking with 0xffff_fff0 cleared bit0, so
            // Windows read CRCR with DCS=0 while the controller's ccs was 1; every command it then
            // wrote used the wrong cycle bit and the ring appeared empty, then Windows Disable-Slot'd
            // both HID devices. MEASURED on Solaris 11.4: hiding CRR made its xHCI driver poll CRCR
            // 5000 times (~5s) after every command doorbell waiting for Command Ring Running, then
            // reset the controller and retry forever (command ring page had only the LINK TRB, no
            // command ever consumed). Real xHC returns CRR=1 while the command ring is running.
            _ if offset == self.op(OP_CRCR) => ((self.crcr & 0xffff_ffff) & !0x6) as u32,
            _ if offset == self.op(OP_CRCR) + 4 => (self.crcr >> 32) as u32,
            _ if offset == self.op(OP_DCBAAP) => (self.dcbaap & 0xffff_fff0) as u32,
            _ if offset == self.op(OP_DCBAAP) + 4 => (self.dcbaap >> 32) as u32,
            _ if offset == self.op(OP_CONFIG) => self.config as u32,
            _ => {
                // Port register set
                if offset >= self.op(OP_PORTS) {
                    let idx = ((offset - self.op(OP_PORTS)) / PORT_REGSZ) as usize;
                    let sub = (offset - self.op(OP_PORTS)) % PORT_REGSZ;
                    // Only the ports the controller actually exposes (port_count) are readable; a read
                    // beyond it must not return a stale array slot.
                    if idx < self.port_count as usize && sub == 0 {
                        // Bounded logging: only the first 40 reads of each DEVICE port, so a diagnostic
                        // trace never floods the log (unbounded per-second tracing slows the guest badly).
                        if idx < 8 {
                            let c = self.port_read_count[idx].get();
                            if c < 40 {
                                self.port_read_count[idx].set(c + 1);
                                tracing::debug!(port = idx + 1, v = format!("{:#x}", self.portsc[idx]), n = c,
                                    "xhci: PORTSC read");
                            }
                        }
                        return self.portsc[idx];
                    }
                }
                // Runtime interrupter registers (spec: interrupter N at RTSOFF + 0x20 + N*0x20;
                // IMAN+0, IMOD+4, ERSTSZ+8, ERSTBA+0x10, ERDP+0x18). macOS programs interrupters 0,1,2.
                if offset >= RTSOFF_VALUE as u64 + 0x20 {
                    let rel = offset - (RTSOFF_VALUE as u64 + 0x20);
                    let ir = (rel / 0x20) as usize;
                    let sub = rel % 0x20;
                    if ir < MAX_INTRS as usize {
                        match sub {
                            0x00 => {
                                // Per-interrupter IP/IE. A transfer event delivered to interrupter 1 sets
                                // IP on interrupter 1 (not 0), so macOS polling IMAN[1] sees the pending
                                // event. IE likewise per interrupter.
                                let ip = (self.intr_ip >> ir) & 1;
                                let ie = ((self.int_enable_ir >> ir) & 1) as u32;
                                return ip | (ie << 1);
                            }
                            0x04 => return 0, // IMOD
                            0x08 => return self.int_ersz[ir],
                            0x10 => return (self.erstba[ir] & 0xffff_fff0) as u32,
                            0x14 => return (self.erstba[ir] >> 32) as u32,
                            // qemu returns intr->erdp_low verbatim, INCLUDING ERDP.EHB (bit 3).
                            // Masking it off hid the pending-event flag from Windows' xHCI driver.
                            0x18 => return (self.erdp[ir] & 0xffff_ffff) as u32,
                            0x1c => return (self.erdp[ir] >> 32) as u32,
                            _ => return 0,
                        }
                    }
                }
                0
            }
        }
    }

    fn write_reg<M: GuestMem>(&mut self, offset: u64, val: u32, mem: &M) {
        // MSI-X table / PBA live in BAR0 (qemu-xhci: OFF_MSIX_TABLE 0x3000, OFF_MSIX_PBA 0x3800).
        if (0x3000..0x3100).contains(&offset) {
            msix_bar_write(&mut self.msix_table, offset - 0x3000, &val.to_le_bytes());
            return;
        }
        if (0x3800..0x3808).contains(&offset) {
            return;
        }
        // Bounded operational-register write trace: the sequence around the second HCRST is what
        // decides whether macOS re-programs CRCR with a freshly allocated ring or with a saved one.
        if offset >= self.op(0) && offset < self.op(0x40) {
            let n = self.oper_write_count.get();
            if n < 120 {
                self.oper_write_count.set(n + 1);
                tracing::debug!(off = format!("{:#x}", offset), val = format!("{:#x}", val), n,
                    "xhci: oper write");
            }
        }
        if offset == self.op(OP_USBCMD) {
            tracing::debug!(val = format!("{:#x}", val), "xhci: USBCMD written");
            // HCRST: reset, then clear RUN. Host controller reset returns STS to CNR then clear.
            if val & CMD_HCRST != 0 {
                self.reset();
                self.usbsts = STS_HCH;
                return;
            }
            // qemu keeps 0xc0f (RS|HSEE|INTE|... plus the low command bits) and always finishes a
            // USBCMD write with xhci_intr_update(). Masking only RS|INTE|HSEE silently dropped bits the
            // guest had just set and, more importantly, the interrupt state was never refreshed here.
            self.usbcmd = val & 0xc0f;
            if val & CMD_RUN != 0 {
                self.usbsts &= !STS_HCH;
                // qemu xhci_run() ONLY clears USBSTS.HCH. It posts no Port Status Change Events here:
                // qemu's xhci_port_notify() sets CSC while the controller is stopped and returns before
                // xhci_event(), so the pending HCRST port-change notifications are NOT delivered on RUN.
                // The first PSC a guest sees comes from its own port-reset write after RUN
                // (xhci_port_reset -> xhci_port_notify(PORTSC_PRC)).
                // MEASURED on Solaris 11.4: synthesizing PSC events on RUN (and flushing the ones queued
                // by reset) delivered duplicate PSCs before the guest had enabled interrupter 0 / INTE;
                // Solaris' event callback then blocked in xhci_event_process and the attach timeout ran
                // xhci_cleanup -> xhci_free_event_ring -> mutex_destroy(#not owner) panic. qemu on the
                // same ISO posts its first PSC only after the guest's port-reset write and attaches fine.
                // Keep the reset-queued notifications pending until a port write (see PORTSC write path).
            } else {
                self.usbsts |= STS_HCH;
                // qemu xhci_stop: 'xhci->crcr_low &= ~CRCR_CRR;'
                self.crcr &= !(1u64 << 3);
            }
            return;
        }
        if offset == self.op(OP_USBSTS) {
            // W1C bits
            let w1c = STS_EINT | STS_PCD | STS_HSE;
            self.usbsts &= !(val & w1c);
            return;
        }
        if offset == self.op(OP_CRCR) {
            // Command Ring Control Register. Writing CS (bit1) stops the command ring after the
            // current command; writing CA (bit2) aborts the in-flight command and stops the ring
            // (illumos xhci_command_timeout: sets XHCI_CRCR_CA and waits for a Command Completion
            // Event with CC_CMD_RING_STOP=24). Both clear CRR and produce the stop event. As in
            // qemu, a plain CRCR write keeps the current CRR value.
            let low = (val as u64) & 0xffff_ffcf;
            let crr_keep = self.crcr & CRCR_CRR;
            let cs = low & CRCR_CS != 0;
            let ca = low & CRCR_CA != 0;
            self.crcr = (self.crcr & 0xffff_ffff_0000_0000) | low | crr_keep;
            if cs || ca {
                self.crcr &= !CRCR_CRR;
                // Report the stop (and abort of the command at the current dequeue, if any).
                let addr = self.crcr & 0xffff_ffff_ffff_fff0;
                if ca {
                    // A command was in flight when the abort was requested: complete it as ABORTED.
                    let cmd_ev = self.make_cmd_completion_cc(addr, 0, CC_CMD_ABORTED);
                    self.post_event(cmd_ev, mem);
                }
                let stop_ev = self.make_cmd_completion_cc(addr, 0, CC_CMD_RING_STOP);
                self.post_event(stop_ev, mem);
                tracing::debug!(cs, ca, crr = false, addr = format!("{addr:#x}"), "xhci: command ring stopped");
            }
            tracing::debug!(val = format!("{:#x}", val), crcr = format!("{:#x}", self.crcr),
                "xhci: CRCR written");
            return;
        }
        if offset == self.op(OP_CRCR) + 4 {
            self.crcr = (self.crcr & 0xffff_ffff) | ((val as u64) << 32);
            return;
        }
        if offset == self.op(OP_DCBAAP) {
            self.dcbaap = (self.dcbaap & 0xffff_ffff_0000_0000) | ((val & 0xffff_fff0) as u64);
            return;
        }
        if offset == self.op(OP_DCBAAP) + 4 {
            self.dcbaap = (self.dcbaap & 0xffff_ffff) | ((val as u64) << 32);
            return;
        }
        if offset == self.op(OP_CONFIG) {
            // MaxSlotsEn (low 8 bits) must be clamped to MAX_SLOTS. qemu-xhci reports/allows 64.
            self.config = (val as u8).min(MAX_SLOTS);
            tracing::debug!(config = self.config, maxslots = MAX_SLOTS, "xhci: CONFIG written");
            return;
        }
        // Port registers (only the real per-port window: OP_PORTS .. OP_PORTS + MAX_PORTS*0x10).
        let ports_end = self.op(OP_PORTS) + (self.port_count as u64) * PORT_REGSZ;
        if offset >= self.op(OP_PORTS) && offset < ports_end {
            let idx = ((offset - self.op(OP_PORTS)) / PORT_REGSZ) as usize;
            let sub = (offset - self.op(OP_PORTS)) % PORT_REGSZ;
            if idx < self.portsc.len() && sub == 0 {
                let mut p = self.portsc[idx];
                // qemu xhci_port_notify only raises a Port Status Change on a 0->1 transition of the
                // change bits it is told about. MEASURED BUG: ehyp gated the reset event on CSC, but the
                // device ports are initialised WITH CSC set (0x20ee1), so the condition was already true
                // and the event was NEVER posted -- the macOS log had zero PORT_STATUS events and never
                // ran the second enumeration pass. qemu's xhci_port_reset ends with
                //     xhci_port_notify(port, PORTSC_PRC);
                // i.e. it gates on PRC, which is clear before the reset. Capture PRC instead.
                let prc_before = (p & PORTSC_PRC) != 0;
                tracing::debug!(port = idx + 1, val = format!("{:#x}", val), before = format!("{:#x}", p), "xhci: PORTSC write");
                // W1C change bits
                p &= !(val & PORTSC_W1C);
                // Port reset: PR self-clears; a device on the port becomes enabled at high speed.
                if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                    tracing::debug!(port = idx + 1, pr = val & PORTSC_PR != 0, ccs = p & PORTSC_CCS != 0,
                        "xhci: PORTSC write reset-check");
                }
                if val & PORTSC_PR != 0 && p & PORTSC_CCS != 0 {
                    // enable the port (full/high speed -> speed id 1/3; report high speed 3). Set BOTH
                    // PRC (reset change) and PEC (port enabled change): qemu's macOS clears PEC via a
                    // PORTSC write (0x...e11) after reset, i.e. qemu reports PEC on enable. Without PEC
                    // macOS loops reset->Enable Slot (MEASURED: 18x, never EP0).
                    // Set PED + PRC only. Do NOT set PEC: MEASURED qemu's device-port reads are
                    // 0x...e03 (PED|CCS|PRC-cleared), while ehyp read back 0x40e03 (bit18 PEC stuck SET)
                    // 120k times -> macOS saw a persistent "port enabled change" and looped reset->Enable
                    // Slot forever, never completing createDevice. PEC must not be latched on every reset.
                    p |= PORTSC_PED | PORTSC_PRC;
                    p &= !(0xf << PORTSC_SPEED_SHIFT);
                    p |= 3 << PORTSC_SPEED_SHIFT; // high speed (480 Mb/s)
                    p &= !(0xf << PORTSC_PLS_SHIFT);
                    p |= 0 << PORTSC_PLS_SHIFT; // U0 (enabled)
                    // Do NOT set USBSTS.PCD: MEASURED qemu's USBSTS reads are 0x08 (EINT only) 17073x,
                    // while ehyp returned 0x18 (EINT+PCD) and PCD never cleared -> macOS saw a persistent
                    // port change and looped Enable Slot (18x) without ever doing the EP0 transfer. The
                    // port change is signalled solely via the Port Status Change EVENT below, as qemu does.
                    // CRITICAL: post a PORT STATUS CHANGE Event TRB (type 34) on the primary interrupter.
                    // xHCI requires this on any port change; macOS's AppleUSBXHCI relies on it to (re)run
                    // enumeration. MEASURED (qemu): the very first event is ER_PORT_STATUS_CHANGE, then
                    // Enable Slot / Address Device / EP0 SETUP-DATA-STATUS. Without this event macOS does
                    // Enable Slot + Address Device once and never proceeds to EP0 (no slot-1 doorbell).
                    let port_id = (idx as u32) + 1;
                    // Port Status Change Event TRB — EXACT qemu layout (hcd-xhci.c xhci_port_notify):
                    //   parameter(DW0-1) = portnr << 24   (port number in DW0 high byte!)
                    //   status(DW2)      = CC_SUCCESS << 24 (completion code only, NO change bits)
                    //   control(DW3)     = type(34)<<10 | cycle
                    // MEASURED qemu trace: p=0x05000000 (port5<<24), s=0x01000000, c=0x00008801.
                    // ehyp previously put port id in DW0 low bytes and change bits in DW2 — wrong, and
                    // macOS ignored the event.
                    if !prc_before {
                        let ev = [
                            port_id << 24,       // DW0: port number in bits 31:24
                            0,
                            1u32 << 24,          // DW2: completion code success
                            (TRB_PORT_STATUS << 10) | 1, // DW3: type=34
                        ];
                        self.post_event(ev, mem);
                    }
                }
                if val & PORTSC_PR != 0 {
                    p &= !PORTSC_PR;
                }
                // Power on/off
                // Read/write bits: PP and the wake enables (qemu: portsc = (portsc & ~RW) | (val & RW)).
                p &= !PORTSC_RW;
                p |= val & PORTSC_RW;
                // Link State Write Strobe (LWS, bit16): PORT OF qemu xhci_port_write's LWS branch.
                // qemu (hcd-xhci.c):
                //     if (val & PORTSC_LWS) {
                //         old_pls = get_field(port->portsc, PORTSC_PLS);
                //         new_pls = get_field(val, PORTSC_PLS);
                //         switch (new_pls) {
                //         case PLS_U0:
                //             if (old_pls != PLS_U0) {
                //                 set_field(&portsc, new_pls, PORTSC_PLS);
                //                 notify = PORTSC_PLC;      <-- LINK CHANGE notification
                //             }
                //             break;
                //         ...
                //     }
                //     ...
                //     if (notify) xhci_port_notify(port, notify);
                // MEASURED BUG: ehyp applied the PLS but never raised the PLC notification, so macOS was
                // never told the link had come up. qemu's trace shows 'port_link port 5, pls 0' right
                // before the ER_PORT_STATUS_CHANGE that starts its SECOND enumeration pass -- the pass
                // whose end carries 'ep_kick epid 3'. Without the PLC event macOS stops after one pass.
                if val & (1 << 16) != 0 {
                    let req_pls = (val >> PORTSC_PLS_SHIFT) & 0xf;
                    let old_pls = (p >> PORTSC_PLS_SHIFT) & 0xf;
                    let mut notify_plc = false;
                    match req_pls {
                        0 => {
                            // PLS_U0
                            if old_pls != 0 {
                                p &= !(0xf << PORTSC_PLS_SHIFT);
                                p |= 0 << PORTSC_PLS_SHIFT;
                                notify_plc = true;
                            }
                            if p & PORTSC_CCS != 0 {
                                p |= PORTSC_PED;
                            }
                        }
                        3 => {
                            // PLS_U3 (suspend); qemu does this without a notification.
                            if old_pls < 3 {
                                p &= !(0xf << PORTSC_PLS_SHIFT);
                                p |= 3 << PORTSC_PLS_SHIFT;
                            }
                        }
                        15 => {} // PLS_RESUME: ignored, like qemu
                        _ => {}
                    }
                    tracing::debug!(port = idx + 1, req_pls, old_pls, notify_plc,
                        "xhci: PORTSC LWS link-state write");
                    if notify_plc {
                        let port_id = (idx as u32) + 1;
                        // qemu xhci_port_notify(port, PORTSC_PLC): set PLC, then post the event, but only
                        // if PLC was not already set (0->1 transition).
                        if p & PORTSC_PLC == 0 {
                            p |= PORTSC_PLC;
                            let ev = [
                                port_id << 24,
                                0,
                                1u32 << 24,
                                (TRB_PORT_STATUS << 10) | 1,
                            ];
                            self.post_event(ev, mem);
                        }
                    }
                }
                tracing::debug!(port = idx + 1, after = format!("{:#x}", p), "xhci: PORTSC write result");
                self.portsc[idx] = p;
                // A guest that is programming ports is clearly past the reset, so deliver any events the
                // HCRST queued (qemu posts them immediately from xhci_port_update).
                self.flush_pending_port_events(mem);
            }
            return;
        }
        // Runtime interrupter registers (interrupter N at RTSOFF + 0x20 + N*0x20).
        if offset >= RTSOFF_VALUE as u64 + 0x20 {
            let rel = offset - (RTSOFF_VALUE as u64 + 0x20);
            let ir = (rel / 0x20) as usize;
            let sub = rel % 0x20;
            if ir < MAX_INTRS as usize {
                match sub {
                    0x00 => {
                        // qemu xhci_intr_write IMAN: write-1-to-clear IP (bit0), set/clear IE (bit1),
                        // then xhci_intr_update. IMPORTANT: this does NOT clear USBSTS.EINT -- in qemu
                        // EINT is only cleared by a USBSTS write-1-to-clear. MEASURED: ehyp used to clear
                        // EINT here too, which made the interrupt bookkeeping diverge from qemu.
                        // qemu xhci_intr_write IMAN: writing IP=1 acks (clears) the pending interrupt;
                        // IE is set/cleared from bit1; then xhci_intr_update drops the INTx level.
                        if val & 0x1 != 0 {
                            self.intr_ip &= !(1 << ir);
                        }
                        if val & 0x2 != 0 {
                            self.int_enable_ir |= 1 << ir;
                        } else {
                            self.int_enable_ir &= !(1 << ir);
                        }
                    }
                    0x04 => {} // IMOD
                    0x08 => {
                        self.int_ersz[ir] = val;
                        tracing::debug!(ir, erstsz = val, "xhci: ERSTSZ written");
                    }
                    0x10 => {
                        self.erstba[ir] = (self.erstba[ir] & 0xffff_ffff_0000_0000) | ((val & 0xffff_fff0) as u64);
                        let n = self.rt_write_count.get();
                        if n < 60 {
                            self.rt_write_count.set(n + 1);
                            tracing::debug!(ir, sub = 0x10, val = format!("{:#x}", val),
                                erstba = format!("{:#x}", self.erstba[ir]), n, "xhci: intr write");
                        }
                    }
                    0x14 => {
                        self.erstba[ir] = (self.erstba[ir] & 0xffff_ffff) | ((val as u64) << 32);
                        let n = self.rt_write_count.get();
                        if n < 60 {
                            self.rt_write_count.set(n + 1);
                            tracing::debug!(ir, sub = 0x14, val = format!("{:#x}", val),
                                erstba = format!("{:#x}", self.erstba[ir]), n, "xhci: intr write");
                        }
                        // qemu: writing ERSTBA high triggers xhci_er_reset -> producer index 0, pcs 1,
                        // and re-resolve the segment. Drop our cached segment so the next post_event
                        // re-reads ERSTBA and re-seeds idx/cycle exactly like qemu.
                        self.evt_seg_base[ir] = 0;
                        self.evt_seg_size[ir] = 0;
                        self.evt_prod[ir] = 0;
                        self.evt_cycle[ir] = true;
                    }
                    0x18 => {
                        let n = self.rt_write_count.get();
                        if n < 60 {
                            self.rt_write_count.set(n + 1);
                            tracing::debug!(ir, sub = 0x18, val = format!("{:#x}", val), n, "xhci: intr write");
                        }
                        // qemu xhci_intr_write ERDP low (hcd-xhci.c): clear EHB if the guest wrote it,
                        // keep the guest's dequeue, and RE-RAISE the interrupt (set EINT) when the new
                        // dequeue differs from the producer index. qemu NEVER clears EINT on an ERDP write.
                        // MEASURED BUG: ehyp cleared EINT on every ERDP EHB=1 write; macOS writes ERDP
                        // ~890k times/boot, so USBSTS read 0x0 on 1,771,337 of 1,773,862 polls, whereas
                        // qemu's USBSTS reads 0x8 (EINT) almost always. Without EINT macOS's interrupt
                        // handler saw "no events" and the port/command/transfer events were not serviced.
                        let prev_ehb = self.erdp[ir] & 0x8;
                        let new_erdp = (self.erdp[ir] & 0xffff_ffff_0000_0000)
                            | ((val & 0xffff_fff0) as u64)
                            | if val & 0x8 != 0 { 0 } else { prev_ehb };
                        self.erdp[ir] = new_erdp;
                        if val & 0x8 != 0 {
                            // qemu: dp_idx = (erdp - er_start)/16; if != er_ep_idx -> xhci_intr_raise.
                            let seg_base = self.evt_seg_base[ir];
                            let seg_size = self.evt_seg_size[ir] as u64;
                            let erdp = new_erdp & 0xffff_ffff_ffff_fff0;
                            let produced = self.evt_prod[ir] as u64; // er_ep_idx
                            if seg_base != 0 && seg_size != 0 {
                                let dp_idx = (erdp.wrapping_sub(seg_base)) / 16;
                                if erdp >= seg_base && dp_idx != produced {
                                    // qemu: xhci_intr_raise (MSI-X only here): set EINT and re-raise the
                                    // interrupter's MSI-X vector if IE && USBCMD.INTE.
                                    self.usbsts |= STS_EINT;
                                    self.intr_ip |= 1 << ir;
                                    let ie = (self.int_enable_ir & (1 << ir)) != 0;
                                    let inte = (self.usbcmd & (1 << 2)) != 0;
                                    if ie && inte {
                                        if self.msix_enabled && !self.msix_function_mask
                                            && !self.msix_table[ir].masked()
                                        {
                                            self.pending_msix.push_back(ir as u8);
                                            self.intr_ip &= !(1 << ir);
                                        } else if self.irq.allow_msi && self.msi_enabled
                                            && self.msi_addr != 0
                                        {
                                            self.pending_msi = true;
                                            self.intr_ip &= !(1 << ir);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    0x1c => self.erdp[ir] = (self.erdp[ir] & 0xffff_ffff) | ((val as u64) << 32),
                    _ => {}
                }
                return;
            }
        }
        // Doorbells: DBOFF + (slot*4). xHCI 1.1 §5.6: DW0[7:0] = DB Target (the Endpoint DCI that is being
        // kicked) and DW0[31:16] = Stream ID.
        // PORT OF qemu xhci_doorbell_write:
        //     epid     = val & 0xff;
        //     streamid = (val >> 16) & 0xffff;
        //     xhci_kick_ep(xhci, reg, epid, streamid);
        // MEASURED BUG: ehyp decoded the DCI from bits 31:16 (`target = (val >> 16) & 0x7ff`), i.e. exactly
        // backwards. Every macOS doorbell we logged was raw=0x1, which qemu reads as epid=1 (EP0) but ehyp
        // read as target=0 -- so process_endpoint_ring always serviced "whatever", never the DCI macOS
        // actually kicked. That is why ehyp never showed qemu's 'ep_kick slotid 1, epid 1' followed by
        // 'ep_kick slotid 1, epid 3' sequence that leads to the first interrupt-IN TRB.
        if offset >= DBOFF_VALUE as u64 && offset < DBOFF_VALUE as u64 + 256 * 4 {
            let slot = ((offset - DBOFF_VALUE as u64) / 4) as usize;
            let epid = (val & 0xff) as u8;
            let streamid = (val >> 16) & 0xffff;
            if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                tracing::debug!(slot, epid, streamid, raw = format!("{:#x}", val), erdp0 = format!("{:#x}", self.erdp[0]), "xhci: doorbell write");
            }
            // PORT OF qemu xhci_doorbell_write: `if (!xhci_running(xhci)) return;` -- doorbells
            // written while the controller is stopped (USBSTS.HCH) or paused are ignored.
            if self.usbsts & STS_HCH != 0 {
                return;
            }
            if slot == 0 {
                if val == 0 {
                    self.process_command_ring(mem);
                }
            } else if epid != 0 && epid <= 31 {
                self.kick_ep(slot, epid, mem);
            }
            return;
        }
        let _ = mem;
    }

    fn reset(&mut self) {
        self.usbcmd = 0;
        self.usbsts = STS_HCH;
        self.crcr = 0; // includes CRCR_CRR (bit3), like qemu xhci_reset
        self.dcbaap = 0;
        self.config = 0;
        self.erstba = [0; MAX_INTRS as usize];
        self.erdp = [0; MAX_INTRS as usize];
        self.int_ersz = [0; MAX_INTRS as usize];
        self.evt_cycle = [true; MAX_INTRS as usize];
        self.evt_prod = [0; MAX_INTRS as usize];
        self.evt_seg_base = [0; MAX_INTRS as usize];
        self.evt_seg_size = [0; MAX_INTRS as usize];
        self.event_ring.clear();
        self.event_idx = 0;
        self.intr_ip = 0;
        self.pending_msix.clear();
        self.pending_msi = false;
        for s in self.slots.iter_mut() {
            s.enabled = false;
            s.addressed = false;
            s.ep_in = None;
            s.ep_out = None;
            // qemu xhci_reset disables every slot, which frees its endpoints and their rings. Keeping
            // the stale EP0 dequeue across a controller reset made the host poll read unrelated guest
            // memory as a SETUP TRB once the ring was gone.
            s.ep0_dequeue = 0;
            s.ep0_ring_base = 0;
            s.ep0_dcs = true;
            s.ep0_stopped = false;
            s.ep0_pending_setup = 0;
        }
        // Device type is now derived from the root port on every Address Device, so this flag carries no
        // meaning across a controller reset; clear it to keep state honest.
        self.kbd_assigned = false;
        // HCRST port reset: PORT OF qemu xhci_reset, which calls xhci_port_update(port, 0) for every
        // root port and ends with xhci_port_notify(port, PORTSC_CSC). Because the controller is stopped
        // at that point (USBSTS.HCH set), qemu's xhci_port_notify only sets PORTSC.CSC and returns
        // BEFORE xhci_event(): no event TRB is queued. ehyp's reset() therefore rebuilds the port state
        // with CSC set but must NOT queue Port Status Change Events. They are delivered later from the
        // guest's own port-reset write (PORTSC write path, PRC -> PSC), exactly like qemu.
        for (i, p) in self.portsc.iter_mut().enumerate() {
            // MEASURED BUG (earlier): this loop used to mark EVERY port enabled/connected
            // (PP|CCS|PED|speed3|U0), which contradicted the attach layout built in new(): with 8 ports
            // macOS then saw devices on the empty ports 1-4/7-8 too and reported 'failed to get device
            // descriptor' / 'enumeration failed' on each (0 -> 87 failures). Only the HID ports are
            // connected, and they start in Polling (PLS=7), exactly like qemu's first read of ports 5/6
            // (0x20ee1); empty ports read 0x202a0 with no CCS.
            let dev_port = port_dev(i, self.port_count, self.msds.len()).is_some();
            *p = if dev_port {
                PORTSC_PP | PORTSC_CCS | (7 << PORTSC_PLS_SHIFT) | (3 << PORTSC_SPEED_SHIFT) | PORTSC_CSC
            } else {
                0x0002_02a0
            };
        }
    }

    // --- Event ring ---------------------------------------------------------------------------

    /// Deliver any Port Status Change Events queued by an HCRST. qemu posts these from
    /// xhci_port_update via xhci_port_notify(PORTSC_CSC); ehyp has to defer them until a call site that
    /// has guest memory, which is precisely when the guest starts programming the controller again.
    fn flush_pending_port_events<M: GuestMem>(&mut self, mem: &M) {
        for i in 0..self.pending_port_events.len() {
            if self.pending_port_events[i] {
                self.pending_port_events[i] = false;
                let ev = [((i as u32) + 1) << 24, 0, 1u32 << 24, (TRB_PORT_STATUS << 10) | 1];
                self.post_event(ev, mem);
            }
        }
    }

    /// Post one Transfer Event the way qemu's xhci_xfer_report/xhci_event do: the interrupter comes
    /// from TRB_INTR(trb) (the TRB's DW2 bits[31:22]), the event's DW2 carries len|ccode<<24, and DW3
    /// carries the type/slot/endpoint plus qemu's event flags (TRB_EV_ED = bit2 for Event Data TRBs;
    /// qemu never sets the Direction bit for SETUP/DATA/STATUS events).
    fn post_transfer_event<M: GuestMem>(&mut self, mem: &M, slot: usize, epid: u8, ptr: u64,
                                        len: u32, ccode: u32, flags: u32, wanted_ir: usize) {
        let mut ir = wanted_ir.min(MAX_INTRS as usize - 1);
        if ir != 0 && (self.erstba[ir] == 0 || self.erdp[ir] == 0) {
            ir = 0;
        }
        let ev = [
            ptr as u32,
            (ptr >> 32) as u32,
            (len & 0x00ff_ffff) | (ccode << 24),
            (TRB_TRANSFER << 10) | (1 << 0) | flags | ((epid as u32) << 16) | ((slot as u32) << 24),
        ];
        self.post_event_ir(ir, ev, mem);
    }

    fn post_event<M: GuestMem>(&mut self, trb: [u32; 4], mem: &M) {
        // qemu xhci_xfer_report does `xhci_event(xhci, &event, TRB_INTR(*trb))`, where
        //   TRB_INTR(t) = ((t).status >> 22) & 0x3ff
        // i.e. a TRANSFER event is delivered to the interrupter named in the TRB's DW2 bits[31:22], NOT
        // always interrupter 0. MEASURED from qemu 10.2 on macOS 26: the post-Configure 74-byte
        // report-descriptor transfer event is queued with `v 1` (interrupter 1). ehyp always posted to
        // interrupter 0, so macOS's interrupter-1 consumer never saw the completion -- with a single
        // interrupter configured that is what makes it stop issuing EP0 requests right after
        // SET_CONFIGURATION and never proceed to DCI-3 (0x?ep_kick epid 3 never happens).
        // Only transfer-type events carry a meaningful interrupter index in DW2[31:22]; command
        // completion / port status events go to interrupter 0 like qemu (they pass v=0).
        let ty = (trb[3] >> 10) & 0x3f;
        let wanted = if ty == TRB_TRANSFER {
            ((trb[2] >> 22) & 0x3ff) as usize
        } else {
            0
        };
        // qemu clamps an out-of-range interrupter to 0 ('if (v >= xhci->numintrs) return;' plus the
        // numintrs==1 -> v=0 special case). Crucially, if the target interrupter's event ring was never
        // programmed by the guest (ERSTBA/ERDP == 0) the event would be silently dropped, so fall back to
        // interrupter 0 exactly like a controller with fewer interrupters would. MEASURED: routing
        // blindly to the TRB-named interrupter raised the enumeration-failure count 70 -> 90.
        let mut ir = wanted.min(MAX_INTRS as usize - 1);
        if ir != 0 && (self.erstba[ir] == 0 || self.erdp[ir] == 0) {
            ir = 0;
        }
        self.post_event_ir(ir, trb, mem);
    }

    /// Post an event to interrupter `ir`'s event ring, using qemu's exact model (hcd-xhci.c
    /// xhci_write_event + xhci_event_ring_init): the PRODUCER index (er_ep_idx) starts at 0 on
    /// ER reset and the write address is `er_start + 16*er_ep_idx` — it does NOT follow the guest's
    /// ERDP. ERDP is only used for ring-full detection and EHB clearing. MEASURED BUG: the previous
    /// version seeded the producer pointer from the guest's ERDP and toggled the cycle from ERDP's EHB
    /// bit, so events were written at a guest-chosen address with a cycle bit macOS did not expect ->
    /// AppleUSBXHCI read the ring as empty and never saw a single completion (Stop Endpoint loop).
    fn post_event_ir<M: GuestMem>(&mut self, ir: usize, trb: [u32; 4], mem: &M) {
        let ir = ir.min(MAX_INTRS as usize - 1);
        // MEASURED BUG: erstba is a 64-bit register (ERSTBA low at +0x10, high at +0x14). Masking it
        // with 0xffff_fff0 (a 32-bit constant) zeroed the high dword, so after macOS's second HCRST
        // (where it reallocates the event ring segment above 4 GiB) the ERST read went to the wrong
        // address; the silent `return` below dropped the command completion event, macOS waited 2 s
        // and raised hardwareExceptionThreadCallGated 0x40 (command failure) / setPowerStateGated
        // kIOReturnNotReady, then stopped the controller (USBCMD 0xc0c) and the HID endpoint was
        // never re-armed. qemu's er_start is a full dma_addr_t (xhci_er_reset reads both halves).
        const DMA_MASK: u64 = 0xffff_ffff_ffff_fff0;
        let erstba = self.erstba[ir] & DMA_MASK;
        if erstba == 0 {
            self.event_ring.push(trb);
            self.event_idx += 1;
            return;
        }
        // Resolve the segment (base, size) from ERSTBA on first use / after reprogramming.
        if self.evt_seg_base[ir] == 0 {
            let mut seg = [0u8; 16];
            if let Err(e) = mem.read_bytes(erstba, &mut seg) {
                tracing::warn!(ir, erstba = format!("{:#x}", erstba), err = ?e,
                    "xhci: ERST read failed (event dropped)");
                return;
            }
            let base = u64::from_le_bytes([seg[0], seg[1], seg[2], seg[3], seg[4], seg[5], seg[6], seg[7]]) & DMA_MASK;
            let size = u32::from_le_bytes([seg[8], seg[9], seg[10], seg[11]]);
            if base == 0 || size == 0 {
                tracing::warn!(erstba = format!("{:#x}", erstba), "xhci: event ring segment unresolved");
                return;
            }
            self.evt_seg_base[ir] = base;
            self.evt_seg_size[ir] = size;
            tracing::debug!(ir, base = format!("{:#x}", base), size, "xhci: event ring segment resolved");
            self.evt_prod[ir] = 0;   // producer index, qemu er_ep_idx
            self.evt_cycle[ir] = true; // qemu er_pcs = 1
        }
        let seg_base = self.evt_seg_base[ir];
        let seg_size = self.evt_seg_size[ir] as u64;
        let idx = self.evt_prod[ir] as u64;      // producer TRB index within the segment
        let write_at = seg_base + idx * 16;
        let mut ev = trb;
        if self.evt_cycle[ir] {
            ev[3] |= 1;
        } else {
            ev[3] &= !1;
        }
        if mem.write_bytes(write_at, &trb_bytes(&ev)).is_err() {
            tracing::warn!(at = format!("{:#x}", write_at), "xhci: post_event write failed");
            return;
        }
        if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
            let ty = (ev[3] >> 10) & 0x3f;
            let label = match ty { 32 => "TRANSFER", 33 => "CMD_COMPLETE", 34 => "PORT_STATUS", _ => "OTHER" };
            tracing::debug!(ir, ty, label, at = format!("{:#x}", write_at), idx,
                dw0 = format!("{:#x}", ev[0]), dw1 = format!("{:#x}", ev[1]),
                dw2 = format!("{:#x}", ev[2]), dw3 = format!("{:#x}", ev[3]),
                cyc = (ev[3] & 1) != 0, "xhci: EVENT posted");
        }
        // Advance the producer index; wrap within the segment and flip the producer cycle (qemu).
        let mut ni = idx + 1;
        if ni >= seg_size {
            ni = 0;
            self.evt_cycle[ir] = !self.evt_cycle[ir];
        }
        self.evt_prod[ir] = ni;
        // PORT OF qemu xhci_intr_raise (hcd-xhci.c), MSI-X only (no INTx pin, no MSI capability):
        //   pending = ERDP.EHB;  ERDP.EHB = 1;  IMAN.IP = 1;  USBSTS.EINT = 1;
        //   if (pending) return;                       // guest has not acked the previous one yet
        //   if (!(IMAN & IE) || !(USBCMD & INTE)) return;
        //   msix_notify(vector ir) -> IMAN.IP = 0.
        // MEASURED BUG: setting ERDP.EHB BEFORE sampling `pending` made pending always true, so no
        // MSI-X was ever raised and Windows sat in port-reset retries without processing commands.
        let pending = (self.erdp[ir] & 0x8) != 0;
        self.erdp[ir] |= 0x8;
        self.usbsts |= STS_EINT;
        self.intr_ip |= 1 << ir;
        if pending {
            if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                tracing::debug!(ir, erdp = format!("{:#x}", self.erdp[ir]), "xhci: post_event skipped MSI-X: EHB pending");
            }
            return;
        }
        let ie = (self.int_enable_ir & (1 << ir)) != 0;
        let inte = (self.usbcmd & (1 << 2)) != 0;
        if !ie || !inte {
            return;
        }
        if self.msix_enabled && !self.msix_function_mask && !self.msix_table[ir].masked() {
            self.pending_msix.push_back(ir as u8);
            self.intr_ip &= !(1 << ir);
            if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                tracing::debug!(ir, "xhci: post_event queued MSI-X vector");
            }
        } else if self.irq.allow_msi && self.msi_enabled && self.msi_addr != 0 {
            // Opt-in MSI fallback (qemu xhci_pci_intr_raise): only when [irq] allow_msi = true.
            self.pending_msi = true;
            self.intr_ip &= !(1 << ir);
        } else if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
            tracing::debug!(ir, msix_enabled = self.msix_enabled, mask = self.msix_function_mask,
                entry_masked = self.msix_table[ir].masked(), "xhci: post_event MSI-X suppressed");
        }
    }

    // --- Command ring -------------------------------------------------------------------------

    fn read_trb<M: GuestMem>(mem: &M, addr: u64) -> Option<[u32; 4]> {
        let mut b = [0u8; 16];
        mem.read_bytes(addr, &mut b).ok()?;
        Some([
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        ])
    }

    fn process_command_ring<M: GuestMem>(&mut self, mem: &M) {
        // qemu xhci_process_commands: 'xhci->crcr_low |= CRCR_CRR;'
        self.crcr |= 1u64 << 3;
        if self.crcr == 0 {
            tracing::warn!("xhci: command doorbell but CRCR=0");
            return;
        }
        // NOTE: crcr is a 64-bit register. Masking with 0xffff_fff0 (a 32-bit constant) zeroed the
        // high dword, so a command ring above 4 GiB (macOS uses 0x1_f2bbc001 = 7.86 GiB) was read at
        // 0x0_f2bbc000 and failed with 'invalid guest address'.
        const CRCR_MASK: u64 = 0xffff_ffff_ffff_fff0;
        let mut addr = self.crcr & CRCR_MASK;
        let mut ccs = (self.crcr & 1) != 0;
        let mut count = 0usize;
        tracing::debug!(crcr = format!("{:#x}", self.crcr), ccs, "xhci: process_command_ring");
        loop {
            // qemu COMMAND_LIMIT guard: a malformed ring must not spin forever.
            if count > 256 {
                break;
            }
            count += 1;
            let trb = match Self::read_trb(mem, addr) {
                Some(t) => t,
                None => {
                    // Diagnostic: probe the GPA so we see WHY (unmapped vs read error).
                    let mut probe = [0u8; 16];
                    let e = mem.read_bytes(addr, &mut probe).err();
                    tracing::warn!(addr = format!("{:#x}", addr), err = ?e, "xhci: cmd read_trb failed");
                    break;
                }
            };
            let cycle = (trb[3] & 1) != 0;
            if cycle != ccs {
                // Bounded: the guest can retry this hundreds of times (measured 920 in one boot), and an
                // unbounded per-poll line slows the guest badly. Log the first 12 for diagnosis.
                let n = self.cmd_empty_count.get();
                if n < 12 {
                    self.cmd_empty_count.set(n + 1);
                    // Diagnostic: when the head TRB reads as all-zero, scan the page for any TRB
                    // with a valid cycle bit (tells whether the guest wrote at a different index
                    // than our dequeue, i.e. ring-head mismatch vs truly unwritten memory).
                    let mut probe = Vec::new();
                    if trb == [0u32; 4] {
                        // Scan the whole 4 KiB page: any non-zero TRB (e.g. the LINK TRB at the
                        // last entry) proves this is the guest's ring page; all-zero means the
                        // page we're pointed at was never initialized by the guest.
                        let page = addr & !0xfff;
                        for k in 0..256u64 {
                            if let Some(t) = Self::read_trb(mem, page + k * 16) {
                                if t != [0u32; 4] {
                                    probe.push(format!("+{:#x}:{:08x}:{:08x}", k * 16, t[0], t[3]));
                                    if probe.len() >= 6 { break; }
                                }
                            }
                        }
                    }
                    tracing::debug!(addr = format!("{:#x}", addr), cycle, ccs, n,
                        dw0 = format!("{:#x}", trb[0]), dw2 = format!("{:#x}", trb[2]), dw3 = format!("{:#x}", trb[3]),
                        found = %probe.join(","), "xhci: cmd ring empty (cycle mismatch)");
                }
                break; // ring empty
            }
            let trb_type = (trb[3] >> 10) & 0x3f;
            tracing::debug!(trb_type, dw0 = format!("{:#x}", trb[0]), dw1 = format!("{:#x}", trb[1]), dw3 = format!("{:#x}", trb[3]), "xhci: command");
            if crate::envcfg::flag("EHYP_TRACE_USBMSD") {
                static CMN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let n = CMN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n < 400 { eprintln!("[xhci-cmd] #{} type={} slot={} dci={} dw0={:#x} dw1={:#x} dw3={:#x}", n, trb_type, (trb[3] >> 24) & 0xff, (trb[3] >> 16) & 0x1f, trb[0], trb[1], trb[3]); }
            }
            let cc = self.handle_command(trb, trb_type, mem);
            // Post command completion event for real commands, carrying the real completion code.
            // PORT OF qemu xhci_process_commands: `event.slotid = slotid;` where slotid comes from
            // the command TRB itself (Enable Slot gets the allocated slot). MEASURED BUG on Win10:
            // make_cmd_completion used last_cmd_slot, which was only updated by Enable Slot / Address
            // Device / Configure Endpoint, so the completion for `Stop Endpoint slot=1` carried slot=2.
            // Windows' xHCI driver treats a mismatched Slot ID as a fatal command failure: right after
            // that completion pair (08:49:51) it stopped the controller (USBCMD=0x4, RS=0), put both
            // ports in U3 and the desktop stopped responding to USB HID input.
            if trb_type != TRB_LINK {
                if trb_type != TRB_ENABLE_SLOT {
                    self.last_cmd_slot = ((trb[3] >> 24) & 0xff) as u8;
                }
                let completion = self.make_cmd_completion_cc(addr, trb_type, cc);
                self.post_event(completion, mem);
            }
            // Advance dequeue
            addr += 16;
            if trb_type == TRB_LINK {
                // PORT OF qemu xhci_ring_fetch LINK handling:
                //   ring->dequeue = xhci_mask64(trb->parameter);
                //   if (trb->control & TRB_LK_TC) ring->ccs = !ring->ccs;
                //   continue;   // keep fetching from the new dequeue, do NOT stop here
                // MEASURED BUG on Win11: ehyp assigned ccs from the LINK's own cycle bit (instead of
                // toggling on TRB_LK_TC) and then broke out of the loop whenever the link pointed
                // back at the ring base. Windows' command ring is a circular buffer ending in
                // LINK(TC=1)->base, so after the first wrap the ccs was wrong and every subsequent
                // command was read as "ring empty" (cmd ring empty / repeated LINK); the controller
                // then Disable-Slot'd both HID devices and USB input died on Win11.
                let next = ((trb[1] as u64) << 32 | trb[0] as u64) & CRCR_MASK;
                if next != 0 {
                    addr = next;
                }
                if (trb[3] & (1 << 1)) != 0 {
                    ccs = !ccs;
                }
                continue;
            }
        }
        // Preserve the cycle state (DCS, bit0) alongside the dequeue pointer: it is the only place
        // ehyp stores the command ring's CCS, and the next doorbell reads it back from bit0.
        self.crcr = (self.crcr & !(CRCR_MASK | 1)) | (addr & CRCR_MASK) | if ccs { 1 } else { 0 };
    }

    fn handle_command<M: GuestMem>(&mut self, trb: [u32; 4], trb_type: u32, mem: &M) -> u32 {
        // Returns the xHCI completion code, like qemu's xhci_* command helpers (1 = CC_SUCCESS).
        // Bounded command trace: macOS's AppleUSBXHCI raises 'hardwareException 0x40 (command failure)'
        // whenever the controller accepts a command but the device state did not actually change, so the
        // exact command mix matters. Cap at 40 lines to keep the log usable.
        {
            let n = self.cmd_trace_count.get();
            if n < 40 {
                self.cmd_trace_count.set(n + 1);
                tracing::debug!(trb_type, slot = ((trb[3] >> 24) & 0xff),
                    dci = ((trb[3] >> 16) & 0x1f), n,
                    dw0 = format!("{:#x}", trb[0]), dw3 = format!("{:#x}", trb[3]),
                    "xhci: COMMAND");
            }
        }
        // The command's Slot ID is DW3 bits 24..31 for device commands (Address Device, Configure
        // Endpoint, Reset/Disable). Enable Slot has none.
        let cmd_slot = ((trb[3] >> 24) & 0xff) as usize;
        // Default is CC_SUCCESS; arms that must reject (Reset Endpoint on a non-halted endpoint) set it.
        let mut cc: u32 = 1;
        match trb_type {
            TRB_ENABLE_SLOT => {
                // Allocate the next free slot (slot 0 = reserved "no slot", never allocated).
                let mut free = 1usize;
                for i in 1..self.slots.len() {
                    if !self.slots[i].enabled {
                        free = i;
                        break;
                    }
                }
                self.slots[free].enabled = true;
                self.last_cmd_slot = free as u8;
            }
            TRB_ADDRESS_DEV => {
                let slot = cmd_slot;
                if slot > 0 && slot < self.slots.len() {
                    self.slots[slot].addressed = true;
                    self.slots[slot].enabled = true;
                    // Address Device carries the INPUT CONTEXT pointer in TRB DW0-1. xHCI IC layout:
                    // [0]=Input Control Context, [1]=Slot Context, [2]=EP0 Endpoint Context.
                    let ic = ((trb[1] as u64) << 32) | (trb[0] as u64 & 0xffff_ffff_ffff_fff0);
                    // Assign the device type from the ROOT PORT the Address Device names, not from the
                    // order slots happen to be addressed. MEASURED BUG: the old "first addressed =
                    // keyboard" rule made slot 1/slot 2 SWAP device types between enumeration passes
                    // (root_port 5 then 6 then 5 for slot 1), because after an HCRST the slots are
                    // re-addressed in a different order. macOS then saw a keyboard turn into a tablet on
                    // the same port and re-enumerated forever (8-port layout: 113 Stop Endpoints vs 20).
                    // Bind by port: the lower attached port is the keyboard, the higher one the tablet,
                    // which is stable across resets and matches qemu's fixed usb-kbd/usb-tablet attach.
                    let root_port = Self::read_context(mem, ic_input_slot_ctx(ic))
                        .map(|sc| ((sc[1] >> 16) & 0xff) as u8)
                        .unwrap_or(0);
                    let dev_ports: Vec<u8> = (0..self.port_count as usize)
                        .filter(|&i| self.portsc[i] & PORTSC_CCS != 0)
                        .map(|i| (i as u8) + 1)
                        .collect();
                    // Bind the slot's device by the root port it names; fall back to the first
                    // attached device for guests that leave Root Hub Port Number zero.
                    let assigned = if root_port != 0 {
                        port_dev(root_port as usize - 1, self.port_count, self.msds.len())
                    } else {
                        dev_ports.first().and_then(|p| port_dev(*p as usize - 1, self.port_count, self.msds.len()))
                    };
                    self.slots[slot].dev = assigned.unwrap_or(SlotDev::Tablet);

                    if ic != 0 {
                        // qemu (xhci_address_slot) reads the Input Control Context and REQUIRES DW0==0 &&
                        // DW1==0x3 (A0=Slot, A1=EP0 add flags). Log what macOS actually sends so we can
                        // verify parity, and read the input slot ctx root-hub port (DW1 bits23:16).
                        let mut icc = [0u8; 8];
                        if mem.read_bytes(ic, &mut icc).is_ok() {
                            let d0 = u32::from_le_bytes([icc[0],icc[1],icc[2],icc[3]]);
                            let d1 = u32::from_le_bytes([icc[4],icc[5],icc[6],icc[7]]);
                            if let Some(sc) = Self::read_context(mem, ic + 32) {
                                let port = (sc[1] >> 16) & 0xff;
                                tracing::debug!(slot, icc_dw0 = format!("{:#x}", d0), icc_dw1 = format!("{:#x}", d1), slot_ctx_dw1 = format!("{:#x}", sc[1]), root_port = port, "xhci: AddressDevice IC");
                            }
                        }
                        if let Some(ep0_ctx) = Self::read_context(mem, ic + 64) {
                            let ep0_deq = (ep0_ctx[3] as u64) << 32 | (ep0_ctx[2] as u64 & 0xffff_ffff_ffff_fff0);
                            if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                                tracing::debug!(slot, ep0_deq = format!("{:#x}", ep0_deq), dw2 = format!("{:#x}", ep0_ctx[2]),
                                    "xhci: AddressDevice EP0 in-ctx deq (this is the ring macOS wants)");
                            }
                            if ep0_deq != 0 {
                                self.slots[slot].ep0_dequeue = ep0_deq & 0xffff_ffff_ffff_fff0;
                                self.slots[slot].ep0_dcs = (ep0_ctx[2] & 1) != 0;
                                self.slots[slot].ep0_ring_base = ep0_deq & 0xffff_ffff_ffff_fff0;
                            }
                        }
                        // Copy the Input Context (slot + EP0) into the OUTPUT Device Context at
                        // DCBAAP[slot] and set the slot state = Addressed(1). xHCI requires this; macOS's
                        // AppleUSBXHCI reads the output device context to confirm the device state and to
                        // find EP0 — with it left zero it abandons enumeration (MEASURED: no slot-1
                        // doorbell). Contexts are 32 bytes each: out[0]=slot, out[1]=EP0.
                        self.write_output_context(slot, ic, mem);
                    }
                    self.last_cmd_slot = slot as u8;
                }
            }
            TRB_CONFIG_EP => {
                let slot = cmd_slot;
                if slot > 0 && slot < self.slots.len() {
                    // Configure Endpoint carries the INPUT CONTEXT pointer in TRB DW0-1. Port qemu's
                    // xhci_configure_slot: for every endpoint the input control context adds
                    // (ictl_ctx[1] bit i), copy the input EP context into the OUTPUT device context at
                    // octx+32*i with EP State=Running, then set slot state = CONFIGURED(3) and copy
                    // Context Entries from the input slot ctx. MEASURED before this: macOS
                    // IOUSBHostDevice "failed to create or open pipe zero" because the output EP0
                    // context at Configure time was stale/zero -> enumeration failed.
                    let ic = ((trb[1] as u64) << 32) | (trb[0] as u64 & 0xffff_ffff_ffff_fff0);
                    if ic != 0 {
                        self.configure_endpoints(slot, ic, mem);
                    } else {
                        self.load_slot_endpoints(slot, mem);
                    }
                    self.last_cmd_slot = slot as u8;
                }
            }
            TRB_RESET_DEV => {
                // PORT OF qemu xhci_reset_slot:
                //   for (i = 2; i <= 31; i++) if (eps[i-1]) xhci_disable_ep(...);
                //   slot_ctx[3] &= ~SLOT_STATE_MASK; slot_ctx[3] |= SLOT_DEFAULT;   <-- wrote it back
                // MEASURED BUG: ehyp cleared the internal ep_in and 'addressed' flag but never wrote the
                // output slot context back to Slot State = Default(0). macOS then read a context that
                // still said CONFIGURED(3) while all endpoints were gone, and reported
                //     AppleUSBXHCIPCI: hardwareExceptionThreadCallGated: 0x40 (command failure)
                //     setPowerStateGated: going to state 1 returned 0xe00002e9 (kIOReturnNotReady)
                //     AppleUSBXHCIEndpoint::stop: 1-1 endpoint did not stop
                // in an endless recovery loop -- 100+ times per boot, while qemu's own log has ZERO
                // setPowerStateGated failures. EP0 is left alone, exactly like qemu's loop from i=2.
                let slot = cmd_slot;
                if slot > 0 && slot < self.slots.len() {
                    self.slots[slot].addressed = false;
                    self.slots[slot].ep_in = None;
                    self.slots[slot].ep_out = None;
                    self.slots[slot].ep0_stopped = false;
                    let dcbaa = self.dcbaap & 0xffff_ffff_ffff_fff0;
                    let mut wrote = false;
                    if dcbaa != 0 {
                        let mut p8 = [0u8; 8];
                        if mem.read_bytes(dcbaa + slot as u64 * 8, &mut p8).is_ok() {
                            let octx = u64::from_le_bytes(p8) & 0xffff_ffff_ffff_fff0;
                            if octx != 0 {
                                if let Some(mut sc) = Self::read_context(mem, octx) {
                                    // DW3[31:27] = Slot State -> Default(0)
                                    sc[3] &= !(0x1fu32 << 27);
                                    for (k, c) in sc.iter().enumerate() {
                                        let _ = mem.write_bytes(octx + (k as u64) * 4, &c.to_le_bytes());
                                    }
                                    wrote = true;
                                }
                            }
                        }
                    }
                    tracing::debug!(slot, wrote_slot_ctx = wrote, "xhci: Reset Device (slot -> Default)");
                }
            }
            TRB_DISABLE_SLOT => {
                let slot = cmd_slot;
                tracing::debug!(slot, "xhci: Disable Slot (macOS gave up on this device)");
                if slot > 0 && slot < self.slots.len() {
                    self.slots[slot].enabled = false;
                    self.slots[slot].addressed = false;
                    self.slots[slot].ep_in = None;
                    self.slots[slot].ep_out = None;
                }
            }
            // Stop Endpoint (xHCI §6.4.3.3): DW3[20:16] = DCI. Moves the endpoint to STOPPED so that a
            // following Set TR Dequeue is legal (qemu's xhci_set_ep_dequeue returns CC_CONTEXT_STATE_ERROR
            // unless epctx->state == EP_STOPPED). MEASURED: ehyp did not implement this at all, so macOS's
            // "Stop Endpoint -> Set TR Dequeue" recovery sequence after Configure Endpoint always left the
            // endpoint in Running and the Set-TR-Dequeue was semantically invalid; macOS then never kicked
            // DCI 3. Track the stopped state per endpoint.
            TRB_STOP_EP => {
                let slot = cmd_slot;
                let dci = ((trb[3] >> 16) & 0x1f) as u8;
                if slot > 0 && slot < self.slots.len() {
                    if dci == 1 {
                        self.slots[slot].ep0_stopped = true;
                        // qemu xhci_stop_ep ends with xhci_set_ep_state(epctx, NULL, EP_STOPPED), which
                        // writes Endpoint State = Stopped (3) plus the ring dequeue into the OUTPUT EP0
                        // context. MEASURED: without this, macOS's post-HCRST recovery sequence
                        // (Stop Endpoint -> Evaluate Context -> Set TR Dequeue) saw the output context
                        // still say Running, refused to issue Set TR Dequeue, and abandoned the device
                        // (Enable Slot / Address Device / Stop Endpoint loop, 176x in one boot).
                        self.write_ep0_context_state(slot, mem);
                        // Port of qemu xhci_ep_nuke_xfers: a transfer killed by Stop Endpoint is reported
                        // with completion code CC_STOPPED (24) so the guest learns the outcome. Without
                        // this macOS waits forever on the control transfer it had posted before
                        // Configure completed, then gives up.
                        let pend = self.slots[slot].ep0_pending_setup;
                        if pend != 0 {
                            self.slots[slot].ep0_pending_setup = 0;
                            let ev = [
                                pend as u32,
                                (pend >> 32) as u32,
                                (26u32) << 24, // completion code = CC_STOPPED (xHCI Table 6-91: 26, 0x1a)
                                (TRB_TRANSFER << 10) | (1 << 0) | (1u32 << 16) | ((slot as u32) << 24),
                            ];
                            self.post_event(ev, mem);
                            tracing::debug!(slot, pend = format!("{:#x}", pend),
                                "xhci: reported CC_STOPPED for killed EP0 transfer");
                        }
                    } else if self.slots[slot].ep_in.as_ref().map(|e| e.ep_id) == Some(dci) {
                        // PORT OF qemu xhci_stop_ep -> xhci_ep_nuke_xfers(..., CC_STOPPED): a NAK'd
                        // (armed, not yet completed) NORMAL TRB is reported as a Transfer Event with
                        // CC_STOPPED before the endpoint goes to Stopped. MEASURED against qemu on
                        // Win10: qemu emits `ER_TRANSFER, CC_STOPPED, p <trb>, s 0x1a000006` on
                        // Stop Endpoint for both HID endpoints, and Windows then issues Set TR
                        // Dequeue Pointer + re-kick. Without the CC_STOPPED event Windows never saw
                        // its armed transfer finish, waited 6 s, then reset the controller and gave
                        // up on the HID devices.
                        let pending = self.slots[slot].ep_in.as_ref().and_then(|e| e.pending_trb);
                        if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                            ep.stopped = true;
                            ep.pending_trb = None;
                        }
                        if let Some((trb_addr, t)) = pending {
                            let len = t[2] & 0x1_ffff;
                            let wanted_ir = ((t[2] >> 22) & 0x3ff) as usize;
                            let mut ir = wanted_ir.min(MAX_INTRS as usize - 1);
                            if ir != 0 && (self.erstba[ir] == 0 || self.erdp[ir] == 0) {
                                ir = 0;
                            }
                            let ev = [
                                trb_addr as u32,
                                (trb_addr >> 32) as u32,
                                (len & 0x00ff_ffff) | (26u32 << 24), // CC_STOPPED (qemu: s 0x1a000006)
                                (TRB_TRANSFER << 10) | (1 << 0) | ((dci as u32) << 16)
                                    | ((slot as u32) << 24),
                            ];
                            self.post_event_ir(ir, ev, mem);
                            tracing::debug!(slot, dci, trb = format!("{:#x}", trb_addr), len,
                                "xhci: reported CC_STOPPED for killed EP_IN transfer");
                        }
                        self.write_ep_in_context_state(slot, mem);
                    }
                    tracing::debug!(slot, dci, "xhci: Stop Endpoint -> stopped");
                }
            }
            // Reset Endpoint (xHCI §6.4.3.4): also leaves the endpoint STOPPED with a reset ring.
            TRB_RESET_EP => {
                // PORT OF qemu xhci_reset_ep:
                //     if (epctx->state != EP_HALTED) return CC_CONTEXT_STATE_ERROR;
                //     xhci_set_ep_state(epctx, EP_STOPPED);
                // ehyp used to accept a Reset Endpoint unconditionally and just flip a "stopped" flag,
                // which told macOS the reset had taken effect while the endpoint was never halted. macOS
                // then reported hardwareException 0x40 (command failure) and cycled through
                // reset/recovery 100+ times per boot. The real code is returned now.
                let slot = cmd_slot;
                let dci = ((trb[3] >> 16) & 0x1f) as u8;
                if slot == 0 || slot >= self.slots.len() {
                    cc = 3; // CC_TRB_ERROR
                } else {
                let halted = if dci == 1 {
                    self.slots[slot].ep0_stopped
                } else {
                    self.slots[slot].ep_in.as_ref().map(|e| e.stopped).unwrap_or(false)
                };
                if !halted {
                    tracing::debug!(slot, dci, "xhci: Reset Endpoint refused (endpoint not halted)");
                    cc = 19; // CC_CONTEXT_STATE_ERROR
                } else {
                    if dci == 1 {
                        self.slots[slot].ep0_stopped = true;
                    } else if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                        ep.stopped = true;
                    }
                    tracing::debug!(slot, dci, "xhci: Reset Endpoint -> stopped");
                }
                }
            }
            TRB_EVALUATE => {
                // PORT OF qemu xhci_evaluate_slot: Evaluate Context carries the input context pointer
                // in TRB DW0-1. For each context flagged in the input control context it merges fields
                // into the OUTPUT device context:
                //   ictl[1] & 1 -> slot ctx: Max Exit Latency DW1[15:0], Interrupter Target DW2[23:22]
                //   ictl[1] & 2 -> EP0 ctx : Max Packet Size DW1[31:16]
                // MEASURED: this arm did not exist at all (TRB type 13 fell into `_ => {}`), so every
                // Evaluate Context after a controller reset returned success while the output context
                // stayed untouched; macOS then skipped Set TR Dequeue and abandoned the device.
                let slot = cmd_slot;
                if slot > 0 && slot < self.slots.len() {
                    let ic = ((trb[1] as u64) << 32) | (trb[0] as u64 & 0xffff_ffff_ffff_fff0);
                    let dcbaa = self.dcbaap & 0xffff_ffff_ffff_fff0;
                    let mut octx = 0u64;
                    if dcbaa != 0 {
                        let mut p = [0u8; 8];
                        if mem.read_bytes(dcbaa + slot as u64 * 8, &mut p).is_ok() {
                            octx = u64::from_le_bytes(p) & 0xffff_ffff_ffff_fff0;
                        }
                    }
                    if ic != 0 && octx != 0 {
                        let mut ictl = [0u8; 8];
                        if mem.read_bytes(ic, &mut ictl).is_ok() {
                            let d0 = u32::from_le_bytes([ictl[0], ictl[1], ictl[2], ictl[3]]);
                            let d1 = u32::from_le_bytes([ictl[4], ictl[5], ictl[6], ictl[7]]);
                            if d0 != 0 || (d1 & !0x3) != 0 {
                                cc = 5; // CC_TRB_ERROR
                            } else {
                                if d1 & 0x1 != 0 {
                                    if let (Some(islot), Some(mut slot_ctx)) =
                                        (Self::read_context(mem, ic + 32), Self::read_context(mem, octx))
                                    {
                                        slot_ctx[1] = (slot_ctx[1] & !0xffff) | (islot[1] & 0xffff);
                                        // Interrupter Target: DW2 bits[31:22] (qemu TRB_INTR).
                                        let intr = (islot[2] >> 22) & 0x3ff;
                                        slot_ctx[2] = (slot_ctx[2] & !(0x3ff << 22)) | (intr << 22);
                                        for (k, c) in slot_ctx.iter().enumerate() {
                                            let _ = mem.write_bytes(octx + (k as u64) * 4, &c.to_le_bytes());
                                        }
                                    }
                                }
                                if d1 & 0x2 != 0 {
                                    if let (Some(iep0), Some(mut ep0_ctx)) =
                                        (Self::read_context(mem, ic + 64), Self::read_context(mem, octx + 32))
                                    {
                                        ep0_ctx[1] = (ep0_ctx[1] & !0xffff_0000) | (iep0[1] & 0xffff_0000);
                                        for (k, c) in ep0_ctx.iter().enumerate() {
                                            let _ = mem.write_bytes(octx + 32 + (k as u64) * 4, &c.to_le_bytes());
                                        }
                                    }
                                }
                                tracing::debug!(slot, ictl_d0 = format!("{:#x}", d0),
                                    ictl_d1 = format!("{:#x}", d1), "xhci: Evaluate Context applied");
                            }
                        }
                    }
                }
            }
            TRB_SET_DEQUEUE if trb_type == 16 => {
                // Set TR Dequeue Pointer (xHCI §6.4.3.5): DW0-1 = new dequeue (bit0 = DCS), DW3[20:16] =
                // Endpoint ID (DCI). macOS issues this after Configure Endpoint (and after stopping/
                // resetting an endpoint) to point the endpoint at the new ring. Without honoring it the
                // EP_IN keeps using the stale configure-time dequeue whose cycle state never matches, so
                // interrupt reports are never delivered and createDevice times out.
                let slot = cmd_slot;
                let new_deq = ((trb[1] as u64) << 32) | (trb[0] as u64);
                let dcs = (new_deq & 1) != 0;
                let addr = new_deq & 0xffff_ffff_ffff_fff0;
                let dci = ((trb[3] >> 16) & 0x1f) as u8;
                if slot > 0 && slot < self.slots.len() {
                    if dci == 1 {
                        // qemu xhci_set_ep_dequeue only updates the controller's ring state (no
                        // fabricated ring contents). The earlier EASY_HYPERVISOR_XHCI_SEED_ENUM
                        // experiment that wrote synthetic TRBs here was removed: it produced
                        // artefacts (macOS consumed the seeded ring), not qemu behavior.
                        // qemu xhci_set_ep_dequeue updates ONLY the controller's ring state
                        // (xhci_ring_init + xhci_set_ep_state(EP_STOPPED)); it does not push a dequeue
                        // into the output endpoint context. MEASURED BUG: ehyp called write_ep0_dequeue()
                        // here, so our own value went back into the output context that macOS then read
                        // and re-issued as the next Set-TR-Dequeue -- a self-feeding loop that pinned the
                        // address at 0x5e527800 (past the ring) no matter what macOS originally asked for.
                        self.slots[slot].ep0_dequeue = addr;
                        self.slots[slot].ep0_dcs = dcs;
                    } else if self.slots[slot].ep_in.as_ref().map(|e| e.ep_id) == Some(dci) {
                        // qemu xhci_set_ep_dequeue: requires EP_STOPPED, updates the ring dequeue and
                        // leaves the endpoint state STOPPED (it does not set Running; only the next
                        // xhci_kick_epctx does, via xhci_set_ep_state(EP_RUNNING)). MEASURED: setting
                        // stopped=false here wrote state=Running into the output context before
                        // Windows re-kicked, so Windows saw the endpoint Running while its ring head
                        // was still the consumed/zeroed TRB and stopped driving the endpoint.
                        if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                            ep.tr_dequeue = addr;
                            ep.dcs = dcs;
                            ep.pending_trb = None;
                        }
                        self.write_ep_in_context_state(slot, mem);
                    } else if self.slots[slot].ep_out.as_ref().map(|e| e.ep_id) == Some(dci) {
                        // Same for a bulk/control OUT endpoint: without this, after Windows resets
                        // the OUT ring (ClearFeature HALT / Stop -> Set TR Dequeue) our ep_out.dequeue
                        // stayed on the old ring address and process_ep_out spun forever on an empty
                        // ring (WinPE usbstor stopped after its 82nd SCSI command: the Setup loading
                        // animation never finished).
                        if let Some(ep) = self.slots[slot].ep_out.as_mut() {
                            if crate::envcfg::flag("EHYP_TRACE_USBMSD") {
                                eprintln!("[usbmsd-tr] ep_out SET_DEQUEUE {:#x} -> {:#x} dcs={}", ep.tr_dequeue, addr, dcs);
                            }
                            ep.tr_dequeue = addr;
                            ep.dcs = dcs;
                        }
                        self.write_ep_context_state(slot, mem);
                    } else {
                        // Endpoint not tracked yet (e.g. EP_IN configured via an earlier path): adopt it so
                        // the report loop can use it.
                        if dci >= 3 {
                            self.slots[slot].ep_in = Some(Endpoint {
                                ep_id: dci,
                                tr_dequeue: addr,
                                dcs,
                                ep_type: 7,
                                stopped: false,
                                pending_trb: None,
                            });
                        }
                    }
                    tracing::debug!(slot, dci, addr = format!("{:#x}", addr), dcs, "xhci: Set TR Dequeue Pointer");
                    if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                        // Sweep the whole ring the guest asked about: dump TRBs from a plausible base
                        // (addr - 0x140, the 20-TRB span macOS uses) through addr so we can see exactly
                        // where the ring's valid TRBs stop and whether a LINK TRB exists.
                        let base_guess = addr.saturating_sub(0x40);
                        for k in 0..14u64 {
                            let a = base_guess + k * 16;
                            if let Some(t) = Self::read_trb(mem, a) {
                                let ty = (t[3] >> 10) & 0x3f;
                                if ty != 0 {
                                    tracing::debug!(slot, a = format!("{:#x}", a), trb_type = ty,
                                        cyc = (t[3] & 1) != 0, dw0 = format!("{:#x}", t[0]),
                                        "xhci: EP0 ring TRB map");
                                }
                            }
                        }
                    }
                    if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                        for delta in [-2i64, -1, 0, 1] {
                            let a = (addr as i64 + delta * 16).max(0) as u64;
                            if let Some(t) = Self::read_trb(mem, a) {
                                let ty = (t[3] >> 10) & 0x3f;
                                tracing::debug!(slot, dci, a = format!("{:#x}", a), trb_type = ty,
                                    dw0 = format!("{:#x}", t[0]), dw3 = format!("{:#x}", t[3]),
                                    "xhci: TRB near Set-Dequeue target");
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        cc
    }

    fn make_cmd_completion_cc(&self, cmd_addr: u64, cmd_type: u32, cc: u32) -> [u32; 4] {
        let mut ev = self.make_cmd_completion(cmd_addr, cmd_type);
        // DW2[31:24] = Completion Code. qemu returns real codes (CC_CONTEXT_STATE_ERROR etc.) and macOS
        // AppleUSBXHCI depends on them; returning success unconditionally made it raise
        // hardwareException 0x40 (command failure) and loop in reset/recovery.
        ev[2] = (ev[2] & 0x00ff_ffff) | ((cc & 0xff) << 24);
        if cc != 1 {
            // ALWAYS log (bounded) when we reject a command: macOS turns any non-success completion into
            // 'hardwareExceptionThreadCallGated: 0x40 (command failure)' and then refuses to power the
            // controller, so these are exactly the lines that matter.
            let n = self.cmd_fail_count.get();
            if n < 20 {
                self.cmd_fail_count.set(n + 1);
                tracing::debug!(cmd_addr = format!("{:#x}", cmd_addr), cmd_type, cc, n,
                    "xhci: command rejected (non-success CC sent to guest)");
            }
        }
        ev
    }

    fn make_cmd_completion(&self, cmd_addr: u64, cmd_type: u32) -> [u32; 4] {
        // Command Completion Event TRB (xHCI 1.1 §6.4.2.1):
        //   DW0-1: address of the command TRB
        //   DW2 [31:24] = Completion Code (1 = Success), rest reserved (0)
        //   DW3 [31:24] = Slot ID, [23:16] RESERVED (0), [15:10] TRB Type (33), [9:2] reserved, [0] Cycle
        // NOTE: bits 16..23 of DW3 are reserved and MUST be 0 — putting cmd_type there corrupted the TRB
        // and made macOS AppleUSBXHCI raise hardwareException 0x40 (command failure).
        let _ = cmd_type;
        let slot = self.last_cmd_slot as u32;
        if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
            tracing::debug!(cmd_addr = format!("{:#x}", cmd_addr), cmd_type, slot, "xhci: make_cmd_completion");
        }
        let ev = [
            cmd_addr as u32,
            (cmd_addr >> 32) as u32,
            (1u32) << 24, // completion code = success
            (TRB_CMD_COMPLETION << 10) | (1 << 0) | (slot << 24),
        ];
        if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
            // qemu reference (macOS 26 trace): Configure Endpoint slot1 -> c 0x01008400,
            // slot2 -> c 0x02008401. i.e. DW3 = (slot<<24) | 0x8401 (+cycle). Print ours to compare.
            tracing::debug!(cmd_type, slot, dw2 = format!("{:#x}", ev[2]), dw3 = format!("{:#x}", ev[3]),
                "xhci: CMD COMPLETION EV");
        }
        ev
    }

    /// Write the EP0 Endpoint Context TR Dequeue Pointer (DW2 low 32 incl DCS, DW3 high 32) back into the
    /// Output Device Context at dev_ctx+32 after consuming control-transfer TRBs. xHCI requires the
    /// controller to advance this dequeue as it consumes the ring; macOS's AppleUSBXHCI reads it to decide
    /// whether the control transfer progressed. Without it macOS reads a stale dequeue after the 8-byte
    /// device-descriptor read and re-enumerates instead of reading the full descriptors.
    fn write_ep0_dequeue<M: GuestMem>(&self, slot: usize, mem: &M) {
        let dcbaa = self.dcbaap & 0xffff_ffff_ffff_fff0;
        if dcbaa == 0 || slot == 0 || slot >= self.slots.len() {
            return;
        }
        let mut p = [0u8; 8];
        if mem.read_bytes(dcbaa + slot as u64 * 8, &mut p).is_err() {
            return;
        }
        let dev_ctx = u64::from_le_bytes(p) & 0xffff_ffff_ffff_fff0;
        if dev_ctx == 0 {
            return;
        }
        let deq = self.slots[slot].ep0_dequeue & 0xffff_ffff_ffff_fff0;
        let dcs = if self.slots[slot].ep0_dcs { 1u32 } else { 0u32 };
        let dw2 = (deq as u32 & 0xffff_fff0) | dcs;
        let dw3 = (deq >> 32) as u32;
        let _ = mem.write_bytes(dev_ctx + 32 + 8, &dw2.to_le_bytes());
        let _ = mem.write_bytes(dev_ctx + 32 + 12, &dw3.to_le_bytes());
    }

    /// Port of qemu xhci_set_ep_state: write EP0's state + TR Dequeue Pointer into the OUTPUT endpoint
    /// context (octx + 32). xHCI output context layout: OCTX[1] is DCI1/EP0, DW0[2:0] = Endpoint State,
    /// DW2 = dequeue low | DCS, DW3 = dequeue high.
    fn write_ep0_context_state<M: GuestMem>(&self, slot: usize, mem: &M) {
        let dcbaa = self.dcbaap & 0xffff_ffff_ffff_fff0;
        if dcbaa == 0 || slot == 0 || slot >= self.slots.len() {
            return;
        }
        let mut p = [0u8; 8];
        if mem.read_bytes(dcbaa + slot as u64 * 8, &mut p).is_err() {
            return;
        }
        let dev_ctx = u64::from_le_bytes(p) & 0xffff_ffff_ffff_fff0;
        if dev_ctx == 0 {
            return;
        }
        let ep0 = dev_ctx + 32;
        // DW0: clear the 3-bit endpoint state, set Running(1) after a successful transfer.
        let mut dw0 = [0u8; 4];
        if mem.read_bytes(ep0, &mut dw0).is_ok() {
            let v = u32::from_le_bytes(dw0);
            let state = if self.slots[slot].ep0_stopped { 3u32 } else { 1u32 };
            let nv = (v & !0x7) | state;
            let _ = mem.write_bytes(ep0, &nv.to_le_bytes());
        }
        let deq = self.slots[slot].ep0_dequeue & 0xffff_ffff_ffff_fff0;
        let dcs = if self.slots[slot].ep0_dcs { 1u32 } else { 0u32 };
        let dw2 = (deq as u32 & 0xffff_fff0) | dcs;
        let dw3 = (deq >> 32) as u32;
        let _ = mem.write_bytes(ep0 + 8, &dw2.to_le_bytes());
        let _ = mem.write_bytes(ep0 + 12, &dw3.to_le_bytes());
    }

    /// PORT OF qemu xhci_set_ep_state for the interrupt-IN endpoint (DCI >= 2): write its state and
    /// TR Dequeue Pointer into the OUTPUT endpoint context (dev_ctx + 32*dci). qemu calls this on
    /// every transfer completion and on Stop Endpoint (EP_STOPPED). MEASURED on Win10: ehyp never
    /// wrote the EP_IN output context, so after Stop Endpoint Windows read back a context that still
    /// said Running (1) instead of Stopped (3) and reset the whole controller 6 s after Configure
    /// Endpoint, abandoning the HID devices. qemu's trace shows the output context updates and
    /// Windows then issues Set TR Dequeue Pointer + re-kick instead of a controller reset.
    fn write_ep_in_context_state<M: GuestMem>(&self, slot: usize, mem: &M) {
        let Some(ep) = self.slots[slot].ep_in.as_ref() else { return };
        let dcbaa = self.dcbaap & 0xffff_ffff_ffff_fff0;
        if dcbaa == 0 || slot == 0 || slot >= self.slots.len() {
            return;
        }
        let mut p = [0u8; 8];
        if mem.read_bytes(dcbaa + slot as u64 * 8, &mut p).is_err() {
            return;
        }
        let dev_ctx = u64::from_le_bytes(p) & 0xffff_ffff_ffff_fff0;
        if dev_ctx == 0 {
            return;
        }
        let epc = dev_ctx + 32 * (ep.ep_id as u64);
        let state = if ep.stopped { 3u32 } else { 1u32 };
        let mut dw0 = [0u8; 4];
        if mem.read_bytes(epc, &mut dw0).is_ok() {
            let v = u32::from_le_bytes(dw0);
            let nv = (v & !0x7) | state;
            let _ = mem.write_bytes(epc, &nv.to_le_bytes());
        }
        let deq = ep.tr_dequeue & 0xffff_ffff_ffff_fff0;
        let dcs = if ep.dcs { 1u32 } else { 0u32 };
        let dw2 = (deq as u32 & 0xffff_fff0) | dcs;
        let dw3 = (deq >> 32) as u32;
        let _ = mem.write_bytes(epc + 8, &dw2.to_le_bytes());
        let _ = mem.write_bytes(epc + 12, &dw3.to_le_bytes());
    }

    /// Write the Output Device Context (DCBAAP[slot]) from the Input Context (slot ctx + EP0 ctx) and set
    /// Slot State = Addressed(1) so macOS's AppleUSBXHCI accepts the device and proceeds to EP0.
    fn write_output_context<M: GuestMem>(&mut self, slot: usize, ic: u64, mem: &M) {
        let dcbaa = self.dcbaap & 0xffff_ffff_ffff_fff0;
        if dcbaa == 0 || ic == 0 {
            return;
        }
        let mut p = [0u8; 8];
        if mem.read_bytes(dcbaa + slot as u64 * 8, &mut p).is_err() {
            return;
        }
        let dev_ctx = u64::from_le_bytes(p) & 0xffff_ffff_ffff_fff0;
        if dev_ctx == 0 {
            return;
        }
        let slot_in = match Self::read_context(mem, ic + 32) { Some(c) => c, None => return };
        let ep0_in = match Self::read_context(mem, ic + 64) { Some(c) => c, None => return };
        let mut slot_out = slot_in;
        // Slot State = Addressed per xHCI/qemu: qemu's SLOT_ADDRESSED == 2 (SLOT_DEFAULT==1,
        // SLOT_CONFIGURED==3). MEASURED bug: ehyp wrote 1 (=DEFAULT), so macOS saw the slot as DEFAULT
        // not ADDRESSED, treated Address Device as incomplete and looped (createDevice 0xe00002bc).
        const SLOT_ADDRESSED: u32 = 2;
        slot_out[3] = (slot_out[3] & 0x07ff_ffff) | (SLOT_ADDRESSED << 27);
        // Device Address = DW3 bits[7:0]. On Address Device the controller assigns it; software leaves it
        // 0 in the Input Context. xHCI requires a non-zero device address once Addressed — if it stays 0,
        // macOS's AppleUSBXHCI treats the address as failed and loops reset->Enable Slot (MEASURED: 18-20x,
        // no EP0). Assign it = the slot id (unique per device).
        slot_out[3] = (slot_out[3] & !0xff) | (slot as u32 & 0xff);
        // Context Entries >= 1 (needs at least EP0) in DW0 bits 31:27.
        if (slot_out[0] >> 27) & 0x1f == 0 {
            slot_out[0] = (slot_out[0] & 0x07ff_ffff) | (1u32 << 27);
        }
        for (i, c) in slot_out.iter().enumerate() {
            let _ = mem.write_bytes(dev_ctx + (i as u64) * 4, &c.to_le_bytes());
        }
        // EP0 Output Endpoint Context: EP State must be Running(1) in DW0 bits[2:0] (qemu xhci_enable_ep
        // sets ctx[0] = EP_RUNNING). Copying the input context left the state as 0/DEFAULT, so macOS saw
        // EP0 not-running and never enumerated the device.
        let mut ep0_out = ep0_in;
        // MaxPacketSize lives in DW1 bits[31:16]; MEASURED macOS requires EP0 MPS = 64 (its input
        // context sometimes leaves it 0). Force 64 so IOUSBHostDevice can "create or open pipe zero".
        let mps = (ep0_out[1] >> 16) & 0xffff;
        if mps == 0 {
            ep0_out[1] = (ep0_out[1] & 0x0000_ffff) | (64u32 << 16);
        }
        // CErr = 3 (DW1 bits 2:1); error handling required for EP0.
        ep0_out[1] = (ep0_out[1] & !0x6) | (3u32 << 1);
        ep0_out[0] = (ep0_out[0] & !0x7) | 1; // EP_RUNNING
        tracing::debug!(slot, ep0_dw0 = format!("{:#x}", ep0_out[0]), ep0_dw1 = format!("{:#x}", ep0_out[1]),
            ep0_dw2 = format!("{:#x}", ep0_out[2]), ep0_dw3 = format!("{:#x}", ep0_out[3]), mps_in = mps,
            "xhci: EP0 output ctx (post Address Device)");
        for (i, c) in ep0_out.iter().enumerate() {
            let _ = mem.write_bytes(dev_ctx + 32 + (i as u64) * 4, &c.to_le_bytes());
        }
        tracing::debug!(slot, dev_ctx = format!("{:#x}", dev_ctx), "xhci: wrote Output Device Context (Addressed)");
        // Keep the output EP0 dequeue consistent with our tracked producer state.
        self.write_ep0_dequeue(slot, mem);
    }

    #[allow(dead_code)]
    fn load_slot_context<M: GuestMem>(&mut self, slot: usize, mem: &M) {
        // DCBAAP points to an array of device context pointers (u64 each), one per slot.
        let dcbaa = self.dcbaap & 0xffff_ffff_ffff_fff0;
        if dcbaa == 0 {
            return;
        }
        let mut p = [0u8; 8];
        if mem.read_bytes(dcbaa + slot as u64 * 8, &mut p).is_err() {
            return;
        }
        let dev_ctx = u64::from_le_bytes(p) & 0xffff_ffff_ffff_fff0;
        if dev_ctx == 0 {
            return;
        }
        // Slot context (32 bytes at dev_ctx), then EP0 context at dev_ctx+32; EP0 dequeues from
        // slot_ctx[2..3] (the dequeue pointer DWs live at offset 8 of the slot context).
        if let Some(slot_ctx) = Self::read_context(mem, dev_ctx) {
            let ep0_deq = (slot_ctx[3] as u64) << 32 | (slot_ctx[2] as u64 & 0xffff_ffff_ffff_fff0);
            self.slots[slot].ep0_dequeue = ep0_deq & 0xffff_ffff_ffff_fff0;
            self.slots[slot].ep0_dcs = (slot_ctx[2] & 1) != 0;
        }
    }

    /// Port of qemu xhci_configure_slot: copy every input EP context (per the input-control add
    /// flags) into the OUTPUT device context with EP State = Running, then set the slot state to
    /// CONFIGURED(3):  Slot Context DW3[31:27]=3, and copy Context Entries (DW0[31:27]) from the input
    /// slot context. octx = DCBAAP[slot] (the persistent output device context we wrote in Address
    /// Device). Also records the EP_IN for the report loop.
    fn dump_ep0_ring<M: GuestMem>(&self, slot: usize, mem: &M, why: &str) {
        if !crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
            return;
        }
        let base = self.slots[slot].ep0_ring_base;
        let deq = self.slots[slot].ep0_dequeue;
        tracing::debug!(slot, why, base = format!("{:#x}", base), deq = format!("{:#x}", deq),
            dcs = self.slots[slot].ep0_dcs, "xhci: EP0 ring dump");
        if base == 0 {
            return;
        }
        for k in 0..40u64 {
            let a = base + k * 16;
            if let Some(t) = Self::read_trb(mem, a) {
                let ty = (t[3] >> 10) & 0x3f;
                if ty != 0 {
                    tracing::debug!(slot, a = format!("{:#x}", a), ty,
                        cyc = (t[3] & 1) != 0, dw0 = format!("{:#x}", t[0]),
                        dw2 = format!("{:#x}", t[2]), "xhci: EP0 ring TRB");
                }
            }
        }
    }

    fn configure_endpoints<M: GuestMem>(&mut self, slot: usize, ic: u64, mem: &M) {
        let dcbaa = self.dcbaap & 0xffff_ffff_ffff_fff0;
        if dcbaa == 0 {
            return;
        }
        let mut p = [0u8; 8];
        if mem.read_bytes(dcbaa + slot as u64 * 8, &mut p).is_err() {
            return;
        }
        let octx = u64::from_le_bytes(p) & 0xffff_ffff_ffff_fff0;
        if octx == 0 {
            tracing::debug!(slot, dcbaa = format!("{:#x}", dcbaa),
                "xhci: Configure Endpoint aborting -- DCBAA[slot] is empty (no device context)");
            return;
        }
        // Input control context DW1 = endpoint add flags (bit i => DCI i).
        let mut ictl = [0u8; 8];
        if mem.read_bytes(ic, &mut ictl).is_err() {
            return;
        }
        let add_eps = u32::from_le_bytes([ictl[4], ictl[5], ictl[6], ictl[7]]);
        // Always maintain EP0 (DCI 1): qemu's ICC add-flags have bit0=Slot, and EP0 is DCI 1 (bit1),
        // but guests don't always set bit1 (MEASURED macOS sends add_eps=0x9 = Slot+EP1, EP0 bit1 clear).
        // EP0's output context must still be refreshed (Running/MPS/CErr) or IOUSBHostDevice "fails to
        // create or open pipe zero". So treat DCI 1 as always added.
        // PORT OF qemu xhci_configure_slot: its endpoint loop is
        //     for (i = 2; i <= 31; i++) { ... }
        // i.e. Configure Endpoint NEVER rewrites DCI 1 (EP0). ehyp used to force EP0 into the loop with
        // `add_eps | (1 << 1)` and then re-derive EP0's state/MPS/dequeue, which repeatedly corrupted the
        // live EP0 ring across re-configurations (documented in earlier commits as the cause of the
        // post-Configure 3.4 s silence and Disable Slot). EP0 is established by Address Device and is
        // left untouched here, exactly like qemu.
        let add_eps = add_eps & !(1 << 1);
        tracing::debug!("xhci: configure add_eps slot={} add_eps={:#x} ic={:#x}", slot, add_eps, ic);
        for i in 2..32u64 {
            if add_eps & (1 << i) == 0 {
                continue;
            }
            // xHCI Input Context layout: IC[0]=Input Control, IC[1]=Slot, IC[2]=DCI1(EP0), IC[3]=DCI2...
            // so the context for DCI `i` is at ic + 32*(i+1), NOT ic + 32*i. MEASURED bug: reading
            // ic+32*i made i=1 read the SLOT context (its DW0 0x18300001 = Context Entries=3) and write
            // it into the EP0 OUTPUT context; macOS then read that garbage EP0 context after Configure
            // Endpoint to open pipe zero -> "failed to open pipe zero"/"failed to get device descriptor",
            // and the HID IN endpoint (DCI 3/4) context was likewise taken from the wrong slot, so the
            // interrupt-IN ring was never loaded (EP_IN delivered 0 reports).
            if let Some(dummy) = Self::read_context(mem, ic + 32 * (i + 1)) {
                let mut ep_ctx = dummy;
                // EP State = Running(1); ensure CErr=3 and MPS for EP0 (i==1).
                ep_ctx[0] = (ep_ctx[0] & !0x7) | 1;
                if i == 1 {
                    // EP0: the Configure-Endpoint input context often carries MPS=1 and dequeue=0
                    // (macOS set EP0 up at Address Device). Preserve the Address-Device EP0 output
                    // context (MPS=64, valid TR dequeue) instead of overwriting it with these zeros —
                    // MEASURED the overwrite left MPS=1/deq=0 and IOUSBHostDevice "failed to open pipe zero".
                    // Keep EP0's MPS/CErr from the prior output context, but use our TRACKED live
                    // dequeue (self.slots[slot].ep0_dequeue), NOT the stale Address-Device value still
                    // sitting in the output context — EP0 has already walked many descriptor transfers
                    // since then. Writing the stale dequeue back made the next GET_DESCRIPTOR read from
                    // the wrong ring slot ("failed to get device descriptor").
                    if let Some(prev) = Self::read_context(mem, octx + 32 * (i + 1)) {
                        if ((ep_ctx[1] >> 16) & 0xffff) <= 1 {
                            ep_ctx[1] = (ep_ctx[1] & 0x0000_ffff) | ((prev[1] >> 16) << 16);
                        }
                    }
                    // EP0's TR Dequeue Pointer MUST come from the Configure-Endpoint INPUT context
                    // (ic+64's DW2/DW3), exactly like qemu's xhci_init_epctx(ctx). MEASURED BUG: the
                    // previous code overwrote it with our tracked live dequeue, which by Configure time
                    // had already walked past the ring; macOS then read a dequeue of 0x5e527800 that
                    // points at all-zero memory, and its next Set-TR-Dequeue was to that same dead
                    // address -> enumeration aborted (84 'enumeration failed', DCI 3 never kicked).
                    // Only fall back to the tracked value if the input context carried no dequeue.
                    let in_deq = (dummy[3] as u64) << 32 | (dummy[2] as u64 & 0xffff_ffff_ffff_fff0);
                    if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                        tracing::debug!(slot, in_deq = format!("{:#x}", in_deq), dc = dummy[2] & 1,
                            "xhci: configure EP0 in-ctx deq (qemu-trace: expect a post-configure GET_DESCRIPTOR(report) len74 then first ep_kick epid3)");
                    }
                    {
                        // DO NOT let Configure Endpoint clear EP0's ring. qemu's xhci_enable_ep runs
                        // xhci_init_epctx on the input context, but epctx->ring was already initialised at
                        // Address Device, and xhci_enable_ep only rewrites ctx[0] (the EP state) -- the
                        // dequeue it writes back is epctx->ring.dequeue, i.e. the LIVE ring, not the
                        // Configure input context's DW2/DW3.
                        // MEASURED: macOS's Configure input EP0 context carries DW2 = 0x0, so an earlier
                        // "faithful" port wrote 0 into the output context and the ring became unusable:
                        // Address Device had established dequeue 0x5e5276c1, Configure then zeroed it, and
                        // from then on EP0 had no pending transfer at all (CC_STOPPED fired 0 times) so
                        // macOS waited 3.4 s, Stop-Endpointed and Disable-Slotted.
                        // Keep the Address-Device ring unless the input context actually supplies one.
                        if in_deq != 0 {
                            ep_ctx[2] = (in_deq as u32 & 0xffff_fff0) | (dummy[2] & 1);
                            ep_ctx[3] = (in_deq >> 32) as u32;
                            self.slots[slot].ep0_dequeue = in_deq & 0xffff_ffff_ffff_fff0;
                            self.slots[slot].ep0_dcs = (dummy[2] & 1) != 0;
                        } else {
                            // Neither the Configure input context nor the output context carries a
                            // dequeue (MEASURED for slot 2: in_deq=0 and prev=0). Do NOT write zeros over
                            // the ring we tracked from Address Device -- that wiped slot 2's
                            // ep0_dequeue (0x5e529f00 -> 0), so poll never serviced its live SETUP triple
                            // and macOS never got that control transfer completed.
                            let live = self.slots[slot].ep0_dequeue & 0xffff_ffff_ffff_fff0;
                            if live != 0 {
                                ep_ctx[2] = (live as u32 & 0xffff_fff0)
                                    | if self.slots[slot].ep0_dcs { 1 } else { 0 };
                                ep_ctx[3] = (live >> 32) as u32;
                            } else if let Some(prev) = Self::read_context(mem, octx + 32 * i) {
                                ep_ctx[2] = prev[2];
                                ep_ctx[3] = prev[3];
                            }
                        }
                    }

                    if ((ep_ctx[1] >> 16) & 0xffff) <= 1 {
                        ep_ctx[1] = (ep_ctx[1] & 0x0000_ffff) | (64u32 << 16);
                    }
                    ep_ctx[1] = (ep_ctx[1] & !0x6) | (3u32 << 1); // CErr 3
                }
                for (k, c) in ep_ctx.iter().enumerate() {
                    let _ = mem.write_bytes(octx + 32 * i + (k as u64) * 4, &c.to_le_bytes());
                }
                if i >= 2 {
                    let ep_type = ((ep_ctx[1] >> 3) & 0x7) as u8;
                    let deq = (ep_ctx[3] as u64) << 32 | (ep_ctx[2] as u64 & 0xffff_ffff_ffff_fff0);
                    // Endpoint types: 2=Bulk OUT, 3=Interrupt OUT, 5=Isoch IN, 6=Bulk IN, 7=Interrupt IN.
                    // The DCI direction is encoded in the endpoint context (EP type), not the DCI parity.
                    let is_out = ep_type == 2 || ep_type == 3;
                    let is_in = ep_type == 5 || ep_type == 6 || ep_type == 7;
                    if is_in && (deq != 0 || ep_ctx[2] != 0 || ep_ctx[3] != 0) {
                        self.slots[slot].ep_in = Some(Endpoint {
                            ep_id: i as u8,
                            tr_dequeue: deq & 0xffff_ffff_ffff_fff0,
                            dcs: (ep_ctx[2] & 1) != 0,
                            ep_type,
                            stopped: false,
                            pending_trb: None,
                        });
                        // qemu xhci_init_epctx: interval = 1 << ((ctx[0] >> 16) & 0xff) microframes;
                        // USB HID bInterval is 2^(b-1) frames of 125us for high speed. Derive the
                        // host-side kick period now so poll_interrupt_endpoints can drive the endpoint.
                        let binterval = ((ep_ctx[0] >> 16) & 0xff) as u32;
                        let microframes = 1u64 << binterval.min(15);
                        self.intr_interval_us = (microframes * 125).max(1000);
                        tracing::debug!(slot, dci = i, deq = format!("{:#x}", deq), ep_type,
                            binterval, interval_us = self.intr_interval_us,
                            "xhci: configure loaded IN endpoint");
                    } else if is_out && (deq != 0 || ep_ctx[2] != 0 || ep_ctx[3] != 0) {
                        self.slots[slot].ep_out = Some(Endpoint {
                            ep_id: i as u8,
                            tr_dequeue: deq & 0xffff_ffff_ffff_fff0,
                            dcs: (ep_ctx[2] & 1) != 0,
                            ep_type,
                            stopped: false,
                            pending_trb: None,
                        });
                        tracing::debug!(slot, dci = i, deq = format!("{:#x}", deq), ep_type,
                            "xhci: configure loaded OUT endpoint");
                    }
                }
            }
        }
        // Slot state -> CONFIGURED(3); Context Entries from input slot ctx DW0[31:27].
        if let Some(mut slot_ctx) = Self::read_context(mem, octx) {
            slot_ctx[3] = (slot_ctx[3] & 0x07ff_ffff) | (3u32 << 27); // SLOT_CONFIGURED
            // Configure Endpoint re-arms every added endpoint into Running (qemu xhci_enable_ep sets
            // EP_RUNNING), so clear any STOPPED latch left by an earlier Stop/Reset Endpoint.
            self.slots[slot].ep0_stopped = false;
            if let Some(in_slot) = Self::read_context(mem, ic + 32) {
                let entries = (in_slot[0] >> 27) & 0x1f;
                if entries != 0 {
                    slot_ctx[0] = (slot_ctx[0] & 0x07ff_ffff) | (entries << 27);
                }
                // Diagnostics: macOS builds its HID pipe from the OUTPUT slot context's Context Entries
                // (DW0[31:27]). If it only says 1 (EP0 alone) macOS believes no interrupt endpoint
                // exists and never posts a TRB to EP3 -- which is exactly what we observe (EP3 ring
                // 0x5e528ac0 / 0x5e52b300 stay all-zero).
                tracing::debug!(slot, in_entries = entries, out_entries = (slot_ctx[0] >> 27) & 0x1f,
                    add_eps = format!("{:#x}", add_eps),
                    "xhci: slot Context Entries (input -> output)");
            }
            for (k, c) in slot_ctx.iter().enumerate() {
                let _ = mem.write_bytes(octx + (k as u64) * 4, &c.to_le_bytes());
            }
            // Dump the final output EP0 context so we can compare to what a working pipe needs.
            if let Some(ep0) = Self::read_context(mem, octx + 32) {
                tracing::debug!(slot, ep0_0 = format!("{:#x}", ep0[0]), ep0_1 = format!("{:#x}", ep0[1]), ep0_2 = format!("{:#x}", ep0[2]), ep0_3 = format!("{:#x}", ep0[3]), ep0_4 = format!("{:#x}", ep0[4]), "xhci: Configure Endpoint -> CONFIGURED");
                // Dump the OUTPUT endpoint contexts macOS will read to build its pipes. DCI3 lives at
                // octx + 32*3. If its state/type/MPS are wrong macOS never opens the interrupt pipe and
                // therefore never posts an interrupt-IN TRB (qemu's trace shows 14,604 EP3 transfers).
                for dci in 2..=4u64 {
                    if let Some(c3) = Self::read_context(mem, octx + 32 * dci) {
                        tracing::debug!(slot, dci, e0 = format!("{:#x}", c3[0]), e1 = format!("{:#x}", c3[1]),
                            e2 = format!("{:#x}", c3[2]), e3 = format!("{:#x}", c3[3]),
                            "xhci: OUTPUT ep context (post Configure)");
                    }
                }
                self.dump_ep0_ring(slot, mem, "after Configure");
                // qemu's trace shows macOS ringing the EP0 doorbell IMMEDIATELY after the Configure
                // completion event ('ep_kick slotid 1, epid 1' -> xfer len 74). If that doorbell lands
                // before we finish posting the event it is lost, so service EP0 here as well; this is
                // idempotent when the ring has no live SETUP.
                self.process_ep0(slot, mem);
            }
            // Dump the DCI-3 output endpoint context too: macOS reads this after SET_CONFIGURATION to
            // create the interrupt-IN pipe, and DS_* fields must be Running + valid ring + correct type.
            if let Some(ep3) = Self::read_context(mem, octx + 32 * 3) {
                tracing::debug!(slot, dci = 3u32, dw0 = format!("{:#x}", ep3[0]), dw1 = format!("{:#x}", ep3[1]), dw2 = format!("{:#x}", ep3[2]), dw3 = format!("{:#x}", ep3[3]), "xhci: output EP3 ctx");
            }
        }
    }

    /// Load the EP IN (interrupt) endpoint from the Configure Endpoint INPUT CONTEXT (TRB DW0-1).
    /// IC layout: [0]=Input Control Context, [1]=Slot, [2..]=endpoint contexts indexed by DCI. HID
    /// interrupt-IN is usually DCI 3 (EP1 IN, ep_type=Interrupt IN=7). Scan for the first IN endpoint
    /// context (Interrupt=7 or Bulk=6) with a non-zero dequeue.
    #[allow(dead_code)]
    fn load_slot_endpoints_from_ic<M: GuestMem>(&mut self, slot: usize, ic: u64, mem: &M) {
        if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
            for dci in 1u64..8 {
                if let Some(c) = Self::read_context(mem, ic + (dci + 1) * 32) {
                    tracing::debug!(slot, dci, dw0 = format!("{:#x}", c[0]), dw1 = format!("{:#x}", c[1]), dw2 = format!("{:#x}", c[2]), dw3 = format!("{:#x}", c[3]), "xhci: ConfigEP IC ctx");
                }
            }
        }
        // xHCI Input Context layout: IC[0]=Input Control, IC[1]=Slot, IC[2]=DCI1(EP0), IC[3]=DCI2, ...
        // so the endpoint context for DCI `dci` sits at ic + (dci+1)*32 (NOT dci*32). MEASURED: the old
        // dci*32 read was off by one slot, so the stored Endpoint ID was dci-1 -> the Transfer Event
        // reported the wrong endpoint and macOS didn't match it -> createDevice timed out.
        for dci in 2u64..32 {
            if let Some(ctx) = Self::read_context(mem, ic + (dci + 1) * 32) {
                let ep_type = ((ctx[1] >> 3) & 0x7) as u8;
                let deq = (ctx[3] as u64) << 32 | (ctx[2] as u64 & 0xffff_ffff_ffff_fff0);
                // IN endpoints per xHCI endpoint type: 5=Isoch IN, 6=Bulk IN, 7=Interrupt IN. Do NOT use
                // DCI parity — MEASURED macOS puts the HID interrupt-IN at DCI 4 (dw1 ep_type=7), which a
                // dci%2==1 filter wrongly skipped.
                let is_in = ep_type == 5 || ep_type == 6 || ep_type == 7;
                if is_in && (deq != 0 || ctx[2] != 0 || ctx[3] != 0) {
                    self.slots[slot].ep_in = Some(Endpoint {
                        ep_id: dci as u8,
                        tr_dequeue: deq & 0xffff_ffff_ffff_fff0,
                        dcs: (ctx[2] & 1) != 0,
                        ep_type,
                        stopped: false,
                        pending_trb: None,
                    });
                    tracing::debug!(slot, dci, ep_type, deq = format!("{:#x}", deq), "xhci: Configure Endpoint IN ep");
                    return;
                }
            }
        }
    }

    fn load_slot_endpoints<M: GuestMem>(&mut self, slot: usize, mem: &M) {
        // Read every endpoint context (32 bytes each, 32 of them) and pick EP1 IN (DCI 3).
        let dcbaa = self.dcbaap & 0xffff_ffff_ffff_fff0;
        if dcbaa == 0 {
            return;
        }
        let mut p = [0u8; 8];
        if mem.read_bytes(dcbaa + slot as u64 * 8, &mut p).is_err() {
            return;
        }
        let dev_ctx = u64::from_le_bytes(p) & 0xffff_ffff_ffff_fff0;
        if dev_ctx == 0 {
            return;
        }
        // EP1 IN is context index 3 (DCI*... actually contexts 1..31 map DCI 1..31; EP1 IN = DCI 3).
        let ep_ctx = dev_ctx + 32 * 3;
        if let Some(ctx) = Self::read_context(mem, ep_ctx) {
            // Endpoint context: DW2..DW3 hold the TR dequeue pointer (with DCS bit0).
            let deq = (ctx[3] as u64) << 32 | (ctx[2] as u64 & 0xffff_ffff_ffff_fff0);
            let ep_type = ((ctx[1] >> 3) & 0x7) as u8;
            self.slots[slot].ep_in = Some(Endpoint {
                ep_id: 1,
                tr_dequeue: deq & 0xffff_ffff_ffff_fff0,
                dcs: (ctx[2] & 1) != 0,
                ep_type,
                stopped: false,
                pending_trb: None,
            });
        }
    }

    fn read_context<M: GuestMem>(mem: &M, addr: u64) -> Option<[u32; 8]> {
        let mut b = [0u8; 32];
        mem.read_bytes(addr, &mut b).ok()?;
        let mut c = [0u32; 8];
        for i in 0..8 {
            c[i] = u32::from_le_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
        }
        Some(c)
    }

    // --- Endpoint (transfer) ring -------------------------------------------------------------

    /// Port of qemu's host-driven interrupt-IN scheduling (xhci_calc_intr_kick /
    /// xhci_check_intr_iso_kick): submit a queued interrupt-IN transfer once the endpoint's interval has
    /// elapsed, without requiring a doorbell. Call this from the run loop every few milliseconds.
    ///
    /// qemu's interval model: bInterval is in 125us microframes for high-speed interrupts
    /// (interval = 1 << ((ctx[0] >> 16) & 0xff) microframes, see xhci_init_epctx), and the USB HID spec
    /// uses 2^(bInterval-1) x 125us for the endpoint. We convert once when the endpoint is configured and
    /// then simply gate on wall-clock time, which is behaviourally equivalent for a boot keyboard/tablet.
    pub fn poll_interrupt_endpoints<M: GuestMem>(&mut self, mem: &M, now_us: u64) {
        if self.intr_interval_us == 0 {
            return;
        }
        if now_us < self.intr_next_kick_us {
            return;
        }
        self.intr_next_kick_us = now_us.saturating_add(self.intr_interval_us);
        // Deliver a pending report on whichever slots have an IN endpoint armed. A generous bound keeps
        // a misprogrammed ring from spinning here.
        for slot in 1..self.slots.len() {
            if self.slots[slot].ep_in.is_some() {
                self.process_ep_in(slot, mem);
            }
        }
    }

    /// Bulk-OUT endpoint: feed guest TRB payloads into the USB mass-storage device and complete each
    /// transfer chain with a Transfer Event (qemu xhci_xfer_report: a chain ending in an EVENT_DATA
    /// TRB reports at the EVDATA parameter with TRB_EV_ED and length = bytes transferred).
    fn process_ep_out<M: GuestMem>(&mut self, slot: usize, mem: &M) {
        let dev = self.slots[slot].dev;
        let SlotDev::Msd(mi) = dev else { return };
        if crate::envcfg::flag("EHYP_TRACE_USBMSD") {
            static EN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = EN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if n < 600 || (n % 5000 == 0) {
                if let Some(ep) = self.slots[slot].ep_out.as_ref() {
                    eprintln!("[usbmsd-tr] ep_out ENTRY #{} deq={:#x} dcs={}", n, ep.tr_dequeue, ep.dcs);
                }
            }
        }
        loop {
            let (deq, dcs) = match &self.slots[slot].ep_out {
                Some(ep) => (ep.tr_dequeue, ep.dcs),
                None => return,
            };
            if deq == 0 {
                return;
            }
            // Collect the transfer chain (qemu xhci_ring_chain_length: continue while the previous
            // TRB has CH set; an EVENT_DATA TRB terminates the chain).
            let mut chain: Vec<(u64, [u32; 4])> = Vec::new();
            let mut a = deq;
            let mut ccs = dcs;
            let mut hops = 0usize;
            loop {
                if chain.len() > 64 || hops > 128 {
                    return;
                }
                let Some(t) = Self::read_trb(mem, a) else { return };
                if ((t[3] >> 10) & 0x3f) == TRB_LINK {
                    let next = ((t[1] as u64) << 32 | t[0] as u64) & 0xffff_ffff_ffff_fff0;
                    if next == 0 {
                        return;
                    }
                    if crate::envcfg::flag("EHYP_TRACE_USBMSD") {
                        static LKN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                        let n = LKN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n < 60 { eprintln!("[usbmsd-tr] OUT LINK at {:#x} -> {:#x} tc={} ccs_before={}", a, next, (t[3] & 2) != 0, ccs); }
                    }
                    a = next;
                    if (t[3] & (1 << 1)) != 0 {
                        ccs = !ccs;
                    }
                    hops += 1;
                    continue;
                }
                if (t[3] & 1 != 0) != ccs {
                    if crate::envcfg::flag("EHYP_TRACE_USBMSD") {
                        static STALLN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                        let n = STALLN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n < 40 { eprintln!("[usbmsd-tr] OUT cycle-mismatch deq={:#x} dcs={} trb={:08x?} dw3={:#x}", a, ccs, t, t[3]); }
                    }
                    break;
                }
                let ty = (t[3] >> 10) & 0x3f;
                if chain.is_empty() && ty != TRB_NORMAL && ty != TRB_EVENT_DATA {
                    // Reserved / zero TRB (cycle bit happened to match): this is an EMPTY ring slot,
                    // not a transfer. Do NOT advance the dequeue over it: the ring is zero-filled
                    // until the guest posts a new TRB (WinPE's usbstor clears its OUT ring after a
                    // command and re-arms it with the next CBW). Advancing over zeros made the
                    // endpoint lap the whole ring forever (9000+ "MSD OUT chain empty" events, dcs
                    // toggling at the LINK TRB) and the Setup loading animation never finished.
                    if crate::envcfg::flag("EHYP_TRACE_USBMSD") {
                        static SKIPN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                        let n = SKIPN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n < 20 { eprintln!("[usbmsd-tr] OUT reserved/zero TRB at deq={:#x} dcs={} ty={}", a, ccs, ty); }
                    }
                    break;
                }
                chain.push((a, t));
                if ty == TRB_EVENT_DATA || (t[3] & (1 << 4)) == 0 {
                    break;
                }
                a += 16;
            }
            if chain.is_empty() {
                if crate::envcfg::flag("EHYP_TRACE_USBMSD") {
                    let n = self.msd_trace_count.get();
                    if n < 200000 {
                        self.msd_trace_count.set(n + 1);
                        let t = Self::read_trb(mem, deq);
                        tracing::debug!(slot, deq = format!("{:#x}", deq), dcs, trb = ?t, "xhci: MSD OUT chain empty"); eprintln!("[usbmsd-tr] slot={} MSD OUT chain empty deq={:#x} dcs={} trb={:08x?} ep_deq={:#x}", slot, deq, dcs, t, self.slots[slot].ep_out.as_ref().map(|e| e.tr_dequeue).unwrap_or(0));
                    }
                }
                return;
            }
            let mut total: u32 = 0;
            let mut last_normal = chain[0];
            for (addr, t) in chain.iter() {
                let ty = (t[3] >> 10) & 0x3f;
                if ty == TRB_NORMAL {
                    let buf = (t[1] as u64) << 32 | t[0] as u64;
                    let len = (t[2] & 0x1_ffff) as usize;
                    let mut data = vec![0u8; len];
                    if mem.read_bytes(buf, &mut data).is_err() {
                        return;
                    }
                    if crate::envcfg::flag("EHYP_TRACE_USBMSD") {
                        static TRN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                        let n = TRN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if n < 140 {
                            let head: Vec<u8> = data.iter().take(16).copied().collect();
                            eprintln!("[usbmsd-tr] chain NORMAL trb={:#x} ty={} len={} buf={:#x} data_head={:02x?} chain_len={}", addr, ty, len, buf, head, chain.len());
                        }
                    }
                    let accepted = if let Some(m) = self.msds.get_mut(mi) {
                        m.feed_out(&data)
                    } else {
                        len
                    };
                    if crate::envcfg::flag("EHYP_TRACE_USBMSD") && len == 31 {
                        let n = self.msd_trace_count.get();
                        if n < 300 {
                            self.msd_trace_count.set(n + 1);
                            tracing::debug!(slot, cdb = format!("{:02x?}", &data[15..27]), "xhci: MSD CBW"); eprintln!("[usbmsd-tr] slot={} CBW cdb={:02x?}", slot, &data[15..27]);
                        }
                    }
                    total = total.saturating_add(accepted as u32);
                    last_normal = (*addr, *t);
                }
            }
            // Report at the last TRB of the chain: EVENT_DATA -> its parameter + TRB_EV_ED, else the
            // NORMAL TRB address with residual.
            let (last_addr, last_t) = *chain.last().unwrap();
            let ty_last = (last_t[3] >> 10) & 0x3f;
            let (ptr, ev_len, flags, wanted_ir) = if ty_last == TRB_EVENT_DATA {
                let p = ((last_t[1] as u64) << 32) | (last_t[0] as u64);
                let ir = ((last_t[2] >> 22) & 0x3ff) as usize;
                (p, total & 0x00ff_ffff, 1u32 << 2, ir)
            } else {
                let len = (last_normal.1[2] & 0x1_ffff) as u32;
                let residual = len.saturating_sub(total);
                let ir = ((last_normal.1[2] >> 22) & 0x3ff) as usize;
                (last_normal.0, residual, 0u32, ir)
            };
            let ep_id = self.slots[slot].ep_out.as_ref().map(|e| e.ep_id).unwrap_or(2) as u32;
            let mut ir = wanted_ir.min(MAX_INTRS as usize - 1);
            if ir != 0 && (self.erstba[ir] == 0 || self.erdp[ir] == 0) {
                ir = 0;
            }
            let ev = [
                ptr as u32,
                (ptr >> 32) as u32,
                (ev_len & 0x00ff_ffff) | (1u32 << 24),
                (TRB_TRANSFER << 10) | (1 << 0) | flags | (ep_id << 16) | ((slot as u32) << 24),
            ];
            self.post_event_ir(ir, ev, mem);
            if let Some(ep) = self.slots[slot].ep_out.as_mut() {
                if crate::envcfg::flag("EHYP_TRACE_USBMSD") {
                    static WN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let n = WN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if n < 100 { eprintln!("[usbmsd-tr] ep_out ADVANCE(completion) {:#x} -> {:#x} dcs={}", ep.tr_dequeue, last_addr + 16, ccs); }
                }
                ep.tr_dequeue = last_addr + 16;
                ep.dcs = ccs;
            }
            self.write_ep_context_state(slot, mem);
            // A bulk-OUT command may have produced a data/CSW reply for an IN TRB the guest already
            // posted (NAK'd earlier): service the IN endpoint now.
            if self.msds.get(mi).map(|m| m.has_in()).unwrap_or(false)
                && self.slots[slot].ep_in.is_some()
            {
                self.process_msd_ep_in(slot, mi, mem);
            }
        }
    }

    /// Write an endpoint's state + dequeue back to the output device context for EP_IN or EP_OUT.
    fn write_ep_context_state<M: GuestMem>(&self, slot: usize, mem: &M) {
        let ep = match self.slots[slot].ep_out.as_ref() {
            Some(e) => e,
            None => return,
        };
        let dcbaa = self.dcbaap & 0xffff_ffff_ffff_fff0;
        if dcbaa == 0 || slot == 0 || slot >= self.slots.len() {
            return;
        }
        let mut p = [0u8; 8];
        if mem.read_bytes(dcbaa + slot as u64 * 8, &mut p).is_err() {
            return;
        }
        let dev_ctx = u64::from_le_bytes(p) & 0xffff_ffff_ffff_fff0;
        if dev_ctx == 0 {
            return;
        }
        let epc = dev_ctx + 32 * (ep.ep_id as u64);
        let state = if ep.stopped { 3u32 } else { 1u32 };
        let mut dw0 = [0u8; 4];
        if mem.read_bytes(epc, &mut dw0).is_ok() {
            let v = u32::from_le_bytes(dw0);
            let nv = (v & !0x7) | state;
            let _ = mem.write_bytes(epc, &nv.to_le_bytes());
        }
        let deq = ep.tr_dequeue & 0xffff_ffff_ffff_fff0;
        let dcs = if ep.dcs { 1u32 } else { 0u32 };
        let dw2 = (deq as u32 & 0xffff_fff0) | dcs;
        let dw3 = (deq >> 32) as u32;
        let _ = mem.write_bytes(epc + 8, &dw2.to_le_bytes());
        let _ = mem.write_bytes(epc + 12, &dw3.to_le_bytes());
    }

    /// PORT OF qemu xhci_kick_ep / xhci_kick_epctx (the doorbell path): a doorbell names ONE endpoint
    /// (DW0[7:0]) and only that endpoint's ring is fetched. ehyp previously ran process_ep0 AND
    /// process_ep_in on every doorbell regardless of the DCI, which is not what the hardware or qemu do.
    fn kick_ep<M: GuestMem>(&mut self, slot: usize, dci: u8, mem: &M) {
        if slot == 0 || slot >= self.slots.len() {
            return;
        }
        match dci {
            1 => {
                // Do NOT drain the HID queue here: process_ep_in pops at most ONE event per report.
                // MEASURED BUG: apply_hid_events() here drained the whole queue whenever macOS rang
                // the EP0 doorbell, so injected tablet moves / key presses were consumed (and the
                // state reset to zero) BEFORE the interrupt-IN report was ever built — input never
                // produced an idle cancel / repaint. Same fix as process_ep_in (commit ecda712).
                // Diagnostic: if the ring head is not a live SETUP the EP0 kick does nothing, which is
                // exactly what makes macOS's getDescriptorGated time out (0xe00002eb).
                {
                    let deq = self.slots[slot].ep0_dequeue;
                    let ok = Self::read_trb(mem, deq)
                        .map(|t| ((t[3] >> 10) & 0x3f) == TRB_SETUP && ((t[3] & 1) != 0) == self.slots[slot].ep0_dcs)
                        .unwrap_or(false);
                    let n = self.ep0_kick_bad.get();
                    if !ok && n < 20 {
                        self.ep0_kick_bad.set(n + 1);
                        let t = Self::read_trb(mem, deq);
                        tracing::debug!(slot, deq = format!("{:#x}", deq), dcs = self.slots[slot].ep0_dcs,
                            ty = t.map(|x| (x[3] >> 10) & 0x3f).unwrap_or(999),
                            cyc = t.map(|x| (x[3] & 1) != 0).unwrap_or(false), n,
                            "xhci: EP0 doorbell but ring head not a live SETUP");
                    }
                }
                self.process_ep0(slot, mem);
            }
            _ => {
                // Bulk/Interrupt IN and Bulk/Interrupt OUT endpoints: only service it if it matches
                // the loaded endpoint's DCI.
                let matches = self.slots[slot].ep_in.as_ref().map(|e| e.ep_id) == Some(dci);
                let matches_out = self.slots[slot].ep_out.as_ref().map(|e| e.ep_id) == Some(dci);
                if matches_out && !matches {
                    if let Some(ep) = self.slots[slot].ep_out.as_mut() {
                        if ep.stopped {
                            ep.stopped = false;
                            self.write_ep_context_state(slot, mem);
                        }
                    }
                    self.process_ep_out(slot, mem);
                    return;
                }
                if !matches {
                    tracing::debug!(slot, dci, loaded = ?self.slots[slot].ep_in.as_ref().map(|e| e.ep_id),
                        "xhci: doorbell for non-EP0 endpoint with no loaded endpoint");
                    return;
                }
                if matches {
                    if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                        if let Some(ep) = self.slots[slot].ep_in.as_ref() {
                            let deq = ep.tr_dequeue;
                            let dcs = ep.dcs;
                            let head = Self::read_trb(mem, deq);
                            let mut found: Vec<String> = Vec::new();
                            let lo = deq.saturating_sub(0x1000);
                            for k in 0..0x200u64 {
                                let a = lo + k * 16;
                                if let Some(t) = Self::read_trb(mem, a) {
                                    let ty = (t[3] >> 10) & 0x3f;
                                    if ty == TRB_NORMAL && t != [0u32; 4] {
                                        found.push(format!("{:#x}:{:08x}:{:08x}", a, t[2], t[3]));
                                        if found.len() >= 6 { break; }
                                    }
                                }
                            }
                            tracing::debug!(slot, dci, deq = format!("{:#x}", deq), dcs,
                                head = ?head, nearby_normal = %found.join(","),
                                "xhci: non-EP0 doorbell ring state");
                        }
                    }
                    // qemu xhci_kick_epctx: a kick moves the endpoint to EP_RUNNING (set_ep_state) before
                    // fetching the ring. Reflect that in the output context so the guest sees Running.
                    if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                        if ep.stopped {
                            ep.stopped = false;
                            self.write_ep_in_context_state(slot, mem);
                        }
                    }
                    self.process_ep_in(slot, mem);
                }
            }
        }
    }

    #[allow(dead_code)]
    fn process_endpoint_ring<M: GuestMem>(&mut self, slot: usize, mem: &M) {
        if slot == 0 || slot >= self.slots.len() {
            return;
        }
        // Process EP0 (control) then EP1 IN (interrupt) TRBs (each report consumes one event).
        self.process_ep0(slot, mem);
        self.process_ep_in(slot, mem);
    }

    #[allow(dead_code)]
    fn apply_hid_events(&mut self) {
        let q = self.hid_queue.clone();
        let mut q = q.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(ev) = q.pop_front() {
            self.apply_one_hid_event(ev);
        }
    }

    fn apply_one_hid_event(&mut self, ev: HidEvent) {
        match ev {
            HidEvent::Key { ch, down } => {
                let code = ascii_to_boot_keycode(ch);
                if down {
                    let idx = self.kb_keys.iter().position(|&k| k == 0);
                    if let Some(i) = idx {
                        self.kb_keys[i] = code;
                    }
                    self.kb_mod |= modifier_for(ch, true);
                } else {
                    for k in self.kb_keys.iter_mut() {
                        if *k == code {
                            *k = 0;
                        }
                    }
                    self.kb_mod &= !modifier_for(ch, true);
                }
            }
            HidEvent::RawKey { code, mods, down } => {
                if down {
                    self.kb_mod |= mods;
                    if code != 0 {
                        if let Some(i) = self.kb_keys.iter().position(|&k| k == 0) {
                            self.kb_keys[i] = code;
                        }
                    }
                } else {
                    if code != 0 {
                        for k in self.kb_keys.iter_mut() {
                            if *k == code {
                                *k = 0;
                            }
                        }
                    }
                    self.kb_mod &= !mods;
                }
            }
            HidEvent::Pointer { x, y, buttons } => {
                self.ptr_x = x;
                self.ptr_y = y;
                self.ptr_buttons = buttons;
            }
        }
    }

    /// Pop and apply at most ONE queued HID event of the given device kind (qemu's HID emulation
    /// keeps one queue per device: `hid_keyboard_poll` consumes one keycode per report,
    /// `hid_pointer_poll` consumes one pointer event per report). Returns true if an event was
    /// applied. MEASURED BUG: ehyp drained the whole queue in one go before building the report, so
    /// daemon `key` (down+up enqueued back-to-back) and `click` (button down+up) collapsed into a
    /// single all-zero report and macOS never observed a key press or a button edge at all.
    fn pop_hid_event_for(&mut self, kind: HidKind) -> bool {
        let q = self.hid_queue.clone();
        let mut q = q.lock().unwrap_or_else(|e| e.into_inner());
        let want_key = matches!(kind, HidKind::Keyboard);
        let is_kbd = |ev: &HidEvent| matches!(ev, HidEvent::Key { .. } | HidEvent::RawKey { .. });
        let pos = q.iter().position(|ev| is_kbd(ev) == want_key);
        if let Some(i) = pos {
            if let Some(ev) = q.remove(i) {
                drop(q);
                self.apply_one_hid_event(ev);
                return true;
            }
        }
        false
    }

    fn kind_idx(kind: HidKind) -> usize {
        match kind { HidKind::Keyboard => 0, HidKind::Tablet => 1 }
    }

    fn keyboard_report(&self) -> [u8; 8] {
        let mut r = [0u8; 8];
        r[0] = self.kb_mod;
        r[2..8].copy_from_slice(&self.kb_keys);
        r
    }

    fn tablet_report(&self) -> [u8; 6] {
        // qemu hid_pointer_poll (HID_TABLET): buttons, X lo/hi, Y lo/hi, wheel. The HID report
        // descriptor (qemu_tablet_hid_report_descriptor, 74 B) declares the trailing wheel byte;
        // a 5-byte reply is a short packet for macOS's HID parser.
        [
            self.ptr_buttons,
            (self.ptr_x & 0xff) as u8,
            (self.ptr_x >> 8) as u8,
            (self.ptr_y & 0xff) as u8,
            (self.ptr_y >> 8) as u8,
            0,
        ]
    }

    /// Bulk-IN endpoint of a USB mass-storage device: walk the guest's transfer chains, hand out the
    /// pending data / CSW, and complete each chain with a Transfer Event (EVENT_DATA aware).
    fn process_msd_ep_in<M: GuestMem>(&mut self, slot: usize, mi: usize, mem: &M) {
        loop {
            let (deq, dcs) = match &self.slots[slot].ep_in {
                Some(ep) => (ep.tr_dequeue, ep.dcs),
                None => return,
            };
            if deq == 0 {
                return;
            }
            let mut chain: Vec<(u64, [u32; 4])> = Vec::new();
            let mut a = deq;
            let mut ccs = dcs;
            let mut hops = 0usize;
            loop {
                if chain.len() > 64 || hops > 128 {
                    return;
                }
                let Some(t) = Self::read_trb(mem, a) else { return };
                if ((t[3] >> 10) & 0x3f) == TRB_LINK {
                    let next = ((t[1] as u64) << 32 | t[0] as u64) & 0xffff_ffff_ffff_fff0;
                    if next == 0 {
                        return;
                    }
                    a = next;
                    if (t[3] & (1 << 1)) != 0 {
                        ccs = !ccs;
                    }
                    hops += 1;
                    continue;
                }
                if (t[3] & 1 != 0) != ccs {
                    break;
                }
                let ty = (t[3] >> 10) & 0x3f;
                if chain.is_empty() && ty != TRB_NORMAL && ty != TRB_EVENT_DATA {
                    if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                        ep.tr_dequeue = a + 16;
                        ep.dcs = ccs;
                    }
                    break;
                }
                chain.push((a, t));
                if ty == TRB_EVENT_DATA || (t[3] & (1 << 4)) == 0 {
                    break;
                }
                a += 16;
            }
            if chain.is_empty() {
                if crate::envcfg::flag("EHYP_TRACE_USBMSD") {
                    let n = self.msd_empty_trace.get();
                    if n < 4 {
                        self.msd_empty_trace.set(n + 1);
                        let t = Self::read_trb(mem, deq);
                        tracing::debug!(slot, deq = format!("{:#x}", deq), dcs, trb = ?t, "xhci: MSD IN chain empty"); eprintln!("[usbmsd-tr] slot={} MSD IN chain empty deq={:#x} dcs={}", slot, deq, dcs);
                    }
                }
                return;
            }
            // The chain may carry one or more NORMAL TRBs; each has its own destination buffer.
            // Total capacity is the sum of their lengths, and data is spread across them in order.
            let normals: Vec<(u64, [u32; 4])> = chain
                .iter()
                .filter(|(_, t)| ((t[3] >> 10) & 0x3f) == TRB_NORMAL)
                .copied()
                .collect();
            let normal = normals.first().copied();
            let total_len: usize = normals
                .iter()
                .map(|(_, t)| (t[2] & 0x1_ffff) as usize)
                .sum();
            let chunk = match self.msds.get_mut(mi) {
                Some(m) => m.next_in(total_len),
                None => None,
            };
            let Some(data) = chunk else {
                // NAK: leave the chain posted; record the armed NORMAL TRB for Stop Endpoint.
                if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                    ep.pending_trb = normal;
                }
                return;
            };
            let n = data.len().min(total_len);
            {
                let mut off = 0usize;
                for (_, t) in normals.iter() {
                    if off >= n {
                        break;
                    }
                    let buf = ((t[1] as u64) << 32) | (t[0] as u64);
                    let tlen = (t[2] & 0x1_ffff) as usize;
                    let take = tlen.min(n - off);
                    if buf != 0 && take > 0 {
                        let _ = mem.write_bytes(buf, &data[off..off + take]);
                    }
                    off += take;
                }
            }
            let (last_addr, last_t) = *chain.last().unwrap();
            let ty_last = (last_t[3] >> 10) & 0x3f;
            let (ptr, ev_len, flags, wanted_ir, ccode) = if ty_last == TRB_EVENT_DATA {
                let p = ((last_t[1] as u64) << 32) | (last_t[0] as u64);
                let ir = ((last_t[2] >> 22) & 0x3ff) as usize;
                (p, n as u32, 1u32 << 2, ir, 1u32)
            } else {
                let residual = (total_len.saturating_sub(n)) as u32;
                let ccode = if n < total_len { 13u32 } else { 1u32 };
                let ir = ((last_t[2] >> 22) & 0x3ff) as usize;
                (last_addr, residual, 0u32, ir, ccode)
            };
            let ep_id = self.slots[slot].ep_in.as_ref().map(|e| e.ep_id).unwrap_or(3) as u32;
            let mut ir = wanted_ir.min(MAX_INTRS as usize - 1);
            if ir != 0 && (self.erstba[ir] == 0 || self.erdp[ir] == 0) {
                ir = 0;
            }
            let ev = [
                ptr as u32,
                (ptr >> 32) as u32,
                (ev_len & 0x00ff_ffff) | (ccode << 24),
                (TRB_TRANSFER << 10) | (1 << 0) | flags | (ep_id << 16) | ((slot as u32) << 24),
            ];
            if crate::envcfg::flag("EHYP_TRACE_USBMSD") {
                let n = self.msd_trace_count.get();
                if n < 300 {
                    self.msd_trace_count.set(n + 1);
                    tracing::debug!(slot, deq = format!("{:#x}", deq), n, ev_len, ccode, "xhci: MSD IN event"); eprintln!("[usbmsd-tr] slot={} MSD IN event n={} ev_len={} ccode={}", slot, n, ev_len, ccode);
                }
            }
            self.post_event_ir(ir, ev, mem);
            if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                ep.pending_trb = None;
                ep.tr_dequeue = last_addr + 16;
                ep.dcs = ccs;
            }
            self.write_ep_in_context_state(slot, mem);
        }
    }

    fn process_ep_in<M: GuestMem>(&mut self, slot: usize, mem: &M) {
        if let SlotDev::Msd(mi) = self.slots[slot].dev {
            self.process_msd_ep_in(slot, mi, mem);
            return;
        }
        let kind = self.slots[slot].dev.hid().unwrap_or(HidKind::Keyboard);
        loop {
            let (deq, dcs) = match &self.slots[slot].ep_in {
                Some(ep) => (ep.tr_dequeue, ep.dcs),
                None => {
                    tracing::debug!(slot, "xhci: EP_IN no endpoint loaded (ep_in=None)");
                    return;
                }
            };
            if deq == 0 {
                tracing::debug!(slot, "xhci: EP_IN deq==0");
                return;
            }
            let trb = match Self::read_trb(mem, deq) {
                Some(t) => t,
                None => return,
            };
            if (trb[3] & 1 != 0) != dcs {
                // DIAGNOSTIC: scan a wide window around the ring base for any TRB-like 16-byte block
                // whose type field is a plausible transfer TRB. If macOS wrote its interrupt-IN TRB
                // somewhere other than the dequeue we hold, this finds it.
                // MEASURED BUG: this diagnostic was NOT bounded and NOT TRACE-gated, so every poll
                // of an empty EP_IN ring scanned 512 TRBs and printed up to 4 lines. Over a boot that
                // grew the log to multiple GB and measurably slowed the guest. Bound it to 8 firings
                // and include our dequeue so the mismatch is visible.
                if self.intr_interval_us != 0 && deq != 0 {
                    let n = self.ep_in_scan_diag.get();
                    if n < 8 {
                        self.ep_in_scan_diag.set(n + 1);
                        let lo = deq.saturating_sub(0x400);
                        let mut hits = 0;
                        for k in 0..0x200u64 {
                            let a = lo + k * 16;
                            if let Some(t) = Self::read_trb(mem, a) {
                                let ty = (t[3] >> 10) & 0x3f;
                                if (1..=4).contains(&ty) && t != [0u32; 4] && hits < 4 {
                                    tracing::debug!(slot, deq = format!("{:#x}", deq), dcs, n,
                                        a = format!("{:#x}", a), ty,
                                        dw0 = format!("{:#x}", t[0]), dw2 = format!("{:#x}", t[2]),
                                        dw3 = format!("{:#x}", t[3]), "xhci: nearby TRB-like block");
                                    hits += 1;
                                }
                            }
                        }
                    }
                }
                if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                    // Bounded: this runs on every interrupt poll (thousands/s) and flooded the log to
                    // 7.7 GB on Server 2025; log only the first 16 occurrences.
                    let n = self.ep_in_scan_diag.get();
                    if n < 16 {
                        self.ep_in_scan_diag.set(n + 1);
                        tracing::debug!(slot, deq = format!("{:#x}", deq), dcs, cyc = (trb[3] & 1 != 0), dw3 = format!("{:#x}", trb[3]), "xhci: EP_IN cycle mismatch (ring empty)");
                    }
                }
                return; // no more TRBs
            }
            let trb_type = (trb[3] >> 10) & 0x3f;
            if trb_type != TRB_NORMAL {
                // Advance past non-normal; stop if link
                if trb_type == TRB_LINK {
                    let next = ((trb[1] as u64) << 32 | trb[0] as u64) & 0xffff_ffff_ffff_fff0;
                    if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                        ep.tr_dequeue = next;
                        // PORT OF qemu xhci_ring_fetch:
                        //     ring->dequeue = xhci_mask64(trb->parameter);
                        //     if (trb->control & TRB_LK_TC) ring->ccs = !ring->ccs;
                        // MEASURED BUG: ehyp did `ep.dcs = (trb[3] & 1) != 0`, i.e. it ASSIGNED the LINK
                        // TRB's own cycle bit instead of TOGGLING on the Toggle-Cycle flag (TRB_LK_TC,
                        // bit 1). After the ring wrapped, dcs kept the old value, so the first TRB of
                        // the next lap had the opposite cycle and process_ep_in treated the ring as
                        // permanently empty -- EP_IN stopped after 509 deliveries (07:28 then 07:33,
                        // then silence) and input could never wake the display again.
                        if (trb[3] & (1 << 1)) != 0 {
                            ep.dcs = !ep.dcs;
                        }
                    }
                    continue;
                }
                if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                    ep.tr_dequeue += 16;
                }
                continue;
            }
            // Normal TRB: fill it with the current HID report and complete it — ONLY when an event
            // is pending for this device, exactly like qemu (hw/usb/dev-hid.c usb_hid_handle_data:
            // `if (!hid_has_events(hs)) { p->status = USB_RET_NAK; return; }`). MEASURED BUG: ehyp
            // completed a report for EVERY posted TRB, so macOS's AppleUserHIDEventDriver interrupt
            // loop never yielded: the guest stopped making progress (serial timestamps froze 7 min
            // while doorbell/EP_IN ran at ~300/s). With no event we leave the TRB unconsumed (NAK).
            // Collect the full transfer chain: qemu xhci_ring_chain_length bundles TRBs while the
            // CH (chain, bit 4) flag is set on the previous TRB. MEASURED on Win10: Windows' EP3 ring
            // is NORMAL(CH=1) + EVENT_DATA(IOC=1) — qemu reports the Transfer Event at the EVDATA
            // TRB's parameter with TRB_EV_ED (flag bit 2) and length = bytes transferred, and takes
            // the interrupter from the EVDATA TRB's DW2[31:22]. ehyp only looked at the NORMAL TRB,
            // so the event pointer/flags/length were wrong for every HID report.
            let mut chain: Vec<(u64, [u32; 4])> = vec![(deq, trb)];
            let mut ca = deq + 16;
            let mut cdcs = dcs;
            let mut links = 0usize;
            while chain.len() < 8
                && chain.last().map(|(_, t)| (t[3] & (1 << 4)) != 0).unwrap_or(false)
            {
                // follow LINK TRBs (qemu xhci_ring_fetch)
                let mut hops = 0usize;
                while hops < 8 {
                    let Some(lt) = Self::read_trb(mem, ca) else { break };
                    if ((lt[3] >> 10) & 0x3f) != TRB_LINK || ((lt[3] & 1) != 0) != cdcs {
                        break;
                    }
                    let next = ((lt[1] as u64) << 32 | lt[0] as u64) & 0xffff_ffff_ffff_fff0;
                    if next == 0 {
                        break;
                    }
                    ca = next;
                    if (lt[3] & (1 << 1)) != 0 {
                        cdcs = !cdcs;
                    }
                    hops += 1;
                }
                let _ = &mut links;
                let Some(t) = Self::read_trb(mem, ca) else { break };
                if ((t[3] & 1) != 0) != cdcs {
                    break;
                }
                chain.push((ca, t));
                ca += 16;
            }
            let ki = Self::kind_idx(kind);
            if !self.pop_hid_event_for(kind) {
                // qemu hid_has_events = hs->n > 0 || hs->idle_pending: a pending idle report still
                // completes the TRB (last state repeated), so macOS gets the idle stream SET_IDLE asked for.
                if self.hid_idle_pending[ki] {
                    self.hid_idle_pending[ki] = false;
                } else {
                    // NAK: leave the TRB posted, complete it when the next event arrives. Record it as
                    // the endpoint's armed/pending transfer (qemu's XHCIEPContext::retry): a later
                    // Stop Endpoint nukes it and must report CC_STOPPED (xhci_ep_nuke_xfers).
                    if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                        ep.pending_trb = Some((deq, trb));
                    }
                    return;
                }
            }
            let buf = (trb[1] as u64) << 32 | trb[0] as u64;
            let len = (trb[2] & 0x1_ffff) as usize;
            tracing::debug!(slot, deq = format!("{:#x}", deq), len, "xhci: EP_IN delivering report");
            if crate::envcfg::flag("EASY_HYPERVISOR_HIDTR") && deq != self.last_hid_log_deq {
                self.last_hid_log_deq = deq;
                tracing::debug!(slot, kind = if matches!(kind, HidKind::Keyboard) { "kbd" } else { "tablet" }, ptr_x = self.ptr_x, ptr_y = self.ptr_y,
                    buttons = self.ptr_buttons, kb_mod = self.kb_mod,
                    keys = ?self.kb_keys, "xhci: EP_IN report state");
            }
            let report: Vec<u8> = match kind {
                HidKind::Keyboard => self.keyboard_report().to_vec(),
                HidKind::Tablet => self.tablet_report().to_vec(),
            };
            let n = report.len().min(len);
            let _ = mem.write_bytes(buf, &report[..n]);
            // Transfer event. Endpoint ID = the actual DCI of this IN endpoint (macOS uses DCI 4 for
            // HID interrupt-IN), not a hardcoded 3.
            let ep_id = self.slots[slot].ep_in.as_ref().map(|e| e.ep_id as u32).unwrap_or(3);
            // DW3 flags MUST be 0 like qemu (xhci_xfer_report sets event.flags = 0 for all transfer
            // events; only TR_EVDATA sets TRB_EV_ED). MEASURED BUG: ehyp set bit1 (Direction=1) for
            // interrupt-IN events, whereas qemu's trace shows c=0x02038001 (slotid 2, epid 3, type 32,
            // cycle 1, flags 0). macOS's AppleUSBXHCI validates the event flags; the same mismatch on
            // the EP0 path made it drop the completion, and here it dropped every HID report, so
            // injected keyboard/tablet events never reached IOPMrootDomain (no idle cancel).
            // PORT OF qemu xhci_xfer_report (hcd-xhci.c): for a NORMAL TRB the Transfer Event's
            // DW2 length field is the RESIDUAL (TRB requested length - transferred), not the
            // transferred count, and the completion code is CC_SHORT_PACKET (13) when the actual
            // report was shorter than the TRB buffer:
            //     chunk = trb->status & 0x1ffff; if (chunk > left) { chunk = left; shortpkt = 1; }
            //     event.length = (trb->status & 0x1ffff) - chunk;
            //     event.ccode = shortpkt ? CC_SHORT_PACKET : CC_SUCCESS;
            // MEASURED BUG: ehyp wrote `n` (bytes transferred) as DW2 length with code CC_SUCCESS.
            // For an 8-byte keyboard TRB with an 8-byte report that reports residual=8 ->
            // AppleUSBXHCI computes bytesTransferred = 8 - 8 = 0, so keyboard reports were seen as
            // EMPTY (keys never reached the HID driver) and the 6-byte tablet report in an 8-byte
            // TRB was seen as 2 bytes (pointer state garbage) — input only reached IOPMrootDomain
            // sporadically. qemu's trace shows s=0x01000000 (residual 0, CC_SUCCESS) for 8-byte
            // transfers and CC_SHORT_PACKET for short ones.
            if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                ep.pending_trb = None;
            }
            let (last_addr, last_t) = *chain.last().unwrap();
            let evdata = ((last_t[3] >> 10) & 0x3f) == TRB_EVENT_DATA;
            let ccode = if n < len { 13u32 } else { 1u32 };
            // PORT OF qemu xhci_xfer_report:
            //  * For a plain NORMAL TRB: ptr = TRB addr, length = residual, flags = 0.
            //  * For a chain ending in EVENT_DATA: ptr = EVDATA parameter, flags = TRB_EV_ED
            //    (bit 2), length = bytes actually transferred (edtla), interrupter from the
            //    EVDATA TRB's DW2[31:22].
            //  * Otherwise interrupter from the NORMAL TRB's DW2[31:22] (Windows sets Target=1).
            let (ptr, ev_len, flags, wanted_ir) = if evdata {
                let p = ((last_t[1] as u64) << 32) | (last_t[0] as u64);
                let ir = ((last_t[2] >> 22) & 0x3ff) as usize;
                (p, n as u32, 1u32 << 2, ir)
            } else {
                let residual = (len.saturating_sub(n)) as u32;
                let ir = ((trb[2] >> 22) & 0x3ff) as usize;
                (deq, residual, 0u32, ir)
            };
            let mut ir = wanted_ir.min(MAX_INTRS as usize - 1);
            if ir != 0 && (self.erstba[ir] == 0 || self.erdp[ir] == 0) {
                ir = 0;
            }
            // NOTE: the interrupter target is NOT encoded in the event TRB (DW2[31:24]=ccode,
            // DW2[23:0]=length/residual); it only selects which event ring receives it (post_event_ir).
            let ev = [
                ptr as u32,
                (ptr >> 32) as u32,
                (ev_len & 0x00ff_ffff) | (ccode << 24),
                (TRB_TRANSFER << 10) | (1 << 0) | flags | (ep_id << 16) | ((slot as u32) << 24),
            ];
            self.post_event_ir(ir, ev, mem);
            if let Some(ep) = self.slots[slot].ep_in.as_mut() {
                // Advance past every TRB of the chain (qemu xhci_ring_fetch advanced ring->dequeue
                // for each fetched TRB). A LINK at the head is handled on the next poll.
                ep.tr_dequeue = last_addr + 16;
            }
            self.write_ep_in_context_state(slot, mem);
            // One report per doorbell is enough; return to let the guest repost.
            return;
        }
    }

    fn process_ep0<M: GuestMem>(&mut self, slot: usize, mem: &M) {
        let deq = self.slots[slot].ep0_dequeue;
        if deq == 0 {
            return;
        }
        let setup = match Self::read_trb(mem, deq) {
            Some(t) => t,
            None => return,
        };
        let trb_type = (setup[3] >> 10) & 0x3f;
        // qemu xhci_ring_fetch: the ring is empty (no valid TRB) when the head TRB's cycle bit does not
        // match the endpoint's Dequeue Cycle State -> return 0. MEASURED MISSING CHECK: ehyp never
        // validated the cycle bit, so once the ring wrapped it kept re-processing already-consumed TRBs
        // whose cycle had flipped, which made macOS's control transfers look duplicated/failed and drove
        // the Enable Slot/Address Device retry storm (74x vs qemu's 4x).
        let head_cycle = (setup[3] & 1) != 0;
        if head_cycle != self.slots[slot].ep0_dcs {
            return; // ring empty at this dequeue (qemu returns 0)
        }
        if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
            tracing::debug!(slot, deq = format!("{:#x}", deq), trb_type, dw3 = format!("{:#x}", setup[3]), "xhci: EP0 head TRB");
            // When the head TRB is not a setup stage, sweep the neighbouring ring slots (both before and
            // after deq, as well as the base passed at Address Device) and report ANY slot that looks
            // like a setup TRB. This distinguishes "macOS wrote the ring at a different address than our
            // cached dequeue" from "macOS wrote nothing at all".
            if trb_type != TRB_SETUP {
                for delta in (-8i64..=8).filter(|d| *d != 0) {
                    let a = (deq as i64 + delta * 16) as u64;
                    if let Some(t) = Self::read_trb(mem, a) {
                        let ty = (t[3] >> 10) & 0x3f;
                        if ty == TRB_SETUP {
                            tracing::debug!(slot, addr = format!("{:#x}", a), delta,
                                "xhci: EP0 found SETUP TRB NEARBY (dequeue desync)");
                        }
                    }
                }
            }
        }
        if trb_type != TRB_SETUP {
            // qemu's xhci_ring_fetch checks the cycle bit and stops when the ring is empty; it never
            // blindly advances. MEASURED bug: blindly doing deq+16 on every non-SETUP TRB walked the ring
            // past macOS's freshly Set-TR-Dequeue'd control ring (48 doorbells produced 0 transfers),
            // then the endpoint never completed -> re-enumeration. Resync to the guest-provided dequeue:
            // if the TRB at our cached dequeue is a LINK, follow it; otherwise do NOT advance (wait for a
            // Set TR Dequeue / fresh setup).
            if trb_type == TRB_LINK {
                let next = ((setup[1] as u64) << 32 | setup[0] as u64) & 0xffff_ffff_ffff_fff0;
                if next != 0 {
                    // qemu xhci_ring_fetch: follow the LINK and toggle the ring's CCS when TRB_LK_TC
                    // (bit1) is set. MEASURED on Win10: after a control ring wrap Windows posted a
                    // LINK TRB with TC=1 at the EP0 head; ehyp followed it but did not toggle
                    // ep0_dcs, so the SETUP at the ring base had the opposite cycle and was skipped
                    // ('EP0 doorbell but ring head not a live SETUP', Stop Endpoint 5 s later).
                    if (setup[3] & (1 << 1)) != 0 {
                        self.slots[slot].ep0_dcs = !self.slots[slot].ep0_dcs;
                    }
                    self.slots[slot].ep0_dequeue = next;
                }
            }
            return;
        }
        // Setup stage TRB (xHCI §6.4.1.1): the 8-byte USB SETUP packet is packed into DW0+DW1 —
        //   DW0 = bmRequestType[7:0] | bRequest[15:8] | wValue[31:16]
        //   DW1 = wIndex[15:0] | wLength[31:16]
        // (DW2/DW3 are TRB transfer-length + control, NOT the setup packet. Reading DW2/DW3 as the packet
        // MEASURED produced garbage descriptor replies so createDevice timed out.)
        self.slots[slot].ep0_pending_setup = deq;
        let bm_request_type = (setup[0] & 0xff) as u8;
        let b_request = ((setup[0] >> 8) & 0xff) as u8;
        let w_value = (setup[0] >> 16) as u16;
        let w_index = (setup[1] & 0xffff) as u16;
        let w_length = (setup[1] >> 16) as u16;
        // HID SET_IDLE (class request 0x0A, bm 0x21): wValue high byte = duration in 4 ms units.
        // qemu hw/usb/dev-hid.c stores it (hs->idle = value >> 8) and arms hid_idle_timer, which
        // sets idle_pending every idle*4ms so a report is produced even without new input.
        if (bm_request_type & 0x60) == 0x20 && b_request == 0x0a {
            let kind_now = self.slots[slot].dev.hid().unwrap_or(HidKind::Keyboard);
            let ki = Self::kind_idx(kind_now);
            self.hid_idle[ki] = (w_value >> 8) as u8;
            let now_us = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_micros() as u64).unwrap_or(0);
            self.hid_idle_next_us[ki] = now_us + (self.hid_idle[ki] as u64) * 4000;
            self.hid_idle_pending[ki] = false;
            tracing::debug!(slot, idle = self.hid_idle[ki], "xhci: HID SET_IDLE");
        }
        // Data stage TRB follows the setup TRB.
        // PORT OF qemu xhci_kick_epctx/xhci_ring_chain_length: establish the exact number of TRBs that
        // make up this transfer instead of assuming a fixed SETUP+DATA+STATUS triple. qemu bundles a
        // control transfer (SETUP...STATUS) regardless of the Chain bit, follows LINK TRBs, and stops at
        // the cycle mismatch. Using this length to locate the DATA/STATUS stages keeps us aligned even
        // when the guest emits a 2-TRB (no-data) control transfer or a LINK in the middle.
        let chain = self.ring_chain_length(mem, deq, self.slots[slot].ep0_dcs).unwrap_or(0);
        // PORT OF qemu xhci_fire_ctl_transfer sanity checks. It requires the first TD to be SETUP with
        // IDT set and a status length of exactly 8, and it locates the STATUS stage as the LAST TRB of
        // the chain (trbs[trb_count-1]) rather than a hardcoded deq+32. Getting those wrong means the
        // status stage we complete is not the one macOS is waiting on.
        if chain >= 2 {
            let idt = (setup[3] & (1 << 6)) != 0; // TRB_TR_IDT
            let setup_len = setup[2] & 0x1_ffff;
            if !idt || setup_len != 8 {
                if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                    tracing::debug!(slot, idt, setup_len, "xhci: EP0 SETUP failed qemu sanity check");
                }
            }
        }
        let _status_addr_qemu = {
            // walk the chain to find the last TRB (the STATUS stage) like qemu trbs[trb_count-1]
            let mut a = deq;
            let mut last = deq;
            let mut cyc = self.slots[slot].ep0_dcs;
            for _ in 0..(chain.max(1)) {
                let Some(t) = Self::read_trb(mem, a) else { break };
                if ((t[3] & 1) != 0) != cyc { break; }
                if ((t[3] >> 10) & 0x3f) == TRB_LINK {
                    let next = ((t[1] as u64) << 32 | t[0] as u64) & 0xffff_ffff_ffff_fff0;
                    if next == 0 { break; }
                    a = next;
                    if (t[3] & (1 << 1)) != 0 { cyc = !cyc; }
                    continue;
                }
                last = a;
                a += 16;
            }
            last
        };
        // Read the whole TRB chain exactly like qemu's xhci_ring_fetch (cycle-checked, LINKs followed
        // with TRB_LK_TC cycle toggle). Windows Server 2025 builds control transfers that END in one or
        // two Event Data TRBs (type 7) instead of a bare STATUS TRB:
        //     SETUP, DATA, EVDATA, STATUS, EVDATA
        // qemu's xhci_fire_ctl_transfer accepts "at most one Event Data TRB after STATUS" (it takes
        // trbs[count-1] as STATUS and steps back if it is a TR_EVDATA) and xhci_xfer_report posts a
        // Transfer Event for each TRB carrying IOC, using the Event Data TRB's parameter as the event
        // pointer and setting TRB_EV_ED (bit 2). MEASURED on Server 2025: ehyp ignored type 7 entirely,
        // so a chain ending in EVDATA had no STATUS at the end, produced ZERO events, never advanced the
        // ring and Windows reset the controller (USBCMD=0) and re-enumerated forever.
        let chain_len = self.ring_chain_length(mem, deq, self.slots[slot].ep0_dcs).unwrap_or(0);
        let dcs_now = self.slots[slot].ep0_dcs;
        let trbs = self.read_chain(mem, slot, deq, dcs_now, chain_len.max(1));
        if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
            let kinds: Vec<String> = trbs.iter()
                .map(|(a, t)| format!("{:#x}:{}:{}:{}", a, (t[3] >> 10) & 0x3f, (t[3] >> 5) & 1, t[2] & 0x1ffff))
                .collect();
            tracing::debug!(slot, chain = chain_len, kinds = %kinds.join(","), "xhci: EP0 chain trbs");
        }
        let dev = self.slots[slot].dev;
        let mut payload =
            self.control_response(dev, bm_request_type, b_request, w_value, w_index, w_length);
        if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
            tracing::debug!(slot, bm = format!("{:#x}", bm_request_type), req = b_request,
                wval = format!("{:#x}", w_value), wlen = w_length, plen = payload.len(),
                "xhci: EP0 control");
        }
        // Data stage: the second TRB of a control transfer (if the request has one).
        let mut transferred: usize = 0;
        if let Some((_, dt)) = trbs.get(1) {
            if ((dt[3] >> 10) & 0x3f) == TRB_DATA {
                let buf = (dt[1] as u64) << 32 | dt[0] as u64;
                let dlen = (dt[2] & 0x1_ffff) as usize;
                if (bm_request_type & 0x80) != 0 {
                    // IN: device -> host. The number of bytes actually moved is what the report walk
                    // needs as `left` (qemu xfer->packet.actual_length).
                    let n = payload.len().min(dlen);
                    let _ = mem.write_bytes(buf, &payload[..n]);
                    transferred = n;
                    payload.truncate(n);
                    if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                        tracing::debug!(slot, buf = format!("{:#x}", buf), n,
                            b0 = payload.first().copied().unwrap_or(0), "xhci: EP0 DATA written");
                    }
                } else {
                    // OUT: host -> device. qemu builds an SG list over the guest buffer, so the device
                    // sees min(wLength, TRB length) bytes.
                    transferred = dlen.min(w_length as usize);
                }
            }
        }
        // qemu xhci_fire_ctl_transfer: STATUS is the LAST TRB of the chain, but when that last TRB is an
        // Event Data TRB (and the chain has more than 2 TRBs) the STATUS is the one before it.
        let mut status_idx = trbs.len().saturating_sub(1);
        if let Some((_, t)) = trbs.last() {
            if ((t[3] >> 10) & 0x3f) == TRB_EVENT_DATA && trbs.len() > 2 {
                status_idx = status_idx.saturating_sub(1);
            }
        }
        if trbs.is_empty()
            || trbs.get(status_idx).map(|(_, t)| ((t[3] >> 10) & 0x3f) != TRB_STATUS).unwrap_or(true)
        {
            // qemu sanity check fails -> it returns -1 without completing the transfer; the ring's
            // dequeue has still advanced past the fetched TRBs, so mirror that to avoid a livelock.
            if let Some((a, _)) = trbs.last() {
                self.slots[slot].ep0_dequeue = self.advance_ring(mem, a + 16, slot);
            }
            return;
        }
        // PORT OF qemu xhci_xfer_report (hcd-xhci.c). Walk the chain and post exactly the events qemu
        // posts:
        //   * SETUP/T_STATUS only report when IOC is set (STATUS also resets `reported`/`shortpkt`)
        //   * DATA/NORMAL/ISOCH subtract their chunk from `left`; a chunk shorter than the TRB length
        //     sets `shortpkt`, makes the event's DW2 the RESIDUAL and the code CC_SHORT_PACKET (13);
        //     the chunk also accumulates into `edtla`
        //   * an Event Data TRB reports with the TRB's parameter as the event pointer, TRB_EV_ED in the
        //     flags and DW2 = edtla
        // MEASURED: ehyp used to post SETUP/DATA/STATUS events with a hardcoded residual 0 and ignored
        // Event Data TRBs, so Windows' USB stack saw "no completion" (EVDATA chains) or a wrong residual
        // and re-ran enumeration.
        {
            let mut left = transferred;
            let mut edtla: u32 = 0;
            let mut reported = false;
            let mut shortpkt = false;
            for (addr, t) in trbs.iter() {
                let ty = (t[3] >> 10) & 0x3f;
                let trb_len = t[2] & 0x1_ffff;
                let mut chunk: u32 = 0;
                match ty {
                    TRB_SETUP => chunk = trb_len.min(8),
                    TRB_DATA | TRB_NORMAL | 10 /* ISOCH */ => {
                        chunk = trb_len;
                        if chunk as usize > left {
                            chunk = left as u32;
                            shortpkt = true;
                        }
                        left -= chunk as usize;
                        edtla = edtla.wrapping_add(chunk);
                    }
                    TRB_STATUS => {
                        reported = false;
                        shortpkt = false;
                    }
                    _ => {}
                }
                let ioc = (t[3] & (1 << 5)) != 0;
                let isp = (t[3] & (1 << 2)) != 0;
                if !reported && (ioc || (shortpkt && isp)) {
                    let mut ptr = *addr;
                    let mut flags = 0u32;
                    let mut ev_len = trb_len.wrapping_sub(chunk);
                    if ty == TRB_EVENT_DATA {
                        ptr = (t[1] as u64) << 32 | t[0] as u64;
                        flags |= 1 << 2; // TRB_EV_ED
                        ev_len = edtla & 0x00ff_ffff;
                        edtla = 0;
                    }
                    let ccode = if shortpkt { 13u32 } else { 1u32 };
                    let wanted_ir = ((t[2] >> 22) & 0x3ff) as usize;
                    self.post_transfer_event(mem, slot, 1, ptr, ev_len, ccode, flags, wanted_ir);
                    reported = true;
                }
                if ty == TRB_SETUP {
                    reported = false;
                    shortpkt = false;
                }
            }
            // Advance the controller-side EP0 dequeue past the last TRB of the chain (qemu's
            // xhci_ring_fetch already advanced ring->dequeue while fetching), following a LINK TRB.
            if let Some((a, _)) = trbs.last() {
                self.slots[slot].ep0_dequeue = self.advance_ring(mem, a + 16, slot);
            }
        }
        // PORT OF qemu xhci_set_ep_state: after every completed transfer qemu writes the endpoint's
        // STATE and TR Dequeue back into the OUTPUT endpoint context (ctx[0] = state, ctx[2..3] =
        // dequeue|ccs). ehyp deliberately never did this (_see the old comment claiming qemu only writes
        // on Address/Configure/Set-TR-Dequeue_), which is wrong: qemu calls xhci_set_ep_state from
        // xhci_setup_packet/xhci_try_complete_packet on EVERY transfer. macOS reads that context back to
        // track whether its control transfer advanced, so without it macOS sees a stale dequeue after
        // SET_CONFIGURATION and gives up (3 s silence -> Stop Endpoint -> Disable Slot).
        self.slots[slot].ep0_pending_setup = 0;
        self.write_ep0_context_state(slot, mem);
        let _ = (b_request, w_length);
    }

    /// Port of qemu xhci_ring_chain_length: walk a transfer ring from (addr, ccs) and return how many
    /// TRBs make up ONE transfer. Rules (hcd-xhci.c):
    ///   * stop as soon as the cycle bit no longer matches (empty ring) -> return 0
    ///   * a LINK TRB is followed (toggling ccs on TRB_LK_TC) and does not count
    ///   * a control transfer is "bundled": after a SETUP the chain continues until a STATUS ends it,
    ///     regardless of the Chain bit; a non-control transfer uses the Chain bit (TRB_TR_CH).
    /// Returns None if it exceeds the link limit.
    fn ring_chain_length<M: GuestMem>(&self, mem: &M, addr: u64, ccs: bool) -> Option<usize> {
        const TRB_TR_CH: u32 = 1 << 4;
        const LINK_LIMIT: usize = 65536;
        let mut deq = addr;
        let mut cyc = ccs;
        let mut len = 0usize;
        let mut control_td_set = false;
        let mut link_cnt = 0usize;
        loop {
            let t = Self::read_trb(mem, deq)?;
            if ((t[3] & 1) != 0) != cyc {
                return Some(len);
            }
            let ty = (t[3] >> 10) & 0x3f;
            if ty == TRB_LINK {
                link_cnt += 1;
                if link_cnt > LINK_LIMIT {
                    return None;
                }
                let next = ((t[1] as u64) << 32 | t[0] as u64) & 0xffff_ffff_ffff_fff0;
                if next == 0 {
                    return Some(len);
                }
                deq = next;
                if (t[3] & (1 << 1)) != 0 {
                    cyc = !cyc;
                }
                continue;
            }
            len += 1;
            deq += 16;
            if ty == TRB_SETUP {
                control_td_set = true;
            } else if ty == TRB_STATUS {
                control_td_set = false;
            }
            if !control_td_set && (t[3] & TRB_TR_CH) == 0 {
                return Some(len);
            }
            if len >= LINK_LIMIT {
                return None;
            }
        }
    }

    /// Read one transfer's TRB chain the way qemu's xhci_ring_fetch does: stop as soon as the cycle
    /// bit no longer matches the endpoint's DCS, follow LINK TRBs (toggling the cycle state on
    /// TRB_LK_TC), and return the TRBs in transfer order with their guest addresses.
    fn read_chain<M: GuestMem>(&mut self, mem: &M, slot: usize, addr: u64, ccs: bool, limit: usize)
        -> Vec<(u64, [u32; 4])> {
        let mut out: Vec<(u64, [u32; 4])> = Vec::new();
        let mut a = addr;
        let mut cyc = ccs;
        let mut links = 0usize;
        while out.len() < limit.max(1) {
            let Some(t) = Self::read_trb(mem, a) else { break };
            if ((t[3] & 1) != 0) != cyc {
                break;
            }
            let ty = (t[3] >> 10) & 0x3f;
            if ty == TRB_LINK {
                links += 1;
                if links > 8 {
                    break;
                }
                let next = ((t[1] as u64) << 32 | t[0] as u64) & 0xffff_ffff_ffff_fff0;
                if next == 0 {
                    break;
                }
                a = next;
                if (t[3] & (1 << 1)) != 0 {
                    cyc = !cyc;
                    // PORT OF qemu xhci_ring_fetch: the cycle-state flip from a LINK TRB with
                    // TRB_LK_TC is PERSISTENT controller state (ring->ccs), not a local walk
                    // variable. MEASURED on Win10: a ring wrap whose LINK sits between STATUS and
                    // the trailing Event Data TRB flipped the local walker but left ep0_dcs
                    // stale, so the next transfer's SETUP (written with the flipped cycle) was
                    // rejected as "ring head not a live SETUP" and Windows Stop-Endpointed EP0.
                    self.slots[slot].ep0_dcs = cyc;
                    if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                        tracing::debug!(slot, link_at = format!("{:#x}", a),
                            next = format!("{:#x}", next), dcs = cyc,
                            "xhci: EP0 chain LINK followed (dcs toggled)");
                    }
                }
                continue;
            }
            out.push((a, t));
            a += 16;
        }
        out
    }

    /// qemu xhci_ring_fetch's LINK handling: from `addr`, if the TRB there is a LINK, follow its
    /// parameter to the ring's base and flip the Dequeue Cycle State when TRB_LK_TC is set. Repeat for
    /// chained links. Returns the new dequeue address. A non-LINK TRB (or unreadable memory) is returned
    /// unchanged so the caller keeps its plain advance.
    fn advance_ring<M: GuestMem>(&mut self, mem: &M, addr: u64, slot: usize) -> u64 {
        let mut a = addr;
        // REVERTED (measured regression): an automatic wrap here fired as soon as the next TRB was
        // zero, but macOS writes its ring TRBs incrementally -- right after transfer N completes the
        // slot for transfer N+1 is still zero, so the "wrap" reset the ring mid-stream, Configure
        // Endpoint never even happened (configured=0) and the device was disabled. qemu's
        // xhci_ring_fetch does NOT wrap on a zero TRB: a cycle mismatch simply means "ring empty, no
        // work", and the dequeue stays where it is. Do exactly that.
        for _ in 0..8 {
            let Some(t) = Self::read_trb(mem, a) else { return a };
            let ty = (t[3] >> 10) & 0x3f;
            if ty != TRB_LINK {
                return a;
            }
            let next = ((t[1] as u64) << 32 | t[0] as u64) & 0xffff_ffff_ffff_fff0;
            if next == 0 {
                return a;
            }
            if (t[3] & (1 << 1)) != 0 {
                // TRB_LK_TC: toggle this slot's EP0 dequeue cycle state in lock-step with the wrap.
                self.slots[slot].ep0_dcs = !self.slots[slot].ep0_dcs;
            }
            if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                tracing::debug!(slot, link_at = format!("{:#x}", a), next = format!("{:#x}", next),
                    tc = (t[3] & (1 << 1)) != 0, dcs = self.slots[slot].ep0_dcs, "xhci: EP0 advance_ring followed LINK");
            }
            a = next;
        }
        a
    }

    /// Standard/class control requests for a USB mass-storage device (GET_DESCRIPTOR,
    /// SET_CONFIGURATION, GET_CONFIGURATION, GET_STATUS, Bulk-Only Mass Storage Reset 0xFF/0xFE,
    /// Get Max LUN 0xFE/0xFE, SET_FEATURE, SET_INTERFACE).
    fn msd_control_response(
        &self,
        i: usize,
        bm: u8,
        req: u8,
        w_value: u16,
        w_index: u16,
        w_length: u16,
    ) -> Vec<u8> {
        let _ = w_index;
        let desc_type = (w_value >> 8) as u8;
        if (bm & 0x60) == 0x40 && req == 0x51 {
            return msos_descriptor(w_index);
        }
        if bm & 0x80 != 0 && req == 6 {
            let mut out = match desc_type {
                USB_DT_DEVICE => msd_device_descriptor(),
                USB_DT_CONFIG => msd_config_descriptor(self.msds.get(i).map(|m| m.is_cdrom()).unwrap_or(false)),
                USB_DT_STRING => msd_string_descriptor((w_value & 0xff) as u8),
                _ => vec![],
            };
            if (out.len() as u16) > w_length {
                out.truncate(w_length as usize);
            }
            return out;
        }
        if (bm & 0x60) == 0x20 {
            // Class-specific: Bulk-Only Mass Storage Reset (bRequest 0xFF) and Get Max LUN (0xFE).
            return match req {
                0xfe => vec![0u8; w_length.min(1) as usize],
                _ => vec![],
            };
        }
        match req {
            8 => vec![1u8],
            0 => vec![0, 0],
            9 | 11 | 3 => vec![],
            _ => vec![],
        }
    }

    /// Build the device->host control-transfer payload for a standard request.
    fn control_response(
        &self,
        dev: SlotDev,
        bm: u8,
        req: u8,
        w_value: u16,
        w_index: u16,
        w_length: u16,
    ) -> Vec<u8> {
        if let SlotDev::Msd(i) = dev {
            return self.msd_control_response(i, bm, req, w_value, w_index, w_length);
        }
        let kind = dev.hid().unwrap_or(HidKind::Tablet);
        let desc_type = (w_value >> 8) as u8;
        // Microsoft OS descriptors (qemu hw/usb/desc-msos.c): vendor request 'Q' (0x51), wIndex 4 =
        // compat ID, wIndex 5 = properties (SelectiveSuspendEnabled=1). Windows 10 asks for both right
        // after the configuration descriptor.
        if (bm & 0x60) == 0x40 && req == 0x51 {
            return msos_descriptor(w_index);
        }
        if bm & 0x80 != 0 && req == 6 {
            // GET_DESCRIPTOR
            let mut out: Vec<u8> = match desc_type {
                USB_DT_DEVICE => device_descriptor(kind),
                USB_DT_CONFIG => config_descriptor(kind),
                USB_DT_STRING => string_descriptor((w_value & 0xff) as u8, kind),
                USB_DT_HID => hid_descriptor(kind),
                USB_DT_REPORT => report_descriptor(kind),
                _ => vec![],
            };
            if (out.len() as u16) > w_length {
                out.truncate(w_length as usize);
            }
            out
        } else if req == 9 {
            // SET_CONFIGURATION: nothing to return
            vec![]
        } else if req == 11 {
            // SET_INTERFACE
            vec![]
        } else if req == 8 {
            // GET_CONFIGURATION (bm=0x80, wLength 1): the active configuration value. MEASURED on
            // Windows Server 2025: right after SET_CONFIGURATION(1) Wins' USB stack issues
            // GET_CONFIGURATION; ehyp fell into the catch-all and returned an EMPTY payload, a short
            // reply the stack read as "configuration not set" so it looped
            // GET_CONFIGURATION -> SET_INTERFACE -> SET REPORT ... forever and never reached
            // Configure Endpoint / DCI-3 (84 EP0 requests, EP_IN 0). qemu's usb_desc_get_configuration
            // returns 1 byte = current config (1). Return 1.
            vec![1u8]
        } else if req == 0 {
            // GET_STATUS (bm=0x80 device / 0x81 interface / 0x82 endpoint), wLength 2. qemu's macOS
            // issues these right after Configure Endpoint (its trace shows xfer_success len 1 then 0
            // then 1 on EP0). MEASURED BUG: ehyp returned an empty payload for GET_STATUS (fell into
            // the catch-all), a short packet macOS reads as a failed control transfer, so it never
            // accepted the configuration and re-ran Enable Slot/Address Device (74x vs qemu 4x).
            // Return two zero status bytes (self-powered=0, remote-wakeup=0, no halt).
            vec![0, 0]
        } else if (bm & 0x60) == 0x20 {
            // HID CLASS-specific request (bmRequestType type = Class: 0x21 host->dev, 0xA1 dev->host).
            // qemu hw/usb/dev-hid.c usb_hid_handle_control implements exactly these; macOS issues them
            // right after SET_CONFIGURATION and their completions are what lead into the first DCI-3
            // interrupt-IN transfer. qemu's trace on macOS shows the three short EP0 requests
            // 'len 1', 'len 0', 'len 1' here, which are HID_GET_IDLE(1B), HID_SET_IDLE(0B) and
            // HID_GET_PROTOCOL(1B). MEASURED BUG: ehyp fell through to the catch-all and returned an
            // empty payload for every class request, so macOS never finished HID init and never kicked
            // DCI 3 (EP_IN deliver stayed 0, doorbells only 0x0/0x1).
            match req {
                0x01 => vec![0u8; w_length.min(8) as usize], // GET_REPORT: empty boot report
                0x02 => vec![self.hid_idle[Self::kind_idx(kind)]], // GET_IDLE -> stored idle
                0x03 => vec![1],                              // GET_PROTOCOL -> 1 byte (boot protocol)
                0x09 | 0x0a | 0x0b => vec![],                 // SET_REPORT / SET_IDLE / SET_PROTOCOL
                _ => vec![],
            }
        } else if req == 3 {
            // Standard SET_FEATURE (bm=0x00/0x02): nothing to return
            vec![]
        } else {
            vec![]
        }
    }
}

fn trb_bytes(t: &[u32; 4]) -> [u8; 16] {
    let mut b = [0u8; 16];
    for i in 0..4 {
        b[i * 4..i * 4 + 4].copy_from_slice(&t[i].to_le_bytes());
    }
    b
}

// --- USB descriptors ---------------------------------------------------------------------------

/// Input Context slot-context address for a given Input Context base (IC[1]).
fn ic_input_slot_ctx(ic: u64) -> u64 {
    ic + 32
}

fn msd_device_descriptor() -> Vec<u8> {
    // qemu hw/usb/dev-storage.c: idVendor 0x46f4, idProduct 0x0001, high-speed config.
    vec![
        18, USB_DT_DEVICE,
        0x00, 0x02, // bcdUSB 2.00
        0x00, 0x00, 0x00,
        64,         // bMaxPacketSize0
        0xf4, 0x46, // idVendor 0x46f4
        0x01, 0x00, // idProduct 0x0001
        0x00, 0x00, // bcdDevice 0
        1,          // iManufacturer ("QEMU")
        2,          // iProduct ("QEMU USB HARDDRIVE")
        3,          // iSerialNumber ("1")
        1,
    ]
}

fn msd_config_descriptor(cdrom: bool) -> Vec<u8> {
    // qemu desc_iface_high: mass storage, subclass 0x06 (SCSI transparent), protocol 0x50 (BOT),
    // two bulk endpoints (IN 0x81, OUT 0x02), wMaxPacketSize 512.
    let _ = cdrom;
    vec![
        9, USB_DT_CONFIG,
        32, 0, // wTotalLength: 9 + 9 + 7 + 7
        1,     // bNumInterfaces
        1,     // bConfigurationValue
        4,     // iConfiguration ("High speed config (usb 2.0)")
        0xc0,  // bmAttributes: self-powered
        50,    // bMaxPower
        // Interface
        9, USB_DT_INTERFACE,
        0, 0, 2,
        0x08, // Mass Storage
        0x06, // SCSI transparent command set
        0x50, // Bulk-Only Transport
        0,
        // EP1 IN bulk
        7, USB_DT_ENDPOINT,
        0x81, 0x02,
        0x00, 0x02, // 512
        0,
        // EP2 OUT bulk
        7, USB_DT_ENDPOINT,
        0x02, 0x02,
        0x00, 0x02,
        0,
    ]
}

fn msd_string_descriptor(index: u8) -> Vec<u8> {
    let s = match index {
        1 => "QEMU",
        2 => "QEMU USB HARDDRIVE",
        3 => "1",
        4 => "High speed config (usb 2.0)",
        0xee => "MSFT100Q",
        _ => return vec![4, USB_DT_STRING, 0x09, 0x04],
    };
    let utf16: Vec<u16> = s.encode_utf16().collect();
    let mut d = vec![(2 + utf16.len() * 2) as u8, USB_DT_STRING];
    for c in utf16 {
        d.push((c & 0xff) as u8);
        d.push((c >> 8) as u8);
    }
    d
}

fn device_descriptor(kind: HidKind) -> Vec<u8> {
    // qemu hw/usb/dev-hid.c: idVendor 0x0627, idProduct 0x0001, bcdDevice 0, and the string indices
    // from its STR_* enum: iManufacturer=1 ("QEMU"), iProduct=4 (keyboard) / 3 (tablet),
    // iSerialNumber=11 (keyboard "68284") / 10 (tablet "28754").
    let (iprod, iserial) = match kind {
        HidKind::Keyboard => (4u8, 11u8),
        HidKind::Tablet => (3u8, 10u8),
    };
    let d = vec![
        18, USB_DT_DEVICE,
        0x00, 0x02, // bcdUSB 2.00 (qemu desc_device_*2 high-speed)
        0x00,       // class (defined at interface)
        0x00,       // subclass
        0x00,       // protocol
        64,         // bMaxPacketSize0 (high speed)
        0x27, 0x06, // idVendor 0x0627 (qemu QEMU USB HID)
        0x01, 0x00, // idProduct 0x0001
        0x00, 0x00, // bcdDevice 0
        1,          // iManufacturer (STR_MANUFACTURER "QEMU")
        iprod,      // iProduct
        iserial,    // iSerialNumber
        1,          // bNumConfigurations
    ];
    d
}

fn config_descriptor(kind: HidKind) -> Vec<u8> {
    // Matches qemu hw/usb/dev-hid.c exactly (Config 9 + Interface 9 + HID 9 + Endpoint 7 = 34 bytes).
    // Key parity fixes vs the previous version:
    //  * iConfiguration = 8 (STR_CONFIG_KEYBOARD "HID Keyboard" / STR_CONFIG_TABLET "HID Tablet").
    //    qemu always sets it; with 0 macOS has no config string to fetch, and qemu's trace shows macOS
    //    reading six string descriptors while ehyp read two.
    //  * tablet bInterfaceProtocol = 2 (boot mouse), was 0.
    //  * bmAttributes = 0x80|0x20 = 0xa0: qemu uses USB_CFG_ATT_ONE | USB_CFG_ATT_WAKEUP.
    //  * HID wDescriptorLength now equals the real qemu report-descriptor length (63 keyboard / 74 tablet).
    let iface_class = 0x03; // HID
    // qemu hw/usb/dev-hid.c high-speed descriptors (desc_device_keyboard2 / desc_device_tablet2,
    // which a 480 Mbps attach selects): keyboard is boot-subclass 0x01 / proto 0x01, the tablet is
    // subclass 0x00 / protocol 0x00 (NOT boot mouse 0x02 from the full-speed desc_iface_mouse).
    // MEASURED: with boot-mouse proto macOS treated the tablet as a 3-byte relative boot mouse and
    // mis-parsed our 6-byte absolute report (buttons, X16, Y16, wheel).
    let (iface_subclass, iface_proto) = match kind {
        HidKind::Keyboard => (0x01u8, 0x01u8), // boot, keyboard
        HidKind::Tablet => (0x00u8, 0x00u8),   // qemu desc_iface_tablet2
    };
    let (ep_max, ep_interval) = match kind {
        HidKind::Keyboard => (8u16, 10u8),
        HidKind::Tablet => (8u16, 4u8), // qemu desc_iface_tablet2 (high speed): bInterval 4
    };
    let icfg = match kind {
        HidKind::Keyboard => 8u8, // STR_CONFIG_KEYBOARD
        HidKind::Tablet => 7u8,   // STR_CONFIG_TABLET
    };
    let mut d = vec![
        9, USB_DT_CONFIG,
        34, 0, // wTotalLength
        1,     // bNumInterfaces
        1,     // bConfigurationValue
        icfg,  // iConfiguration (qemu: STR_CONFIG_KEYBOARD / STR_CONFIG_TABLET)
        0xa0,  // bmAttributes: bus powered + remote wakeup (qemu USB_CFG_ATT_ONE|WAKEUP)
        50,    // bMaxPower (100 mA)
        // Interface
        9, USB_DT_INTERFACE,
        0,    // bInterfaceNumber
        0,    // bAlternateSetting
        1,    // bNumEndpoints
        iface_class, iface_subclass, iface_proto,
        0, // iInterface
        // HID descriptor
        9, USB_DT_HID,
        if matches!(kind, HidKind::Keyboard) { 0x11 } else { 0x00 },
        if matches!(kind, HidKind::Keyboard) { 0x01 } else { 0x01 }, // bcdHID: kbd 1.11, tablet 1.00
        0,          // bCountryCode
        1,          // bNumDescriptors
        USB_DT_REPORT, 0x00, 0x00, // wDescriptorLength (patched below)
        // Endpoint 2 IN, interrupt. MEASURED: macOS configures the HID interrupt-IN endpoint at DCI 4,
        // which is EP2 IN (address 0x82) — not EP1 (0x81). The endpoint descriptor here MUST match the
        // endpoint the host sees in its Configure Endpoint (DCI 4), else createDevice fails with a
        // missing-endpoint error (0xe00002bc) after SET_CONFIGURATION.
        7, USB_DT_ENDPOINT,
        0x81,  // EP1 IN (DCI 3) — qemu usb-kbd standard; macOS enumerates this reliably
        0x03,  // interrupt
        (ep_max & 0xff) as u8, (ep_max >> 8) as u8,
        ep_interval, // bInterval (qemu: 10 keyboard, 4 tablet)
    ];
    // Patch wDescriptorLength at the HID descriptor (offset 9+9+7 = 25, bytes 25..27)
    let rdl = report_descriptor(kind).len() as u16;
    if d.len() >= 27 {
        d[25] = (rdl & 0xff) as u8;
        d[26] = (rdl >> 8) as u8;
    }
    d
}

/// qemu hw/usb/desc-msos.c usb_desc_msos: compat-ID descriptor (wIndex 4) and properties descriptor
/// (wIndex 5, SelectiveSuspendEnabled=1). Windows reads these for the USB HID devices on qemu-xhci.
fn msos_descriptor(index: u16) -> Vec<u8> {
    match index {
        0x0004 => {
            // msos_compat_hdr (16 bytes) + one msos_compat_func (24 bytes) = 40.
            let mut d = vec![0u8; 40];
            d[0..4].copy_from_slice(&40u32.to_le_bytes()); // dwLength
            d[4] = 0x00; // bcdVersion lo
            d[5] = 0x01; // bcdVersion hi
            d[6] = 0x04; // wIndex lo
            d[8] = 1;    // bCount
            // func at offset 16: bFirstInterfaceNumber=0, reserved_1=0x01, compatibleId empty
            d[17] = 0x01;
            d
        }
        0x0005 => {
            // qemu hw/usb/desc-msos.c usb_desc_msos_prop_dword: msos_prop_hdr (10) + one property
            // entry of 72 bytes = 82 total. The property entry is: dwLength(4) + dataType(4) +
            // dwPropertyNameLength(2) + UTF-16 name incl. NUL (48) + pad(10: qemu adds
            // sizeof(msos_prop) before the data) + dwPropertyDataLength(4) + value(4) = 72.
            let name: Vec<u16> = "SelectiveSuspendEnabled".encode_utf16().chain(std::iter::once(0)).collect();
            let name_len = (name.len() * 2) as u16; // 48
            let prop_len: u32 = 10 + name_len as u32 + 10 + 4;
            let total: u32 = 10 + prop_len; // 82
            let mut d = vec![0u8; total as usize];
            d[0..4].copy_from_slice(&total.to_le_bytes()); // dwLength
            d[4] = 0x00;
            d[5] = 0x01; // bcdVersion 0x0100
            d[6] = 0x05; // wIndex 0x0005
            d[8] = 1;    // wCount
            let o = 10usize;
            d[o..o + 4].copy_from_slice(&prop_len.to_le_bytes()); // dwLength
            d[o + 4..o + 8].copy_from_slice(&4u32.to_le_bytes()); // REG_DWORD_LE
            d[o + 8..o + 10].copy_from_slice(&name_len.to_le_bytes());
            let mut p = o + 10;
            for c in name {
                d[p..p + 2].copy_from_slice(&c.to_le_bytes());
                p += 2;
            }
            // qemu: data = dest + length (after name); data->dwPropertyDataLength then value; the
            // 10-byte gap is qemu's sizeof(*prop) added twice (length += sizeof(*prop) + 4).
            let data = o + 10 + name_len as usize;
            d[data..data + 4].copy_from_slice(&4u32.to_le_bytes()); // dwPropertyDataLength
            d[data + 4..data + 8].copy_from_slice(&1u32.to_le_bytes()); // value = 1
            d
        }
        _ => vec![],
    }
}

fn string_descriptor(index: u8, kind: HidKind) -> Vec<u8> {
    // EXACT copy of qemu hw/usb/dev-hid.c desc_strings so the descriptors macOS reads have qemu's
    // lengths/content. qemu trace on macOS: strings of 32/10/42/9 bytes ("QEMU USB Keyboard"=32,
    // "HID Keyboard"=24, serial "68284"=10, ...); ehyp previously returned different strings and macOS
    // stopped after two of them.
    let s = match (index, kind) {
        (1, _) => "QEMU".to_string(),                                  // STR_MANUFACTURER
        (2, _) => "QEMU USB Mouse".to_string(),                        // STR_PRODUCT_MOUSE
        (3, HidKind::Tablet) => "QEMU USB Tablet".to_string(),         // STR_PRODUCT_TABLET
        (3, _) => "QEMU USB Tablet".to_string(),
        (4, _) => "QEMU USB Keyboard".to_string(),                     // STR_PRODUCT_KEYBOARD
        (5, _) => "42".to_string(),                                    // STR_SERIAL_COMPAT
        (6, _) => "HID Mouse".to_string(),                             // STR_CONFIG_MOUSE
        (7, _) => "HID Tablet".to_string(),                            // STR_CONFIG_TABLET
        (8, _) => "HID Keyboard".to_string(),                          // STR_CONFIG_KEYBOARD
        (9, _) => "89126".to_string(),                                 // STR_SERIAL_MOUSE
        (10, _) => "28754".to_string(),                                // STR_SERIAL_TABLET
        (11, _) => "68284".to_string(),                                // STR_SERIAL_KEYBOARD
        // Microsoft OS descriptor string (qemu usb_desc_init: usb_desc_set_string(dev, 0xee,
        // "MSFT100Q") when desc->msos is set). Windows queries string 0xEE first; without it it never
        // fetches the MS OS descriptors (vendor request 'Q', wIndex 4/5) and, MEASURED on Win10, stops
        // the endpoint 5 s after Configure and re-enumerates without ever posting an EP_IN TRB.
        (0xee, _) => "MSFT100Q".to_string(),
        _ => return vec![4, USB_DT_STRING, 0x09, 0x04], // langid en-US
    };
    let utf16: Vec<u16> = s.encode_utf16().collect();
    let mut d = vec![(2 + utf16.len() * 2) as u8, USB_DT_STRING];
    for c in utf16 {
        d.push((c & 0xff) as u8);
        d.push((c >> 8) as u8);
    }
    d
}

fn hid_descriptor(kind: HidKind) -> Vec<u8> {
    let rdl = report_descriptor(kind).len() as u16;
    // qemu: keyboard HID class 0x0111, tablet HID class 0x0100 (desc_iface_tablet2).
    let (lo, hi) = match kind {
        HidKind::Keyboard => (0x11u8, 0x01u8),
        HidKind::Tablet => (0x00u8, 0x01u8),
    };
    vec![
        9, USB_DT_HID,
        lo, hi, 0, 1, USB_DT_REPORT, (rdl & 0xff) as u8, (rdl >> 8) as u8,
    ]
}

/// HID report descriptor: a boot keyboard (8-byte input) or an absolute pointer (5-byte input).
fn report_descriptor(kind: HidKind) -> Vec<u8> {
    // BYTE-FOR-BYTE copies of qemu's hw/usb/dev-hid.c report descriptors
    // (qemu_keyboard_hid_report_descriptor = 63 bytes, qemu_tablet_hid_report_descriptor = 74 bytes).
    // macOS cross-checks the HID descriptor's wDescriptorLength against this length; ehyp's hand-rolled
    // 45/53-byte descriptors did not match qemu's and the guest never requested the report descriptor.
    match kind {
        HidKind::Keyboard => vec![
            0x05, 0x01, 0x09, 0x06, 0xa1, 0x01,
            0x75, 0x01, 0x95, 0x08, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7,
            0x15, 0x00, 0x25, 0x01, 0x81, 0x02,
            0x95, 0x01, 0x75, 0x08, 0x81, 0x01,
            0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02,
            0x95, 0x01, 0x75, 0x03, 0x91, 0x01,
            0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0xff, 0x05, 0x07, 0x19, 0x00, 0x29, 0xff,
            0x81, 0x00,
            0xc0,
        ],
        HidKind::Tablet => vec![
            0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00,
            0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01,
            0x95, 0x05, 0x75, 0x01, 0x81, 0x02,
            0x95, 0x01, 0x75, 0x03, 0x81, 0x01,
            0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff, 0x7f,
            0x35, 0x00, 0x46, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02,
            0x05, 0x01, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x35, 0x00, 0x45, 0x00,
            0x75, 0x08, 0x95, 0x01, 0x81, 0x06,
            0xc0, 0xc0,
        ],
    }
}

/// Map an ASCII char to a USB HID boot keyboard usage code (set 1, "Keyboard/Keypad" page 0x07).
fn ascii_to_boot_keycode(ch: char) -> u8 {
    match ch {
        'a'..='z' => 0x04 + (ch as u8 - b'a'),
        'A'..='Z' => 0x04 + (ch as u8 - b'A'),
        '1'..='9' => 0x1e + (ch as u8 - b'1'),
        '0' => 0x27,
        '\n' | '\r' => 0x28, // Enter
        ' ' => 0x2c,
        '\t' => 0x2b,
        '-' => 0x2d,
        '=' => 0x2e,
        '[' => 0x2f,
        ']' => 0x30,
        '\\' => 0x31,
        ';' => 0x33,
        '\'' => 0x34,
        ',' => 0x36,
        '.' => 0x37,
        '/' => 0x38,
        // Shifted symbols (modifier_for() sets Left-Shift for these): US layout base keys.
        '!' => 0x1e,
        '@' => 0x1f,
        '#' => 0x20,
        '$' => 0x21,
        '%' => 0x22,
        '^' => 0x23,
        '&' => 0x24,
        '*' => 0x25,
        '(' => 0x26,
        ')' => 0x27,
        '_' => 0x2d,
        '+' => 0x2e,
        '{' => 0x2f,
        '}' => 0x30,
        '|' => 0x31,
        ':' => 0x33,
        '"' => 0x34,
        '<' => 0x36,
        '>' => 0x37,
        '?' => 0x38,
        '~' => 0x35,
        _ => 0,
    }
}

fn modifier_for(ch: char, _down: bool) -> u8 {
    // Shift for uppercase / shifted symbols
    match ch {
        'A'..='Z' => 0x02, // left shift
        '!' | '@' | '#' | '$' | '%' | '^' | '&' | '*' | '(' | ')' | '_' | '+' | '{' | '}' | '|'
        | ':' | '"' | '<' | '>' | '?' | '~' => 0x02,
        _ => 0,
    }
}

impl PciDeviceInfo for Xhci {
    fn vendor_id(&self) -> u16 {
        XHCI_VENDOR
    }
    fn device_id(&self) -> u16 {
        XHCI_DEVICE
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x0c, 0x03, 0x30) // USB / xHCI / USB3 host controller
    }
    fn revision(&self) -> u8 {
        0x01
    }
    fn bars(&self) -> Vec<Bar> {
        vec![Bar::mem(self.bar_size)]
    }
    fn mmio_read(&mut self, _bar: u8, offset: u64, data: &mut [u8]) {
        for (i, b) in data.iter_mut().enumerate() {
            let off = offset + i as u64;
            // Byte-addressed read: recompute the dword it lands in and extract.
            let dword = self.read_reg(off & !3);
            *b = (dword >> ((off & 3) * 8)) as u8;
        }
        if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
            let v = u32::from_le_bytes([data[0], *data.get(1).unwrap_or(&0), *data.get(2).unwrap_or(&0), *data.get(3).unwrap_or(&0)]);
            tracing::debug!(off = format!("{:#x}", offset), val = format!("{:#x}", v), len = data.len(), "xhci rd");
        }
    }
    fn set_irq_policy(&mut self, policy: crate::pci::IrqPolicy) {
        self.irq = policy;
        if !self.irq.allow_msi {
            self.msi_enabled = false;
            self.msi_addr = 0;
            self.pending_msi = false;
        }
        if !self.irq.allow_intx {
            self.pending_msi = false;
        }
    }
    fn gsi(&self) -> Option<u32> {
        // INTx is exposed only with [irq] allow_intx_fallback = true; default is MSI-X only.
        if self.irq.allow_intx { Some(crate::PCI_XHCI_GSI) } else { None }
    }
    fn interrupt_pin(&self) -> u8 {
        if self.irq.allow_intx { 1 } else { 0 }
    }
    fn irq_actions(&mut self) -> (bool, bool) {
        if !self.irq.allow_intx || self.msix_enabled || self.msi_enabled {
            return (false, false);
        }
        // qemu xhci_intr_update(0): the INTx line is IMAN[0].IP && IMAN[0].IE && USBCMD.INTE when
        // neither MSI-X nor MSI is in use.
        let assert = (self.intr_ip & 1) != 0
            && (self.int_enable_ir & 1) != 0
            && (self.usbcmd & (1 << 2)) != 0;
        (assert, !assert)
    }
    fn intx_level(&self) -> bool {
        self.irq.allow_intx
            && !self.msix_enabled
            && !self.msi_enabled
            && (self.intr_ip & 1) != 0
            && (self.int_enable_ir & 1) != 0
            && (self.usbcmd & (1 << 2)) != 0
    }
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        // MSI-X has priority: pop vectors in raise order; skip (and drop) any vector that got masked
        // or disabled between raise and delivery.
        while let Some(v) = self.pending_msix.pop_front() {
            if !self.msix_enabled || self.msix_function_mask {
                continue;
            }
            let e = &self.msix_table[v as usize];
            if e.masked() {
                continue;
            }
            let msg = e.message();
            if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                tracing::debug!(ir = v, addr = format!("{:#x}", msg.0), data = format!("{:#x}", msg.1), "xhci: MSI-X take_pending_msi");
            }
            return Some(msg);
        }
        // Opt-in MSI fallback ([irq] allow_msi = true).
        if self.irq.allow_msi && self.pending_msi {
            self.pending_msi = false;
            if self.msi_enabled && self.msi_addr != 0 {
                return Some((self.msi_addr, self.msi_data));
            }
        }
        None
    }
    fn config_read(&self, off: u8) -> Option<u8> {
        if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") && off >= 0x34 {
            tracing::debug!(off = format!("{:#x}", off), "xhci cfg rd");
        }
        // Capability chain: 0x34 -> MSI-X at 0x90 -> PCIe endpoint at 0xa0 (qemu-xhci layout).
        // MSI-X is always present. The optional MSI capability at qemu's 0x70 sits first in the
        // chain only when `[irq] allow_msi = true`; default (both fallbacks false) is MSI-X only.
        if !self.irq.allow_msi && (0x70..=0x7d).contains(&off) {
            return None;
        }
        match off {
            0x34 => Some(if self.irq.allow_msi { 0x70 } else { 0x90 }),
            0x06 => Some(0x10),                 // status: CAPABILITIES_LIST (bit4)
            0x60 => Some(0x30),                 // qemu-xhci PCI_XHCI_USBREV (USB release 3.0)
            // MSI capability at 0x70 (qemu xhci_pci msi_init(dev, 0x70, ...); 64-bit MSI).
            0x70 => Some(0x05),                 // cap id: MSI
            0x71 => Some(0x90),                 // next cap: MSI-X at 0x90
            0x72 => Some(0x80 | (self.msi_enabled as u8)), // msg control: 64-bit + enable bit0
            0x73 => Some(0x00),
            0x74 => Some((self.msi_addr & 0xff) as u8),
            0x75 => Some(((self.msi_addr >> 8) & 0xff) as u8),
            0x76 => Some(((self.msi_addr >> 16) & 0xff) as u8),
            0x77 => Some(((self.msi_addr >> 24) & 0xff) as u8),
            0x78 => Some(((self.msi_addr >> 32) & 0xff) as u8),
            0x79 => Some(((self.msi_addr >> 40) & 0xff) as u8),
            0x7a => Some(((self.msi_addr >> 48) & 0xff) as u8),
            0x7b => Some(((self.msi_addr >> 56) & 0xff) as u8),
            0x7c => Some((self.msi_data & 0xff) as u8),
            0x7d => Some(((self.msi_data >> 8) & 0xff) as u8),
            // MSI-X capability at 0x90 (qemu-xhci exact offsets: table BAR0+0x3000, PBA BAR0+0x3800).
            0x90 => Some(0x11),                 // cap id: MSI-X
            0x91 => Some(0xa0),                 // next cap: PCIe endpoint cap at 0xa0 (qemu)
            0x92 => Some(((MAX_INTRS as u8) - 1) | if self.msix_function_mask { 0x80 } else { 0 }), // table size - 1
            0x93 => Some(if self.msix_enabled { 0x80 } else { 0 }), // msg ctrl: enable bit15
            0x94 => Some(0x00),                 // table offset 0x3000, BIR 0
            0x95 => Some(0x30),
            0x96 => Some(0x00),
            0x97 => Some(0x00),
            0x98 => Some(0x00),                 // PBA offset 0x3800, BIR 0
            0x99 => Some(0x38),
            0x9a => Some(0x00),
            0x9b => Some(0x00),
            // PCIe endpoint capability at 0xa0 (qemu-xhci: pcie_endpoint_cap_init(dev, 0xa0)).
            0xa0 => Some(0x10),                 // cap id: PCI Express
            0xa1 => Some(0x00),                 // end of cap list
            0xa2 => Some(0x02),                 // PCIe cap version 2, endpoint
            0xa3 => Some(0x00),
            0xa4..=0xaf => Some(0x00),
            _ => None,
        }
    }
    fn config_write(&mut self, off: u8, val: u8) {
        match off {
            0x84 => {
                tracing::debug!(off = 0x84, val = format!("{:#x}", val), "xhci: PMCSR write (PCI PM)");
                // PMCSR low byte: keep PowerState forced to D0 (bits1:0 = 0) regardless of what the guest
                // requests, and latch PME_Status (bit15) writes. Reporting D0 immediately is what lets
                // macOS's PM callout complete instead of timing out after 2000 ms.
                self.pmcsr = (self.pmcsr & 0xff00) | ((val as u16) & 0xfc);
                self.pmcsr &= 0xfffc; // force PowerState = D0
                return;
            }
            0x85 => {
                self.pmcsr = (self.pmcsr & 0x00ff) | ((val as u16) << 8);
                self.pmcsr &= 0xfffc;
                return;
            }
            // MSI capability at 0x70 (opt-in via [irq] allow_msi): enable bit = 0x72 bit0,
            // address 0x74..0x7b, data 0x7c..0x7d.
            0x72 => {
                if self.irq.allow_msi {
                    self.msi_enabled = (val & 1) != 0;
                    tracing::debug!(val = format!("{:#x}", val), en = self.msi_enabled, "xhci: MSI ctrl write");
                } else {
                    self.msi_enabled = false;
                }
            }
            0x74..=0x7b => {
                let s = ((off - 0x74) * 8) as u64;
                self.msi_addr = (self.msi_addr & !(0xffu64 << s)) | ((val as u64) << s);
            }
            0x7c => {
                self.msi_data = (self.msi_data & !0xff) | val as u32;
            }
            0x7d => {
                self.msi_data = (self.msi_data & !0xff00) | ((val as u32) << 8);
            }
            // MSI-X Message Control is the 16-bit field at 0x92..0x94: low byte = table size-1
            // (read-only), high byte (0x93) bit7 = MSI-X Enable, bit6 = Function Mask.
            0x93 => {
                self.msix_enabled = (val & 0x80) != 0;
                self.msix_function_mask = (val & 0x40) != 0;
                tracing::debug!(val = format!("{:#x}", val), en = self.msix_enabled,
                    mask = self.msix_function_mask, "xhci: MSI-X ctrl write");
            }
            _ => {}
        }
    }
    fn reset(&mut self) {
        Xhci::reset(self);
    }
    /// Snapshot the xHCI operational/runtime/port registers, slots and event ring cursors. The TRB
    /// rings live in guest RAM and are covered by the RAM snapshot. The diagnostic counters are
    /// deliberately not saved.
    fn snapshot_state(&self) -> Option<Vec<u8>> {
        let mut w = crate::snapshot::W::new();
        w.u32(self.usbcmd);
        w.u32(self.usbsts);
        w.u8(self.config);
        w.u64(self.crcr);
        w.u64(self.dcbaap);
        for p in self.portsc.iter() { w.u32(*p); }
        w.u8(self.port_count);
        for b in self.pending_port_events { w.bool(b); }
        w.u64(self.last_hid_log_deq);
        for v in self.hid_idle { w.u8(v); }
        for v in self.hid_idle_next_us { w.u64(v); }
        for b in self.hid_idle_pending { w.bool(b); }
        for v in self.erstba { w.u64(v); }
        for v in self.erdp { w.u64(v); }
        for v in self.int_ersz { w.u32(v); }
        for b in self.evt_cycle { w.bool(b); }
        for v in self.evt_prod { w.u64(v); }
        for v in self.evt_seg_base { w.u64(v); }
        for v in self.evt_seg_size { w.u32(v); }
        w.u32(self.int_enable_ir);
        w.u64(self.intr_next_kick_us);
        w.u64(self.intr_interval_us);
        w.u8(self.last_enabled_slot);
        w.bool(self.kbd_assigned);
        w.u8(self.last_cmd_slot);
        w.u32(self.event_ring.len() as u32);
        for trb in &self.event_ring {
            for d in trb { w.u32(*d); }
        }
        w.u64(self.event_idx as u64);
        w.u64(self.msi_addr);
        w.u32(self.msi_data);
        w.bool(self.msi_enabled);
        w.u16(self.pmcsr);
        w.bool(self.pending_msi);
        w.u8(self.kb_mod);
        for b in self.kb_keys { w.u8(b); }
        w.u16(self.ptr_x);
        w.u16(self.ptr_y);
        w.u8(self.ptr_buttons);
        w.u64(self.bar_size);
        w.u32(self.slots.len() as u32);
        for s in &self.slots {
            w.bool(s.enabled);
            w.bool(s.addressed);
            match s.dev {
                SlotDev::Keyboard => w.u8(0),
                SlotDev::Tablet => w.u8(1),
                SlotDev::Msd(mi) => { w.u8(2); w.u64(mi as u64); }
            }
            w.u64(s.ep0_dequeue);
            w.bool(s.ep0_dcs);
            w.u64(s.ep0_ring_base);
            w.u64(s.ep0_pending_setup);
            w.bool(s.ep0_stopped);
            match (&s.ep_in, s.ep_in.as_ref()) {
                (Some(e), _) => {
                    w.u8(1);
                    w.u8(e.ep_id);
                    w.u64(e.tr_dequeue);
                    w.bool(e.dcs);
                    w.u8(e.ep_type);
                    w.bool(e.stopped);
                }
                _ => w.u8(0),
            }
        }
        // Keep the layout simple for the fixed-size arrays: re-read with same loop counts.
        Some(w.finished())
    }

    fn restore_state(&mut self, b: &[u8]) -> bool {
        let mut r = crate::snapshot::R::new(b);
        let (Some(usbcmd), Some(usbsts), Some(config), Some(crcr), Some(dcbaap)) =
            (r.u32(), r.u32(), r.u8(), r.u64(), r.u64())
        else { return false; };
        let mut portsc = [0u32; MAX_PORTS_SLOTS as usize];
        for p in portsc.iter_mut() { let Some(v) = r.u32() else { return false; }; *p = v; }
        let Some(port_count) = r.u8() else { return false; };
        let mut pending_port_events = [false; 8];
        for p in pending_port_events.iter_mut() { let Some(v) = r.bool() else { return false; }; *p = v; }
        let Some(last_hid_log_deq) = r.u64() else { return false; };
        let mut hid_idle = [0u8; 2];
        for v in hid_idle.iter_mut() { let Some(x) = r.u8() else { return false; }; *v = x; }
        let mut hid_idle_next_us = [0u64; 2];
        for v in hid_idle_next_us.iter_mut() { let Some(x) = r.u64() else { return false; }; *v = x; }
        let mut hid_idle_pending = [false; 2];
        for v in hid_idle_pending.iter_mut() { let Some(x) = r.bool() else { return false; }; *v = x; }
        let mut erstba = [0u64; MAX_INTRS as usize];
        for v in erstba.iter_mut() { let Some(x) = r.u64() else { return false; }; *v = x; }
        let mut erdp = [0u64; MAX_INTRS as usize];
        for v in erdp.iter_mut() { let Some(x) = r.u64() else { return false; }; *v = x; }
        let mut int_ersz = [0u32; MAX_INTRS as usize];
        for v in int_ersz.iter_mut() { let Some(x) = r.u32() else { return false; }; *v = x; }
        let mut evt_cycle = [true; MAX_INTRS as usize];
        for v in evt_cycle.iter_mut() { let Some(x) = r.bool() else { return false; }; *v = x; }
        let mut evt_prod = [0u64; MAX_INTRS as usize];
        for v in evt_prod.iter_mut() { let Some(x) = r.u64() else { return false; }; *v = x; }
        let mut evt_seg_base = [0u64; MAX_INTRS as usize];
        for v in evt_seg_base.iter_mut() { let Some(x) = r.u64() else { return false; }; *v = x; }
        let mut evt_seg_size = [0u32; MAX_INTRS as usize];
        for v in evt_seg_size.iter_mut() { let Some(x) = r.u32() else { return false; }; *v = x; }
        let (Some(int_enable_ir), Some(intr_next_kick_us), Some(intr_interval_us)) =
            (r.u32(), r.u64(), r.u64())
        else { return false; };
        let (Some(last_enabled_slot), Some(kbd_assigned), Some(last_cmd_slot)) = (r.u8(), r.bool(), r.u8()) else { return false; };
        let Some(erlen) = r.u32() else { return false; };
        let mut event_ring = Vec::with_capacity(erlen as usize);
        for _ in 0..erlen {
            let (Some(a), Some(b2), Some(c), Some(d)) = (r.u32(), r.u32(), r.u32(), r.u32()) else { return false; };
            event_ring.push([a, b2, c, d]);
        }
        let (Some(event_idx), Some(msi_addr), Some(msi_data), Some(msi_enabled)) =
            (r.u64(), r.u64(), r.u32(), r.bool())
        else { return false; };
        let (Some(pmcsr), Some(pending_msi), Some(kb_mod)) = (r.u16(), r.bool(), r.u8()) else { return false; };
        let mut kb_keys = [0u8; 6];
        for v in kb_keys.iter_mut() { let Some(x) = r.u8() else { return false; }; *v = x; }
        let (Some(ptr_x), Some(ptr_y), Some(ptr_buttons), Some(bar_size)) = (r.u16(), r.u16(), r.u8(), r.u64()) else { return false; };
        let Some(nslots) = r.u32() else { return false; };
        if nslots as usize != self.slots.len() { return false; }
        let mut slots = Vec::with_capacity(nslots as usize);
        for _ in 0..nslots {
            let (Some(enabled), Some(addressed), Some(dev_code)) = (r.bool(), r.bool(), r.u8()) else { return false; };
            let dev = match dev_code {
                0 => SlotDev::Keyboard,
                1 => SlotDev::Tablet,
                2 => { let Some(mi) = r.u64() else { return false; }; SlotDev::Msd(mi as usize) }
                _ => return false,
            };
            let (Some(ep0_dequeue), Some(ep0_dcs), Some(ep0_ring_base), Some(ep0_pending_setup), Some(ep0_stopped)) =
                (r.u64(), r.bool(), r.u64(), r.u64(), r.bool())
            else { return false; };
            let Some(has_ep) = r.u8() else { return false; };
            let ep_in = if has_ep != 0 {
                let (Some(ep_id), Some(tr_dequeue), Some(dcs), Some(ep_type), Some(stopped)) =
                    (r.u8(), r.u64(), r.bool(), r.u8(), r.bool())
                else { return false; };
                Some(Endpoint { ep_id, tr_dequeue, dcs, ep_type, stopped, pending_trb: None })
            } else { None };
            slots.push(Slot {
                enabled, addressed, dev,
                ep0_dequeue, ep0_dcs, ep0_ring_base, ep0_pending_setup, ep0_stopped, ep_in,
                ep_out: None,
            });
        }
        self.usbcmd = usbcmd;
        self.usbsts = usbsts;
        self.config = config;
        self.crcr = crcr;
        self.dcbaap = dcbaap;
        self.portsc = portsc;
        self.port_count = port_count;
        self.pending_port_events = pending_port_events;
        self.last_hid_log_deq = last_hid_log_deq;
        self.hid_idle = hid_idle;
        self.hid_idle_next_us = hid_idle_next_us;
        self.hid_idle_pending = hid_idle_pending;
        self.erstba = erstba;
        self.erdp = erdp;
        self.int_ersz = int_ersz;
        self.evt_cycle = evt_cycle;
        self.evt_prod = evt_prod;
        self.evt_seg_base = evt_seg_base;
        self.evt_seg_size = evt_seg_size;
        self.int_enable_ir = int_enable_ir;
        self.intr_next_kick_us = intr_next_kick_us;
        self.intr_interval_us = intr_interval_us;
        self.last_enabled_slot = last_enabled_slot;
        self.kbd_assigned = kbd_assigned;
        self.last_cmd_slot = last_cmd_slot;
        self.event_ring = event_ring;
        self.event_idx = event_idx as usize;
        self.msi_addr = msi_addr;
        self.msi_data = msi_data;
        self.msi_enabled = msi_enabled;
        self.pmcsr = pmcsr;
        self.pending_msi = pending_msi;
        self.kb_mod = kb_mod;
        self.kb_keys = kb_keys;
        self.ptr_x = ptr_x;
        self.ptr_y = ptr_y;
        self.ptr_buttons = ptr_buttons;
        self.bar_size = bar_size;
        self.slots = slots;
        true
    }
    fn wants_pci_poll(&self) -> bool {
        true
    }
    fn poll_hid(&mut self, mem: &crate::GuestMem) -> bool {
        // Portfolio of qemu's ET_INTR_IN handling: qemu does NOT wait for a doorbell to service a HID
        // interrupt-IN endpoint -- xhci_submit marks it timed_xfer and submits on the endpoint interval
        // (xhci_calc_intr_kick / xhci_check_intr_iso_kick). MEASURED: ehyp only ever reacted to events
        // already sitting in the host queue, so once macOS had posted an interrupt-IN TRB and stopped
        // ringing, no report was ever handed over and EP_IN deliver stayed 0.
        // So: always advance the host-side kick clock and service any armed IN endpoint when due; the
        // queued-event gate is only used to decide whether the report CONTENT changed.
        // Fast path: if no HID idle timer is armed, no interrupt-interval kick is armed, no idle
        // report is pending, and the event queue is empty, there is nothing this poll can do. Skips
        // a SystemTime::now() + mutex + slot scan on every vCPU exit (xHCI is present on q35 even
        // when idle). Any armed path falls through to the full logic below.
        let hid_timers_idle = self.hid_idle[0] == 0
            && self.hid_idle[1] == 0
            && self.intr_interval_us == 0
            && !self.hid_idle_pending[0]
            && !self.hid_idle_pending[1];
        if hid_timers_idle {
            let q_empty = self.hid_queue.lock().map(|q| q.is_empty()).unwrap_or(true);
            let ep0_none = self.slots.iter().all(|sl| sl.ep0_dequeue == 0);
            if q_empty && ep0_none {
                return false;
            }
        }
        let has_events = self
            .hid_queue
            .lock()
            .map(|q| !q.is_empty())
            .unwrap_or(false)
            || self.hid_idle_pending[0] || self.hid_idle_pending[1];
        if has_events {
            // PORT OF qemu xhci_wakeup (hcd-xhci.c): when a HID device has an event and its root port
            // is suspended (PORTSC.PLS == U3), the device asserts remote wakeup: set PLS = RESUME (15)
            // and post a Port Status Change Event with PLC. MEASURED against qemu on Win10: Windows
            // suspends both HID ports (PORTSC 0x10260, PLS=3) at the desktop; when a usb-tablet/kbd
            // event arrives qemu's xhci_wakeup moves the port to RESUME and notifies PLC, and Windows
            // then resumes the port (PLS=0) and re-kicks EP3 with fresh TRBs. ehyp never implemented
            // this, so injected HID events sat in the queue with an empty/suspended EP3 ring forever
            // and the desktop ignored USB input.
            for idx in 0..self.port_count as usize {
                let p = self.portsc[idx];
                if p & PORTSC_CCS != 0 && ((p >> PORTSC_PLS_SHIFT) & 0xf) == 3 {
                    let mut np = (p & !(0xf << PORTSC_PLS_SHIFT)) | (15 << PORTSC_PLS_SHIFT);
                    if np & PORTSC_PLC == 0 {
                        np |= PORTSC_PLC;
                    }
                    self.portsc[idx] = np;
                    let ev = [((idx as u32) + 1) << 24, 0, 1u32 << 24, (TRB_PORT_STATUS << 10) | 1];
                    self.post_event(ev, mem);
                    if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                        tracing::debug!(port = idx + 1, "xhci: remote wakeup (port U3 -> RESUME, PLC event)");
                    }
                }
            }
            // Diagnostic: when an injected HID event arrives, show whether the EP3 ring still has a
            // live TRB at our dequeue. This is the exact wake path qemu uses (usb-tablet move -> guest
            // sees input -> IOPMrootDomain idle cancel -> WindowServer repaints).
            {
                let n = self.hid_wake_diag.get();
                if n < 12 {
                    self.hid_wake_diag.set(n + 1);
                    let mut armed = Vec::new();
                    for sl in 1..self.slots.len() {
                        if let Some(ep) = self.slots[sl].ep_in.as_ref() {
                            let t = Self::read_trb(mem, ep.tr_dequeue);
                            let live = t.map(|x| ((x[3] & 1) != 0) == ep.dcs).unwrap_or(false);
                            armed.push((sl, ep.ep_id, format!("{:#x}", ep.tr_dequeue), live));
                        }
                    }
                    tracing::debug!(armed = ?armed, n, "xhci: HID event arrived (wake path)");
                }
            }
            // Events stay queued; process_ep_in below pops one per report.
        }
        // qemu-equivalent host kick: fires even with an empty event queue.
        let now_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        // qemu hid_idle_timer: for each device with SET_IDLE idle > 0, raise idle_pending every
        // idle*4 ms (hid.c hid_set_next_idle / hid_idle_timer).
        for ki in 0..2usize {
            let idle = self.hid_idle[ki];
            if idle != 0 && now_us >= self.hid_idle_next_us[ki] {
                self.hid_idle_pending[ki] = true;
                self.hid_idle_next_us[ki] = now_us + (idle as u64) * 4000;
            }
        }
        // qemu xhci_kick_ep / xhci_kick_epctx bail out when the controller is not running
        // (USBSTS.HCH). MEASURED on Win10: after Windows stopped the controller (USBCMD RS=0) our
        // poll kept walking the stale EP0 dequeue of slot 2 through unrelated guest memory, logging
        // "EP0 SETUP failed qemu sanity check" with garbage requests (bm=0xf4 req=44 ...).
        if self.usbsts & STS_HCH != 0 {
            return false;
        }
        let kick_due = self.intr_interval_us != 0 && now_us >= self.intr_next_kick_us;
        // EP0 must be serviced even when no HID event is queued and the interrupt interval is not due:
        // qemu's controller fetches a control chain as soon as the ring has one.
        if !has_events && !kick_due && self.slots.iter().all(|sl| sl.ep0_dequeue == 0) {
            return false;
        }
        if kick_due {
            self.intr_next_kick_us = now_us.saturating_add(self.intr_interval_us);
        }
        let mut delivered = false;
        for slot in 1..self.slots.len() {
            // EP0: qemu's xhci_kick_epctx is not doorbell-only -- it fetches a chain whenever the
            // endpoint's ring has one. MEASURED: ehyp only called process_ep0 from the doorbell path, so
            // after Configure Endpoint macOS's report-descriptor transfer sat unsubmitted (CC_STOPPED
            // fired 0 times) and macOS gave up after 3.4 s. Drive EP0 from this poll too when its ring
            // head is a live SETUP TRB.
            let deq = self.slots[slot].ep0_dequeue;
            if deq != 0 {
                if let Some(t) = Self::read_trb(mem, deq) {
                    if ((t[3] >> 10) & 0x3f) == TRB_SETUP && ((t[3] & 1) != 0) == self.slots[slot].ep0_dcs {
                        let before = self.slots[slot].ep0_dequeue;
                        self.process_ep0(slot, mem);
                        if self.slots[slot].ep0_dequeue != before {
                            delivered = true;
                            if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                                tracing::debug!(slot, before = format!("{:#x}", before),
                                    after = format!("{:#x}", self.slots[slot].ep0_dequeue),
                                    "xhci: EP0 advanced from poll (host-driven)");
                            }
                        }
                    }
                }
            }
            // Do NOT require `addressed`: a slot stays configured while macOS keeps it alive, and after an
            // endpoint was stopped/disables the addressed flag can lag. The only real prerequisite for
            // delivering an interrupt-IN report is a loaded IN endpoint with a pending TRB.
            if self.slots[slot].ep_in.is_some() {
                let had = self.slots[slot].ep_in.as_ref().map(|e| e.tr_dequeue).unwrap_or(0);
                self.process_ep_in(slot, mem);
                let after = self.slots[slot].ep_in.as_ref().map(|e| e.tr_dequeue).unwrap_or(0);
                if after != had {
                    delivered = true;
                }
            }
        }
        delivered
    }
}

impl<M: GuestMem> PciDevice<M> for Xhci {
    fn mmio_write(&mut self, _bar: u8, offset: u64, data: &[u8], mem: &M) {
        // MEASURED ROOT CAUSE of the post-HCRST stall: macOS writes the 64-bit operational registers
        // (CRCR at 0x58/0x5c, DCBAAP at 0x70/0x74) with a single 8-byte MMIO access. ehyp only decoded
        // the first 4 bytes and dropped the rest, so the second pass's CRCR became 0x0000_0000_f3377001
        // (3.84 GiB, inside the 2-4 GiB PCI hole) instead of 0x0000_0001_f3377001 (7.84 GiB, valid high
        // RAM); the command ring read then failed with 'invalid guest address', which surfaced to macOS
        // as hardwareExceptionThreadCallGated 0x40 (command failure). qemu's own CRCR is 0x1_f740b001,
        // i.e. it keeps the high dword.
        // Split any write into 4-byte register writes so both halves land in their registers.
        let mut i = 0usize;
        while i < data.len() {
            let chunk = &data[i..(i + 4).min(data.len())];
            let mut val = 0u32;
            for (k, b) in chunk.iter().enumerate() {
                val |= (*b as u32) << (k * 8);
            }
            let off = offset + i as u64;
            if crate::envcfg::flag("EASY_HYPERVISOR_XHCI_TRACE") {
                tracing::debug!(off = format!("{:#x}", off), val = format!("{:#x}", val),
                    len = chunk.len(), "xhci wr");
            }
            self.write_reg(off, val, mem);
            i += 4;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_restore_roundtrips_runtime_and_slots() {
        let mut x = Xhci::new();
        x.usbcmd = 0x5;
        x.usbsts = STS_EINT;
        x.config = 3;
        x.crcr = 0x1000 | 1;
        x.dcbaap = 0x2000;
        x.portsc[0] = 0x0002_0ee1;
        x.pending_port_events[1] = true;
        x.hid_idle = [6, 0];
        x.hid_idle_next_us = [111, 222];
        x.hid_idle_pending[0] = true;
        x.erstba[0] = 0x3000;
        x.erdp[0] = 0x4000;
        x.int_ersz[0] = 16;
        x.evt_cycle[0] = false;
        x.evt_prod[0] = 0x5000;
        x.evt_seg_base[0] = 0x6000;
        x.evt_seg_size[0] = 64;
        x.int_enable_ir = 1;
        x.intr_next_kick_us = 500;
        x.intr_interval_us = 125;
        x.last_enabled_slot = 2;
        x.kbd_assigned = true;
        x.last_cmd_slot = 4;
        x.event_ring.push([1, 2, 3, 4]);
        x.event_idx = 3;
        x.msi_addr = 0xfee0_3000;
        x.msi_data = 0x44;
        x.msi_enabled = true;
        x.pmcsr = 3;
        x.pending_msi = true;
        x.kb_mod = 2;
        x.kb_keys = [4, 0, 0, 0, 0, 0];
        x.ptr_x = 100;
        x.ptr_y = 200;
        x.ptr_buttons = 1;
        x.slots[1].enabled = true;
        x.slots[1].addressed = true;
        x.slots[1].dev = SlotDev::Tablet;
        x.slots[1].ep0_dequeue = 0x7000;
        x.slots[1].ep0_ring_base = 0x7100;
        x.slots[1].ep_in = Some(Endpoint { ep_id: 1, tr_dequeue: 0x8000, dcs: false, ep_type: 3, stopped: true, pending_trb: None });
        let b = x.snapshot_state().expect("snapshot");
        let mut x2 = Xhci::new();
        assert!(x2.restore_state(&b));
        assert_eq!(x2.usbcmd, x.usbcmd);
        assert_eq!(x2.usbsts, x.usbsts);
        assert_eq!(x2.config, x.config);
        assert_eq!(x2.crcr, x.crcr);
        assert_eq!(x2.dcbaap, x.dcbaap);
        assert_eq!(x2.portsc[0], x.portsc[0]);
        assert!(x2.pending_port_events[1]);
        assert_eq!(x2.hid_idle, x.hid_idle);
        assert_eq!(x2.hid_idle_next_us, x.hid_idle_next_us);
        assert!(x2.hid_idle_pending[0]);
        assert_eq!(x2.erstba[0], 0x3000);
        assert_eq!(x2.erdp[0], 0x4000);
        assert_eq!(x2.int_ersz[0], 16);
        assert!(!x2.evt_cycle[0]);
        assert_eq!(x2.evt_prod[0], 0x5000);
        assert_eq!(x2.evt_seg_base[0], 0x6000);
        assert_eq!(x2.evt_seg_size[0], 64);
        assert_eq!(x2.int_enable_ir, 1);
        assert_eq!(x2.intr_next_kick_us, 500);
        assert_eq!(x2.intr_interval_us, 125);
        assert_eq!(x2.last_enabled_slot, 2);
        assert!(x2.kbd_assigned);
        assert_eq!(x2.last_cmd_slot, 4);
        assert_eq!(x2.event_ring, vec![[1, 2, 3, 4]]);
        assert_eq!(x2.event_idx, 3);
        assert_eq!(x2.msi_addr, 0xfee0_3000);
        assert_eq!(x2.msi_data, 0x44);
        assert!(x2.msi_enabled);
        assert_eq!(x2.pmcsr, 3);
        assert!(x2.pending_msi);
        assert_eq!(x2.ptr_x, 100);
        assert_eq!(x2.slots[1].dev, SlotDev::Tablet);
        assert_eq!(x2.slots[1].ep0_dequeue, 0x7000);
        let ep = x2.slots[1].ep_in.as_ref().expect("ep_in");
        assert_eq!(ep.tr_dequeue, 0x8000);
        assert!(!ep.dcs);
        assert!(ep.stopped);
        assert!(!x2.restore_state(&b[..8]), "truncated snapshot rejected");
    }

    #[test]
    fn caps_report_xhci_identity() {
        let x = Xhci::new();
        assert_eq!(x.vendor_id(), 0x1B36);
        assert_eq!(x.device_id(), 0x000D);
        assert_eq!(x.class(), (0x0c, 0x03, 0x30));
        // CAPLENGTH=0x40, HCIVERSION=0x0110
        let cap = x.read_reg(CAPLENGTH_OFF);
        assert_eq!((cap & 0xff) as u8, 0x40);
        assert_eq!((cap >> 16) as u16, 0x0100); // HCIVERSION 1.00 (qemu parity)
        // HCSPARAMS1: MaxPorts[31:24], MaxIntrs[15:8], MaxSlots[7:0].
        let p1 = x.read_reg(HCSPARAMS1_OFF);
        assert_eq!(p1 & 0xff, 64);          // MaxSlots = 64
        assert_eq!((p1 >> 8) & 0x7ff, 16);  // MaxIntrs = 16 (qemu parity)
        assert_eq!(p1 >> 24, 2);            // MaxPorts = 2 by default (8 with EASY_HYPERVISOR_XHCI_8PORTS)
        // DBOFF / RTSOFF
        assert_eq!(x.read_reg(DBOFF_OFF), DBOFF_VALUE);
        assert_eq!(x.read_reg(RTSOFF_OFF), RTSOFF_VALUE);
    }


    /// Command Abort (CA) / Command Stop (CS): writing CRCR with CA produces a Command Completion
    /// Event with CC_CMD_ABORTED for the in-flight command and CC_CMD_RING_STOP, and clears CRR.
    #[test]
    fn crcr_command_abort_and_stop_produce_events() {
        use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20_0000)]).unwrap();
        let mut x = Xhci::new();
        // Event ring: ERSTBA -> one segment at 0x10_0000, ERDP at 0x10_0000; 256 event TRBs.
        // ERST entry: 64-bit base | 16-bit size (in TRBs) | 16-bit reserved.
        let erst = 0x8000u64;
        let evseg = 0x10_0000u64;
        let mut e = [0u8; 16];
        e[0..8].copy_from_slice(&evseg.to_le_bytes());
        e[8..10].copy_from_slice(&256u16.to_le_bytes());
        mem.write_slice(&e, GuestAddress(erst)).unwrap();
        // Program ERSTSZ (0x1028 -> interrupter 0 at RTSOFF+0x20), ERSTBA, ERDP via mmio.
        let rtsoff = RTSOFF_VALUE as u64;
        x.write_reg(rtsoff + 0x20 + 0x08, 1, &mem); // ERSTSZ = 1
        x.write_reg(rtsoff + 0x20 + 0x10, erst as u32, &mem);
        x.write_reg(rtsoff + 0x20 + 0x14, (erst >> 32) as u32, &mem);
        x.write_reg(rtsoff + 0x20 + 0x18, evseg as u32, &mem);
        x.write_reg(rtsoff + 0x20 + 0x1c, (evseg >> 32) as u32, &mem);
        // Command ring at 0x2000 with CCS=1 (bit0 set).
        let crcr = 0x2000u64 | CRCR_RCS;
        let crcr_off = OP_BASE + OP_CRCR;
        x.write_reg(crcr_off, crcr as u32, &mem);
        x.write_reg(crcr_off + 4, (crcr >> 32) as u32, &mem);
        // Command ring running (set by process_command_ring normally): write USBCMD RS then set CRR
        // via a NOOP command doorbell path is heavy; directly set the bit via a doorbell-less path:
        x.crcr |= CRCR_CRR;
        // Abort: write CRCR with CA set.
        x.write_reg(crcr_off, (crcr | CRCR_CA) as u32, &mem);
        assert_eq!(x.crcr & CRCR_CRR, 0, "CRR cleared by abort");
        // Read the two event TRBs from the event segment.
        let mut ev0 = [0u8; 16];
        let mut ev1 = [0u8; 16];
        mem.read_slice(&mut ev0, GuestAddress(evseg)).unwrap();
        mem.read_slice(&mut ev1, GuestAddress(evseg + 16)).unwrap();
        let cc0 = ev0[11]; // DW2[31:24] = byte 11
        let cc1 = ev1[11];
        assert_eq!(cc0, CC_CMD_ABORTED as u8, "first event: CC_CMD_ABORTED");
        assert_eq!(cc1, CC_CMD_RING_STOP as u8, "second event: CC_CMD_RING_STOP");
        // Both are Command Completion Events (TRB type 33) in DW3[15:10].
        let ty0 = (u16::from_le_bytes([ev0[12], ev0[13]]) >> 10) & 0x3f;
        let ty1 = (u16::from_le_bytes([ev1[12], ev1[13]]) >> 10) & 0x3f;
        assert_eq!(ty0, TRB_CMD_COMPLETION as u16);
        assert_eq!(ty1, TRB_CMD_COMPLETION as u16);
        // Command Stop only: one CC_CMD_RING_STOP event.
        let evseg2 = 0x11_0000u64;
        let mut e = [0u8; 16];
        e[0..8].copy_from_slice(&evseg2.to_le_bytes());
        e[8..10].copy_from_slice(&256u16.to_le_bytes());
        mem.write_slice(&e, GuestAddress(erst)).unwrap();
        // Re-program ERSTBA so the controller drops its cached segment (high write resets the ring).
        x.write_reg(rtsoff + 0x20 + 0x10, erst as u32, &mem);
        x.write_reg(rtsoff + 0x20 + 0x14, (erst >> 32) as u32, &mem);
        x.write_reg(rtsoff + 0x20 + 0x18, evseg2 as u32, &mem);
        x.write_reg(rtsoff + 0x20 + 0x1c, (evseg2 >> 32) as u32, &mem);
        x.crcr |= CRCR_CRR;
        x.write_reg(crcr_off, (crcr | CRCR_CS) as u32, &mem);
        assert_eq!(x.crcr & CRCR_CRR, 0, "CRR cleared by stop");
        let mut ev = [0u8; 16];
        mem.read_slice(&mut ev, GuestAddress(evseg2)).unwrap();
        assert_eq!(ev[11], CC_CMD_RING_STOP as u8, "CS produces CC_CMD_RING_STOP");
    }

    #[test]
    fn keyboard_report_tracks_keys() {
        let mut x = Xhci::new();
        x.hid_queue().lock().unwrap().push_back(HidEvent::Key { ch: 'a', down: true });
        x.apply_hid_events();
        let r = x.keyboard_report();
        assert_eq!(r[2], 0x04); // 'a' usage
        x.hid_queue().lock().unwrap().push_back(HidEvent::Key { ch: 'a', down: false });
        x.apply_hid_events();
        let r = x.keyboard_report();
        assert_eq!(r[2], 0);
    }

    #[test]
    fn tablet_report_encodes_position() {
        let mut x = Xhci::new();
        x.hid_queue().lock().unwrap().push_back(HidEvent::Pointer { x: 0x1234, y: 0x5678, buttons: 1 });
        x.apply_hid_events();
        let r = x.tablet_report();
        assert_eq!(r.len(), 6);
        assert_eq!(r[0], 1);
        assert_eq!(u16::from_le_bytes([r[1], r[2]]), 0x1234);
        assert_eq!(u16::from_le_bytes([r[3], r[4]]), 0x5678);
        assert_eq!(r[5], 0);
    }

    #[test]
    fn device_descriptor_is_valid() {
        let d = device_descriptor(HidKind::Keyboard);
        assert_eq!(d.len(), 18);
        assert_eq!(d[1], USB_DT_DEVICE);
        assert_eq!(u16::from_le_bytes([d[8], d[9]]), 0x0627);
    }

    #[test]
    fn stopped_controller_ignores_doorbell_and_poll() {
        // qemu xhci_doorbell_write / xhci_kick_epctx bail out when USBSTS.HCH is set (controller
        // stopped). MEASURED on Win10: after Windows stopped the controller (USBCMD=0x4, RS=0) ehyp
        // kept servicing EP0 from the host poll, walking a stale dequeue through unrelated guest
        // memory ("EP0 SETUP failed qemu sanity check" with garbage requests).
        let mut x = Xhci::new();
        assert_ne!(x.usbsts & STS_HCH, 0); // starts halted
        let mem = crate::GuestMemoryMmap::from_ranges(&[(vm_memory::GuestAddress(0), 0x10000)]).unwrap();
        x.slots[1].ep0_dequeue = 0x1000; // nonzero dequeue, would be polled if running
        assert!(!x.poll_hid(&mem));
        x.write_reg(x.op(OP_USBCMD), CMD_RUN, &mem);
        assert_eq!(x.usbsts & STS_HCH, 0);
        x.write_reg(x.op(OP_USBCMD), 0, &mem); // RS=0 -> HCH
        assert_ne!(x.usbsts & STS_HCH, 0);
        assert!(!x.poll_hid(&mem));
    }

    #[test]
    fn command_completion_carries_command_slot() {
        // qemu xhci_process_commands sets event.slotid from the command TRB. MEASURED on Win10:
        // Stop Endpoint for slot=1 completed with slot=2 (last_cmd_slot from Configure Endpoint),
        // after which Windows stopped the controller and the desktop ignored USB input.
        let mut x = Xhci::new();
        x.last_cmd_slot = 2;
        let trb = [0u32, 0, 0, (1u32 << 24) | (15 << 10) | (1 << 16) | 1];
        let trb_type = (trb[3] >> 10) & 0x3f;
        x.last_cmd_slot = ((trb[3] >> 24) & 0xff) as u8;
        let ev = x.make_cmd_completion_cc(0x1000, trb_type, 1);
        assert_eq!((ev[3] >> 24) & 0xff, 1);
        // Enable Slot allocates slot 1 and leaves last_cmd_slot = 1.
        let mem = crate::GuestMemoryMmap::from_ranges(&[(vm_memory::GuestAddress(0), 0x10000)]).unwrap();
        x.slots[1].enabled = false;
        x.last_cmd_slot = 7;
        let enable = [0u32, 0, 0, (9 << 10) | 1];
        x.handle_command(enable, 9, &mem);
        assert_eq!(x.last_cmd_slot, 1);
        let ev = x.make_cmd_completion_cc(0x1010, 9, 1);
        assert_eq!((ev[3] >> 24) & 0xff, 1);
    }

    #[test]
    fn reset_clears_ep0_ring_state() {
        // qemu xhci_reset disables all slots and frees their endpoints; stale EP0 dequeue must not
        // survive a controller reset or the host poll reads unrelated guest memory as SETUP TRBs.
        let mut x = Xhci::new();
        x.slots[1].ep0_dequeue = 0x12340;
        x.slots[1].ep0_ring_base = 0x12300;
        x.slots[1].ep0_dcs = false;
        x.slots[1].ep0_stopped = true;
        x.reset();
        assert_eq!(x.slots[1].ep0_dequeue, 0);
        assert_eq!(x.slots[1].ep0_ring_base, 0);
        assert!(x.slots[1].ep0_dcs);
        assert!(!x.slots[1].ep0_stopped);
    }

    #[test]
    fn config_descriptor_lengths_patched() {
        let c = config_descriptor(HidKind::Keyboard);
        let rdl = report_descriptor(HidKind::Keyboard).len() as u16;
        assert_eq!(u16::from_le_bytes([c[25], c[26]]), rdl);
        assert_eq!(u16::from_le_bytes([c[2], c[3]]) as usize, c.len());
    }
}
