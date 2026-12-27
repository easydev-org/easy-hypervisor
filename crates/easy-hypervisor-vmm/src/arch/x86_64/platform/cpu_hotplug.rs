//! QEMU q35 CPU hotplug I/O block at 0x0CD8 (ICH9_CPU_HOTPLUG_IO_BASE), matching
//! hw/acpi/cpu.c + hw/acpi/cpu_hotplug.c.
//!
//! OVMF's PlatformMaxCpuCountInitialization probes this block (write selector 0, command 0,
//! read CMD_DATA2), and Windows' \_SB.CPUS (ACPI0010) `CSTA` method writes CSEL and reads
//! CPEN to learn which CPUs are present. Without it those reads return 0 -> only the BSP is
//! seen by Windows (NUMBER_OF_PROCESSORS=1, Setup "processor needs two or more cores").
//!
//! Register layout (modern interface, 16 bytes):
//!   0x00  CSEL (write-only, 32-bit): selected CPU
//!   0x04  flags (byte): bit0 CPU_ENABLED, bit1 insert event, bit2 remove event (read/write)
//!   0x05  CMD (byte write): 0 = GET_NEXT_CPU_WITH_EVENT, 3 = GET_CPU_ID
//!   0x08  CMD_DATA (32-bit read): selector (cmd 0) or arch_id low (cmd 3)
//!   0x00  CMD_DATA2 (32-bit read): high dword (cmd 3), else 0
//! Legacy mode bitmap (32 bytes): bit i = CPU i present.

pub const BASE: u16 = 0x0CD8;
pub const LEN: u16 = 16;

const SELECTOR_OFFSET_WR: u16 = 0;
const FLAGS_OFFSET_RW: u16 = 4;
const CMD_OFFSET_WR: u16 = 5;
const CMD_DATA_OFFSET_RW: u16 = 8;
const CMD_DATA2_OFFSET_R: u16 = 0;

const CMD_GET_NEXT_CPU_WITH_EVENT: u8 = 0;
const CMD_GET_CPU_ID: u8 = 3;

#[derive(Debug, Clone)]
pub struct CpuHotplug {
    ncpus: u32,
    selector: u32,
    command: u8,
    modern: bool,
    /// Legacy-bitmap mode present bits (32 bytes, bit i = CPU i present).
    legacy: [u8; 32],
}

impl CpuHotplug {
    pub fn new(ncpus: u32) -> Self {
        let ncpus = ncpus.max(1);
        let mut legacy = [0u8; 32];
        for i in 0..ncpus.min(256) {
            legacy[(i / 8) as usize] |= 1 << (i % 8);
        }
        CpuHotplug {
            ncpus,
            selector: 0,
            command: 0,
            modern: false,
            legacy,
        }
    }

    pub fn owns(port: u16) -> bool {
        (BASE..BASE + 32).contains(&port)
    }

    /// Length of the legacy present-bitmap mode window (bytes).
    #[allow(dead_code)]
    pub const fn window_len() -> u16 {
        LEN
    }

    pub fn read(&mut self, port: u16, data: &mut [u8]) {
        let off = port - BASE;
        let trace = crate::envcfg::flag("EHYP_TRACE_CPUHP");
        if !self.modern {
            for (i, b) in data.iter_mut().enumerate() {
                let o = (off as usize + i) & 31;
                *b = self.legacy[o];
            }
            return;
        }
        let mut out = [0u8; 8];
        for (i, b) in data.iter_mut().enumerate() {
            let o = off + i as u16;
            *b = match o {
                FLAGS_OFFSET_RW => {
                    if self.selector < self.ncpus {
                        1 // CPU_ENABLED
                    } else {
                        0
                    }
                }
                o if (CMD_DATA_OFFSET_RW..CMD_DATA_OFFSET_RW + 4).contains(&o) => {
                    let v: u32 = match self.command {
                        CMD_GET_NEXT_CPU_WITH_EVENT => {
                            if self.selector < self.ncpus {
                                self.selector
                            } else {
                                0
                            }
                        }
                        CMD_GET_CPU_ID => {
                            if self.selector < self.ncpus {
                                self.selector
                            } else {
                                0
                            }
                        }
                        _ => 0,
                    };
                    (v >> (8 * (o - CMD_DATA_OFFSET_RW))) as u8
                }
                o if (CMD_DATA2_OFFSET_R..CMD_DATA2_OFFSET_R + 4).contains(&o) => 0,
                _ => 0,
            };
            if (i as u8) < 8 { out[i] = *b; }
        }
        if trace {
            tracing::info!(port = format!("{:#x}", port), len = data.len(), modern = self.modern,
                selector = self.selector, command = self.command,
                val = format!("{:02x?}", &out[..data.len().min(8)]), "CPUHP read");
        }
    }

    pub fn write(&mut self, port: u16, data: &[u8]) {
        let off = port - BASE;
        if crate::envcfg::flag("EHYP_TRACE_CPUHP") {
            tracing::info!(port = format!("{:#x}", port), len = data.len(), data = format!("{:02x?}", data), "CPUHP write");
        }
        match off {
            SELECTOR_OFFSET_WR => {
                // Writing the selector switches to qemu's modern CPU hotplug interface
                // (CSEL/CPEN/CCMD/CDAT) used by our \_SB.CPUS qemu AML (CSTA reads CPEN at
                // offset 4 after storing the CPU index into CSEL at offset 0).
                self.modern = true;
                let mut v = [0u8; 4];
                for (i, b) in data.iter().take(4).enumerate() {
                    v[i] = *b;
                }
                self.selector = u32::from_le_bytes(v);
            }
            CMD_OFFSET_WR => {
                if let Some(&b) = data.first() {
                    self.command = b;
                }
            }
            FLAGS_OFFSET_RW => {
                // Event bits are write-1-to-clear; no events are ever pending on this static machine.
            }
            _ => {}
        }
    }
}
