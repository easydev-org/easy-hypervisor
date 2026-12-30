//! ARM PL011 UART model for the AArch64 `virt` machine (MMIO at 0x0900_0000, GIC SPI 1).
//!
//! A minimal but register-complete PL011: DR (data), RSR/ECR, FR (flags), ILPR, IBRD/FBRD (baud),
//! LCR_H, CR (enable), IFLS (FIFO level), IMSC (mask), RIS/MIS (status), ICR (clear), DMACR.
//! TX writes go to a shared serial sink; RX is a host-fed queue. The interrupt line is raised when
//! a masked interrupt condition is pending and is connected to the GIC (SPI number configured by the
//! machine; `virt` uses SPI 1).

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Shared serial output sink: the same `Arc<Mutex<File>>` the x86 16550 UART writes to.
pub type Sink = crate::uart8250::SharedSink;

/// PL011 register offsets.
const UARTDR: u64 = 0x00;
const UARTRSR: u64 = 0x04;
const UARTFR: u64 = 0x18;
const UARTILPR: u64 = 0x20;
const UARTIBRD: u64 = 0x24;
const UARTFBRD: u64 = 0x28;
const UARTLCR_H: u64 = 0x2C;
const UARTCR: u64 = 0x30;
const UARTIFLS: u64 = 0x34;
const UARTIMSC: u64 = 0x38;
const UARTRIS: u64 = 0x3C;
const UARTMIS: u64 = 0x40;
const UARTICR: u64 = 0x44;
const UARTDMACR: u64 = 0x48;

/// Interrupt bits (same positions in RIS/IMSC/MIS/ICR).
const INT_RX: u32 = 1 << 4;
const INT_TX: u32 = 1 << 5;

/// ARM PL011 UART.
pub struct Pl011 {
    /// Base MMIO address (0x0900_0000 on `virt`).
    pub base: u64,
    /// GIC SPI number wired to this UART's interrupt line (`virt`: SPI 1).
    pub irq: u32,
    sink: Option<Sink>,
    rx: VecDeque<u8>,
    /// Latched interrupt condition bits (TX-ready / RX / receive-timeout), masked by IMSC to MIS.
    ris: u32,
    imsc: u32,
    cr: u32,
    lcr_h: u32,
    ifls: u32,
    ibrd: u32,
    fbrd: u32,
    ilpr: u32,
    dmacr: u32,
    /// Mirror of `mis != 0` for the lock-free IRQ drive.
    pub irq_asserted: Arc<AtomicBool>,
}

impl Pl011 {
    /// Create a PL011 at `base` (0x0900_0000) wired to GIC SPI `irq`, writing TX to `sink`.
    pub fn new(base: u64, irq: u32, sink: Option<Sink>) -> Self {
        let cr = 0x300; // UARTEN | TXE | RXE off at reset; model enables on write
        let mut u = Pl011 {
            base,
            irq,
            sink,
            rx: VecDeque::new(),
            ris: 0,
            imsc: 0,
            cr: 0,
            lcr_h: 0,
            ifls: 0,
            ibrd: 0,
            fbrd: 0,
            ilpr: 0,
            dmacr: 0,
            irq_asserted: Arc::new(AtomicBool::new(false)),
        };
        // TX FIFO is always ready in this model; set TXRIS once the transmitter is enabled.
        u.cr = cr;
        u.refresh_irq();
        u
    }

    /// Whether this UART owns the guest-physical address `addr`.
    pub fn owns(&self, addr: u64) -> bool {
        addr >= self.base && addr < self.base + 0x1000
    }

    fn mis(&self) -> u32 {
        (self.ris | INT_TX) & self.imsc
    }

    fn refresh_irq(&mut self) {
        let asserted = self.mis() != 0;
        self.irq_asserted.store(asserted, Ordering::SeqCst);
    }

    /// Feed received bytes (from the host/virtio-console side) into the RX FIFO.
    pub fn enqueue_input(&mut self, bytes: &[u8]) {
        if crate::envcfg::flag("EHYP_PL011_TRACE") {
            eprintln!("[pl011] enqueue_input {:?} rx_len_before={}", bytes, self.rx.len());
        }
        for &b in bytes {
            if self.rx.len() < 256 {
                self.rx.push_back(b);
            }
        }
        if !self.rx.is_empty() {
            self.ris |= INT_RX;
        }
        self.refresh_irq();
    }

    fn read_reg(&mut self, off: u64) -> u32 {
        match off {
            UARTDR => {
                let had = !self.rx.is_empty();
                let v = self.rx.pop_front().unwrap_or(0) as u32;
                if crate::envcfg::flag("EHYP_PL011_TRACE") {
                    eprintln!("[pl011] DR read -> {:#x} (rx_had={} left={})", v, had, self.rx.len());
                }
                if self.rx.is_empty() {
                    self.ris &= !INT_RX;
                }
                self.refresh_irq();
                v
            }
            UARTRSR => 0,
            UARTFR => {
                // Bits: TXFE(7) | RXFF(6) | TXFF(5) | RXFE(4) | BUSY(3). TX is never full; RX empty
                // when the queue is empty.
                let mut f = 1 << 7; // TXFE
                if self.rx.is_empty() {
                    f |= 1 << 4; // RXFE
                }
                if self.rx.len() >= 16 {
                    f |= 1 << 6; // RXFF
                }
                f
            }
            UARTILPR => self.ilpr,
            UARTIBRD => self.ibrd,
            UARTFBRD => self.fbrd,
            UARTLCR_H => self.lcr_h,
            UARTCR => self.cr,
            UARTIFLS => self.ifls,
            UARTIMSC => self.imsc,
            UARTRIS => self.ris,
            UARTMIS => self.mis(),
            UARTICR => 0,
            UARTDMACR => self.dmacr,
            _ => 0,
        }
    }

    fn write_reg(&mut self, off: u64, val: u32) {
        match off {
            UARTDR => {
                let b = (val & 0xff) as u8;
                if let Some(sink) = self.sink.as_ref() {
                    if let Ok(mut s) = sink.lock() {
                        let _ = s.write_all(&[b]);
                        let _ = s.flush();
                    }
                }
                self.ris |= INT_TX;
            }
            UARTRSR => {}
            UARTILPR => self.ilpr = val,
            UARTIBRD => self.ibrd = val & 0xffff,
            UARTFBRD => self.fbrd = val & 0x3f,
            UARTLCR_H => self.lcr_h = val,
            UARTCR => {
                self.cr = val;
                if val & 1 != 0 {
                    self.ris |= INT_TX;
                }
            }
            UARTIFLS => self.ifls = val & 0x3f,
            UARTIMSC => self.imsc = val & 0x7ff,
            UARTICR => {
                self.ris &= !val;
            }
            UARTDMACR => self.dmacr = val,
            _ => {}
        }
        self.refresh_irq();
    }

    /// MMIO read at guest address `addr` into `data`.
    pub fn read(&mut self, addr: u64, data: &mut [u8]) {
        let off = addr.wrapping_sub(self.base) & !3;
        let v = self.read_reg(off);
        for (i, b) in data.iter_mut().enumerate() {
            *b = if addr.wrapping_sub(self.base) & 3 == 0 {
                (v >> (8 * i)) as u8
            } else {
                // Unaligned / sub-word reads of a register: return the byte at that lane.
                let lane = (addr.wrapping_sub(self.base) & 3) as usize + i;
                (v >> (8 * lane.min(3))) as u8
            };
        }
    }

    /// MMIO write at guest address `addr`.
    pub fn write(&mut self, addr: u64, data: &[u8]) {
        let off = addr.wrapping_sub(self.base) & !3;
        let mut v = 0u32;
        for (i, &b) in data.iter().take(4).enumerate() {
            v |= (b as u32) << (8 * i);
        }
        self.write_reg(off, v);
    }

    /// Current interrupt line level (GIC active-high).
    pub fn irq_level(&self) -> bool {
        self.mis() != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn sink() -> (Option<Sink>, std::fs::File) {
        let path = std::env::temp_dir().join(format!("ehyp-pl011-test-{}.log", std::process::id()));
        let f = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let w = f.try_clone().unwrap();
        (Some(Arc::new(Mutex::new(w))), f)
    }

    #[test]
    fn tx_writes_reach_the_sink_and_fr_reports_ready() {
        let (s, mut f) = sink();
        let mut u = Pl011::new(0x0900_0000, 1, s);
        u.write(0x0900_0000, b"hi");
        let mut out = [0u8; 1];
        use std::io::{Read, Seek, SeekFrom};
        f.seek(SeekFrom::Start(0)).unwrap();
        f.read_exact(&mut out).unwrap();
        assert_eq!(out[0], b'h');
        let mut d = [0u8; 4];
        u.read(0x0900_0018, &mut d);
        let fr = u32::from_le_bytes(d);
        assert_ne!(fr & (1 << 7), 0, "TXFE set");
        assert_ne!(fr & (1 << 4), 0, "RXFE set");
    }

    #[test]
    fn rx_and_irq_masking() {
        let (s, _) = sink();
        let mut u = Pl011::new(0x0800_0000, 32, s);
        u.enqueue_input(b"A");
        assert!(u.owns(0x0800_0000));
        assert!(!u.irq_level(), "masked by IMSC");
        u.write(0x0800_0038, &(INT_RX).to_le_bytes()); // IMSC
        assert!(u.irq_level(), "RX interrupt pending after unmask");
        let mut d = [0u8; 4];
        u.read(0x0800_0000, &mut d);
        assert_eq!(d[0], b'A');
        assert!(!u.irq_level(), "cleared after DR read");
    }
}
