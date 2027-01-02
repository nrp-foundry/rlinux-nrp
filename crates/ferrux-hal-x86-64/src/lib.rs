#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Pure safe-Rust `x86_64` Ring-B hardware layout builders and deterministic mock backend.
//!
//! Provides validated bitfield wrappers and descriptor builders for:
//! - Control and feature registers (`CR0`, `CR4`, `IA32_EFER`)
//! - Segmentation tables (`GDT`, 64-bit `TSS` descriptor & segment, `IDT`)
//! - 4-level paging entries (`PTE`), `CR3`/`PCID`, and canonical virtual-address splitting
//! - `SYSCALL`/`SYSRET` MSR layouts (`IA32_STAR`, `IA32_LSTAR`, `IA32_CSTAR`, `IA32_FMASK`)
//! - Local APIC timer MMIO and COM1 16550 UART I/O port register layouts
//! - [`MockX86Hal`], a fixed-capacity deterministic backend implementing [`PageTableContract`]
//!   with [`MockX86Hal::verify_invariants`] and [`MockX86Hal::hash_state`].

pub mod setup;

pub use setup::{
    BOOT_HEADER_MAGIC, BootParams, E820Entry, E820Table, E820Type, LOW_MEM_RESERVE_END,
    MAX_CMDLINE_BYTES, MAX_E820_ENTRIES, MIN_BOOT_PROTOCOL, SetupArchPlan, setup_arch,
};

use ferrux_abi::ProtFlags;
use ferrux_hal_tcb::{IoMemRegion, IoPortRange, PageTableContract, PhysAddr, RingBSubstrateGrant};
use ferrux_types::{DeterministicHasher, Errno, PAGE_MASK, PAGE_SIZE, Pid, VirtAddr};

/// Number of entries in each 4 KiB `x86_64` paging table level (PML4, PDPT, PD, PT).
pub const PAGE_TABLE_ENTRIES: usize = 512;
/// Bitmask extracting bits `12..=51` (physical page frame number) from a 64-bit PTE or CR3.
pub const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
/// Maximum valid 12-bit Process-Context Identifier (PCID).
pub const MAX_PCID: u16 = 0x0FFF;

/// Maximum canonical lower-half (user) virtual address in 4-level paging.
pub const USER_CANONICAL_MAX: u64 = 0x0000_7FFF_FFFF_FFFF;
/// Minimum canonical higher-half (kernel) virtual address in 4-level paging.
pub const KERNEL_CANONICAL_MIN: u64 = 0xFFFF_8000_0000_0000;

/// MSR address for `IA32_EFER`.
pub const IA32_EFER_MSR: u32 = 0xC000_0080;
/// MSR address for `IA32_STAR`.
pub const IA32_STAR_MSR: u32 = 0xC000_0081;
/// MSR address for `IA32_LSTAR`.
pub const IA32_LSTAR_MSR: u32 = 0xC000_0082;
/// MSR address for `IA32_CSTAR`.
pub const IA32_CSTAR_MSR: u32 = 0xC000_0083;
/// MSR address for `IA32_FMASK`.
pub const IA32_FMASK_MSR: u32 = 0xC000_0084;
/// MSR address for `IA32_FS_BASE`.
pub const IA32_FS_BASE_MSR: u32 = 0xC000_0100;
/// MSR address for `IA32_GS_BASE`.
pub const IA32_GS_BASE_MSR: u32 = 0xC000_0101;
/// MSR address for `IA32_KERNEL_GS_BASE`.
pub const IA32_KERNEL_GS_BASE_MSR: u32 = 0xC000_0102;

/// Default Local APIC MMIO base physical address.
pub const LAPIC_BASE_DEFAULT: u64 = 0xFEE0_0000;
/// Size of the Local APIC MMIO register window (1 page).
pub const LAPIC_MMIO_SIZE: u64 = PAGE_SIZE;

/// Local APIC register offset: Local APIC ID.
pub const LAPIC_REG_ID: u64 = 0x020;
/// Local APIC register offset: Local APIC Version.
pub const LAPIC_REG_VERSION: u64 = 0x030;
/// Local APIC register offset: Task Priority Register (TPR).
pub const LAPIC_REG_TPR: u64 = 0x080;
/// Local APIC register offset: End Of Interrupt (EOI).
pub const LAPIC_REG_EOI: u64 = 0x0B0;
/// Local APIC register offset: Spurious Interrupt Vector Register (SVR).
pub const LAPIC_REG_SVR: u64 = 0x0F0;
/// Local APIC register offset: LVT Timer Register.
pub const LAPIC_REG_LVT_TIMER: u64 = 0x320;
/// Local APIC register offset: Timer Initial Count Register.
pub const LAPIC_REG_TIMER_ICR: u64 = 0x380;
/// Local APIC register offset: Timer Current Count Register.
pub const LAPIC_REG_TIMER_CCR: u64 = 0x390;
/// Local APIC register offset: Timer Divide Configuration Register.
pub const LAPIC_REG_TIMER_DCR: u64 = 0x3E0;

/// Default COM1 16550 UART base I/O port.
pub const COM1_BASE_PORT: u16 = 0x03F8;
/// Number of contiguous I/O ports occupied by COM1.
pub const COM1_PORT_COUNT: u16 = 8;

/// COM1 register offset: Transmit Holding / Receive Buffer Register (DLAB=0).
pub const COM1_THR_RBR: u16 = 0;
/// COM1 register offset: Interrupt Enable Register (DLAB=0).
pub const COM1_IER: u16 = 1;
/// COM1 register offset: Interrupt Identification / FIFO Control Register.
pub const COM1_IIR_FCR: u16 = 2;
/// COM1 register offset: Line Control Register.
pub const COM1_LCR: u16 = 3;
/// COM1 register offset: Modem Control Register.
pub const COM1_MCR: u16 = 4;
/// COM1 register offset: Line Status Register.
pub const COM1_LSR: u16 = 5;
/// COM1 register offset: Modem Status Register.
pub const COM1_MSR: u16 = 6;
/// COM1 register offset: Scratch Register.
pub const COM1_SCR: u16 = 7;

/// Standard GDT segment selector: Kernel 64-bit code segment (DPL 0).
pub const KERNEL_CS_SELECTOR: u16 = 0x08;
/// Standard GDT segment selector: Kernel data segment (DPL 0).
pub const KERNEL_DS_SELECTOR: u16 = 0x10;
/// Standard GDT segment selector: User data segment (DPL 3).
pub const USER_DS_SELECTOR: u16 = 0x1B;
/// Standard GDT segment selector: User 64-bit code segment (DPL 3).
pub const USER_CS_SELECTOR: u16 = 0x23;
/// Standard GDT segment selector: 64-bit TSS descriptor (DPL 0).
pub const TSS_SELECTOR: u16 = 0x28;

/// Size of the architectural 64-bit TSS structure in bytes (excluding I/O bitmap).
pub const TSS_SIZE_BYTES: usize = 104;
/// Number of entries in the architectural `x86_64` Interrupt Descriptor Table.
pub const IDT_ENTRIES: usize = 256;
/// Number of 8-byte slots in the standard Ring-B [`GdtLayout`].
pub const GDT_SLOTS: usize = 7;

/// Capacity of the deterministic mapping table in [`MockX86Hal`].
pub const MAX_MOCK_MAPPINGS: usize = 64;
/// Capacity of the deterministic COM1 transmit log buffer in [`MockX86Hal`].
pub const MAX_UART_LOG_BYTES: usize = 256;

/// Returns `true` if `addr` is a canonical 48-bit `x86_64` virtual address.
#[must_use]
pub const fn is_canonical_va(addr: u64) -> bool {
    addr <= USER_CANONICAL_MAX || addr >= KERNEL_CANONICAL_MIN
}

/// Returns `true` if `pa` fits within the architectural 52-bit physical address space.
#[must_use]
pub const fn is_valid_phys_addr(pa: u64) -> bool {
    (pa & !0x000F_FFFF_FFFF_FFFF) == 0
}

/// `CR0` control register flag mask builder.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct Cr0Flags(pub u64);

impl Cr0Flags {
    pub const PE: u64 = 1 << 0;
    pub const MP: u64 = 1 << 1;
    pub const EM: u64 = 1 << 2;
    pub const TS: u64 = 1 << 3;
    pub const ET: u64 = 1 << 4;
    pub const NE: u64 = 1 << 5;
    pub const WP: u64 = 1 << 16;
    pub const AM: u64 = 1 << 18;
    pub const NW: u64 = 1 << 29;
    pub const CD: u64 = 1 << 30;
    pub const PG: u64 = 1 << 31;

    pub const KNOWN_MASK: u64 = Self::PE
        | Self::MP
        | Self::EM
        | Self::TS
        | Self::ET
        | Self::NE
        | Self::WP
        | Self::AM
        | Self::NW
        | Self::CD
        | Self::PG;

    /// Returns the baseline 64-bit kernel `CR0` configuration (`PE|MP|ET|NE|WP|AM|PG`).
    #[must_use]
    pub const fn default_kernel() -> Self {
        Self(Self::PE | Self::MP | Self::ET | Self::NE | Self::WP | Self::AM | Self::PG)
    }

    /// Returns `true` if all bits in `mask` are set.
    #[must_use]
    pub const fn contains(self, mask: u64) -> bool {
        (self.0 & mask) == mask
    }

    /// Validates that only recognized bits are set and `PG` implies `PE` (and `NW` implies `CD`).
    pub const fn validate(self) -> Result<(), Errno> {
        if (self.0 & !Self::KNOWN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if self.contains(Self::PG) && !self.contains(Self::PE) {
            return Err(Errno::Einval);
        }
        if self.contains(Self::NW) && !self.contains(Self::CD) {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// `CR4` control register flag mask builder.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct Cr4Flags(pub u64);

impl Cr4Flags {
    pub const PAE: u64 = 1 << 5;
    pub const PGE: u64 = 1 << 7;
    pub const OSFXSR: u64 = 1 << 9;
    pub const OSXMMEXCPT: u64 = 1 << 10;
    pub const UMIP: u64 = 1 << 11;
    pub const FSGSBASE: u64 = 1 << 16;
    pub const PCIDE: u64 = 1 << 17;
    pub const OSXSAVE: u64 = 1 << 18;
    pub const SMEP: u64 = 1 << 20;
    pub const SMAP: u64 = 1 << 21;

    pub const KNOWN_MASK: u64 = Self::PAE
        | Self::PGE
        | Self::OSFXSR
        | Self::OSXMMEXCPT
        | Self::UMIP
        | Self::FSGSBASE
        | Self::PCIDE
        | Self::OSXSAVE
        | Self::SMEP
        | Self::SMAP;

    /// Returns the baseline 64-bit hardened kernel `CR4` configuration.
    #[must_use]
    pub const fn default_kernel() -> Self {
        Self(
            Self::PAE
                | Self::PGE
                | Self::OSFXSR
                | Self::OSXMMEXCPT
                | Self::FSGSBASE
                | Self::PCIDE
                | Self::SMEP
                | Self::SMAP,
        )
    }

    /// Returns `true` if all bits in `mask` are set.
    #[must_use]
    pub const fn contains(self, mask: u64) -> bool {
        (self.0 & mask) == mask
    }

    /// Validates recognized bits and ensures `PCIDE` is only enabled alongside `PAE`.
    pub const fn validate(self) -> Result<(), Errno> {
        if (self.0 & !Self::KNOWN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if self.contains(Self::PCIDE) && !self.contains(Self::PAE) {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// `IA32_EFER` MSR flag mask builder.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct EferFlags(pub u64);

impl EferFlags {
    pub const SCE: u64 = 1 << 0;
    pub const LME: u64 = 1 << 8;
    pub const LMA: u64 = 1 << 10;
    pub const NXE: u64 = 1 << 11;
    pub const SVME: u64 = 1 << 12;
    pub const LMSLE: u64 = 1 << 13;
    pub const FFXSR: u64 = 1 << 14;
    pub const TCE: u64 = 1 << 15;

    pub const KNOWN_MASK: u64 = Self::SCE
        | Self::LME
        | Self::LMA
        | Self::NXE
        | Self::SVME
        | Self::LMSLE
        | Self::FFXSR
        | Self::TCE;

    /// Returns the baseline long-mode `IA32_EFER` configuration (`SCE|LME|LMA|NXE`).
    #[must_use]
    pub const fn default_kernel() -> Self {
        Self(Self::SCE | Self::LME | Self::LMA | Self::NXE)
    }

    /// Returns `true` if all bits in `mask` are set.
    #[must_use]
    pub const fn contains(self, mask: u64) -> bool {
        (self.0 & mask) == mask
    }

    /// Validates recognized bits and ensures `LMA` implies `LME`.
    pub const fn validate(self) -> Result<(), Errno> {
        if (self.0 & !Self::KNOWN_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if self.contains(Self::LMA) && !self.contains(Self::LME) {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// Single 8-byte Global Descriptor Table entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct GdtEntry(pub u64);

impl GdtEntry {
    /// Null descriptor (GDT slot 0).
    #[must_use]
    pub const fn new_null() -> Self {
        Self(0)
    }

    /// 64-bit Ring-0 executable code segment descriptor.
    #[must_use]
    pub const fn new_kernel_code64() -> Self {
        // Accessed | Readable | Code | S=1 | DPL=0 | P=1 | L=1
        Self(0x00AF_9A00_0000_FFFF)
    }

    /// 64-bit Ring-0 read/write data segment descriptor.
    #[must_use]
    pub const fn new_kernel_data64() -> Self {
        // Writable | S=1 | DPL=0 | P=1 | DB=1 | G=1
        Self(0x00CF_9200_0000_FFFF)
    }

    /// 64-bit Ring-3 read/write data segment descriptor.
    #[must_use]
    pub const fn new_user_data64() -> Self {
        // Writable | S=1 | DPL=3 | P=1 | DB=1 | G=1
        Self(0x00CF_F200_0000_FFFF)
    }

    /// 64-bit Ring-3 executable code segment descriptor.
    #[must_use]
    pub const fn new_user_code64() -> Self {
        // Readable | Code | S=1 | DPL=3 | P=1 | L=1
        Self(0x00AF_FA00_0000_FFFF)
    }

    /// Raw 64-bit encoded descriptor value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Returns `true` when the Present bit (bit 47) is set.
    #[must_use]
    pub const fn is_present(self) -> bool {
        (self.0 & (1u64 << 47)) != 0
    }

    /// Extracts the 2-bit Descriptor Privilege Level (bits `45..=46`).
    #[must_use]
    pub const fn dpl(self) -> u8 {
        ((self.0 >> 45) & 0x3) as u8
    }

    /// Returns `true` when the 64-bit Long mode code bit (bit 53) is set.
    #[must_use]
    pub const fn is_long_mode_code(self) -> bool {
        (self.0 & (1u64 << 53)) != 0
    }
}

/// 16-byte 64-bit Available TSS system descriptor spanning two consecutive GDT slots.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct TssDescriptor64 {
    pub low: u64,
    pub high: u64,
}

impl TssDescriptor64 {
    /// Builds a 64-bit Available TSS descriptor (type `0x9`, DPL 0, Present) with canonical base.
    pub const fn new(base: u64, limit: u32) -> Result<Self, Errno> {
        if !is_canonical_va(base) || limit == 0 || limit > 0x000F_FFFF {
            return Err(Errno::Einval);
        }
        let limit_lo = (limit as u64) & 0xFFFF;
        let limit_hi = ((limit as u64) >> 16) & 0xF;
        let base_lo = base & 0x00FF_FFFF;
        let base_mid = (base >> 24) & 0xFF;
        let base_hi = base >> 32;
        // Type = 0x9 (64-bit TSS Available), S = 0, DPL = 0, P = 1 -> access byte 0x89
        let low =
            limit_lo | (base_lo << 16) | (0x89u64 << 40) | (limit_hi << 48) | (base_mid << 56);
        Ok(Self { low, high: base_hi })
    }

    /// Reconstructs the 64-bit TSS base address from the descriptor.
    #[must_use]
    pub const fn base(self) -> u64 {
        let base_lo = (self.low >> 16) & 0x00FF_FFFF;
        let base_mid = (self.low >> 56) & 0xFF;
        base_lo | (base_mid << 24) | (self.high << 32)
    }

    /// Reconstructs the 20-bit TSS limit from the descriptor.
    #[must_use]
    pub const fn limit(self) -> u32 {
        let limit_lo = self.low & 0xFFFF;
        let limit_hi = (self.low >> 48) & 0xF;
        (limit_lo | (limit_hi << 16)) as u32
    }

    /// Returns `true` when the Present bit is set, type equals `0x9`, and `base` is canonical.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        let access = (self.low >> 40) & 0xFF;
        access == 0x89
            && is_canonical_va(self.base())
            && self.limit() >= (TSS_SIZE_BYTES.saturating_sub(1) as u32)
    }
}

/// Safe representation of the 104-byte `x86_64` Task State Segment.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct TaskStateSegment64 {
    pub rsp0: u64,
    pub rsp1: u64,
    pub rsp2: u64,
    pub ist: [u64; 7],
    pub iomap_base: u16,
}

impl Default for TaskStateSegment64 {
    fn default() -> Self {
        Self::new(0, [0; 7])
    }
}

impl TaskStateSegment64 {
    /// Creates a TSS with the given Ring-0 stack pointer and IST stack pointers.
    #[must_use]
    pub const fn new(rsp0: u64, ist: [u64; 7]) -> Self {
        Self {
            rsp0,
            rsp1: 0,
            rsp2: 0,
            ist,
            iomap_base: TSS_SIZE_BYTES as u16,
        }
    }

    /// Serializes the TSS into its exact 104-byte little-endian hardware layout.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; TSS_SIZE_BYTES] {
        let mut out = [0u8; TSS_SIZE_BYTES];
        write_u64_le(&mut out, 4, self.rsp0);
        write_u64_le(&mut out, 12, self.rsp1);
        write_u64_le(&mut out, 20, self.rsp2);
        let mut idx = 0usize;
        while idx < 7 {
            if let Some(&stack) = self.ist.get(idx) {
                let offset = 36usize.saturating_add(idx.saturating_mul(8));
                write_u64_le(&mut out, offset, stack);
            }
            idx = idx.saturating_add(1);
        }
        write_u16_le(&mut out, 102, self.iomap_base);
        out
    }

    /// Verifies 16-byte stack alignment and canonical addresses for all non-zero stacks.
    pub fn verify(&self) -> Result<(), Errno> {
        let stacks = [self.rsp0, self.rsp1, self.rsp2];
        for s in stacks {
            if s != 0 && ((s & 0xF) != 0 || !is_canonical_va(s)) {
                return Err(Errno::Einval);
            }
        }
        for &s in &self.ist {
            if s != 0 && ((s & 0xF) != 0 || !is_canonical_va(s)) {
                return Err(Errno::Einval);
            }
        }
        if usize::from(self.iomap_base) < TSS_SIZE_BYTES {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// Complete standard Ring-B 7-slot GDT layout (null, KCS, KDS, UDS, UCS, TSS lo/hi).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct GdtLayout {
    pub entries: [GdtEntry; GDT_SLOTS],
}

impl GdtLayout {
    /// Builds the standard `x86_64` Ring-B GDT pointing at `tss_base`.
    pub const fn new(tss_base: u64) -> Result<Self, Errno> {
        let tss_desc = match TssDescriptor64::new(tss_base, TSS_SIZE_BYTES.saturating_sub(1) as u32)
        {
            Ok(d) => d,
            Err(e) => return Err(e),
        };
        Ok(Self {
            entries: [
                GdtEntry::new_null(),
                GdtEntry::new_kernel_code64(),
                GdtEntry::new_kernel_data64(),
                GdtEntry::new_user_data64(),
                GdtEntry::new_user_code64(),
                GdtEntry(tss_desc.low),
                GdtEntry(tss_desc.high),
            ],
        })
    }

    /// Reconstructs the embedded 64-bit TSS descriptor.
    #[must_use]
    pub const fn tss_descriptor(&self) -> TssDescriptor64 {
        TssDescriptor64 {
            low: self.entries[5].0,
            high: self.entries[6].0,
        }
    }

    /// Verifies selector privilege levels, long-mode code bits, and the TSS descriptor.
    pub const fn verify(&self) -> Result<(), Errno> {
        if self.entries[0].0 != 0 {
            return Err(Errno::Einval);
        }
        if !self.entries[1].is_present()
            || self.entries[1].dpl() != 0
            || !self.entries[1].is_long_mode_code()
        {
            return Err(Errno::Einval);
        }
        if !self.entries[2].is_present() || self.entries[2].dpl() != 0 {
            return Err(Errno::Einval);
        }
        if !self.entries[3].is_present() || self.entries[3].dpl() != 3 {
            return Err(Errno::Einval);
        }
        if !self.entries[4].is_present()
            || self.entries[4].dpl() != 3
            || !self.entries[4].is_long_mode_code()
        {
            return Err(Errno::Einval);
        }
        if !self.tss_descriptor().is_valid() {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// Architectural `x86_64` IDT gate type.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum IdtGateType {
    /// 64-bit Interrupt Gate (`0xE`, clears `RFLAGS.IF` on entry).
    InterruptGate = 0xE,
    /// 64-bit Trap Gate (`0xF`, leaves `RFLAGS.IF` unchanged).
    TrapGate = 0xF,
}

/// 16-byte 64-bit Interrupt Descriptor Table gate entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct IdtEntry64 {
    pub low: u64,
    pub high: u64,
}

impl IdtEntry64 {
    /// Returns a non-present zeroed gate entry.
    #[must_use]
    pub const fn empty() -> Self {
        Self { low: 0, high: 0 }
    }

    /// Encodes a present 64-bit interrupt or trap gate.
    pub const fn new(
        handler: u64,
        selector: u16,
        ist: u8,
        dpl: u8,
        gate_type: IdtGateType,
    ) -> Result<Self, Errno> {
        if !is_canonical_va(handler) || ist > 7 || dpl > 3 {
            return Err(Errno::Einval);
        }
        let offset_lo = handler & 0xFFFF;
        let offset_mid = (handler >> 16) & 0xFFFF;
        let offset_hi = handler >> 32;
        let type_attr = (1u64 << 7) | ((dpl as u64) << 5) | (gate_type as u64);
        let low = offset_lo
            | ((selector as u64) << 16)
            | ((ist as u64) << 32)
            | (type_attr << 40)
            | (offset_mid << 48);
        Ok(Self {
            low,
            high: offset_hi,
        })
    }

    /// Reconstructs the 64-bit handler virtual address.
    #[must_use]
    pub const fn handler_addr(self) -> u64 {
        let offset_lo = self.low & 0xFFFF;
        let offset_mid = (self.low >> 48) & 0xFFFF;
        offset_lo | (offset_mid << 16) | (self.high << 32)
    }

    /// Returns the code segment selector encoded in this gate.
    #[must_use]
    pub const fn selector(self) -> u16 {
        ((self.low >> 16) & 0xFFFF) as u16
    }

    /// Returns the Interrupt Stack Table index (`0..=7`).
    #[must_use]
    pub const fn ist(self) -> u8 {
        ((self.low >> 32) & 0x7) as u8
    }

    /// Returns the Descriptor Privilege Level (`0..=3`).
    #[must_use]
    pub const fn dpl(self) -> u8 {
        ((self.low >> 45) & 0x3) as u8
    }

    /// Returns `true` when the Present bit (bit 47 of `low`) is set.
    #[must_use]
    pub const fn is_present(self) -> bool {
        (self.low & (1u64 << 47)) != 0
    }

    /// Returns the gate type when the entry holds a recognized interrupt or trap gate.
    #[must_use]
    pub const fn gate_type(self) -> Option<IdtGateType> {
        match (self.low >> 40) & 0xF {
            0xE => Some(IdtGateType::InterruptGate),
            0xF => Some(IdtGateType::TrapGate),
            _ => None,
        }
    }
}

/// Fixed-size 256-entry `x86_64` Interrupt Descriptor Table layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdtLayout {
    entries: [IdtEntry64; IDT_ENTRIES],
}

impl Default for IdtLayout {
    fn default() -> Self {
        Self::new()
    }
}

impl IdtLayout {
    /// Creates an empty IDT with all 256 entries marked not-present.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [IdtEntry64::empty(); IDT_ENTRIES],
        }
    }

    /// Returns `true` if `dpl` is permitted for interrupt `vector`.
    /// Only `DPL 0` is allowed generally; `DPL 3` is restricted to `int3` (3) and `int 0x80`.
    #[must_use]
    pub const fn is_allowed_dpl(vector: u8, dpl: u8) -> bool {
        dpl == 0 || (dpl == 3 && (vector == 3 || vector == 0x80))
    }

    /// Installs an entry at interrupt `vector`.
    pub fn set_entry(&mut self, vector: u8, entry: IdtEntry64) -> Result<(), Errno> {
        if entry.is_present() && !Self::is_allowed_dpl(vector, entry.dpl()) {
            return Err(Errno::Einval);
        }
        let slot = self
            .entries
            .get_mut(usize::from(vector))
            .ok_or(Errno::Erange)?;
        *slot = entry;
        Ok(())
    }

    /// Reads the entry at interrupt `vector`.
    #[must_use]
    pub fn get_entry(&self, vector: u8) -> Option<IdtEntry64> {
        self.entries.get(usize::from(vector)).copied()
    }

    /// Verifies that every present entry has a valid gate type, canonical handler, kernel CS,
    /// and allowed DPL.
    pub fn verify(&self) -> Result<(), Errno> {
        for (vec, entry) in self.entries.iter().enumerate() {
            let vector = u8::try_from(vec).map_err(|_| Errno::Erange)?;
            if entry.is_present()
                && (entry.gate_type().is_none()
                    || !is_canonical_va(entry.handler_addr())
                    || entry.selector() != KERNEL_CS_SELECTOR
                    || !Self::is_allowed_dpl(vector, entry.dpl()))
            {
                return Err(Errno::Einval);
            }
        }
        Ok(())
    }
}

/// 4-level `x86_64` page-table entry flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct PteFlags(pub u64);

impl PteFlags {
    pub const PRESENT: u64 = 1 << 0;
    pub const WRITABLE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const WRITE_THROUGH: u64 = 1 << 3;
    pub const CACHE_DISABLE: u64 = 1 << 4;
    pub const ACCESSED: u64 = 1 << 5;
    pub const DIRTY: u64 = 1 << 6;
    pub const HUGE_PAGE: u64 = 1 << 7;
    pub const GLOBAL: u64 = 1 << 8;
    pub const NO_EXECUTE: u64 = 1u64 << 63;

    /// Converts architecture-neutral [`ProtFlags`] into `x86_64` leaf PTE flags.
    ///
    /// Returns `Err(Errno::Einval)` if both `write` and `exec` are requested (W^X violation).
    pub const fn from_prot(prot: ProtFlags, user: bool) -> Result<Self, Errno> {
        if prot.write && prot.exec {
            return Err(Errno::Einval);
        }
        if !prot.read && !prot.write && !prot.exec {
            return Ok(Self(0));
        }
        let mut bits = Self::PRESENT;
        if prot.write {
            bits |= Self::WRITABLE;
        }
        if user {
            bits |= Self::USER;
        }
        if !prot.exec {
            bits |= Self::NO_EXECUTE;
        }
        Ok(Self(bits))
    }

    /// Returns `true` if all bits in `mask` are set.
    #[must_use]
    pub const fn contains(self, mask: u64) -> bool {
        (self.0 & mask) == mask
    }
}

/// Validated 64-bit `x86_64` page-table entry (PML4E / PDPTE / PDE / PTE).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct PageTableEntry(pub u64);

impl PageTableEntry {
    /// Returns an empty (not-present) page-table entry.
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Builds a leaf page-table entry mapping a 4 KiB physical frame.
    ///
    /// Masks `flags` against `!PTE_ADDR_MASK` so stray flag bits cannot corrupt `pa`.
    pub const fn new_leaf(pa: PhysAddr, flags: PteFlags) -> Result<Self, Errno> {
        if !pa.is_page_aligned() || !is_valid_phys_addr(pa.0) {
            return Err(Errno::Einval);
        }
        let clean_flags = flags.0 & !PTE_ADDR_MASK;
        if (clean_flags & PteFlags::WRITABLE) != 0 && (clean_flags & PteFlags::NO_EXECUTE) == 0 {
            return Err(Errno::Einval);
        }
        Ok(Self((pa.0 & PTE_ADDR_MASK) | clean_flags))
    }

    /// Builds an intermediate directory/table entry pointing to the next table level.
    pub const fn new_table(next_table_pa: PhysAddr, user: bool) -> Result<Self, Errno> {
        if !next_table_pa.is_page_aligned() || !is_valid_phys_addr(next_table_pa.0) {
            return Err(Errno::Einval);
        }
        let mut flags = PteFlags::PRESENT | PteFlags::WRITABLE;
        if user {
            flags |= PteFlags::USER;
        }
        Ok(Self((next_table_pa.0 & PTE_ADDR_MASK) | flags))
    }

    /// Raw 64-bit encoded PTE value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Physical frame address extracted from bits `12..=51`.
    #[must_use]
    pub const fn phys_addr(self) -> PhysAddr {
        PhysAddr(self.0 & PTE_ADDR_MASK)
    }

    /// Extracted flag bits outside the physical address mask.
    #[must_use]
    pub const fn flags(self) -> PteFlags {
        PteFlags(self.0 & !PTE_ADDR_MASK)
    }

    /// Returns `true` if `PRESENT` is set.
    #[must_use]
    pub const fn is_present(self) -> bool {
        (self.0 & PteFlags::PRESENT) != 0
    }

    /// Returns `true` if `WRITABLE` is set.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        (self.0 & PteFlags::WRITABLE) != 0
    }

    /// Returns `true` if `USER` is set.
    #[must_use]
    pub const fn is_user(self) -> bool {
        (self.0 & PteFlags::USER) != 0
    }

    /// Returns `true` if `NO_EXECUTE` (NX) is set.
    #[must_use]
    pub const fn is_no_execute(self) -> bool {
        (self.0 & PteFlags::NO_EXECUTE) != 0
    }

    /// Returns `true` if the entry violates W^X (`PRESENT && WRITABLE && !NO_EXECUTE`).
    #[must_use]
    pub const fn is_wx(self) -> bool {
        self.is_present() && self.is_writable() && !self.is_no_execute()
    }
}

/// 12-bit Process-Context Identifier (PCID) tagged into `CR3[11:0]`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct Pcid(u16);

impl Pcid {
    /// Constructs a validated PCID (`0..=4095`).
    pub const fn new(raw: u16) -> Result<Self, Errno> {
        if raw > MAX_PCID {
            return Err(Errno::Einval);
        }
        Ok(Self(raw))
    }

    /// Returns the raw 12-bit PCID value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// Encoded `CR3` register value holding the PML4 physical base, PCID, and optional no-flush bit.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct Cr3Value(u64);

impl Cr3Value {
    /// Bit 63: when `CR4.PCIDE = 1`, suppress TLB invalidation on `MOV CR3`.
    pub const NO_FLUSH_BIT: u64 = 1u64 << 63;

    /// Builds a validated `CR3` register value.
    pub const fn new(pml4_phys: PhysAddr, pcid: Pcid, no_flush: bool) -> Result<Self, Errno> {
        if !pml4_phys.is_page_aligned() || !is_valid_phys_addr(pml4_phys.0) {
            return Err(Errno::Einval);
        }
        let mut raw = (pml4_phys.0 & PTE_ADDR_MASK) | (pcid.get() as u64);
        if no_flush {
            raw |= Self::NO_FLUSH_BIT;
        }
        Ok(Self(raw))
    }

    /// Raw encoded `CR3` value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// PML4 base physical address.
    #[must_use]
    pub const fn pml4_phys(self) -> PhysAddr {
        PhysAddr(self.0 & PTE_ADDR_MASK)
    }

    /// Extracts the 12-bit PCID from bits `0..=11`.
    #[must_use]
    pub const fn pcid(self) -> Pcid {
        Pcid((self.0 & 0x0FFF) as u16)
    }

    /// Returns `true` if bit 63 (`no_flush`) is set.
    #[must_use]
    pub const fn no_flush(self) -> bool {
        (self.0 & Self::NO_FLUSH_BIT) != 0
    }

    /// Verifies alignment and physical address range of this `CR3` value.
    pub const fn validate(self) -> Result<(), Errno> {
        let pa = self.pml4_phys();
        if !pa.is_page_aligned() || !is_valid_phys_addr(pa.0) {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// 4-level paging index decomposition of a canonical 48-bit `x86_64` virtual address.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct VirtAddrSplit {
    pub pml4_idx: usize,
    pub pdpt_idx: usize,
    pub pd_idx: usize,
    pub pt_idx: usize,
    pub page_offset: u16,
}

impl VirtAddrSplit {
    /// Splits a canonical virtual address into its 4-level indices and 12-bit page offset.
    pub const fn from_virt_addr(va: VirtAddr) -> Result<Self, Errno> {
        if !is_canonical_va(va.0) {
            return Err(Errno::Einval);
        }
        Ok(Self {
            pml4_idx: ((va.0 >> 39) & 0x1FF) as usize,
            pdpt_idx: ((va.0 >> 30) & 0x1FF) as usize,
            pd_idx: ((va.0 >> 21) & 0x1FF) as usize,
            pt_idx: ((va.0 >> 12) & 0x1FF) as usize,
            page_offset: (va.0 & PAGE_MASK) as u16,
        })
    }
}

/// Validated `SYSCALL`/`SYSRET` MSR layout.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct SyscallMsrLayout {
    pub star: u64,
    pub lstar: u64,
    pub cstar: u64,
    pub fmask: u64,
    pub kernel_gs_base: u64,
}

impl SyscallMsrLayout {
    /// Mandatory `RFLAGS` bits cleared on `SYSCALL` entry (`TF|IF|DF|IOPL|NT|AC`).
    pub const REQUIRED_FMASK: u64 =
        (1 << 8) | (1 << 9) | (1 << 10) | (3 << 12) | (1 << 14) | (1 << 18);
    /// Default `RFLAGS` bits cleared on `SYSCALL` entry (`TF|IF|DF|IOPL|NT|RF|AC|ID`).
    pub const DEFAULT_FMASK: u64 = Self::REQUIRED_FMASK | (1 << 16) | (1 << 21);

    const fn is_valid_star_selectors(kernel_cs: u16, user_sysret_base: u16) -> bool {
        kernel_cs == KERNEL_CS_SELECTOR && (user_sysret_base & !0x3) == 0x10
    }

    const fn is_valid_fmask(fmask: u64) -> bool {
        (fmask >> 32) == 0 && (fmask & Self::REQUIRED_FMASK) == Self::REQUIRED_FMASK
    }

    /// Constructs a validated `SYSCALL`/`SYSRET` MSR layout.
    pub const fn new(
        kernel_cs: u16,
        user_sysret_base: u16,
        lstar: u64,
        fmask: u64,
        kernel_gs_base: u64,
    ) -> Result<Self, Errno> {
        if !Self::is_valid_star_selectors(kernel_cs, user_sysret_base)
            || !Self::is_valid_fmask(fmask)
            || !is_canonical_va(lstar)
            || !is_canonical_va(kernel_gs_base)
        {
            return Err(Errno::Einval);
        }
        let star = ((kernel_cs as u64) << 32) | ((user_sysret_base as u64) << 48);
        Ok(Self {
            star,
            lstar,
            cstar: 0,
            fmask,
            kernel_gs_base,
        })
    }

    /// Standard Linux-compatible `SYSCALL` MSR layout using [`KERNEL_CS_SELECTOR`] and
    /// `0x10` as the `SYSRET` base (so `SYSRET` yields `SS=0x1B`, `CS=0x23`).
    pub const fn default_linux_compat(lstar: u64, kernel_gs_base: u64) -> Result<Self, Errno> {
        Self::new(
            KERNEL_CS_SELECTOR,
            0x10,
            lstar,
            Self::DEFAULT_FMASK,
            kernel_gs_base,
        )
    }

    /// Validates canonical addresses, `IA32_STAR` selectors, and mandatory `IA32_FMASK` bits.
    pub const fn validate(&self) -> Result<(), Errno> {
        let kernel_cs = ((self.star >> 32) & 0xFFFF) as u16;
        let user_sysret_base = ((self.star >> 48) & 0xFFFF) as u16;
        if !Self::is_valid_star_selectors(kernel_cs, user_sysret_base)
            || !Self::is_valid_fmask(self.fmask)
            || !is_canonical_va(self.lstar)
            || !is_canonical_va(self.cstar)
            || !is_canonical_va(self.kernel_gs_base)
        {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// Local APIC timer operating mode bits (`LVT Timer[18:17]`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum LapicTimerMode {
    OneShot = 0,
    Periodic = 1,
    TscDeadline = 2,
}

/// Validated Local APIC timer register configuration.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct LapicTimerConfig {
    pub base_phys: PhysAddr,
    pub vector: u8,
    pub mode: LapicTimerMode,
    pub masked: bool,
    pub divide_config: u32,
    pub initial_count: u32,
}

impl Default for LapicTimerConfig {
    fn default() -> Self {
        Self {
            base_phys: PhysAddr(LAPIC_BASE_DEFAULT),
            vector: 0x20,
            mode: LapicTimerMode::Periodic,
            masked: true,
            divide_config: 0x3, // divide by 16
            initial_count: 100_000,
        }
    }
}

impl LapicTimerConfig {
    /// Encodes the 32-bit `LVT Timer` register value.
    #[must_use]
    pub const fn encode_lvt(&self) -> u32 {
        let mode_bits = (self.mode as u32) << 17;
        let mask_bit = if self.masked { 1u32 << 16 } else { 0 };
        (self.vector as u32) | mask_bit | mode_bits
    }

    /// Returns the validated [`IoMemRegion`] covering the Local APIC MMIO page.
    pub const fn region(&self) -> Result<IoMemRegion, Errno> {
        let grant = RingBSubstrateGrant::new_ring_b();
        IoMemRegion::new_privileged(self.base_phys, LAPIC_MMIO_SIZE, &grant)
    }

    /// Validates vector (`>= 0x20`), page alignment of MMIO base, and DCR mask.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.vector < 0x20 || !self.base_phys.is_page_aligned() {
            return Err(Errno::Einval);
        }
        if (self.divide_config & !0xB) != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }
}

/// Validated COM1 (16550 UART) configuration descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Com1Config {
    pub base_port: u16,
    pub baud_divisor: u16,
    pub line_control: u8,
    pub fifo_control: u8,
    pub interrupt_enable: u8,
}

impl Default for Com1Config {
    fn default() -> Self {
        Self::new_115200_8n1()
    }
}

impl Com1Config {
    /// Standard 115200 baud, 8 data bits, no parity, 1 stop bit (`8N1`) COM1 setup.
    #[must_use]
    pub const fn new_115200_8n1() -> Self {
        Self {
            base_port: COM1_BASE_PORT,
            baud_divisor: 1,
            line_control: 0x03, // 8N1
            fifo_control: 0xC7, // enable FIFO, clear TX/RX, 14-byte threshold
            interrupt_enable: 0x00,
        }
    }

    /// Returns the validated [`IoPortRange`] covering COM1's 8 I/O ports.
    pub const fn port_range(&self) -> Result<IoPortRange, Errno> {
        IoPortRange::new(self.base_port, COM1_PORT_COUNT)
    }

    /// Validates non-zero baud divisor and valid I/O port bounds.
    pub const fn validate(&self) -> Result<(), Errno> {
        if self.baud_divisor == 0 {
            return Err(Errno::Einval);
        }
        match self.port_range() {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
struct MappedEntry {
    pid: Pid,
    va: VirtAddr,
    pa: PhysAddr,
    pte: PageTableEntry,
}

/// Deterministic fixed-capacity `x86_64` Ring-B mock backend (`no_std`, zero heap).
///
/// Implements [`PageTableContract`] with strict alignment, canonical VA, W^X, duplicate-VA,
/// and physical-frame exclusivity checks, plus [`Self::verify_invariants`] and
/// [`Self::hash_state`] for deterministic simulation testing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockX86Hal {
    pub cr0: Cr0Flags,
    pub cr4: Cr4Flags,
    pub efer: EferFlags,
    pub cr3: Cr3Value,
    pub gdt: GdtLayout,
    pub idt: IdtLayout,
    pub tss: TaskStateSegment64,
    pub syscall_msrs: SyscallMsrLayout,
    pub lapic_timer: LapicTimerConfig,
    pub com1: Com1Config,
    mappings: [Option<MappedEntry>; MAX_MOCK_MAPPINGS],
    mapping_count: usize,
    tlb_flushes: u64,
    last_flushed_range: Option<(Pid, VirtAddr, u64)>,
    uart_tx_log: [u8; MAX_UART_LOG_BYTES],
    uart_tx_len: usize,
}

impl MockX86Hal {
    /// Creates a new valid, deterministic `MockX86Hal` using the supplied PML4 base, PCID,
    /// kernel TSS base/stack, and `SYSCALL` entry address.
    pub const fn new(
        pml4_phys: PhysAddr,
        pcid: Pcid,
        tss_base: u64,
        kernel_rsp0: u64,
        syscall_entry: u64,
        kernel_gs_base: u64,
    ) -> Result<Self, Errno> {
        let cr0 = Cr0Flags::default_kernel();
        let cr4 = Cr4Flags::default_kernel();
        let efer = EferFlags::default_kernel();
        let cr3 = match Cr3Value::new(pml4_phys, pcid, false) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let gdt = match GdtLayout::new(tss_base) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let syscall_msrs =
            match SyscallMsrLayout::default_linux_compat(syscall_entry, kernel_gs_base) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
        let tss = TaskStateSegment64::new(kernel_rsp0, [0; 7]);
        Ok(Self {
            cr0,
            cr4,
            efer,
            cr3,
            gdt,
            idt: IdtLayout::new(),
            tss,
            syscall_msrs,
            lapic_timer: LapicTimerConfig {
                base_phys: PhysAddr(LAPIC_BASE_DEFAULT),
                vector: 0x20,
                mode: LapicTimerMode::Periodic,
                masked: true,
                divide_config: 0x3,
                initial_count: 100_000,
            },
            com1: Com1Config::new_115200_8n1(),
            mappings: [None; MAX_MOCK_MAPPINGS],
            mapping_count: 0,
            tlb_flushes: 0,
            last_flushed_range: None,
            uart_tx_log: [0u8; MAX_UART_LOG_BYTES],
            uart_tx_len: 0,
        })
    }

    /// Returns the number of currently active page mappings.
    #[must_use]
    pub const fn mapping_count(&self) -> usize {
        self.mapping_count
    }

    /// Returns the total number of successful [`PageTableContract::flush_tlb_range`] calls.
    #[must_use]
    pub const fn tlb_flushes(&self) -> u64 {
        self.tlb_flushes
    }

    /// Returns the most recently flushed `(pid, start, len)` range, if any.
    #[must_use]
    pub const fn last_flushed_range(&self) -> Option<(Pid, VirtAddr, u64)> {
        self.last_flushed_range
    }

    /// Looks up the encoded [`PageTableEntry`] for `(pid, va)`.
    #[must_use]
    pub fn lookup_pte(&self, pid: Pid, va: VirtAddr) -> Option<PageTableEntry> {
        for entry in self.mappings.iter().flatten() {
            if entry.pid == pid && entry.va == va {
                return Some(entry.pte);
            }
        }
        None
    }

    /// Appends a single byte to the deterministic COM1 transmit log buffer.
    pub fn com1_write_byte(&mut self, byte: u8) -> Result<(), Errno> {
        let slot = self
            .uart_tx_log
            .get_mut(self.uart_tx_len)
            .ok_or(Errno::Enospc)?;
        *slot = byte;
        self.uart_tx_len = self.uart_tx_len.saturating_add(1);
        Ok(())
    }

    /// Returns the bytes written so far to the mock COM1 transmit log.
    #[must_use]
    pub fn com1_tx_log(&self) -> &[u8] {
        self.uart_tx_log.get(..self.uart_tx_len).unwrap_or(&[])
    }

    /// Checks all architectural and backend invariants across registers, tables, and mappings.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.cr0.validate()?;
        self.cr4.validate()?;
        self.efer.validate()?;
        self.cr3.validate()?;
        self.gdt.verify()?;
        self.idt.verify()?;
        self.tss.verify()?;
        self.syscall_msrs.validate()?;
        self.lapic_timer.validate()?;
        self.com1.validate()?;

        let mut counted = 0usize;
        let mut i = 0usize;
        while i < MAX_MOCK_MAPPINGS {
            if let Some(Some(entry)) = self.mappings.get(i) {
                counted = counted.saturating_add(1);
                if !entry.va.is_page_aligned()
                    || !is_canonical_va(entry.va.0)
                    || !entry.pa.is_page_aligned()
                    || !is_valid_phys_addr(entry.pa.0)
                    || entry.pte.is_wx()
                    || entry.pte.phys_addr() != entry.pa
                {
                    return Err(Errno::Einval);
                }
                let mut j = i.saturating_add(1);
                while j < MAX_MOCK_MAPPINGS {
                    if let Some(Some(other)) = self.mappings.get(j) {
                        if entry.pid == other.pid && entry.va == other.va {
                            return Err(Errno::Eexist);
                        }
                        if entry.pa == other.pa {
                            return Err(Errno::Ebusy);
                        }
                    }
                    j = j.saturating_add(1);
                }
            }
            i = i.saturating_add(1);
        }
        if counted != self.mapping_count {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a hash over the full backend state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(self.cr0.0);
        h.write_u64(self.cr4.0);
        h.write_u64(self.efer.0);
        h.write_u64(self.cr3.raw());
        for g in &self.gdt.entries {
            h.write_u64(g.raw());
        }
        for e in &self.idt.entries {
            h.write_u64(e.low);
            h.write_u64(e.high);
        }
        h.write_bytes(&self.tss.to_bytes());
        h.write_u64(self.syscall_msrs.star);
        h.write_u64(self.syscall_msrs.lstar);
        h.write_u64(self.syscall_msrs.cstar);
        h.write_u64(self.syscall_msrs.fmask);
        h.write_u64(self.syscall_msrs.kernel_gs_base);
        h.write_u64(self.lapic_timer.base_phys.0);
        h.write_u32(self.lapic_timer.encode_lvt());
        h.write_u32(self.lapic_timer.divide_config);
        h.write_u32(self.lapic_timer.initial_count);
        h.write_u32(u32::from(self.com1.base_port));
        h.write_u32(u32::from(self.com1.baud_divisor));
        h.write_bytes(&[
            self.com1.line_control,
            self.com1.fifo_control,
            self.com1.interrupt_enable,
        ]);
        h.write_u64(self.mapping_count as u64);
        h.write_u64(self.tlb_flushes);
        if let Some((pid, start, len)) = self.last_flushed_range {
            h.write_u32(1);
            h.write_u32(pid.0);
            h.write_u64(start.0);
            h.write_u64(len);
        } else {
            h.write_u32(0);
        }
        for slot in &self.mappings {
            if let Some(entry) = slot {
                h.write_u32(1);
                h.write_u32(entry.pid.0);
                h.write_u64(entry.va.0);
                h.write_u64(entry.pa.0);
                h.write_u64(entry.pte.raw());
            } else {
                h.write_u32(0);
            }
        }
        h.write_u64(self.uart_tx_len as u64);
        h.write_bytes(self.com1_tx_log());
        h.finish()
    }
}

impl PageTableContract for MockX86Hal {
    fn map_page(
        &mut self,
        pid: Pid,
        va: VirtAddr,
        pa: PhysAddr,
        prot: ProtFlags,
    ) -> Result<(), Errno> {
        if va.0 == 0 || !va.is_page_aligned() || !is_canonical_va(va.0) {
            return Err(Errno::Einval);
        }
        if va.0 > USER_CANONICAL_MAX {
            return Err(Errno::Eperm);
        }
        if !pa.is_page_aligned() || !is_valid_phys_addr(pa.0) {
            return Err(Errno::Einval);
        }
        let flags = PteFlags::from_prot(prot, true)?;
        if !flags.contains(PteFlags::PRESENT) {
            return Err(Errno::Einval);
        }
        let pte = PageTableEntry::new_leaf(pa, flags)?;

        for existing in self.mappings.iter().flatten() {
            if existing.pid == pid && existing.va == va {
                return Err(Errno::Eexist);
            }
            if existing.pa == pa {
                return Err(Errno::Ebusy);
            }
        }

        for slot in &mut self.mappings {
            if slot.is_none() {
                *slot = Some(MappedEntry { pid, va, pa, pte });
                self.mapping_count = self.mapping_count.saturating_add(1);
                return Ok(());
            }
        }
        Err(Errno::Enomem)
    }

    fn unmap_page(&mut self, pid: Pid, va: VirtAddr) -> Result<PhysAddr, Errno> {
        if !va.is_page_aligned() || !is_canonical_va(va.0) {
            return Err(Errno::Einval);
        }
        for slot in &mut self.mappings {
            if let Some(existing) = slot
                && existing.pid == pid
                && existing.va == va
            {
                let pa = existing.pa;
                *slot = None;
                self.mapping_count = self.mapping_count.saturating_sub(1);
                return Ok(pa);
            }
        }
        Err(Errno::Enoent)
    }

    fn flush_tlb_range(&mut self, pid: Pid, start: VirtAddr, len: u64) -> Result<(), Errno> {
        if !start.is_page_aligned()
            || !is_canonical_va(start.0)
            || len == 0
            || (len & PAGE_MASK) != 0
        {
            return Err(Errno::Einval);
        }
        let end = start.checked_add(len).ok_or(Errno::Eoverflow)?;
        let last_byte = end.0.saturating_sub(1);
        if !is_canonical_va(last_byte)
            || (start.0 <= USER_CANONICAL_MAX) != (last_byte <= USER_CANONICAL_MAX)
        {
            return Err(Errno::Einval);
        }
        self.tlb_flushes = self.tlb_flushes.saturating_add(1);
        self.last_flushed_range = Some((pid, start, len));
        Ok(())
    }
}

fn write_u16_le(dst: &mut [u8], offset: usize, value: u16) {
    let bytes = value.to_le_bytes();
    if let Some(b0) = dst.get_mut(offset) {
        *b0 = bytes[0];
    }
    if let Some(b1) = dst.get_mut(offset.saturating_add(1)) {
        *b1 = bytes[1];
    }
}

fn write_u64_le(dst: &mut [u8], offset: usize, value: u64) {
    let bytes = value.to_le_bytes();
    let mut i = 0usize;
    while i < 8 {
        if let (Some(slot), Some(&b)) = (dst.get_mut(offset.saturating_add(i)), bytes.get(i)) {
            *slot = b;
        }
        i = i.saturating_add(1);
    }
}
