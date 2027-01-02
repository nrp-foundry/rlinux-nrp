// SPDX-License-Identifier: GPL-2.0-only
//! Pure safe-Rust model of Linux `arch/x86/kernel/setup.c`, `e820.c`, and
//! `include/uapi/asm/bootparam.h`.
//!
//! Validates firmware boot handoff parameters, sanitizes overlapping E820
//! physical memory maps using Linux type precedence, reserves low memory
//! (`0..LOW_MEM_RESERVE_END`), the kernel image, and any initrd region, and
//! produces a deterministic [`SetupArchPlan`].

use ferrux_hal_tcb::PhysAddr;
use ferrux_types::{DeterministicHasher, Errno, PAGE_MASK, PAGE_SIZE};

/// Linux x86 boot header magic (`"HdrS"`, little-endian).
pub const BOOT_HEADER_MAGIC: u32 = 0x5372_6448;
/// Minimum supported Linux x86 boot protocol version (2.00).
pub const MIN_BOOT_PROTOCOL: u16 = 0x0200;
/// Maximum number of entries in an E820 memory map (`E820_MAX_ENTRIES_ZEROPAGE`).
pub const MAX_E820_ENTRIES: usize = 128;
/// Maximum kernel command-line buffer size retained by `SetupArchPlan`.
pub const MAX_CMDLINE_BYTES: usize = 256;
/// End of reserved low-memory window (first 1 MiB: BIOS/IVT/EBDA/VGA).
pub const LOW_MEM_RESERVE_END: u64 = 0x0010_0000;

/// Linux E820 memory range type (`enum e820_type`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum E820Type {
    Ram = 1,
    Reserved = 2,
    Acpi = 3,
    Nvs = 4,
    Unusable = 5,
    Pmem = 7,
    ReservedKern = 128,
}

impl E820Type {
    /// Returns the restrictiveness precedence when resolving overlapping E820 ranges.
    ///
    /// Higher values override lower values (matching Linux `e820__map_sanitize()`
    /// where `Reserved`/`Unusable` beat `Acpi`/`Nvs`/`Pmem`, which beat `Ram`).
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::Ram => 1,
            Self::Pmem => 2,
            Self::Acpi => 3,
            Self::Nvs => 4,
            Self::ReservedKern => 5,
            Self::Reserved => 6,
            Self::Unusable => 7,
        }
    }

    /// Returns `true` if this range is general-purpose usable RAM.
    #[must_use]
    pub const fn is_usable_ram(self) -> bool {
        matches!(self, Self::Ram)
    }

    /// Encodes the raw numeric E820 type value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self as u32
    }
}

/// Single E820 physical memory descriptor (`struct e820_entry`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct E820Entry {
    pub addr: PhysAddr,
    pub size: u64,
    pub kind: E820Type,
}

impl E820Entry {
    /// Creates a new E820 entry.
    #[must_use]
    pub const fn new(addr: u64, size: u64, kind: E820Type) -> Self {
        Self {
            addr: PhysAddr(addr),
            size,
            kind,
        }
    }

    /// Returns the exclusive end address, failing on `u64` overflow.
    pub fn end(&self) -> Result<u64, Errno> {
        self.addr.0.checked_add(self.size).ok_or(Errno::Eoverflow)
    }
}

/// Fixed-capacity E820 memory map table (`struct e820_table`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E820Table {
    entries: [Option<E820Entry>; MAX_E820_ENTRIES],
    len: usize,
}

impl Default for E820Table {
    fn default() -> Self {
        Self::new()
    }
}

impl E820Table {
    /// Creates an empty E820 table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_E820_ENTRIES],
            len: 0,
        }
    }

    /// Returns the number of stored entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no entries are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Appends an entry to the table.
    pub fn push(&mut self, entry: E820Entry) -> Result<(), Errno> {
        if self.len >= MAX_E820_ENTRIES {
            return Err(Errno::Enospc);
        }
        let slot = self.entries.get_mut(self.len).ok_or(Errno::Enospc)?;
        *slot = Some(entry);
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Returns the entry at index `idx`.
    #[must_use]
    pub fn get(&self, idx: usize) -> Option<E820Entry> {
        if idx >= self.len {
            return None;
        }
        self.entries.get(idx).and_then(|e| *e)
    }

    /// Sanitizes the E820 table in place:
    /// - rejects entries whose `addr + size` overflows `u64`,
    /// - drops zero-sized entries,
    /// - splits overlapping ranges along boundary points using [`E820Type::priority`],
    /// - sorts ascending by start address,
    /// - coalesces adjacent entries of identical [`E820Type`].
    pub fn sanitize(&mut self) -> Result<(), Errno> {
        // Validate non-overflowing ranges and collect unique boundary points.
        let mut points = [0u64; MAX_E820_ENTRIES * 2];
        let mut points_len: usize = 0;

        let mut active = [None; MAX_E820_ENTRIES];
        let mut active_len: usize = 0;

        let mut idx: usize = 0;
        while idx < self.len {
            let entry = self
                .entries
                .get(idx)
                .and_then(|e| *e)
                .ok_or(Errno::Einval)?;
            let end = entry.end()?;
            if entry.size > 0 {
                if let Some(dst) = active.get_mut(active_len) {
                    *dst = Some((entry.addr.0, end, entry.kind));
                }
                active_len = active_len.saturating_add(1);

                for pt in [entry.addr.0, end] {
                    if let Some(slot) = points.get_mut(points_len) {
                        *slot = pt;
                        points_len = points_len.saturating_add(1);
                    } else {
                        return Err(Errno::Enospc);
                    }
                }
            }
            idx = idx.saturating_add(1);
        }

        if active_len == 0 {
            self.entries = [None; MAX_E820_ENTRIES];
            self.len = 0;
            return Ok(());
        }

        // Insertion-sort boundary points ascending.
        let mut i: usize = 1;
        while i < points_len {
            let key = *points.get(i).ok_or(Errno::Einval)?;
            let mut j = i;
            while j > 0 {
                let prev = *points.get(j.saturating_sub(1)).ok_or(Errno::Einval)?;
                if prev <= key {
                    break;
                }
                if let Some(dst) = points.get_mut(j) {
                    *dst = prev;
                }
                j = j.saturating_sub(1);
            }
            if let Some(dst) = points.get_mut(j) {
                *dst = key;
            }
            i = i.saturating_add(1);
        }

        // Deduplicate sorted boundary points.
        let mut uniq_len: usize = 1;
        let mut r: usize = 1;
        while r < points_len {
            let cur = *points.get(r).ok_or(Errno::Einval)?;
            let last = *points
                .get(uniq_len.saturating_sub(1))
                .ok_or(Errno::Einval)?;
            if cur != last {
                if let Some(dst) = points.get_mut(uniq_len) {
                    *dst = cur;
                }
                uniq_len = uniq_len.saturating_add(1);
            }
            r = r.saturating_add(1);
        }

        // Sweep elementary intervals and select highest-priority overlapping type.
        let mut out: [Option<E820Entry>; MAX_E820_ENTRIES] = [None; MAX_E820_ENTRIES];
        let mut out_len: usize = 0;

        let mut seg: usize = 0;
        while seg.saturating_add(1) < uniq_len {
            let seg_start = *points.get(seg).ok_or(Errno::Einval)?;
            let seg_end = *points.get(seg.saturating_add(1)).ok_or(Errno::Einval)?;
            seg = seg.saturating_add(1);
            if seg_start >= seg_end {
                continue;
            }

            let mut best_kind: Option<E820Type> = None;
            let mut a: usize = 0;
            while a < active_len {
                if let Some((start, end, kind)) = active.get(a).and_then(|v| *v)
                    && start <= seg_start
                    && end >= seg_end
                {
                    let replace = match best_kind {
                        None => true,
                        Some(cur) => kind.priority() > cur.priority(),
                    };
                    if replace {
                        best_kind = Some(kind);
                    }
                }
                a = a.saturating_add(1);
            }

            let Some(kind) = best_kind else {
                continue;
            };
            let seg_size = seg_end.checked_sub(seg_start).ok_or(Errno::Einval)?;

            // Coalesce with previous output entry when contiguous and identical type.
            if out_len > 0
                && let Some(prev) = out
                    .get_mut(out_len.saturating_sub(1))
                    .and_then(Option::as_mut)
                && prev.kind == kind
                && prev.end()? == seg_start
            {
                prev.size = prev.size.checked_add(seg_size).ok_or(Errno::Eoverflow)?;
                continue;
            }

            if out_len >= MAX_E820_ENTRIES {
                return Err(Errno::Enospc);
            }
            if let Some(slot) = out.get_mut(out_len) {
                *slot = Some(E820Entry::new(seg_start, seg_size, kind));
            }
            out_len = out_len.saturating_add(1);
        }

        self.entries = out;
        self.len = out_len;
        Ok(())
    }

    /// Marks `[start, start + size)` as `kind` and re-sanitizes the table.
    pub fn reserve_range(&mut self, start: u64, size: u64, kind: E820Type) -> Result<(), Errno> {
        if size == 0 {
            return Ok(());
        }
        self.push(E820Entry::new(start, size, kind))?;
        self.sanitize()
    }

    /// Returns total bytes classified as usable RAM.
    #[must_use]
    pub fn usable_ram_bytes(&self) -> u64 {
        let mut total: u64 = 0;
        let mut idx: usize = 0;
        while idx < self.len {
            if let Some(e) = self.entries.get(idx).and_then(|v| *v)
                && e.kind.is_usable_ram()
            {
                total = total.saturating_add(e.size);
            }
            idx = idx.saturating_add(1);
        }
        total
    }

    /// Returns the highest page-frame number covered by usable RAM.
    #[must_use]
    pub fn max_pfn(&self) -> u64 {
        let mut max_end: u64 = 0;
        let mut idx: usize = 0;
        while idx < self.len {
            if let Some(e) = self.entries.get(idx).and_then(|v| *v)
                && e.kind.is_usable_ram()
                && let Ok(end) = e.end()
                && end > max_end
            {
                max_end = end;
            }
            idx = idx.saturating_add(1);
        }
        max_end.checked_div(PAGE_SIZE).unwrap_or(0)
    }

    /// Finds the lowest usable RAM region of at least `size` bytes starting at or above
    /// `min_addr` and aligned up to `align` (which must be a non-zero power of two).
    #[must_use]
    pub fn find_usable_region(&self, min_addr: u64, size: u64, align: u64) -> Option<PhysAddr> {
        if size == 0 || align == 0 || !align.is_power_of_two() {
            return None;
        }
        let align_mask = align.checked_sub(1)?;
        let mut idx: usize = 0;
        while idx < self.len {
            if let Some(e) = self.entries.get(idx).and_then(|v| *v)
                && e.kind.is_usable_ram()
                && let Ok(end) = e.end()
            {
                let base = e.addr.0.max(min_addr);
                let aligned = base.checked_add(align_mask)? & !align_mask;
                if let Some(req_end) = aligned.checked_add(size)
                    && req_end <= end
                {
                    return Some(PhysAddr(aligned));
                }
            }
            idx = idx.saturating_add(1);
        }
        None
    }

    /// Verifies that the table is sorted, non-overlapping, non-empty-sized, and overflow-free.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.len > MAX_E820_ENTRIES {
            return Err(Errno::Einval);
        }
        let mut prev_end: Option<u64> = None;
        let mut idx: usize = 0;
        while idx < self.len {
            let e = self
                .entries
                .get(idx)
                .and_then(|v| *v)
                .ok_or(Errno::Einval)?;
            if e.size == 0 {
                return Err(Errno::Einval);
            }
            let end = e.end()?;
            if let Some(pe) = prev_end
                && e.addr.0 < pe
            {
                return Err(Errno::Einval);
            }
            prev_end = Some(end);
            idx = idx.saturating_add(1);
        }
        while idx < MAX_E820_ENTRIES {
            if self.entries.get(idx).and_then(|v| *v).is_some() {
                return Err(Errno::Einval);
            }
            idx = idx.saturating_add(1);
        }
        Ok(())
    }

    /// Mixes the E820 table into a [`DeterministicHasher`].
    pub fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        let mut idx: usize = 0;
        while idx < self.len {
            if let Some(e) = self.entries.get(idx).and_then(|v| *v) {
                hasher.write_u64(e.addr.0);
                hasher.write_u64(e.size);
                hasher.write_u32(e.kind.raw());
            }
            idx = idx.saturating_add(1);
        }
    }
}

/// Firmware boot handoff descriptor mirroring key `struct boot_params` fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootParams {
    pub magic: u32,
    pub protocol_version: u16,
    cmdline: [u8; MAX_CMDLINE_BYTES],
    cmdline_len: usize,
    pub kernel_start: PhysAddr,
    pub kernel_end: PhysAddr,
    pub initrd_start: PhysAddr,
    pub initrd_size: u64,
    pub acpi_rsdp: Option<PhysAddr>,
    pub e820: E820Table,
}

impl BootParams {
    /// Creates a new [`BootParams`] with valid Linux boot header magic and protocol 2.15.
    pub fn new(
        kernel_start: u64,
        kernel_end: u64,
        cmdline_bytes: &[u8],
        e820: E820Table,
    ) -> Result<Self, Errno> {
        if cmdline_bytes.len() > MAX_CMDLINE_BYTES {
            return Err(Errno::E2big);
        }
        let mut cmdline = [0u8; MAX_CMDLINE_BYTES];
        if let Some(dst) = cmdline.get_mut(..cmdline_bytes.len()) {
            dst.copy_from_slice(cmdline_bytes);
        }
        Ok(Self {
            magic: BOOT_HEADER_MAGIC,
            protocol_version: 0x020F,
            cmdline,
            cmdline_len: cmdline_bytes.len(),
            kernel_start: PhysAddr(kernel_start),
            kernel_end: PhysAddr(kernel_end),
            initrd_start: PhysAddr(0),
            initrd_size: 0,
            acpi_rsdp: None,
            e820,
        })
    }

    /// Returns the kernel command-line slice.
    #[must_use]
    pub fn cmdline(&self) -> &[u8] {
        self.cmdline.get(..self.cmdline_len).unwrap_or(&[])
    }
}

/// Validated architectural boot plan produced by [`setup_arch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupArchPlan {
    pub e820: E820Table,
    pub usable_ram_bytes: u64,
    pub max_pfn: u64,
    pub kernel_start: PhysAddr,
    pub kernel_end: PhysAddr,
    pub initrd_range: Option<(PhysAddr, u64)>,
    pub acpi_rsdp: Option<PhysAddr>,
    cmdline: [u8; MAX_CMDLINE_BYTES],
    cmdline_len: usize,
}

impl SetupArchPlan {
    /// Returns the validated kernel command line.
    #[must_use]
    pub fn cmdline(&self) -> &[u8] {
        self.cmdline.get(..self.cmdline_len).unwrap_or(&[])
    }

    /// Verifies post-`setup_arch` invariants.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.e820.verify_invariants()?;
        if self.usable_ram_bytes == 0 || self.max_pfn == 0 {
            return Err(Errno::Enomem);
        }
        if self.usable_ram_bytes != self.e820.usable_ram_bytes() {
            return Err(Errno::Einval);
        }
        if self.max_pfn != self.e820.max_pfn() {
            return Err(Errno::Einval);
        }
        if self.kernel_end.0 <= self.kernel_start.0 {
            return Err(Errno::Einval);
        }
        if self.cmdline_len > MAX_CMDLINE_BYTES {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the boot plan.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(self.usable_ram_bytes);
        h.write_u64(self.max_pfn);
        h.write_u64(self.kernel_start.0);
        h.write_u64(self.kernel_end.0);
        match self.initrd_range {
            Some((addr, size)) => {
                h.write_u8(1);
                h.write_u64(addr.0);
                h.write_u64(size);
            }
            None => h.write_u8(0),
        }
        match self.acpi_rsdp {
            Some(rsdp) => {
                h.write_u8(1);
                h.write_u64(rsdp.0);
            }
            None => h.write_u8(0),
        }
        h.write_u64(self.cmdline_len as u64);
        h.write_bytes(self.cmdline());
        self.e820.hash_into(&mut h);
        h.finish()
    }
}

/// Executes deterministic x86_64 early boot setup (`arch/x86/kernel/setup.c:setup_arch`).
pub fn setup_arch(params: &BootParams) -> Result<SetupArchPlan, Errno> {
    if params.magic != BOOT_HEADER_MAGIC || params.protocol_version < MIN_BOOT_PROTOCOL {
        return Err(Errno::Einval);
    }
    if params.cmdline_len > MAX_CMDLINE_BYTES {
        return Err(Errno::E2big);
    }
    if params.kernel_end.0 <= params.kernel_start.0 {
        return Err(Errno::Einval);
    }
    let kernel_size = params
        .kernel_end
        .0
        .checked_sub(params.kernel_start.0)
        .ok_or(Errno::Einval)?;
    let initrd_range = if params.initrd_size > 0 {
        let _ = params
            .initrd_start
            .0
            .checked_add(params.initrd_size)
            .ok_or(Errno::Eoverflow)?;
        Some((params.initrd_start, params.initrd_size))
    } else {
        None
    };

    let mut e820 = params.e820.clone();
    e820.sanitize()?;

    // Reserve low 1 MiB, kernel image, and optional initrd (page-aligned bounds).
    e820.reserve_range(0, LOW_MEM_RESERVE_END, E820Type::Reserved)?;

    let k_start = params.kernel_start.0 & !PAGE_MASK;
    let k_end_raw = params
        .kernel_start
        .0
        .checked_add(kernel_size)
        .ok_or(Errno::Eoverflow)?;
    let k_end = k_end_raw.checked_add(PAGE_MASK).ok_or(Errno::Eoverflow)? & !PAGE_MASK;
    let k_span = k_end.checked_sub(k_start).ok_or(Errno::Einval)?;
    e820.reserve_range(k_start, k_span, E820Type::ReservedKern)?;

    if let Some((initrd_start, initrd_size)) = initrd_range {
        let i_start = initrd_start.0 & !PAGE_MASK;
        let i_end_raw = initrd_start
            .0
            .checked_add(initrd_size)
            .ok_or(Errno::Eoverflow)?;
        let i_end = i_end_raw.checked_add(PAGE_MASK).ok_or(Errno::Eoverflow)? & !PAGE_MASK;
        let i_span = i_end.checked_sub(i_start).ok_or(Errno::Einval)?;
        e820.reserve_range(i_start, i_span, E820Type::ReservedKern)?;
    }

    let usable_ram_bytes = e820.usable_ram_bytes();
    let max_pfn = e820.max_pfn();
    if usable_ram_bytes == 0 || max_pfn == 0 {
        return Err(Errno::Enomem);
    }

    let plan = SetupArchPlan {
        e820,
        usable_ram_bytes,
        max_pfn,
        kernel_start: params.kernel_start,
        kernel_end: params.kernel_end,
        initrd_range,
        acpi_rsdp: params.acpi_rsdp,
        cmdline: params.cmdline,
        cmdline_len: params.cmdline_len,
    };
    plan.verify_invariants()?;
    Ok(plan)
}
