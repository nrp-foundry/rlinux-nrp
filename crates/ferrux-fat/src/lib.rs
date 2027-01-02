// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency
//! model of Linux FAT32/VFAT filesystem semantics (`fs/fat/`).
//!
//! Provides:
//! - [`Bpb`] boot parameter block parsing and geometry validation.
//! - [`FatTable`] 28-bit cluster chain table with cycle detection
//!   ([`Errno::Eloop`]), bad-cluster rejection ([`Errno::Eio`]), atomic chain
//!   allocation, and reserved upper-4-bit preservation.
//! - [`parse_dir_entries`] 8.3 SFN and VFAT LFN UTF-16LE directory entry
//!   parsing with standard [`sfn_checksum`] validation.
//! - [`FatVolume`] fixed-capacity in-memory FAT32 volume supporting read,
//!   write (with chain extension), truncate (with tail zeroing and cluster
//!   reclamation), delete, invariant verification, and deterministic hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// FAT boot sector size in bytes.
pub const BOOT_SECTOR_SIZE: usize = 512;
/// FAT directory entry size in bytes.
pub const DIR_ENTRY_SIZE: usize = 32;

/// Directory entry attribute: read-only.
pub const ATTR_READ_ONLY: u8 = 0x01;
/// Directory entry attribute: hidden.
pub const ATTR_HIDDEN: u8 = 0x02;
/// Directory entry attribute: system.
pub const ATTR_SYSTEM: u8 = 0x04;
/// Directory entry attribute: volume label.
pub const ATTR_VOLUME_ID: u8 = 0x08;
/// Directory entry attribute: subdirectory.
pub const ATTR_DIRECTORY: u8 = 0x10;
/// Directory entry attribute: archive.
pub const ATTR_ARCHIVE: u8 = 0x20;
/// Directory entry attribute: VFAT long file name entry.
pub const ATTR_LFN: u8 = 0x0F;

/// Flag in LFN sequence byte marking the last (highest-numbered) entry.
pub const LFN_LAST_LONG_ENTRY: u8 = 0x40;

/// FAT32 entry value representing a free cluster.
pub const FAT_ENTRY_FREE: u32 = 0x0000_0000;
/// FAT32 entry value representing a bad cluster.
pub const FAT_ENTRY_BAD: u32 = 0x0FFF_FFF7;
/// FAT32 end-of-cluster-chain marker.
pub const FAT_ENTRY_EOC: u32 = 0x0FFF_FFFF;
/// Minimum value considered end-of-chain in FAT32 (`0x0FFF_FFF8..=0x0FFF_FFFF`).
pub const FAT_ENTRY_EOC_MIN: u32 = 0x0FFF_FFF8;
/// Bitmask for the 28-bit FAT32 cluster pointer.
pub const FAT32_ENTRY_MASK: u32 = 0x0FFF_FFFF;
/// Bitmask for the reserved upper 4 bits of a FAT32 entry.
const FAT32_RESERVED_MASK: u32 = 0xF000_0000;
/// Minimum data cluster count required by the FAT32 specification.
pub const FAT32_MIN_CLUSTERS: u32 = 65_525;

/// Maximum directory entry name length stored in [`DirEntry`].
pub const MAX_DIR_NAME_LEN: usize = 255;
/// Maximum number of LFN sequence slots (20 * 13 = 260 UTF-16 code units).
const MAX_LFN_SEQ: usize = 20;
/// Number of UTF-16 code units stored per LFN directory entry.
const LFN_CHARS_PER_ENTRY: usize = 13;
/// Byte offsets of the 13 UTF-16LE characters inside an LFN directory entry.
const LFN_CHAR_OFFSETS: [usize; LFN_CHARS_PER_ENTRY] =
    [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, Errno> {
    let end = off.checked_add(2).ok_or(Errno::Einval)?;
    let slice = buf.get(off..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, Errno> {
    let end = off.checked_add(4).ok_or(Errno::Einval)?;
    let slice = buf.get(off..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

/// Parsed and validated FAT32 BIOS Parameter Block (BPB).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Bpb {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub media: u8,
    pub total_sectors_32: u32,
    pub fat_size_32: u32,
    pub root_cluster: u32,
    pub fs_info_sector: u16,
    pub backup_boot_sector: u16,
    pub first_data_sector: u32,
    pub cluster_count: u32,
}

impl Bpb {
    /// Parses and validates a 512-byte FAT32 boot sector.
    pub fn parse(sector: &[u8]) -> Result<Self, Errno> {
        if sector.len() < BOOT_SECTOR_SIZE {
            return Err(Errno::Einval);
        }
        let sig = read_u16_le(sector, 510)?;
        if sig != 0xAA55 {
            return Err(Errno::Einval);
        }

        let bytes_per_sector = read_u16_le(sector, 11)?;
        if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
            return Err(Errno::Einval);
        }

        let sectors_per_cluster = *sector.get(13).ok_or(Errno::Einval)?;
        if sectors_per_cluster == 0
            || sectors_per_cluster > 128
            || !sectors_per_cluster.is_power_of_two()
        {
            return Err(Errno::Einval);
        }

        let reserved_sectors = read_u16_le(sector, 14)?;
        let num_fats = *sector.get(16).ok_or(Errno::Einval)?;
        let root_entry_count = read_u16_le(sector, 17)?;
        let media = *sector.get(21).ok_or(Errno::Einval)?;
        let fat_size_16 = read_u16_le(sector, 22)?;
        let total_sectors_32 = read_u32_le(sector, 32)?;
        let fat_size_32 = read_u32_le(sector, 36)?;
        let root_cluster = read_u32_le(sector, 44)?;
        let fs_info_sector = read_u16_le(sector, 48)?;
        let backup_boot_sector = read_u16_le(sector, 50)?;

        if reserved_sectors == 0
            || num_fats == 0
            || root_entry_count != 0
            || fat_size_16 != 0
            || fat_size_32 == 0
        {
            return Err(Errno::Einval);
        }

        let fats_sectors = u32::from(num_fats)
            .checked_mul(fat_size_32)
            .ok_or(Errno::Einval)?;
        let first_data_sector = u32::from(reserved_sectors)
            .checked_add(fats_sectors)
            .ok_or(Errno::Einval)?;
        if total_sectors_32 <= first_data_sector {
            return Err(Errno::Einval);
        }

        let data_sectors = total_sectors_32
            .checked_sub(first_data_sector)
            .ok_or(Errno::Einval)?;
        let cluster_count = data_sectors
            .checked_div(u32::from(sectors_per_cluster))
            .ok_or(Errno::Einval)?;
        let max_cluster = cluster_count.checked_add(2).ok_or(Errno::Einval)?;
        if root_cluster < 2 || root_cluster >= max_cluster {
            return Err(Errno::Einval);
        }

        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors,
            num_fats,
            media,
            total_sectors_32,
            fat_size_32,
            root_cluster,
            fs_info_sector,
            backup_boot_sector,
            first_data_sector,
            cluster_count,
        })
    }

    /// Returns the size of a single cluster in bytes.
    #[must_use]
    pub const fn cluster_bytes(&self) -> u32 {
        (self.bytes_per_sector as u32).saturating_mul(self.sectors_per_cluster as u32)
    }

    /// Returns `true` if the data cluster count meets the FAT32 specification threshold.
    #[must_use]
    pub const fn meets_fat32_cluster_threshold(&self) -> bool {
        self.cluster_count >= FAT32_MIN_CLUSTERS
    }

    /// Translates a 2-based data cluster index to its first sector number.
    pub fn cluster_to_sector(&self, cluster: u32) -> Result<u64, Errno> {
        let max_cluster = self.cluster_count.checked_add(2).ok_or(Errno::Einval)?;
        if cluster < 2 || cluster >= max_cluster {
            return Err(Errno::Einval);
        }
        let rel = u64::from(cluster.checked_sub(2).ok_or(Errno::Einval)?);
        let offset = rel
            .checked_mul(u64::from(self.sectors_per_cluster))
            .ok_or(Errno::Einval)?;
        u64::from(self.first_data_sector)
            .checked_add(offset)
            .ok_or(Errno::Einval)
    }
}

/// Fixed-capacity FAT32 allocation table (indices `0` and `1` are reserved).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatTable<const N: usize> {
    entries: [u32; N],
}

impl<const N: usize> Default for FatTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FatTable<N> {
    /// Creates an empty FAT32 table with reserved entries `0` and `1` initialized.
    #[must_use]
    pub const fn new() -> Self {
        let mut entries = [FAT_ENTRY_FREE; N];
        if N > 0 {
            entries[0] = 0x0FFF_FFF8;
        }
        if N > 1 {
            entries[1] = FAT_ENTRY_EOC;
        }
        Self { entries }
    }

    /// Returns the number of free data clusters (indices `2..N`).
    #[must_use]
    pub fn free_cluster_count(&self) -> usize {
        let mut count: usize = 0;
        for entry in self.entries.iter().skip(2) {
            if (*entry & FAT32_ENTRY_MASK) == FAT_ENTRY_FREE {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Reads the masked 28-bit FAT32 entry for `cluster`.
    pub fn get_entry(&self, cluster: u32) -> Result<u32, Errno> {
        let idx = usize::try_from(cluster).map_err(|_| Errno::Einval)?;
        if idx < 2 || idx >= N {
            return Err(Errno::Einval);
        }
        let raw = *self.entries.get(idx).ok_or(Errno::Einval)?;
        Ok(raw & FAT32_ENTRY_MASK)
    }

    /// Writes the lower 28 bits of `value` to `cluster`, preserving the upper 4 reserved bits.
    pub fn set_entry(&mut self, cluster: u32, value: u32) -> Result<(), Errno> {
        let idx = usize::try_from(cluster).map_err(|_| Errno::Einval)?;
        if idx < 2 || idx >= N {
            return Err(Errno::Einval);
        }
        let slot = self.entries.get_mut(idx).ok_or(Errno::Einval)?;
        *slot = (*slot & FAT32_RESERVED_MASK) | (value & FAT32_ENTRY_MASK);
        Ok(())
    }

    /// Allocates a single free cluster and marks it end-of-chain.
    pub fn alloc_cluster(&mut self) -> Result<u32, Errno> {
        let mut idx: usize = 2;
        while idx < N {
            let entry = *self.entries.get(idx).ok_or(Errno::Einval)?;
            if (entry & FAT32_ENTRY_MASK) == FAT_ENTRY_FREE {
                let cluster = u32::try_from(idx).map_err(|_| Errno::Einval)?;
                self.set_entry(cluster, FAT_ENTRY_EOC)?;
                return Ok(cluster);
            }
            idx = idx.saturating_add(1);
        }
        Err(Errno::Enospc)
    }

    /// Atomically allocates a linked chain of `count` clusters, rolling back on [`Errno::Enospc`].
    pub fn alloc_chain(&mut self, count: usize) -> Result<u32, Errno> {
        if count == 0 {
            return Err(Errno::Einval);
        }
        if self.free_cluster_count() < count {
            return Err(Errno::Enospc);
        }
        let head = self.alloc_cluster()?;
        let mut prev = head;
        let mut allocated: usize = 1;
        while allocated < count {
            match self.alloc_cluster() {
                Ok(next) => {
                    if let Err(err) = self.set_entry(prev, next) {
                        let _ = self.free_chain(head);
                        let _ = self.set_entry(next, FAT_ENTRY_FREE);
                        return Err(err);
                    }
                    prev = next;
                    allocated = allocated.saturating_add(1);
                }
                Err(err) => {
                    let _ = self.free_chain(head);
                    return Err(err);
                }
            }
        }
        Ok(head)
    }

    /// Follows a cluster chain starting at `head`, detecting loops ([`Errno::Eloop`])
    /// and bad clusters ([`Errno::Eio`]).
    pub fn follow_chain(&self, head: u32, out: &mut [u32]) -> Result<usize, Errno> {
        if head < 2 {
            return Err(Errno::Einval);
        }
        let mut visited = [false; N];
        let mut cur = head;
        let mut len: usize = 0;

        loop {
            let idx = usize::try_from(cur).map_err(|_| Errno::Einval)?;
            if idx < 2 || idx >= N {
                return Err(Errno::Einval);
            }
            let seen = visited.get_mut(idx).ok_or(Errno::Einval)?;
            if *seen {
                return Err(Errno::Eloop);
            }
            *seen = true;

            let next = self.get_entry(cur)?;
            if next == FAT_ENTRY_BAD {
                return Err(Errno::Eio);
            }
            if next == FAT_ENTRY_FREE {
                return Err(Errno::Eio);
            }

            let dst = out.get_mut(len).ok_or(Errno::Enobufs)?;
            *dst = cur;
            len = len.saturating_add(1);

            if next >= FAT_ENTRY_EOC_MIN {
                return Ok(len);
            }
            cur = next;
        }
    }

    /// Validates that a cluster chain starting at `head` is acyclic and then frees all clusters.
    pub fn free_chain(&mut self, head: u32) -> Result<usize, Errno> {
        if head < 2 {
            return Err(Errno::Einval);
        }
        let mut visited = [false; N];
        let mut cur = head;
        let mut count: usize = 0;

        loop {
            let idx = usize::try_from(cur).map_err(|_| Errno::Einval)?;
            if idx < 2 || idx >= N {
                return Err(Errno::Einval);
            }
            let seen = visited.get_mut(idx).ok_or(Errno::Einval)?;
            if *seen {
                return Err(Errno::Eloop);
            }
            *seen = true;
            count = count.saturating_add(1);

            let next = self.get_entry(cur)?;
            if next == FAT_ENTRY_FREE {
                return Err(Errno::Eio);
            }
            if next == FAT_ENTRY_BAD || next >= FAT_ENTRY_EOC_MIN {
                break;
            }
            cur = next;
        }

        cur = head;
        let mut freed: usize = 0;
        while freed < count {
            let next = self.get_entry(cur)?;
            self.set_entry(cur, FAT_ENTRY_FREE)?;
            freed = freed.saturating_add(1);
            if next == FAT_ENTRY_BAD || next >= FAT_ENTRY_EOC_MIN {
                break;
            }
            cur = next;
        }
        Ok(freed)
    }

    /// Verifies that all non-special FAT entries point to valid non-free data clusters.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut idx: usize = 2;
        while idx < N {
            let entry = *self.entries.get(idx).ok_or(Errno::Einval)? & FAT32_ENTRY_MASK;
            if entry != FAT_ENTRY_FREE && entry != FAT_ENTRY_BAD && entry < FAT_ENTRY_EOC_MIN {
                let target = usize::try_from(entry).map_err(|_| Errno::Eio)?;
                if target < 2 || target >= N {
                    return Err(Errno::Eio);
                }
                let target_entry = *self.entries.get(target).ok_or(Errno::Eio)? & FAT32_ENTRY_MASK;
                if target_entry == FAT_ENTRY_FREE {
                    return Err(Errno::Eio);
                }
            }
            idx = idx.saturating_add(1);
        }
        Ok(())
    }

    /// Mixes the FAT table state into a [`DeterministicHasher`].
    pub fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(N as u64);
        for entry in &self.entries {
            hasher.write_u32(*entry);
        }
    }
}

/// Computes the standard VFAT 8.3 short-file-name checksum used by LFN entries.
#[must_use]
pub fn sfn_checksum(sfn: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for byte in sfn {
        sum = sum.rotate_right(1).wrapping_add(*byte);
    }
    sum
}

/// Parsed FAT32 / VFAT directory entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DirEntry {
    name_buf: [u8; MAX_DIR_NAME_LEN],
    name_len: usize,
    pub used_lfn: bool,
    pub first_cluster: u32,
    pub file_size: u32,
    pub attr: u8,
}

impl Default for DirEntry {
    fn default() -> Self {
        Self {
            name_buf: [0u8; MAX_DIR_NAME_LEN],
            name_len: 0,
            used_lfn: false,
            first_cluster: 0,
            file_size: 0,
            attr: 0,
        }
    }
}

impl DirEntry {
    /// Returns the decoded entry name bytes (LFN ASCII/lossy UTF-8 or trimmed 8.3 SFN).
    #[must_use]
    pub fn name(&self) -> &[u8] {
        self.name_buf.get(..self.name_len).unwrap_or(&[])
    }
}

#[derive(Debug, Copy, Clone)]
struct LfnAccumulator {
    chunks: [[u16; LFN_CHARS_PER_ENTRY]; MAX_LFN_SEQ],
    present: [bool; MAX_LFN_SEQ],
    expected_count: usize,
    checksum: u8,
    active: bool,
}

impl LfnAccumulator {
    const fn empty() -> Self {
        Self {
            chunks: [[0u16; LFN_CHARS_PER_ENTRY]; MAX_LFN_SEQ],
            present: [false; MAX_LFN_SEQ],
            expected_count: 0,
            checksum: 0,
            active: false,
        }
    }

    fn reset(&mut self) {
        *self = Self::empty();
    }

    fn push(&mut self, entry: &[u8]) {
        let Some(&seq_raw) = entry.first() else {
            self.reset();
            return;
        };
        let Some(&cksum) = entry.get(13) else {
            self.reset();
            return;
        };
        let is_last = (seq_raw & LFN_LAST_LONG_ENTRY) != 0;
        let seq = usize::from(seq_raw & 0x1F);
        if seq == 0 || seq > MAX_LFN_SEQ {
            self.reset();
            return;
        }
        if is_last {
            self.reset();
            self.active = true;
            self.expected_count = seq;
            self.checksum = cksum;
        } else if !self.active || self.checksum != cksum || seq > self.expected_count {
            self.reset();
            return;
        }

        let slot_idx = seq.saturating_sub(1);
        let Some(chunk) = self.chunks.get_mut(slot_idx) else {
            self.reset();
            return;
        };
        let mut i: usize = 0;
        while i < LFN_CHARS_PER_ENTRY {
            let Some(&off) = LFN_CHAR_OFFSETS.get(i) else {
                break;
            };
            let Ok(code) = read_u16_le(entry, off) else {
                self.reset();
                return;
            };
            if let Some(dst) = chunk.get_mut(i) {
                *dst = code;
            }
            i = i.saturating_add(1);
        }
        if let Some(flag) = self.present.get_mut(slot_idx) {
            *flag = true;
        }
    }

    fn finish(&mut self, sfn_cksum: u8, name_buf: &mut [u8; MAX_DIR_NAME_LEN]) -> Option<usize> {
        if !self.active || self.expected_count == 0 || self.checksum != sfn_cksum {
            self.reset();
            return None;
        }
        let mut seq_idx: usize = 0;
        while seq_idx < self.expected_count {
            if !self.present.get(seq_idx).copied().unwrap_or(false) {
                self.reset();
                return None;
            }
            seq_idx = seq_idx.saturating_add(1);
        }

        let mut len: usize = 0;
        seq_idx = 0;
        'outer: while seq_idx < self.expected_count {
            let Some(chunk) = self.chunks.get(seq_idx) else {
                break;
            };
            for &code in chunk {
                if code == 0x0000 {
                    break 'outer;
                }
                if code == 0xFFFF {
                    continue;
                }
                let ch = if code < 0x80 {
                    u8::try_from(code).unwrap_or(b'?')
                } else {
                    b'?'
                };
                if let Some(dst) = name_buf.get_mut(len) {
                    *dst = ch;
                    len = len.saturating_add(1);
                } else {
                    break 'outer;
                }
            }
            seq_idx = seq_idx.saturating_add(1);
        }
        self.reset();
        if len == 0 { None } else { Some(len) }
    }
}

fn decode_sfn_name(sfn: &[u8; 11], name_buf: &mut [u8; MAX_DIR_NAME_LEN]) -> usize {
    let base = sfn.get(..8).unwrap_or(&[]);
    let ext = sfn.get(8..11).unwrap_or(&[]);

    let mut base_len = base.len();
    while base_len > 0 && base.get(base_len.saturating_sub(1)).copied() == Some(b' ') {
        base_len = base_len.saturating_sub(1);
    }

    let mut ext_len = ext.len();
    while ext_len > 0 && ext.get(ext_len.saturating_sub(1)).copied() == Some(b' ') {
        ext_len = ext_len.saturating_sub(1);
    }

    let mut len: usize = 0;
    for &b in base.get(..base_len).unwrap_or(&[]) {
        if let Some(dst) = name_buf.get_mut(len) {
            *dst = b;
            len = len.saturating_add(1);
        }
    }
    if ext_len > 0 {
        if let Some(dst) = name_buf.get_mut(len) {
            *dst = b'.';
            len = len.saturating_add(1);
        }
        for &b in ext.get(..ext_len).unwrap_or(&[]) {
            if let Some(dst) = name_buf.get_mut(len) {
                *dst = b;
                len = len.saturating_add(1);
            }
        }
    }
    len
}

/// Parses 32-byte FAT32 / VFAT directory entries from `buf` into `out`.
///
/// Stops at an end-of-directory marker (`0x00`), skips deleted entries (`0xE5`)
/// and volume labels (`ATTR_VOLUME_ID`), and reassembles VFAT LFN entries whose
/// checksum matches the immediately following 8.3 SFN entry.
pub fn parse_dir_entries(buf: &[u8], out: &mut [DirEntry]) -> Result<usize, Errno> {
    if !buf.len().is_multiple_of(DIR_ENTRY_SIZE) {
        return Err(Errno::Einval);
    }
    let mut lfn = LfnAccumulator::empty();
    let mut written: usize = 0;
    let mut offset: usize = 0;

    while offset < buf.len() {
        let end = offset.checked_add(DIR_ENTRY_SIZE).ok_or(Errno::Einval)?;
        let entry = buf.get(offset..end).ok_or(Errno::Einval)?;
        offset = end;

        let first = *entry.first().ok_or(Errno::Einval)?;
        if first == 0x00 {
            break;
        }
        if first == 0xE5 {
            lfn.reset();
            continue;
        }
        let attr = *entry.get(11).ok_or(Errno::Einval)?;
        if (attr & ATTR_LFN) == ATTR_LFN {
            lfn.push(entry);
            continue;
        }
        if (attr & ATTR_VOLUME_ID) != 0 {
            lfn.reset();
            continue;
        }

        let sfn_slice = entry.get(..11).ok_or(Errno::Einval)?;
        let sfn: [u8; 11] = sfn_slice.try_into().map_err(|_| Errno::Einval)?;
        let cksum = sfn_checksum(&sfn);

        let mut parsed = DirEntry::default();
        if let Some(lfn_len) = lfn.finish(cksum, &mut parsed.name_buf) {
            parsed.name_len = lfn_len;
            parsed.used_lfn = true;
        } else {
            parsed.name_len = decode_sfn_name(&sfn, &mut parsed.name_buf);
            parsed.used_lfn = false;
        }

        let hi = u32::from(read_u16_le(entry, 20)?);
        let lo = u32::from(read_u16_le(entry, 26)?);
        parsed.first_cluster = (hi << 16) | lo;
        parsed.file_size = read_u32_le(entry, 28)?;
        parsed.attr = attr;

        let dst = out.get_mut(written).ok_or(Errno::Enobufs)?;
        *dst = parsed;
        written = written.saturating_add(1);
    }

    Ok(written)
}

/// Fixed-capacity in-memory FAT32 volume backed by a [`FatTable`] and cluster array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatVolume<const CLUSTERS: usize, const CLUSTER_BYTES: usize> {
    pub fat: FatTable<CLUSTERS>,
    data: [[u8; CLUSTER_BYTES]; CLUSTERS],
}

impl<const CLUSTERS: usize, const CLUSTER_BYTES: usize> Default
    for FatVolume<CLUSTERS, CLUSTER_BYTES>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const CLUSTERS: usize, const CLUSTER_BYTES: usize> FatVolume<CLUSTERS, CLUSTER_BYTES> {
    /// Creates an empty zeroed FAT32 volume.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fat: FatTable::new(),
            data: [[0u8; CLUSTER_BYTES]; CLUSTERS],
        }
    }

    fn clusters_for_size(size: usize) -> Result<usize, Errno> {
        if size == 0 {
            return Ok(0);
        }
        if CLUSTER_BYTES == 0 {
            return Err(Errno::Einval);
        }
        Ok(size.div_ceil(CLUSTER_BYTES))
    }

    /// Writes `payload` at `offset` into the file starting at `head` (use `0` for empty files).
    /// Extends the cluster chain if needed and returns `(new_head, new_size)`.
    pub fn write_file(
        &mut self,
        head: u32,
        cur_size: u32,
        offset: usize,
        payload: &[u8],
    ) -> Result<(u32, u32), Errno> {
        let end_pos = offset.checked_add(payload.len()).ok_or(Errno::Efbig)?;
        let cur_size_usize = usize::try_from(cur_size).map_err(|_| Errno::Efbig)?;
        let new_size_usize = cur_size_usize.max(end_pos);
        let new_size = u32::try_from(new_size_usize).map_err(|_| Errno::Efbig)?;
        let needed_clusters = Self::clusters_for_size(new_size_usize)?;

        let mut chain = [0u32; CLUSTERS];
        let mut chain_len: usize = 0;
        let mut new_head = head;

        if head == 0 {
            if needed_clusters > 0 {
                new_head = self.fat.alloc_chain(needed_clusters)?;
                chain_len = self.fat.follow_chain(new_head, &mut chain)?;
            }
        } else {
            chain_len = self.fat.follow_chain(head, &mut chain)?;
            if needed_clusters > chain_len {
                let extra = needed_clusters.saturating_sub(chain_len);
                let tail_head = self.fat.alloc_chain(extra)?;
                let last_idx = chain_len.saturating_sub(1);
                let last_cluster = *chain.get(last_idx).ok_or(Errno::Eio)?;
                if let Err(err) = self.fat.set_entry(last_cluster, tail_head) {
                    let _ = self.fat.free_chain(tail_head);
                    return Err(err);
                }
                chain_len = self.fat.follow_chain(head, &mut chain)?;
            }
        }

        let mut remaining = payload;
        let mut pos = offset;
        while !remaining.is_empty() {
            let c_idx = pos.checked_div(CLUSTER_BYTES).ok_or(Errno::Einval)?;
            let c_off = pos.checked_rem(CLUSTER_BYTES).ok_or(Errno::Einval)?;
            let cluster = *chain.get(c_idx).ok_or(Errno::Eio)?;
            let slot = usize::try_from(cluster).map_err(|_| Errno::Eio)?;
            let buf = self.data.get_mut(slot).ok_or(Errno::Eio)?;
            let space = CLUSTER_BYTES.saturating_sub(c_off);
            let to_copy = remaining.len().min(space);
            let end_off = c_off.checked_add(to_copy).ok_or(Errno::Einval)?;
            let dst = buf.get_mut(c_off..end_off).ok_or(Errno::Eio)?;
            let src = remaining.get(..to_copy).ok_or(Errno::Einval)?;
            dst.copy_from_slice(src);
            pos = pos.checked_add(to_copy).ok_or(Errno::Efbig)?;
            remaining = remaining.get(to_copy..).unwrap_or(&[]);
        }

        let _ = chain_len;
        Ok((new_head, new_size))
    }

    /// Reads up to `out.len()` bytes starting at `offset` from the file at `head`.
    pub fn read_file(
        &self,
        head: u32,
        file_size: u32,
        offset: usize,
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        let size_usize = usize::try_from(file_size).map_err(|_| Errno::Efbig)?;
        if offset >= size_usize || out.is_empty() || head == 0 {
            return Ok(0);
        }
        let mut chain = [0u32; CLUSTERS];
        let chain_len = self.fat.follow_chain(head, &mut chain)?;
        let avail = size_usize.saturating_sub(offset).min(out.len());
        let mut read_total: usize = 0;
        let mut pos = offset;

        while read_total < avail {
            let c_idx = pos.checked_div(CLUSTER_BYTES).ok_or(Errno::Einval)?;
            let c_off = pos.checked_rem(CLUSTER_BYTES).ok_or(Errno::Einval)?;
            if c_idx >= chain_len {
                return Err(Errno::Eio);
            }
            let cluster = *chain.get(c_idx).ok_or(Errno::Eio)?;
            let slot = usize::try_from(cluster).map_err(|_| Errno::Eio)?;
            let src_cluster = self.data.get(slot).ok_or(Errno::Eio)?;
            let space = CLUSTER_BYTES.saturating_sub(c_off);
            let to_copy = avail.saturating_sub(read_total).min(space);
            let src_end = c_off.checked_add(to_copy).ok_or(Errno::Einval)?;
            let dst_end = read_total.checked_add(to_copy).ok_or(Errno::Einval)?;
            let src = src_cluster.get(c_off..src_end).ok_or(Errno::Eio)?;
            let dst = out.get_mut(read_total..dst_end).ok_or(Errno::Enobufs)?;
            dst.copy_from_slice(src);
            pos = pos.checked_add(to_copy).ok_or(Errno::Efbig)?;
            read_total = dst_end;
        }
        Ok(read_total)
    }

    /// Truncates or extends a file to `new_size`, zeroing trailing bytes and
    /// reclaiming excess clusters when shrinking.
    pub fn truncate_file(
        &mut self,
        head: u32,
        cur_size: u32,
        new_size: u32,
    ) -> Result<(u32, u32), Errno> {
        let new_size_usize = usize::try_from(new_size).map_err(|_| Errno::Efbig)?;
        let needed = Self::clusters_for_size(new_size_usize)?;

        if new_size == 0 {
            if head != 0 {
                let mut chain = [0u32; CLUSTERS];
                let chain_len = self.fat.follow_chain(head, &mut chain)?;
                for &cluster in chain.get(..chain_len).unwrap_or(&[]) {
                    if let Ok(slot) = usize::try_from(cluster)
                        && let Some(buf) = self.data.get_mut(slot)
                    {
                        buf.fill(0);
                    }
                }
                let _ = self.fat.free_chain(head)?;
            }
            return Ok((0, 0));
        }

        if head == 0 {
            let new_head = self.fat.alloc_chain(needed)?;
            return Ok((new_head, new_size));
        }

        let mut chain = [0u32; CLUSTERS];
        let chain_len = self.fat.follow_chain(head, &mut chain)?;

        if needed < chain_len {
            let drop_head = *chain.get(needed).ok_or(Errno::Eio)?;
            for &cluster in chain.get(needed..chain_len).unwrap_or(&[]) {
                if let Ok(slot) = usize::try_from(cluster)
                    && let Some(buf) = self.data.get_mut(slot)
                {
                    buf.fill(0);
                }
            }
            let keep_last_idx = needed.saturating_sub(1);
            let keep_last = *chain.get(keep_last_idx).ok_or(Errno::Eio)?;
            self.fat.set_entry(keep_last, FAT_ENTRY_EOC)?;
            let _ = self.fat.free_chain(drop_head)?;

            let tail_off = new_size_usize
                .checked_rem(CLUSTER_BYTES)
                .ok_or(Errno::Einval)?;
            if tail_off != 0 {
                let slot = usize::try_from(keep_last).map_err(|_| Errno::Eio)?;
                if let Some(tail_slice) =
                    self.data.get_mut(slot).and_then(|b| b.get_mut(tail_off..))
                {
                    tail_slice.fill(0);
                }
            }
        } else if needed > chain_len {
            let extra = needed.saturating_sub(chain_len);
            let tail_head = self.fat.alloc_chain(extra)?;
            let last_cluster = *chain.get(chain_len.saturating_sub(1)).ok_or(Errno::Eio)?;
            if let Err(err) = self.fat.set_entry(last_cluster, tail_head) {
                let _ = self.fat.free_chain(tail_head);
                return Err(err);
            }
        } else if new_size < cur_size {
            let tail_off = new_size_usize
                .checked_rem(CLUSTER_BYTES)
                .ok_or(Errno::Einval)?;
            if tail_off != 0 {
                let last_cluster = *chain.get(chain_len.saturating_sub(1)).ok_or(Errno::Eio)?;
                let slot = usize::try_from(last_cluster).map_err(|_| Errno::Eio)?;
                if let Some(tail_slice) =
                    self.data.get_mut(slot).and_then(|b| b.get_mut(tail_off..))
                {
                    tail_slice.fill(0);
                }
            }
        }

        Ok((head, new_size))
    }

    /// Deletes a file by zeroing its clusters and freeing the cluster chain.
    pub fn delete_file(&mut self, head: u32) -> Result<usize, Errno> {
        if head == 0 {
            return Ok(0);
        }
        let mut chain = [0u32; CLUSTERS];
        let chain_len = self.fat.follow_chain(head, &mut chain)?;
        for &cluster in chain.get(..chain_len).unwrap_or(&[]) {
            if let Ok(slot) = usize::try_from(cluster)
                && let Some(buf) = self.data.get_mut(slot)
            {
                buf.fill(0);
            }
        }
        self.fat.free_chain(head)
    }

    /// Verifies volume-level FAT table invariants.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.fat.verify_invariants()
    }

    /// Returns a deterministic 64-bit FNV-1a hash of the FAT table and cluster contents.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        self.fat.hash_into(&mut hasher);
        hasher.write_u64(CLUSTER_BYTES as u64);
        for cluster in &self.data {
            hasher.write_bytes(cluster);
        }
        hasher.finish()
    }
}
