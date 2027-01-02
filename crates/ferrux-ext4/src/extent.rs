// SPDX-License-Identifier: GPL-2.0-only
//! Linux `fs/ext4/extents.c` extent tree model.

use ferrux_types::{DeterministicHasher, Errno};

/// On-disk magic number for an ext4 extent header (`EXT4_EXT_MAGIC`).
pub const EXT4_EXTENT_MAGIC: u16 = 0xF30A;

/// Maximum logical blocks represented by a single initialized extent.
pub const EXT4_INIT_MAX_LEN: u16 = 32_768;

/// Header matching `struct ext4_extent_header` semantics.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ExtentHeader {
    pub magic: u16,
    pub entries: u16,
    pub max: u16,
    pub depth: u16,
    pub generation: u32,
}

impl ExtentHeader {
    /// Creates a valid leaf extent header with `max` capacity.
    #[must_use]
    pub const fn new_leaf(entries: u16, max: u16, generation: u32) -> Self {
        Self {
            magic: EXT4_EXTENT_MAGIC,
            entries,
            max,
            depth: 0,
            generation,
        }
    }

    /// Validates the extent header magic and entry count bounds.
    pub fn validate(&self) -> Result<(), Errno> {
        if self.magic != EXT4_EXTENT_MAGIC {
            return Err(Errno::Eio);
        }
        if self.entries > self.max {
            return Err(Errno::Eio);
        }
        Ok(())
    }
}

/// Contiguous mapping from logical blocks to physical blocks (`struct ext4_extent`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ExtentEntry {
    pub logical_block: u32,
    pub len: u16,
    pub phys_block: u64,
}

impl ExtentEntry {
    /// Returns the exclusive end logical block of this extent.
    pub fn logical_end(&self) -> Result<u32, Errno> {
        self.logical_block
            .checked_add(u32::from(self.len))
            .ok_or(Errno::Eoverflow)
    }

    /// Returns the exclusive end physical block of this extent.
    pub fn phys_end(&self) -> Result<u64, Errno> {
        self.phys_block
            .checked_add(u64::from(self.len))
            .ok_or(Errno::Eoverflow)
    }

    /// Returns `true` if `lblock` falls within this extent.
    #[must_use]
    pub fn contains_logical(&self, lblock: u32) -> bool {
        let Some(end) = self.logical_block.checked_add(u32::from(self.len)) else {
            return false;
        };
        lblock >= self.logical_block && lblock < end
    }

    /// Translates `lblock` to a physical block if contained in this extent.
    #[must_use]
    pub fn map_logical(&self, lblock: u32) -> Option<u64> {
        if !self.contains_logical(lblock) {
            return None;
        }
        let delta = u64::from(lblock.checked_sub(self.logical_block)?);
        self.phys_block.checked_add(delta)
    }

    /// Returns `true` if `self` and `other` overlap in logical block space.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        let (Some(a_end), Some(b_end)) = (
            self.logical_block.checked_add(u32::from(self.len)),
            other.logical_block.checked_add(u32::from(other.len)),
        ) else {
            return true;
        };
        self.logical_block < b_end && other.logical_block < a_end
    }

    /// Returns `true` if `other` immediately follows `self` both logically and physically
    /// and the combined length fits in [`EXT4_INIT_MAX_LEN`].
    #[must_use]
    pub fn can_merge_with(&self, other: &Self) -> bool {
        let (Some(l_end), Some(p_end), Some(total_len)) = (
            self.logical_block.checked_add(u32::from(self.len)),
            self.phys_block.checked_add(u64::from(self.len)),
            self.len.checked_add(other.len),
        ) else {
            return false;
        };
        l_end == other.logical_block && p_end == other.phys_block && total_len <= EXT4_INIT_MAX_LEN
    }
}

/// Fixed-capacity sorted, non-overlapping ext4 extent tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtentTree<const MAX_EXTENTS: usize> {
    header: ExtentHeader,
    entries: [Option<ExtentEntry>; MAX_EXTENTS],
    len: usize,
}

impl<const MAX_EXTENTS: usize> Default for ExtentTree<MAX_EXTENTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_EXTENTS: usize> ExtentTree<MAX_EXTENTS> {
    /// Creates an empty extent tree.
    #[must_use]
    pub const fn new() -> Self {
        let max_u16 = if MAX_EXTENTS > u16::MAX as usize {
            u16::MAX
        } else {
            MAX_EXTENTS as u16
        };
        Self {
            header: ExtentHeader::new_leaf(0, max_u16, 0),
            entries: [None; MAX_EXTENTS],
            len: 0,
        }
    }

    /// Returns the extent header.
    #[must_use]
    pub const fn header(&self) -> ExtentHeader {
        self.header
    }

    /// Returns the number of active extent entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if there are no active extent entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the extent entry at sorted index `idx`.
    #[must_use]
    pub fn get(&self, idx: usize) -> Option<ExtentEntry> {
        if idx >= self.len {
            return None;
        }
        self.entries.get(idx).and_then(|e| *e)
    }

    /// Looks up the physical block corresponding to `lblock`.
    #[must_use]
    pub fn lookup(&self, lblock: u32) -> Option<u64> {
        let mut idx: usize = 0;
        while idx < self.len {
            if let Some(entry) = self.entries.get(idx).and_then(|e| *e) {
                if let Some(phys) = entry.map_logical(lblock) {
                    return Some(phys);
                }
                if entry.logical_block > lblock {
                    break;
                }
            }
            idx = idx.saturating_add(1);
        }
        None
    }

    /// Inserts an extent, rejecting overlaps with [`Errno::Eexist`] and coalescing
    /// logically and physically contiguous neighbors.
    pub fn insert(&mut self, entry: ExtentEntry) -> Result<(), Errno> {
        if entry.len == 0 || entry.len > EXT4_INIT_MAX_LEN {
            return Err(Errno::Einval);
        }
        let _ = entry.logical_end()?;
        let _ = entry.phys_end()?;

        let mut insert_pos = self.len;
        let mut idx: usize = 0;
        while idx < self.len {
            let existing = self.entries.get(idx).and_then(|e| *e).ok_or(Errno::Eio)?;
            if existing.overlaps(&entry) {
                return Err(Errno::Eexist);
            }
            if existing.logical_block > entry.logical_block && insert_pos == self.len {
                insert_pos = idx;
            }
            idx = idx.saturating_add(1);
        }

        // Attempt merge into left neighbor.
        if insert_pos > 0 {
            let left_idx = insert_pos.saturating_sub(1);
            let left = self
                .entries
                .get(left_idx)
                .and_then(|e| *e)
                .ok_or(Errno::Eio)?;
            if left.can_merge_with(&entry) {
                let mut merged = left;
                merged.len = merged.len.checked_add(entry.len).ok_or(Errno::Eoverflow)?;
                // Check if merged also connects to right neighbor.
                if insert_pos < self.len
                    && let Some(right) = self.entries.get(insert_pos).and_then(|e| *e)
                    && merged.can_merge_with(&right)
                {
                    merged.len = merged.len.checked_add(right.len).ok_or(Errno::Eoverflow)?;
                    if let Some(slot) = self.entries.get_mut(left_idx) {
                        *slot = Some(merged);
                    }
                    let mut shift = insert_pos;
                    while shift.saturating_add(1) < self.len {
                        let next_val = self.entries.get(shift.saturating_add(1)).copied().flatten();
                        if let Some(dst) = self.entries.get_mut(shift) {
                            *dst = next_val;
                        }
                        shift = shift.saturating_add(1);
                    }
                    self.len = self.len.saturating_sub(1);
                    if let Some(tail) = self.entries.get_mut(self.len) {
                        *tail = None;
                    }
                    self.sync_header();
                    return Ok(());
                }
                if let Some(slot) = self.entries.get_mut(left_idx) {
                    *slot = Some(merged);
                }
                self.sync_header();
                return Ok(());
            }
        }

        // Attempt merge into right neighbor.
        if insert_pos < self.len {
            let right = self
                .entries
                .get(insert_pos)
                .and_then(|e| *e)
                .ok_or(Errno::Eio)?;
            if entry.can_merge_with(&right) {
                let merged = ExtentEntry {
                    logical_block: entry.logical_block,
                    len: entry.len.checked_add(right.len).ok_or(Errno::Eoverflow)?,
                    phys_block: entry.phys_block,
                };
                if let Some(slot) = self.entries.get_mut(insert_pos) {
                    *slot = Some(merged);
                }
                self.sync_header();
                return Ok(());
            }
        }

        if self.len >= MAX_EXTENTS {
            return Err(Errno::Enospc);
        }

        let mut shift = self.len;
        while shift > insert_pos {
            let prev = self.entries.get(shift.saturating_sub(1)).copied().flatten();
            if let Some(dst) = self.entries.get_mut(shift) {
                *dst = prev;
            }
            shift = shift.saturating_sub(1);
        }
        if let Some(dst) = self.entries.get_mut(insert_pos) {
            *dst = Some(entry);
        }
        self.len = self.len.saturating_add(1);
        self.sync_header();
        Ok(())
    }

    /// Truncates the extent tree to keep only logical blocks `< new_blocks`,
    /// recording freed physical block ranges `(phys_block, len)` into `freed`.
    pub fn truncate(&mut self, new_blocks: u32, freed: &mut [(u64, u16)]) -> Result<usize, Errno> {
        let mut freed_count: usize = 0;
        let mut new_len: usize = 0;
        let mut idx: usize = 0;

        while idx < self.len {
            let entry = self.entries.get(idx).and_then(|e| *e).ok_or(Errno::Eio)?;
            let end = entry.logical_end()?;

            if entry.logical_block >= new_blocks {
                let slot = freed.get_mut(freed_count).ok_or(Errno::Enobufs)?;
                *slot = (entry.phys_block, entry.len);
                freed_count = freed_count.saturating_add(1);
            } else if end > new_blocks {
                let keep_len_u32 = new_blocks
                    .checked_sub(entry.logical_block)
                    .ok_or(Errno::Einval)?;
                let keep_len = u16::try_from(keep_len_u32).map_err(|_| Errno::Eoverflow)?;
                let drop_len = entry.len.checked_sub(keep_len).ok_or(Errno::Einval)?;
                let drop_phys = entry
                    .phys_block
                    .checked_add(u64::from(keep_len))
                    .ok_or(Errno::Eoverflow)?;
                let slot = freed.get_mut(freed_count).ok_or(Errno::Enobufs)?;
                *slot = (drop_phys, drop_len);
                freed_count = freed_count.saturating_add(1);

                let kept = ExtentEntry {
                    logical_block: entry.logical_block,
                    len: keep_len,
                    phys_block: entry.phys_block,
                };
                if let Some(dst) = self.entries.get_mut(new_len) {
                    *dst = Some(kept);
                }
                new_len = new_len.saturating_add(1);
            } else {
                if let Some(dst) = self.entries.get_mut(new_len) {
                    *dst = Some(entry);
                }
                new_len = new_len.saturating_add(1);
            }
            idx = idx.saturating_add(1);
        }

        let mut clear = new_len;
        while clear < MAX_EXTENTS {
            if let Some(slot) = self.entries.get_mut(clear) {
                *slot = None;
            }
            clear = clear.saturating_add(1);
        }
        self.len = new_len;
        self.sync_header();
        Ok(freed_count)
    }

    /// Clears all extents.
    pub fn clear(&mut self) {
        self.entries = [None; MAX_EXTENTS];
        self.len = 0;
        self.sync_header();
    }

    fn sync_header(&mut self) {
        self.header.entries = u16::try_from(self.len).unwrap_or(u16::MAX);
        self.header.generation = self.header.generation.wrapping_add(1);
    }

    /// Verifies header validity, sorted order, and non-overlapping bounds.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.header.validate()?;
        if self.len > MAX_EXTENTS || usize::from(self.header.entries) != self.len {
            return Err(Errno::Eio);
        }
        let mut prev_end: Option<u32> = None;
        let mut idx: usize = 0;
        while idx < self.len {
            let entry = self.entries.get(idx).and_then(|e| *e).ok_or(Errno::Eio)?;
            if entry.len == 0 || entry.len > EXT4_INIT_MAX_LEN {
                return Err(Errno::Eio);
            }
            let _ = entry.phys_end()?;
            let end = entry.logical_end()?;
            if let Some(pe) = prev_end
                && entry.logical_block < pe
            {
                return Err(Errno::Eio);
            }
            prev_end = Some(end);
            idx = idx.saturating_add(1);
        }
        while idx < MAX_EXTENTS {
            if self.entries.get(idx).and_then(|e| *e).is_some() {
                return Err(Errno::Eio);
            }
            idx = idx.saturating_add(1);
        }
        Ok(())
    }

    /// Mixes the extent tree state into a [`DeterministicHasher`].
    pub fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u16(self.header.magic);
        hasher.write_u16(self.header.entries);
        hasher.write_u16(self.header.max);
        hasher.write_u16(self.header.depth);
        hasher.write_u32(self.header.generation);
        hasher.write_u64(self.len as u64);
        let mut idx: usize = 0;
        while idx < self.len {
            if let Some(e) = self.entries.get(idx).and_then(|v| *v) {
                hasher.write_u32(e.logical_block);
                hasher.write_u16(e.len);
                hasher.write_u64(e.phys_block);
            }
            idx = idx.saturating_add(1);
        }
    }
}
