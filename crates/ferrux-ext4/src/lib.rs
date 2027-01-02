// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency
//! model of Linux ext4 filesystem semantics (`fs/ext4/`, `fs/jbd2/`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod extent;
pub mod journal;

pub use extent::{EXT4_EXTENT_MAGIC, EXT4_INIT_MAX_LEN, ExtentEntry, ExtentHeader, ExtentTree};
pub use journal::{Jbd2Journal, TxId, TxState};

use ferrux_types::{DeterministicHasher, Errno};

/// Superblock magic number shared by ext2/ext3/ext4 (`EXT4_SUPER_MAGIC`).
pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;
/// Minimum ext4 superblock buffer length.
pub const EXT4_SUPERBLOCK_MIN_LEN: usize = 1024;

/// Compatible feature flag: filesystem has a journal (`EXT4_FEATURE_COMPAT_HAS_JOURNAL`).
pub const EXT4_FEATURE_COMPAT_HAS_JOURNAL: u32 = 0x0004;
/// Incompatible feature flag: files use extent trees (`EXT4_FEATURE_INCOMPAT_EXTENTS`).
pub const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
/// Read-only compatible feature flag: metadata checksums (`EXT4_FEATURE_RO_COMPAT_METADATA_CSUM`).
pub const EXT4_FEATURE_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;

/// File mode bit for regular files (`S_IFREG`).
pub const S_IFREG: u16 = 0o100_000;
/// File mode bit for directories (`S_IFDIR`).
pub const S_IFDIR: u16 = 0o040_000;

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

/// Parsed and validated ext4 superblock.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Ext4Superblock {
    pub inodes_count: u32,
    pub blocks_count: u32,
    pub free_blocks_count: u32,
    pub free_inodes_count: u32,
    pub block_size: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub magic: u16,
    pub inode_size: u16,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
}

impl Ext4Superblock {
    /// Parses and validates an on-disk ext4 superblock buffer (`>= 1024` bytes).
    pub fn parse(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < EXT4_SUPERBLOCK_MIN_LEN {
            return Err(Errno::Einval);
        }
        let magic = read_u16_le(buf, 0x38)?;
        if magic != EXT4_SUPER_MAGIC {
            return Err(Errno::Einval);
        }

        let inodes_count = read_u32_le(buf, 0x00)?;
        let blocks_count = read_u32_le(buf, 0x04)?;
        let free_blocks_count = read_u32_le(buf, 0x0C)?;
        let free_inodes_count = read_u32_le(buf, 0x10)?;
        let log_block_size = read_u32_le(buf, 0x18)?;
        let blocks_per_group = read_u32_le(buf, 0x20)?;
        let inodes_per_group = read_u32_le(buf, 0x28)?;
        let inode_size = read_u16_le(buf, 0x58)?;
        let feature_compat = read_u32_le(buf, 0x5C)?;
        let feature_incompat = read_u32_le(buf, 0x60)?;
        let feature_ro_compat = read_u32_le(buf, 0x64)?;

        if log_block_size > 2 {
            return Err(Errno::Einval);
        }
        let block_size = 1024u32.checked_shl(log_block_size).ok_or(Errno::Einval)?;
        if !matches!(block_size, 1024 | 2048 | 4096) {
            return Err(Errno::Einval);
        }
        if inode_size < 128 || !inode_size.is_power_of_two() {
            return Err(Errno::Einval);
        }
        if blocks_count == 0
            || inodes_count == 0
            || blocks_per_group == 0
            || inodes_per_group == 0
            || free_blocks_count > blocks_count
            || free_inodes_count > inodes_count
        {
            return Err(Errno::Einval);
        }

        Ok(Self {
            inodes_count,
            blocks_count,
            free_blocks_count,
            free_inodes_count,
            block_size,
            blocks_per_group,
            inodes_per_group,
            magic,
            inode_size,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
        })
    }

    /// Returns `true` if `EXT4_FEATURE_INCOMPAT_EXTENTS` is enabled.
    #[must_use]
    pub const fn has_extents(&self) -> bool {
        (self.feature_incompat & EXT4_FEATURE_INCOMPAT_EXTENTS) != 0
    }

    /// Returns `true` if `EXT4_FEATURE_COMPAT_HAS_JOURNAL` is enabled.
    #[must_use]
    pub const fn has_journal(&self) -> bool {
        (self.feature_compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL) != 0
    }

    /// Returns `true` if `EXT4_FEATURE_RO_COMPAT_METADATA_CSUM` is enabled.
    #[must_use]
    pub const fn has_metadata_csum(&self) -> bool {
        (self.feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) != 0
    }
}

/// In-memory ext4 inode backed by an [`ExtentTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ext4Inode<const MAX_EXTENTS: usize> {
    pub ino: u32,
    pub mode: u16,
    pub size: u64,
    pub links_count: u16,
    pub extents: ExtentTree<MAX_EXTENTS>,
}

/// Fixed-capacity ext4 volume combining block bitmap, inode table, extent trees,
/// and a JBD2 journal for atomic updates and crash recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ext4Volume<
    const MAX_INODES: usize,
    const MAX_BLOCKS: usize,
    const BLOCK_SIZE: usize,
    const MAX_EXTENTS: usize,
    const MAX_TXS: usize,
> {
    inodes: [Option<Ext4Inode<MAX_EXTENTS>>; MAX_INODES],
    block_used: [bool; MAX_BLOCKS],
    storage: [[u8; BLOCK_SIZE]; MAX_BLOCKS],
    pub journal: Jbd2Journal<MAX_TXS, MAX_BLOCKS, BLOCK_SIZE>,
    next_ino: u32,
}

impl<
    const MAX_INODES: usize,
    const MAX_BLOCKS: usize,
    const BLOCK_SIZE: usize,
    const MAX_EXTENTS: usize,
    const MAX_TXS: usize,
> Default for Ext4Volume<MAX_INODES, MAX_BLOCKS, BLOCK_SIZE, MAX_EXTENTS, MAX_TXS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<
    const MAX_INODES: usize,
    const MAX_BLOCKS: usize,
    const BLOCK_SIZE: usize,
    const MAX_EXTENTS: usize,
    const MAX_TXS: usize,
> Ext4Volume<MAX_INODES, MAX_BLOCKS, BLOCK_SIZE, MAX_EXTENTS, MAX_TXS>
{
    /// Creates an empty formatted ext4 volume.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inodes: [const { None }; MAX_INODES],
            block_used: [false; MAX_BLOCKS],
            storage: [[0u8; BLOCK_SIZE]; MAX_BLOCKS],
            journal: Jbd2Journal::new(),
            next_ino: 2,
        }
    }

    /// Returns the number of unallocated data blocks.
    #[must_use]
    pub fn free_block_count(&self) -> usize {
        self.block_used.iter().filter(|used| !**used).count()
    }

    /// Returns the number of active inodes.
    #[must_use]
    pub fn inode_count(&self) -> usize {
        self.inodes.iter().filter(|slot| slot.is_some()).count()
    }

    /// Allocates a new inode with the given POSIX `mode`.
    pub fn create_inode(&mut self, mode: u16) -> Result<u32, Errno> {
        for slot in &mut self.inodes {
            if slot.is_none() {
                let ino = self.next_ino;
                self.next_ino = self.next_ino.checked_add(1).ok_or(Errno::Eoverflow)?;
                *slot = Some(Ext4Inode {
                    ino,
                    mode,
                    size: 0,
                    links_count: 1,
                    extents: ExtentTree::new(),
                });
                return Ok(ino);
            }
        }
        Err(Errno::Enospc)
    }

    /// Returns a reference to an inode by number.
    #[must_use]
    pub fn inode(&self, ino: u32) -> Option<&Ext4Inode<MAX_EXTENTS>> {
        self.inodes
            .iter()
            .filter_map(Option::as_ref)
            .find(|i| i.ino == ino)
    }

    fn alloc_block(&mut self) -> Result<u64, Errno> {
        let mut idx: usize = 0;
        while idx < MAX_BLOCKS {
            if !*self.block_used.get(idx).ok_or(Errno::Eio)? {
                if let Some(flag) = self.block_used.get_mut(idx) {
                    *flag = true;
                }
                return u64::try_from(idx).map_err(|_| Errno::Eoverflow);
            }
            idx = idx.saturating_add(1);
        }
        Err(Errno::Enospc)
    }

    /// Writes `data` at `offset` to `ino` using a committed JBD2 transaction.
    pub fn write_file(&mut self, ino: u32, offset: usize, data: &[u8]) -> Result<u64, Errno> {
        if BLOCK_SIZE == 0 {
            return Err(Errno::Einval);
        }
        let end_pos = offset.checked_add(data.len()).ok_or(Errno::Efbig)?;
        let inode_idx = self
            .inodes
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|i| i.ino == ino))
            .ok_or(Errno::Enoent)?;

        let tx = self.journal.begin_tx()?;
        let mut remaining = data;
        let mut pos = offset;

        while !remaining.is_empty() {
            let lblock_usize = pos.checked_div(BLOCK_SIZE).ok_or(Errno::Einval)?;
            let lblock = u32::try_from(lblock_usize).map_err(|_| Errno::Efbig)?;
            let boff = pos.checked_rem(BLOCK_SIZE).ok_or(Errno::Einval)?;
            let existing_phys = self
                .inodes
                .get(inode_idx)
                .and_then(Option::as_ref)
                .ok_or(Errno::Enoent)?
                .extents
                .lookup(lblock);

            let phys = match existing_phys {
                Some(p) => p,
                None => {
                    let allocated = match self.alloc_block() {
                        Ok(p) => p,
                        Err(err) => {
                            let _ = self.journal.abort_tx(tx);
                            return Err(err);
                        }
                    };
                    let entry = ExtentEntry {
                        logical_block: lblock,
                        len: 1,
                        phys_block: allocated,
                    };
                    let inode_mut = self
                        .inodes
                        .get_mut(inode_idx)
                        .and_then(Option::as_mut)
                        .ok_or(Errno::Enoent)?;
                    if let Err(err) = inode_mut.extents.insert(entry) {
                        if let Ok(slot) = usize::try_from(allocated)
                            && let Some(flag) = self.block_used.get_mut(slot)
                        {
                            *flag = false;
                        }
                        let _ = self.journal.abort_tx(tx);
                        return Err(err);
                    }
                    allocated
                }
            };

            let pslot = usize::try_from(phys).map_err(|_| Errno::Eio)?;
            let mut block_buf = *self.storage.get(pslot).ok_or(Errno::Eio)?;
            let space = BLOCK_SIZE.saturating_sub(boff);
            let to_copy = remaining.len().min(space);
            let end_boff = boff.checked_add(to_copy).ok_or(Errno::Einval)?;
            if let (Some(dst), Some(src)) =
                (block_buf.get_mut(boff..end_boff), remaining.get(..to_copy))
            {
                dst.copy_from_slice(src);
            }
            if let Err(err) = self.journal.journal_write(tx, pslot, &block_buf) {
                let _ = self.journal.abort_tx(tx);
                return Err(err);
            }
            pos = pos.checked_add(to_copy).ok_or(Errno::Efbig)?;
            remaining = remaining.get(to_copy..).unwrap_or(&[]);
        }

        self.journal.commit_tx(tx)?;
        let _ = self.journal.replay_into(&mut self.storage)?;
        let _ = self.journal.checkpoint();

        let new_size = u64::try_from(end_pos).map_err(|_| Errno::Efbig)?;
        let inode_mut = self
            .inodes
            .get_mut(inode_idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        inode_mut.size = inode_mut.size.max(new_size);
        Ok(inode_mut.size)
    }

    /// Reads up to `out.len()` bytes from `ino` starting at `offset`.
    pub fn read_file(&self, ino: u32, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let inode = self.inode(ino).ok_or(Errno::Enoent)?;
        let file_size = usize::try_from(inode.size).map_err(|_| Errno::Efbig)?;
        if offset >= file_size || out.is_empty() {
            return Ok(0);
        }
        let avail = file_size.saturating_sub(offset).min(out.len());
        let mut total: usize = 0;
        let mut pos = offset;

        while total < avail {
            let lblock_usize = pos.checked_div(BLOCK_SIZE).ok_or(Errno::Einval)?;
            let lblock = u32::try_from(lblock_usize).map_err(|_| Errno::Efbig)?;
            let boff = pos.checked_rem(BLOCK_SIZE).ok_or(Errno::Einval)?;
            let space = BLOCK_SIZE.saturating_sub(boff);
            let to_copy = avail.saturating_sub(total).min(space);
            let dst_end = total.checked_add(to_copy).ok_or(Errno::Einval)?;

            let dst = out.get_mut(total..dst_end).ok_or(Errno::Enobufs)?;
            if let Some(phys) = inode.extents.lookup(lblock) {
                let pslot = usize::try_from(phys).map_err(|_| Errno::Eio)?;
                let blk = self.storage.get(pslot).ok_or(Errno::Eio)?;
                let src_end = boff.checked_add(to_copy).ok_or(Errno::Einval)?;
                let src = blk.get(boff..src_end).ok_or(Errno::Eio)?;
                dst.copy_from_slice(src);
            } else {
                // Sparse hole reads back as zeros.
                dst.fill(0);
            }
            pos = pos.checked_add(to_copy).ok_or(Errno::Efbig)?;
            total = dst_end;
        }
        Ok(total)
    }

    /// Truncates `ino` to `new_size`, freeing and zeroing released physical blocks.
    pub fn truncate_file(&mut self, ino: u32, new_size: u64) -> Result<(), Errno> {
        let block_size_u64 = u64::try_from(BLOCK_SIZE).map_err(|_| Errno::Einval)?;
        if block_size_u64 == 0 {
            return Err(Errno::Einval);
        }
        let new_blocks_u64 = if new_size == 0 {
            0
        } else {
            new_size.div_ceil(block_size_u64)
        };
        let new_blocks = u32::try_from(new_blocks_u64).map_err(|_| Errno::Efbig)?;

        let mut freed = [(0u64, 0u16); MAX_EXTENTS];
        let freed_count = {
            let inode = self
                .inodes
                .iter_mut()
                .filter_map(Option::as_mut)
                .find(|i| i.ino == ino)
                .ok_or(Errno::Enoent)?;
            let count = inode.extents.truncate(new_blocks, &mut freed)?;
            inode.size = new_size;
            count
        };

        for &(phys, len) in freed.get(..freed_count).unwrap_or(&[]) {
            let mut offset: u64 = 0;
            while offset < u64::from(len) {
                let blk_idx = usize::try_from(phys.checked_add(offset).ok_or(Errno::Eio)?)
                    .map_err(|_| Errno::Eio)?;
                if let Some(buf) = self.storage.get_mut(blk_idx) {
                    buf.fill(0);
                }
                if let Some(flag) = self.block_used.get_mut(blk_idx) {
                    *flag = false;
                }
                offset = offset.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Deletes an inode and reclaims all of its allocated physical blocks.
    pub fn delete_inode(&mut self, ino: u32) -> Result<(), Errno> {
        self.truncate_file(ino, 0)?;
        for slot in &mut self.inodes {
            if slot.as_ref().is_some_and(|i| i.ino == ino) {
                *slot = None;
                return Ok(());
            }
        }
        Err(Errno::Enoent)
    }

    /// Replays committed JBD2 transactions into volume storage (crash recovery).
    pub fn recover_journal(&mut self) -> Result<(usize, usize), Errno> {
        self.journal.replay_into(&mut self.storage)
    }

    /// Verifies extent trees, block allocation ownership, and JBD2 invariants.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        let mut owned = [false; MAX_BLOCKS];
        for inode in self.inodes.iter().flatten() {
            inode.extents.verify_invariants()?;
            let mut idx: usize = 0;
            while idx < inode.extents.len() {
                let entry = inode.extents.get(idx).ok_or(Errno::Eio)?;
                let mut offset: u64 = 0;
                while offset < u64::from(entry.len) {
                    let blk =
                        usize::try_from(entry.phys_block.checked_add(offset).ok_or(Errno::Eio)?)
                            .map_err(|_| Errno::Eio)?;
                    if !*self.block_used.get(blk).ok_or(Errno::Eio)? {
                        return Err(Errno::Eio);
                    }
                    let flag = owned.get_mut(blk).ok_or(Errno::Eio)?;
                    if *flag {
                        // Cross-linked physical block detected.
                        return Err(Errno::Eio);
                    }
                    *flag = true;
                    offset = offset.saturating_add(1);
                }
                idx = idx.saturating_add(1);
            }
        }
        if owned != self.block_used {
            return Err(Errno::Eio);
        }
        self.journal.verify_invariants()
    }

    /// Computes a deterministic 64-bit FNV-1a hash of the full volume state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(self.next_ino);
        for slot in &self.inodes {
            match slot {
                Some(i) => {
                    h.write_u8(1);
                    h.write_u32(i.ino);
                    h.write_u16(i.mode);
                    h.write_u64(i.size);
                    h.write_u16(i.links_count);
                    i.extents.hash_into(&mut h);
                }
                None => h.write_u8(0),
            }
        }
        for used in &self.block_used {
            h.write_u8(u8::from(*used));
        }
        for blk in &self.storage {
            h.write_bytes(blk);
        }
        self.journal.hash_into(&mut h);
        h.finish()
    }
}
