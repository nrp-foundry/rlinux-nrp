//! Deterministic Linux Btrfs (`fs/btrfs/`) core implementation.
//!
//! Models copy-on-write (CoW) B-tree node/key/item lookup and splitting,
//! monotonic transaction generation numbers, subvolumes and snapshots sharing
//! immutable extent references, exact extent refcount tracking, deterministic
//! checksum validation, invariants, and state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod btree;

pub use btree::{
    BTREE_ORDER, BTRFS_EXTENT_DATA_KEY, BtrfsItem, BtrfsKey, BtrfsNode, BtrfsNodeKind,
    BtrfsNodePool, ExtentId, MAX_TREE_NODES, NodeId,
};

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum number of immutable data extents in the extent pool.
pub const MAX_EXTENTS: usize = 64;

/// Maximum inline byte size of a single data extent.
pub const MAX_EXTENT_BYTES: usize = 256;

/// Maximum number of live subvolumes and snapshots.
pub const MAX_SUBVOLS: usize = 8;

/// Maximum number of items scanned during refcount audit per subvolume.
const MAX_SCAN_ITEMS: usize = 64;

/// Handle identifying a subvolume or snapshot inside [`BtrfsFs`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubvolId(pub usize);

/// Immutable data extent with deterministic checksum and exact reference count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extent {
    pub data: [u8; MAX_EXTENT_BYTES],
    pub len: usize,
    pub checksum: u64,
    pub ref_count: u32,
    pub generation: u64,
}

impl Extent {
    #[must_use]
    pub fn compute_checksum(data: &[u8], generation: u64) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(generation);
        h.write_u32(u32::try_from(data.len()).unwrap_or(0));
        h.write_bytes(data);
        h.finish()
    }

    #[must_use]
    pub fn verify_checksum(&self) -> bool {
        let slice = self.data.get(..self.len).unwrap_or(&[]);
        self.checksum == Self::compute_checksum(slice, self.generation)
    }
}

/// Subvolume or snapshot pointing at an immutable CoW B-tree root.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Subvolume {
    pub id: SubvolId,
    pub root_node: NodeId,
    pub parent_id: Option<SubvolId>,
    pub created_gen: u64,
    pub readonly: bool,
}

/// Deterministic Btrfs filesystem combining a CoW B-tree pool, immutable extent
/// pool with exact refcounts, and subvolumes/snapshots.
#[derive(Debug, Clone)]
pub struct BtrfsFs {
    nodes: BtrfsNodePool,
    extents: [Option<Extent>; MAX_EXTENTS],
    extent_count: usize,
    subvols: [Option<Subvolume>; MAX_SUBVOLS],
    subvol_count: usize,
    generation: u64,
}

impl Default for BtrfsFs {
    fn default() -> Self {
        Self::new()
    }
}

impl BtrfsFs {
    /// Creates a new Btrfs filesystem initialized at transaction generation 1.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: BtrfsNodePool::new(),
            extents: [const { None }; MAX_EXTENTS],
            extent_count: 0,
            subvols: [const { None }; MAX_SUBVOLS],
            subvol_count: 0,
            generation: 1,
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn extent_count(&self) -> usize {
        self.extent_count
    }

    #[must_use]
    pub const fn subvol_count(&self) -> usize {
        self.subvol_count
    }

    #[must_use]
    pub const fn nodes(&self) -> &BtrfsNodePool {
        &self.nodes
    }

    #[must_use]
    pub fn subvol(&self, id: SubvolId) -> Option<&Subvolume> {
        self.subvols.get(id.0).and_then(Option::as_ref)
    }

    #[must_use]
    pub fn extent(&self, id: ExtentId) -> Option<&Extent> {
        self.extents.get(id.0).and_then(Option::as_ref)
    }

    fn alloc_extent(&mut self, data: &[u8], generation: u64) -> Result<ExtentId, Errno> {
        if data.len() > MAX_EXTENT_BYTES {
            return Err(Errno::Enospc);
        }
        let mut buf = [0u8; MAX_EXTENT_BYTES];
        for (dst, &b) in buf.iter_mut().zip(data.iter()) {
            *dst = b;
        }
        let checksum = Extent::compute_checksum(data, generation);
        for (idx, slot) in self.extents.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(Extent {
                    data: buf,
                    len: data.len(),
                    checksum,
                    ref_count: 1,
                    generation,
                });
                self.extent_count = self.extent_count.saturating_add(1);
                return Ok(ExtentId(idx));
            }
        }
        Err(Errno::Enospc)
    }

    fn dec_extent_ref(&mut self, id: ExtentId) {
        let should_free = if let Some(ext) = self.extents.get_mut(id.0).and_then(Option::as_mut) {
            ext.ref_count = ext.ref_count.saturating_sub(1);
            ext.ref_count == 0
        } else {
            false
        };
        if should_free && let Some(slot) = self.extents.get_mut(id.0) {
            *slot = None;
            self.extent_count = self.extent_count.saturating_sub(1);
        }
    }

    fn alloc_subvol_slot(
        &mut self,
        root_node: NodeId,
        parent_id: Option<SubvolId>,
        created_gen: u64,
        readonly: bool,
    ) -> Result<SubvolId, Errno> {
        for (idx, slot) in self.subvols.iter_mut().enumerate() {
            if slot.is_none() {
                let id = SubvolId(idx);
                *slot = Some(Subvolume {
                    id,
                    root_node,
                    parent_id,
                    created_gen,
                    readonly,
                });
                self.subvol_count = self.subvol_count.saturating_add(1);
                return Ok(id);
            }
        }
        Err(Errno::Enospc)
    }

    /// Creates a new empty subvolume with its own CoW B-tree root.
    pub fn create_subvolume(&mut self, readonly: bool) -> Result<SubvolId, Errno> {
        let next_gen = self.generation.saturating_add(1);
        let root_node = self.nodes.new_empty_leaf(next_gen)?;
        let id = self.alloc_subvol_slot(root_node, None, next_gen, readonly)?;
        self.generation = next_gen;
        Ok(id)
    }

    /// Creates a snapshot sharing `src`'s immutable B-tree root and incrementing
    /// reference counts on every referenced extent (zero data copy).
    pub fn create_snapshot(&mut self, src: SubvolId, readonly: bool) -> Result<SubvolId, Errno> {
        let src_root = self.subvol(src).ok_or(Errno::Enoent)?.root_node;
        let dummy = BtrfsItem {
            key: BtrfsKey::extent_data(0, 0),
            extent_id: ExtentId(0),
            generation: 0,
        };
        let mut items = [dummy; MAX_SCAN_ITEMS];
        let mut count = 0usize;
        self.nodes.collect_items(src_root, &mut items, &mut count)?;

        // Pre-validate ref_count overflow before mutating anything.
        for item in items.iter().take(count) {
            let ext = self.extent(item.extent_id).ok_or(Errno::Eio)?;
            if ext.ref_count == u32::MAX {
                return Err(Errno::Eoverflow);
            }
        }
        let next_gen = self.generation.saturating_add(1);
        let snap_id = self.alloc_subvol_slot(src_root, Some(src), next_gen, readonly)?;
        for item in items.iter().take(count) {
            if let Some(ext) = self
                .extents
                .get_mut(item.extent_id.0)
                .and_then(Option::as_mut)
            {
                ext.ref_count = ext.ref_count.saturating_add(1);
            }
        }
        self.generation = next_gen;
        Ok(snap_id)
    }

    /// Writes `data` at `(objectid, offset)` in `subvol_id` using copy-on-write.
    ///
    /// Allocates a new immutable extent, CoW-updates the subvolume's B-tree root
    /// (preserving any snapshot's tree intact), and decrements the previous
    /// extent's refcount (freeing it if no snapshot still references it).
    pub fn write_extent(
        &mut self,
        subvol_id: SubvolId,
        objectid: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<ExtentId, Errno> {
        let (old_root, readonly) = {
            let sv = self.subvol(subvol_id).ok_or(Errno::Enoent)?;
            (sv.root_node, sv.readonly)
        };
        if readonly {
            return Err(Errno::Erofs);
        }
        let key = BtrfsKey::extent_data(objectid, offset);
        let prev_extent = self.nodes.lookup(old_root, key)?.map(|i| i.extent_id);

        let next_gen = self.generation.saturating_add(1);
        let new_ext = self.alloc_extent(data, next_gen)?;
        let item = BtrfsItem {
            key,
            extent_id: new_ext,
            generation: next_gen,
        };
        let new_root = match self.nodes.insert_cow(old_root, item, next_gen) {
            Ok(r) => r,
            Err(e) => {
                self.dec_extent_ref(new_ext);
                return Err(e);
            }
        };

        if let Some(sv) = self.subvols.get_mut(subvol_id.0).and_then(Option::as_mut) {
            sv.root_node = new_root;
        }
        if let Some(old_ext) = prev_extent {
            self.dec_extent_ref(old_ext);
        }
        self.generation = next_gen;
        Ok(new_ext)
    }

    /// Reads and checksum-verifies the extent at `(objectid, offset)` in `subvol_id`.
    pub fn read_extent(
        &self,
        subvol_id: SubvolId,
        objectid: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        let root = self.subvol(subvol_id).ok_or(Errno::Enoent)?.root_node;
        let key = BtrfsKey::extent_data(objectid, offset);
        let item = self.nodes.lookup(root, key)?.ok_or(Errno::Enoent)?;
        let ext = self.extent(item.extent_id).ok_or(Errno::Eio)?;
        if !ext.verify_checksum() {
            return Err(Errno::Eio);
        }
        let copy_len = ext.len.min(out.len());
        if let (Some(src), Some(dst)) = (ext.data.get(..copy_len), out.get_mut(..copy_len)) {
            dst.copy_from_slice(src);
            Ok(copy_len)
        } else {
            Ok(0)
        }
    }

    /// Looks up the `ExtentId` backing `(objectid, offset)` in `subvol_id`.
    pub fn lookup_extent_id(
        &self,
        subvol_id: SubvolId,
        objectid: u64,
        offset: u64,
    ) -> Result<Option<ExtentId>, Errno> {
        let root = self.subvol(subvol_id).ok_or(Errno::Enoent)?.root_node;
        let key = BtrfsKey::extent_data(objectid, offset);
        Ok(self.nodes.lookup(root, key)?.map(|i| i.extent_id))
    }

    /// Deletes a subvolume or snapshot, decrementing refcounts on all extents it
    /// referenced and freeing any extent whose `ref_count` reaches 0.
    pub fn delete_subvolume(&mut self, subvol_id: SubvolId) -> Result<(), Errno> {
        let root = self.subvol(subvol_id).ok_or(Errno::Enoent)?.root_node;
        let dummy = BtrfsItem {
            key: BtrfsKey::extent_data(0, 0),
            extent_id: ExtentId(0),
            generation: 0,
        };
        let mut items = [dummy; MAX_SCAN_ITEMS];
        let mut count = 0usize;
        self.nodes.collect_items(root, &mut items, &mut count)?;

        if let Some(slot) = self.subvols.get_mut(subvol_id.0) {
            *slot = None;
            self.subvol_count = self.subvol_count.saturating_sub(1);
        }
        for item in items.iter().take(count) {
            self.dec_extent_ref(item.extent_id);
        }
        self.generation = self.generation.saturating_add(1);
        Ok(())
    }

    /// Flips a byte inside an extent without updating its checksum (for corruption tests).
    pub fn flip_extent_byte_raw(&mut self, id: ExtentId, index: usize) -> Result<(), Errno> {
        let ext = self
            .extents
            .get_mut(id.0)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        let byte = ext.data.get_mut(index).ok_or(Errno::Einval)?;
        *byte ^= 0xFF;
        Ok(())
    }

    /// Audits node checksums/ordering, extent checksums, and exact extent refcount
    /// conservation across all live subvolumes and snapshots.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.nodes.verify_all()?;

        let mut observed_refs = [0u32; MAX_EXTENTS];
        let mut observed_subvols = 0usize;
        let dummy = BtrfsItem {
            key: BtrfsKey::extent_data(0, 0),
            extent_id: ExtentId(0),
            generation: 0,
        };

        for sv in self.subvols.iter().flatten() {
            observed_subvols = observed_subvols.saturating_add(1);
            let mut items = [dummy; MAX_SCAN_ITEMS];
            let mut count = 0usize;
            self.nodes
                .collect_items(sv.root_node, &mut items, &mut count)?;
            for item in items.iter().take(count) {
                let slot = observed_refs.get_mut(item.extent_id.0).ok_or(Errno::Eio)?;
                *slot = slot.checked_add(1).ok_or(Errno::Eoverflow)?;
            }
        }
        if observed_subvols != self.subvol_count {
            return Err(Errno::Einval);
        }

        let mut observed_extents = 0usize;
        for (idx, slot) in self.extents.iter().enumerate() {
            let expected = *observed_refs.get(idx).unwrap_or(&0);
            match slot {
                Some(ext) => {
                    observed_extents = observed_extents.saturating_add(1);
                    if !ext.verify_checksum() {
                        return Err(Errno::Eio);
                    }
                    if ext.ref_count == 0 || ext.ref_count != expected {
                        return Err(Errno::Einval);
                    }
                }
                None => {
                    if expected != 0 {
                        return Err(Errno::Einval);
                    }
                }
            }
        }
        if observed_extents != self.extent_count {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Folds the entire Btrfs state into a `DeterministicHasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.generation);
        hasher.write_u32(u32::try_from(self.subvol_count).unwrap_or(0));
        hasher.write_u32(u32::try_from(self.extent_count).unwrap_or(0));
        self.nodes.hash_into(hasher);
        for (idx, slot) in self.extents.iter().enumerate() {
            if let Some(ext) = slot {
                hasher.write_u32(u32::try_from(idx).unwrap_or(0));
                hasher.write_u64(ext.checksum);
                hasher.write_u32(ext.ref_count);
                hasher.write_u64(ext.generation);
            }
        }
        for (idx, slot) in self.subvols.iter().enumerate() {
            if let Some(sv) = slot {
                hasher.write_u32(u32::try_from(idx).unwrap_or(0));
                hasher.write_u64(u64::try_from(sv.root_node.0).unwrap_or(0));
                hasher.write_u64(sv.created_gen);
                hasher.write_u32(u32::from(sv.readonly));
            }
        }
    }
}
