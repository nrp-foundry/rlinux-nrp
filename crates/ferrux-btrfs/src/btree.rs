//! Deterministic copy-on-write (CoW) B-tree (`fs/btrfs/ctree.c` fidelity).
//!
//! Provides lexicographically ordered `(objectid, key_type, offset)` keys,
//! fixed-capacity leaf/internal nodes, deterministic node splitting on overflow,
//! path CoW allocation so snapshots share unchanged subtrees safely, and
//! per-node FNV-1a checksums.

use core::cmp::Ordering;
use ferrux_types::{DeterministicHasher, Errno};

/// Maximum number of items in a leaf or child keys in an internal node.
pub const BTREE_ORDER: usize = 4;

/// Maximum number of allocated B-tree nodes in a single [`BtrfsNodePool`].
pub const MAX_TREE_NODES: usize = 64;

/// Standard btrfs key type for file extent items (`BTRFS_EXTENT_DATA_KEY`).
pub const BTRFS_EXTENT_DATA_KEY: u8 = 108;

/// Index handle into [`BtrfsNodePool`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub usize);

/// Index handle into the extent arena.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtentId(pub usize);

/// Linux btrfs disk/CPU key ordered by `(objectid, key_type, offset)`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct BtrfsKey {
    pub objectid: u64,
    pub key_type: u8,
    pub offset: u64,
}

impl BtrfsKey {
    #[must_use]
    pub const fn extent_data(objectid: u64, offset: u64) -> Self {
        Self {
            objectid,
            key_type: BTRFS_EXTENT_DATA_KEY,
            offset,
        }
    }
}

impl Ord for BtrfsKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.objectid
            .cmp(&other.objectid)
            .then_with(|| self.key_type.cmp(&other.key_type))
            .then_with(|| self.offset.cmp(&other.offset))
    }
}

impl PartialOrd for BtrfsKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Leaf item mapping a [`BtrfsKey`] to an immutable extent and transaction generation.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct BtrfsItem {
    pub key: BtrfsKey,
    pub extent_id: ExtentId,
    pub generation: u64,
}

/// Node payload inside [`BtrfsNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtrfsNodeKind {
    Leaf {
        items: [Option<BtrfsItem>; BTREE_ORDER],
        count: usize,
    },
    Internal {
        /// Separator keys separating `children[i]` and `children[i + 1]`.
        keys: [Option<BtrfsKey>; BTREE_ORDER],
        children: [Option<NodeId>; BTREE_ORDER + 1],
        /// Number of valid keys; valid children count is `key_count + 1`.
        key_count: usize,
    },
}

/// Single CoW B-tree node with generation stamp and deterministic checksum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtrfsNode {
    pub generation: u64,
    pub checksum: u64,
    pub kind: BtrfsNodeKind,
}

impl BtrfsNode {
    #[must_use]
    pub fn compute_checksum(generation: u64, kind: &BtrfsNodeKind) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(generation);
        match kind {
            BtrfsNodeKind::Leaf { items, count } => {
                h.write_u32(1);
                h.write_u32(u32::try_from(*count).unwrap_or(0));
                for item in items.iter().take(*count).flatten() {
                    h.write_u64(item.key.objectid);
                    h.write_u32(u32::from(item.key.key_type));
                    h.write_u64(item.key.offset);
                    h.write_u64(u64::try_from(item.extent_id.0).unwrap_or(0));
                    h.write_u64(item.generation);
                }
            }
            BtrfsNodeKind::Internal {
                keys,
                children,
                key_count,
            } => {
                h.write_u32(2);
                h.write_u32(u32::try_from(*key_count).unwrap_or(0));
                for k in keys.iter().take(*key_count).flatten() {
                    h.write_u64(k.objectid);
                    h.write_u32(u32::from(k.key_type));
                    h.write_u64(k.offset);
                }
                let child_count = key_count.saturating_add(1);
                for c in children.iter().take(child_count).flatten() {
                    h.write_u64(u64::try_from(c.0).unwrap_or(0));
                }
            }
        }
        h.finish()
    }

    #[must_use]
    pub fn verify_checksum(&self) -> bool {
        self.checksum == Self::compute_checksum(self.generation, &self.kind)
    }
}

/// Result of a recursive CoW insert on a subtree.
enum InsertOutcome {
    /// Updated subtree root (no split needed).
    Updated(NodeId),
    /// Subtree split into `(left_id, separator_key, right_id)`.
    Split(NodeId, BtrfsKey, NodeId),
}

/// Fixed-capacity arena of immutable-on-share CoW B-tree nodes.
#[derive(Debug, Clone)]
pub struct BtrfsNodePool {
    nodes: [Option<BtrfsNode>; MAX_TREE_NODES],
    len: usize,
}

impl Default for BtrfsNodePool {
    fn default() -> Self {
        Self::new()
    }
}

impl BtrfsNodePool {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: [const { None }; MAX_TREE_NODES],
            len: 0,
        }
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn get(&self, id: NodeId) -> Option<&BtrfsNode> {
        self.nodes.get(id.0).and_then(Option::as_ref)
    }

    pub fn alloc(&mut self, generation: u64, kind: BtrfsNodeKind) -> Result<NodeId, Errno> {
        let checksum = BtrfsNode::compute_checksum(generation, &kind);
        for (idx, slot) in self.nodes.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(BtrfsNode {
                    generation,
                    checksum,
                    kind,
                });
                self.len = self.len.saturating_add(1);
                return Ok(NodeId(idx));
            }
        }
        Err(Errno::Enospc)
    }

    /// Allocates an empty leaf node.
    pub fn new_empty_leaf(&mut self, generation: u64) -> Result<NodeId, Errno> {
        self.alloc(
            generation,
            BtrfsNodeKind::Leaf {
                items: [None; BTREE_ORDER],
                count: 0,
            },
        )
    }

    /// Looks up `key` starting at `root_id`, verifying every visited node's checksum.
    pub fn lookup(&self, root_id: NodeId, key: BtrfsKey) -> Result<Option<BtrfsItem>, Errno> {
        let mut current = root_id;
        loop {
            let node = self.get(current).ok_or(Errno::Eio)?;
            if !node.verify_checksum() {
                return Err(Errno::Eio);
            }
            match &node.kind {
                BtrfsNodeKind::Leaf { items, count } => {
                    let found = items
                        .iter()
                        .take(*count)
                        .flatten()
                        .find(|item| item.key == key)
                        .copied();
                    return Ok(found);
                }
                BtrfsNodeKind::Internal {
                    keys,
                    children,
                    key_count,
                } => {
                    let mut child_idx = *key_count;
                    for (i, k) in keys.iter().take(*key_count).enumerate() {
                        if let Some(sep) = k
                            && key < *sep
                        {
                            child_idx = i;
                            break;
                        }
                    }
                    current = children
                        .get(child_idx)
                        .and_then(|c| *c)
                        .ok_or(Errno::Eio)?;
                }
            }
        }
    }

    /// Collects all live items under `root_id` into `out` in ascending key order.
    pub fn collect_items(
        &self,
        root_id: NodeId,
        out: &mut [BtrfsItem],
        written: &mut usize,
    ) -> Result<(), Errno> {
        let node = self.get(root_id).ok_or(Errno::Eio)?;
        if !node.verify_checksum() {
            return Err(Errno::Eio);
        }
        match &node.kind {
            BtrfsNodeKind::Leaf { items, count } => {
                for item in items.iter().take(*count).flatten() {
                    let slot = out.get_mut(*written).ok_or(Errno::Enospc)?;
                    *slot = *item;
                    *written = written.saturating_add(1);
                }
                Ok(())
            }
            BtrfsNodeKind::Internal {
                children,
                key_count,
                ..
            } => {
                let child_count = key_count.saturating_add(1);
                for child in children.iter().take(child_count).flatten() {
                    self.collect_items(*child, out, written)?;
                }
                Ok(())
            }
        }
    }

    /// Inserts or replaces `item` via copy-on-write, splitting full nodes and
    /// returning a new root `NodeId` while leaving `root_id` unchanged for snapshots.
    pub fn insert_cow(
        &mut self,
        root_id: NodeId,
        item: BtrfsItem,
        generation: u64,
    ) -> Result<NodeId, Errno> {
        match self.insert_recursive(root_id, item, generation)? {
            InsertOutcome::Updated(new_root) => Ok(new_root),
            InsertOutcome::Split(left, sep, right) => {
                let mut keys = [None; BTREE_ORDER];
                let mut children = [None; BTREE_ORDER + 1];
                if let Some(k0) = keys.get_mut(0) {
                    *k0 = Some(sep);
                }
                if let Some(c0) = children.get_mut(0) {
                    *c0 = Some(left);
                }
                if let Some(c1) = children.get_mut(1) {
                    *c1 = Some(right);
                }
                self.alloc(
                    generation,
                    BtrfsNodeKind::Internal {
                        keys,
                        children,
                        key_count: 1,
                    },
                )
            }
        }
    }

    fn insert_recursive(
        &mut self,
        node_id: NodeId,
        item: BtrfsItem,
        generation: u64,
    ) -> Result<InsertOutcome, Errno> {
        let node_snapshot = self.get(node_id).ok_or(Errno::Eio)?.clone();
        if !node_snapshot.verify_checksum() {
            return Err(Errno::Eio);
        }

        match node_snapshot.kind {
            BtrfsNodeKind::Leaf { items, count } => {
                // Gather existing items + new item into sorted slice of len <= BTREE_ORDER + 1.
                let mut tmp: [Option<BtrfsItem>; BTREE_ORDER + 1] = [None; BTREE_ORDER + 1];
                let mut len = 0usize;
                let mut replaced = false;
                for existing in items.iter().take(count).flatten() {
                    if existing.key == item.key {
                        if let Some(slot) = tmp.get_mut(len) {
                            *slot = Some(item);
                            len = len.saturating_add(1);
                            replaced = true;
                        }
                    } else if let Some(slot) = tmp.get_mut(len) {
                        *slot = Some(*existing);
                        len = len.saturating_add(1);
                    }
                }
                if !replaced && let Some(slot) = tmp.get_mut(len) {
                    *slot = Some(item);
                    len = len.saturating_add(1);
                }

                // Insertion sort by key.
                for i in 1..len {
                    let mut j = i;
                    while j > 0 {
                        let a = tmp.get(j.saturating_sub(1)).and_then(|x| *x).map(|x| x.key);
                        let b = tmp.get(j).and_then(|x| *x).map(|x| x.key);
                        if let (Some(ka), Some(kb)) = (a, b)
                            && ka > kb
                        {
                            tmp.swap(j.saturating_sub(1), j);
                            j = j.saturating_sub(1);
                        } else {
                            break;
                        }
                    }
                }

                if len <= BTREE_ORDER {
                    let mut next = [None; BTREE_ORDER];
                    for i in 0..len {
                        if let (Some(dst), Some(src)) = (next.get_mut(i), tmp.get(i)) {
                            *dst = *src;
                        }
                    }
                    let new_id = self.alloc(generation, BtrfsNodeKind::Leaf { items: next, count: len })?;
                    return Ok(InsertOutcome::Updated(new_id));
                }

                // Split deterministically at mid = len / 2.
                let mid = len / 2;
                let mut left_items = [None; BTREE_ORDER];
                let mut right_items = [None; BTREE_ORDER];
                for i in 0..mid {
                    if let (Some(dst), Some(src)) = (left_items.get_mut(i), tmp.get(i)) {
                        *dst = *src;
                    }
                }
                let right_count = len.saturating_sub(mid);
                for i in 0..right_count {
                    if let (Some(dst), Some(src)) =
                        (right_items.get_mut(i), tmp.get(mid.saturating_add(i)))
                    {
                        *dst = *src;
                    }
                }
                let sep = right_items
                    .first()
                    .and_then(|x| *x)
                    .map(|x| x.key)
                    .ok_or(Errno::Eio)?;
                let left_id = self.alloc(
                    generation,
                    BtrfsNodeKind::Leaf {
                        items: left_items,
                        count: mid,
                    },
                )?;
                let right_id = self.alloc(
                    generation,
                    BtrfsNodeKind::Leaf {
                        items: right_items,
                        count: right_count,
                    },
                )?;
                Ok(InsertOutcome::Split(left_id, sep, right_id))
            }
            BtrfsNodeKind::Internal {
                keys,
                children,
                key_count,
            } => {
                let mut child_idx = key_count;
                for (i, k) in keys.iter().take(key_count).enumerate() {
                    if let Some(sep) = k
                        && item.key < *sep
                    {
                        child_idx = i;
                        break;
                    }
                }
                let target_child = children
                    .get(child_idx)
                    .and_then(|c| *c)
                    .ok_or(Errno::Eio)?;

                match self.insert_recursive(target_child, item, generation)? {
                    InsertOutcome::Updated(new_child) => {
                        let mut next_children = children;
                        if let Some(slot) = next_children.get_mut(child_idx) {
                            *slot = Some(new_child);
                        }
                        let new_id = self.alloc(
                            generation,
                            BtrfsNodeKind::Internal {
                                keys,
                                children: next_children,
                                key_count,
                            },
                        )?;
                        Ok(InsertOutcome::Updated(new_id))
                    }
                    InsertOutcome::Split(left_child, promo_key, right_child) => {
                        let mut tmp_keys: [Option<BtrfsKey>; BTREE_ORDER + 1] =
                            [None; BTREE_ORDER + 1];
                        let mut tmp_children: [Option<NodeId>; BTREE_ORDER + 2] =
                            [None; BTREE_ORDER + 2];

                        for i in 0..child_idx {
                            if let (Some(d), Some(s)) = (tmp_keys.get_mut(i), keys.get(i)) {
                                *d = *s;
                            }
                            if let (Some(d), Some(s)) = (tmp_children.get_mut(i), children.get(i))
                            {
                                *d = *s;
                            }
                        }
                        if let Some(d) = tmp_keys.get_mut(child_idx) {
                            *d = Some(promo_key);
                        }
                        if let Some(d) = tmp_children.get_mut(child_idx) {
                            *d = Some(left_child);
                        }
                        if let Some(d) = tmp_children.get_mut(child_idx.saturating_add(1)) {
                            *d = Some(right_child);
                        }
                        for i in child_idx..key_count {
                            if let (Some(d), Some(s)) =
                                (tmp_keys.get_mut(i.saturating_add(1)), keys.get(i))
                            {
                                *d = *s;
                            }
                            if let (Some(d), Some(s)) = (
                                tmp_children.get_mut(i.saturating_add(2)),
                                children.get(i.saturating_add(1)),
                            ) {
                                *d = *s;
                            }
                        }

                        let new_key_count = key_count.saturating_add(1);
                        if new_key_count <= BTREE_ORDER {
                            let mut next_keys = [None; BTREE_ORDER];
                            let mut next_children = [None; BTREE_ORDER + 1];
                            for i in 0..new_key_count {
                                if let (Some(d), Some(s)) = (next_keys.get_mut(i), tmp_keys.get(i))
                                {
                                    *d = *s;
                                }
                            }
                            for i in 0..new_key_count.saturating_add(1) {
                                if let (Some(d), Some(s)) =
                                    (next_children.get_mut(i), tmp_children.get(i))
                                {
                                    *d = *s;
                                }
                            }
                            let new_id = self.alloc(
                                generation,
                                BtrfsNodeKind::Internal {
                                    keys: next_keys,
                                    children: next_children,
                                    key_count: new_key_count,
                                },
                            )?;
                            return Ok(InsertOutcome::Updated(new_id));
                        }

                        let mid = new_key_count / 2;
                        let up_key = tmp_keys
                            .get(mid)
                            .and_then(|k| *k)
                            .ok_or(Errno::Eio)?;
                        let mut left_keys = [None; BTREE_ORDER];
                        let mut left_children = [None; BTREE_ORDER + 1];
                        let mut right_keys = [None; BTREE_ORDER];
                        let mut right_children = [None; BTREE_ORDER + 1];

                        for i in 0..mid {
                            if let (Some(d), Some(s)) = (left_keys.get_mut(i), tmp_keys.get(i)) {
                                *d = *s;
                            }
                        }
                        for i in 0..mid.saturating_add(1) {
                            if let (Some(d), Some(s)) =
                                (left_children.get_mut(i), tmp_children.get(i))
                            {
                                *d = *s;
                            }
                        }
                        let right_key_count = new_key_count.saturating_sub(mid.saturating_add(1));
                        for i in 0..right_key_count {
                            if let (Some(d), Some(s)) = (
                                right_keys.get_mut(i),
                                tmp_keys.get(mid.saturating_add(1).saturating_add(i)),
                            ) {
                                *d = *s;
                            }
                        }
                        for i in 0..right_key_count.saturating_add(1) {
                            if let (Some(d), Some(s)) = (
                                right_children.get_mut(i),
                                tmp_children.get(mid.saturating_add(1).saturating_add(i)),
                            ) {
                                *d = *s;
                            }
                        }
                        let left_id = self.alloc(
                            generation,
                            BtrfsNodeKind::Internal {
                                keys: left_keys,
                                children: left_children,
                                key_count: mid,
                            },
                        )?;
                        let right_id = self.alloc(
                            generation,
                            BtrfsNodeKind::Internal {
                                keys: right_keys,
                                children: right_children,
                                key_count: right_key_count,
                            },
                        )?;
                        Ok(InsertOutcome::Split(left_id, up_key, right_id))
                    }
                }
            }
        }
    }

    /// Verifies checksums and key ordering on every live node in the pool.
    pub fn verify_all(&self) -> Result<(), Errno> {
        let mut observed = 0usize;
        for node in self.nodes.iter().flatten() {
            observed = observed.saturating_add(1);
            if !node.verify_checksum() {
                return Err(Errno::Eio);
            }
            match &node.kind {
                BtrfsNodeKind::Leaf { items, count } => {
                    if *count > BTREE_ORDER {
                        return Err(Errno::Einval);
                    }
                    for i in 1..*count {
                        let prev = items.get(i.saturating_sub(1)).and_then(|x| *x);
                        let cur = items.get(i).and_then(|x| *x);
                        if let (Some(p), Some(c)) = (prev, cur)
                            && p.key >= c.key
                        {
                            return Err(Errno::Einval);
                        }
                    }
                }
                BtrfsNodeKind::Internal {
                    keys, key_count, ..
                } => {
                    if *key_count > BTREE_ORDER {
                        return Err(Errno::Einval);
                    }
                    for i in 1..*key_count {
                        let prev = keys.get(i.saturating_sub(1)).and_then(|x| *x);
                        let cur = keys.get(i).and_then(|x| *x);
                        if let (Some(p), Some(c)) = (prev, cur)
                            && p >= c
                        {
                            return Err(Errno::Einval);
                        }
                    }
                }
            }
        }
        if observed != self.len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Folds the entire node pool into a `DeterministicHasher`.
    pub fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(u32::try_from(self.len).unwrap_or(0));
        for (idx, slot) in self.nodes.iter().enumerate() {
            if let Some(node) = slot {
                hasher.write_u32(u32::try_from(idx).unwrap_or(0));
                hasher.write_u64(node.generation);
                hasher.write_u64(node.checksum);
            }
        }
    }
}
