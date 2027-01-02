//! Deterministic Linux OverlayFS (`fs/overlayfs/`) implementation.
//!
//! Models `lower` (read-only stack), `upper` (read-write), and `work` (staging)
//! layers with deterministic lookup precedence, copy-up on write via `work`,
//! whiteout char-device tombstones (`c 0/0`), opaque directories
//! (`trusted.overlay.opaque`), merged `readdir` deduplication, invariants, and
//! state hashing.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod layer;

pub use layer::{
    EntryKind, LayerEntry, MAX_FILE_BYTES, MAX_LAYER_ENTRIES, MAX_PATH_LEN, NormPath, OverlayLayer,
    OverlayStat, S_IFCHR, S_IFDIR, S_IFLNK, S_IFREG, base_name, normalize_path, parent_dir,
};

use ferrux_types::{DeterministicHasher, Errno};

/// Maximum number of read-only lower layers stacked beneath `upper`.
pub const MAX_LOWER_LAYERS: usize = 4;

/// Maximum number of entries returned by a single merged [`OverlayFs::readdir`] call.
pub const MAX_READDIR_ENTRIES: usize = 64;

/// Identifies which layer supplied a resolved entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum LayerOrigin {
    Upper,
    Lower(usize),
}

/// Resolution metadata returned by [`OverlayFs::lookup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupHit {
    pub origin: LayerOrigin,
    pub stat: OverlayStat,
}

/// Single deduplicated entry produced by [`OverlayFs::readdir`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ReaddirEntry {
    pub name: [u8; MAX_PATH_LEN],
    pub name_len: usize,
    pub origin: LayerOrigin,
    pub is_dir: bool,
}

impl ReaddirEntry {
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        self.name.get(..self.name_len).unwrap_or(&[])
    }
}

/// Cumulative OverlayFS operation telemetry.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct OverlayStats {
    pub lookups: u64,
    pub copy_ups: u64,
    pub work_stages: u64,
    pub whiteouts_created: u64,
    pub opaque_dirs_created: u64,
}

/// Deterministic OverlayFS mount combining `upper`, `work`, and stacked `lower` layers.
#[derive(Debug, Clone)]
pub struct OverlayFs {
    upper: OverlayLayer,
    work: OverlayLayer,
    lowers: [Option<OverlayLayer>; MAX_LOWER_LAYERS],
    lower_count: usize,
    stats: OverlayStats,
}

impl Default for OverlayFs {
    fn default() -> Self {
        Self::new()
    }
}

impl OverlayFs {
    /// Creates a new OverlayFS mount with an empty `upper`, clean `work`, and no lower layers.
    #[must_use]
    pub fn new() -> Self {
        Self {
            upper: OverlayLayer::new(),
            work: OverlayLayer::empty_work(),
            lowers: [const { None }; MAX_LOWER_LAYERS],
            lower_count: 0,
            stats: OverlayStats::default(),
        }
    }

    /// Pushes a read-only lower layer onto the bottom of the lower stack.
    /// Earlier layers have higher lookup precedence (`lower[0]` > `lower[1]` > ...).
    pub fn push_lower(&mut self, layer: OverlayLayer) -> Result<usize, Errno> {
        let idx = self.lower_count;
        let slot = self.lowers.get_mut(idx).ok_or(Errno::Enospc)?;
        *slot = Some(layer);
        self.lower_count = self.lower_count.saturating_add(1);
        Ok(idx)
    }

    #[must_use]
    pub const fn lower_count(&self) -> usize {
        self.lower_count
    }

    #[must_use]
    pub const fn upper(&self) -> &OverlayLayer {
        &self.upper
    }

    #[must_use]
    pub const fn work(&self) -> &OverlayLayer {
        &self.work
    }

    #[must_use]
    pub const fn stats(&self) -> OverlayStats {
        self.stats
    }

    #[must_use]
    pub fn lower(&self, idx: usize) -> Option<&OverlayLayer> {
        self.lowers.get(idx).and_then(Option::as_ref)
    }

    /// Returns `true` if any strict ancestor of `path` is marked `opaque` in `layer`,
    /// blocking lower layers from contributing entries beneath that ancestor.
    fn has_opaque_ancestor(layer: &OverlayLayer, path: &[u8]) -> bool {
        if path == b"/" {
            return false;
        }
        // Check root first.
        if matches!(
            layer.get(b"/").map(|e| &e.kind),
            Some(EntryKind::Dir { opaque: true })
        ) {
            return true;
        }
        for (idx, &b) in path.iter().enumerate() {
            if b == b'/' && idx > 0 {
                let prefix = path.get(..idx).unwrap_or(b"/");
                if matches!(
                    layer.get(prefix).map(|e| &e.kind),
                    Some(EntryKind::Dir { opaque: true })
                ) {
                    return true;
                }
            }
        }
        false
    }

    /// Returns `true` if any strict ancestor of `path` is a whiteout in `layer`.
    fn has_whiteout_ancestor(layer: &OverlayLayer, path: &[u8]) -> bool {
        for (idx, &b) in path.iter().enumerate() {
            if b == b'/' && idx > 0 {
                let prefix = path.get(..idx).unwrap_or(b"/");
                if matches!(
                    layer.get(prefix).map(|e| &e.kind),
                    Some(EntryKind::Whiteout)
                ) {
                    return true;
                }
            }
        }
        false
    }

    /// Internal lookup returning `(LayerOrigin, &LayerEntry)` respecting whiteouts
    /// and opaque ancestor boundaries.
    fn lookup_raw(&self, path: &[u8]) -> Option<(LayerOrigin, &LayerEntry)> {
        if let Some(entry) = self.upper.get(path) {
            return match entry.kind {
                EntryKind::Whiteout => None,
                _ => Some((LayerOrigin::Upper, entry)),
            };
        }
        if Self::has_whiteout_ancestor(&self.upper, path)
            || Self::has_opaque_ancestor(&self.upper, path)
        {
            return None;
        }
        for (idx, slot) in self.lowers.iter().take(self.lower_count).enumerate() {
            if let Some(lower) = slot {
                if let Some(entry) = lower.get(path) {
                    return match entry.kind {
                        EntryKind::Whiteout => None,
                        _ => Some((LayerOrigin::Lower(idx), entry)),
                    };
                }
                if Self::has_whiteout_ancestor(lower, path)
                    || Self::has_opaque_ancestor(lower, path)
                {
                    return None;
                }
            }
        }
        None
    }

    /// Returns `true` if `path` exists in any lower layer (ignoring `upper`).
    fn exists_in_lower(&self, path: &[u8]) -> bool {
        for lower in self.lowers.iter().take(self.lower_count).flatten() {
            if let Some(entry) = lower.get(path) {
                return !matches!(entry.kind, EntryKind::Whiteout);
            }
            if Self::has_whiteout_ancestor(lower, path) || Self::has_opaque_ancestor(lower, path) {
                return false;
            }
        }
        false
    }

    /// Deterministic lookup across `upper` and the read-only `lower` stack.
    pub fn lookup(&mut self, path: &[u8]) -> Result<LookupHit, Errno> {
        let norm = normalize_path(path)?;
        self.stats.lookups = self.stats.lookups.saturating_add(1);
        let (origin, entry) = self.lookup_raw(norm.as_bytes()).ok_or(Errno::Enoent)?;
        Ok(LookupHit {
            origin,
            stat: entry.to_stat(),
        })
    }

    /// Returns deterministic `stat` metadata for `path`.
    pub fn stat(&mut self, path: &[u8]) -> Result<OverlayStat, Errno> {
        Ok(self.lookup(path)?.stat)
    }

    /// Reads bytes from a regular file at `offset` into `out`.
    pub fn read_file(&self, path: &[u8], offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let norm = normalize_path(path)?;
        let (_, entry) = self.lookup_raw(norm.as_bytes()).ok_or(Errno::Enoent)?;
        let (data, len) = match &entry.kind {
            EntryKind::Regular { data, len } => (data, *len),
            EntryKind::Dir { .. } => return Err(Errno::Eisdir),
            EntryKind::Symlink { .. } | EntryKind::Whiteout => return Err(Errno::Einval),
        };
        if offset >= len || out.is_empty() {
            return Ok(0);
        }
        let avail = len.saturating_sub(offset).min(out.len());
        let end = offset.saturating_add(avail);
        if let (Some(src), Some(dst)) = (data.get(offset..end), out.get_mut(..avail)) {
            dst.copy_from_slice(src);
            Ok(avail)
        } else {
            Ok(0)
        }
    }

    /// Ensures all ancestor directories of `path` exist in `upper`.
    fn ensure_upper_parents(&mut self, path: &[u8]) -> Result<(), Errno> {
        for (idx, &b) in path.iter().enumerate() {
            if b == b'/' && idx > 0 {
                let prefix = path.get(..idx).unwrap_or(b"/");
                if self.upper.get(prefix).is_none() {
                    let _ = self.upper.put_dir(prefix, 0o755, false)?;
                }
            }
        }
        Ok(())
    }

    /// Performs copy-up from `lower` into `upper` staged atomically through `work`.
    fn copy_up_if_needed(&mut self, path: &[u8]) -> Result<(), Errno> {
        if let Some(existing) = self.upper.get(path) {
            return if matches!(existing.kind, EntryKind::Whiteout) {
                Err(Errno::Enoent)
            } else {
                Ok(())
            };
        }
        let (origin, entry_clone) = match self.lookup_raw(path) {
            Some((orig, e)) => (orig, e.clone()),
            None => return Err(Errno::Enoent),
        };
        if matches!(origin, LayerOrigin::Upper) {
            return Ok(());
        }

        // Stage into `work` first (mirrors Linux `ovl_copy_up_workdir`).
        self.work.clear();
        let _ = self.work.upsert(path, entry_clone.mode, entry_clone.kind)?;
        self.stats.work_stages = self.stats.work_stages.saturating_add(1);

        // Ensure parent dirs exist in upper, then atomically commit staged entry.
        self.ensure_upper_parents(path)?;
        if let Some(staged) = self.work.remove(path) {
            let _ = self.upper.upsert(path, staged.mode, staged.kind)?;
            self.stats.copy_ups = self.stats.copy_ups.saturating_add(1);
        }
        self.work.clear();
        Ok(())
    }

    /// Creates a new empty regular file in `upper`, clearing any whiteout at `path`.
    pub fn create_file(&mut self, path: &[u8], mode: u16) -> Result<(), Errno> {
        let norm = normalize_path(path)?;
        let np = norm.as_bytes();
        if let Some(existing) = self.upper.get(np)
            && !matches!(existing.kind, EntryKind::Whiteout)
        {
            return Err(Errno::Eexist);
        }
        if self.upper.get(np).is_none() && self.exists_in_lower(np) {
            return Err(Errno::Eexist);
        }
        self.ensure_upper_parents(np)?;
        let _ = self.upper.put_file(np, mode, &[])?;
        Ok(())
    }

    /// Writes `data` at `offset` in `path`, triggering copy-up via `work` if the
    /// file currently resides only in a read-only `lower` layer.
    pub fn write_file(&mut self, path: &[u8], offset: usize, data: &[u8]) -> Result<usize, Errno> {
        let norm = normalize_path(path)?;
        let np = norm.as_bytes();
        self.copy_up_if_needed(np)?;

        let entry = self.upper.get_mut(np).ok_or(Errno::Enoent)?;
        let (buf, len) = match &mut entry.kind {
            EntryKind::Regular { data, len } => (data, len),
            EntryKind::Dir { .. } => return Err(Errno::Eisdir),
            EntryKind::Symlink { .. } | EntryKind::Whiteout => return Err(Errno::Einval),
        };
        if data.is_empty() {
            return Ok(0);
        }
        if offset >= MAX_FILE_BYTES {
            return Err(Errno::Enospc);
        }
        let avail = MAX_FILE_BYTES.saturating_sub(offset).min(data.len());
        let end = offset.saturating_add(avail);
        if let (Some(dst), Some(src)) = (buf.get_mut(offset..end), data.get(..avail)) {
            dst.copy_from_slice(src);
            if end > *len {
                *len = end;
            }
            Ok(avail)
        } else {
            Err(Errno::Enospc)
        }
    }

    /// Truncates or extends a regular file to `new_len`, copying up if needed.
    pub fn truncate_file(&mut self, path: &[u8], new_len: usize) -> Result<(), Errno> {
        if new_len > MAX_FILE_BYTES {
            return Err(Errno::Enospc);
        }
        let norm = normalize_path(path)?;
        let np = norm.as_bytes();
        self.copy_up_if_needed(np)?;

        let entry = self.upper.get_mut(np).ok_or(Errno::Enoent)?;
        let (buf, len) = match &mut entry.kind {
            EntryKind::Regular { data, len } => (data, len),
            EntryKind::Dir { .. } => return Err(Errno::Eisdir),
            EntryKind::Symlink { .. } | EntryKind::Whiteout => return Err(Errno::Einval),
        };
        if new_len < *len
            && let Some(tail) = buf.get_mut(new_len..*len)
        {
            tail.fill(0);
        }
        *len = new_len;
        Ok(())
    }

    /// Creates a directory in `upper`.
    ///
    /// Per Linux OverlayFS semantics, creating a directory over an existing `upper`
    /// whiteout marks the new directory as `opaque` so stale lower children stay hidden.
    pub fn mkdir(&mut self, path: &[u8], mode: u16) -> Result<bool, Errno> {
        let norm = normalize_path(path)?;
        let np = norm.as_bytes();
        let over_whiteout = matches!(
            self.upper.get(np).map(|e| &e.kind),
            Some(EntryKind::Whiteout)
        );
        if !over_whiteout && self.lookup_raw(np).is_some() {
            return Err(Errno::Eexist);
        }
        self.ensure_upper_parents(np)?;
        let _ = self.upper.put_dir(np, mode, over_whiteout)?;
        if over_whiteout {
            self.stats.opaque_dirs_created = self.stats.opaque_dirs_created.saturating_add(1);
        }
        Ok(over_whiteout)
    }

    /// Sets or clears the `trusted.overlay.opaque` flag on a directory (copying up if needed).
    pub fn set_opaque(&mut self, path: &[u8], opaque: bool) -> Result<(), Errno> {
        let norm = normalize_path(path)?;
        let np = norm.as_bytes();
        self.copy_up_if_needed(np)?;
        let entry = self.upper.get_mut(np).ok_or(Errno::Enoent)?;
        match &mut entry.kind {
            EntryKind::Dir { opaque: flag } => {
                *flag = opaque;
                if opaque {
                    self.stats.opaque_dirs_created =
                        self.stats.opaque_dirs_created.saturating_add(1);
                }
                Ok(())
            }
            _ => Err(Errno::Enotdir),
        }
    }

    /// Unlinks a non-directory entry, placing a whiteout tombstone in `upper`
    /// if a lower layer still holds an entry at `path`.
    pub fn unlink(&mut self, path: &[u8]) -> Result<(), Errno> {
        let norm = normalize_path(path)?;
        let np = norm.as_bytes();
        let (_, entry) = self.lookup_raw(np).ok_or(Errno::Enoent)?;
        if matches!(entry.kind, EntryKind::Dir { .. }) {
            return Err(Errno::Eisdir);
        }
        let in_lower = self.exists_in_lower(np);
        let _ = self.upper.remove(np);
        if in_lower {
            self.ensure_upper_parents(np)?;
            let _ = self.upper.put_whiteout(np)?;
            self.stats.whiteouts_created = self.stats.whiteouts_created.saturating_add(1);
        }
        Ok(())
    }

    /// Removes an empty directory (merged view), placing a whiteout tombstone in
    /// `upper` if any lower layer contains the directory.
    pub fn rmdir(&mut self, path: &[u8]) -> Result<(), Errno> {
        let norm = normalize_path(path)?;
        let np = norm.as_bytes();
        if np == b"/" {
            return Err(Errno::Ebusy);
        }
        let (_, entry) = self.lookup_raw(np).ok_or(Errno::Enoent)?;
        if !matches!(entry.kind, EntryKind::Dir { .. }) {
            return Err(Errno::Enotdir);
        }
        let mut scratch = [ReaddirEntry {
            name: [0u8; MAX_PATH_LEN],
            name_len: 0,
            origin: LayerOrigin::Upper,
            is_dir: false,
        }; MAX_READDIR_ENTRIES];
        let count = self.readdir(np, &mut scratch)?;
        if count > 0 {
            return Err(Errno::Ebusy);
        }
        let in_lower = self.exists_in_lower(np);
        let _ = self.upper.remove(np);
        if in_lower {
            self.ensure_upper_parents(np)?;
            let _ = self.upper.put_whiteout(np)?;
            self.stats.whiteouts_created = self.stats.whiteouts_created.saturating_add(1);
        }
        Ok(())
    }

    /// Produces a deduplicated, whiteout-filtered, opaque-aware, lexicographically
    /// sorted directory listing across `upper` and visible `lower` layers.
    pub fn readdir(&self, dir_path: &[u8], out: &mut [ReaddirEntry]) -> Result<usize, Errno> {
        let norm = normalize_path(dir_path)?;
        let dp = norm.as_bytes();
        let (_, dir_entry) = self.lookup_raw(dp).ok_or(Errno::Enoent)?;
        if !matches!(dir_entry.kind, EntryKind::Dir { .. }) {
            return Err(Errno::Enotdir);
        }

        let mut collected = [ReaddirEntry {
            name: [0u8; MAX_PATH_LEN],
            name_len: 0,
            origin: LayerOrigin::Upper,
            is_dir: false,
        }; MAX_READDIR_ENTRIES];
        let mut hidden: [[u8; MAX_PATH_LEN]; MAX_READDIR_ENTRIES] =
            [[0u8; MAX_PATH_LEN]; MAX_READDIR_ENTRIES];
        let mut hidden_lens = [0usize; MAX_READDIR_ENTRIES];
        let mut collected_len = 0usize;
        let mut hidden_len = 0usize;

        let mut visit_layer = |layer: &OverlayLayer, origin: LayerOrigin| -> bool {
            for entry in layer.iter() {
                let ep = entry.path_bytes();
                if ep == b"/" || parent_dir(ep) != dp {
                    continue;
                }
                let name = base_name(ep);
                if name.is_empty() {
                    continue;
                }
                if matches!(entry.kind, EntryKind::Whiteout) {
                    if !contains_name(&hidden, &hidden_lens, hidden_len, name)
                        && hidden_len < MAX_READDIR_ENTRIES
                        && let (Some(dst), Some(len_slot)) =
                            (hidden.get_mut(hidden_len), hidden_lens.get_mut(hidden_len))
                    {
                        for (d, &b) in dst.iter_mut().zip(name.iter()) {
                            *d = b;
                        }
                        *len_slot = name.len();
                        hidden_len = hidden_len.saturating_add(1);
                    }
                    continue;
                }
                if contains_name(&hidden, &hidden_lens, hidden_len, name) {
                    continue;
                }
                if collected
                    .iter()
                    .take(collected_len)
                    .any(|e| e.name_bytes() == name)
                {
                    continue;
                }
                if collected_len < MAX_READDIR_ENTRIES
                    && let Some(slot) = collected.get_mut(collected_len)
                {
                    let mut nbuf = [0u8; MAX_PATH_LEN];
                    for (d, &b) in nbuf.iter_mut().zip(name.iter()) {
                        *d = b;
                    }
                    *slot = ReaddirEntry {
                        name: nbuf,
                        name_len: name.len(),
                        origin,
                        is_dir: matches!(entry.kind, EntryKind::Dir { .. }),
                    };
                    collected_len = collected_len.saturating_add(1);
                }
            }
            // Stop descending if this layer marks `dir_path` as opaque.
            matches!(
                layer.get(dp).map(|e| &e.kind),
                Some(EntryKind::Dir { opaque: true })
            )
        };

        let stop = visit_layer(&self.upper, LayerOrigin::Upper);
        if !stop {
            for (idx, slot) in self.lowers.iter().take(self.lower_count).enumerate() {
                if let Some(lower) = slot
                    && visit_layer(lower, LayerOrigin::Lower(idx))
                {
                    break;
                }
            }
        }

        // Deterministic insertion sort by name bytes.
        for i in 1..collected_len {
            let mut j = i;
            while j > 0 {
                let prev = collected
                    .get(j.saturating_sub(1))
                    .map(ReaddirEntry::name_bytes);
                let cur = collected.get(j).map(ReaddirEntry::name_bytes);
                if let (Some(p), Some(c)) = (prev, cur)
                    && p > c
                {
                    collected.swap(j.saturating_sub(1), j);
                    j = j.saturating_sub(1);
                } else {
                    break;
                }
            }
        }

        let copy_n = collected_len.min(out.len());
        if let (Some(src), Some(dst)) = (collected.get(..copy_n), out.get_mut(..copy_n)) {
            dst.copy_from_slice(src);
        }
        Ok(copy_n)
    }

    /// Verifies invariants across `upper`, `work` (must be empty when quiescent), and all `lower` layers.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        self.upper.verify_invariants()?;
        self.work.verify_invariants()?;
        if !self.work.is_empty() {
            return Err(Errno::Ebusy);
        }
        for slot in self.lowers.iter().take(self.lower_count) {
            if let Some(lower) = slot {
                lower.verify_invariants()?;
            } else {
                return Err(Errno::Einval);
            }
        }
        Ok(())
    }

    /// Folds the entire OverlayFS state (layers + telemetry) into a `DeterministicHasher`.
    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        self.upper.hash_into(hasher);
        self.work.hash_into(hasher);
        hasher.write_u32(u32::try_from(self.lower_count).unwrap_or(0));
        for lower in self.lowers.iter().take(self.lower_count).flatten() {
            lower.hash_into(hasher);
        }
        hasher.write_u64(self.stats.lookups);
        hasher.write_u64(self.stats.copy_ups);
        hasher.write_u64(self.stats.work_stages);
        hasher.write_u64(self.stats.whiteouts_created);
        hasher.write_u64(self.stats.opaque_dirs_created);
    }
}

fn contains_name(
    names: &[[u8; MAX_PATH_LEN]; MAX_READDIR_ENTRIES],
    lens: &[usize; MAX_READDIR_ENTRIES],
    count: usize,
    target: &[u8],
) -> bool {
    for i in 0..count {
        if let (Some(buf), Some(&l)) = (names.get(i), lens.get(i))
            && buf.get(..l) == Some(target)
        {
            return true;
        }
    }
    false
}
