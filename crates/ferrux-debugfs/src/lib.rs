#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! Deterministic, fixed-capacity Linux `debugfs` (`fs/debugfs/`) virtual filesystem model.
//!
//! Designed for `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap execution with strict
//! workspace lint compliance: no panics, no unchecked indexing, and no unchecked arithmetic.

use ferrux_types::{DeterministicHasher, Errno, Gid, Uid};

/// Maximum length in bytes of a debugfs entry name or symlink target.
pub const MAX_NAME_LEN: usize = 64;
/// Maximum byte length of a debugfs blob entry.
pub const MAX_BLOB_LEN: usize = 256;
/// Default fixed node capacity for [`Debugfs`].
pub const DEFAULT_MAX_NODES: usize = 64;
/// Reserved node identifier for the debugfs root directory (`/`).
pub const ROOT_ID: DebugfsId = DebugfsId(1);

/// Unique non-zero identifier for a debugfs directory, file, or symlink node.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DebugfsId(pub u32);

impl DebugfsId {
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Kernel lockdown level enforced on debugfs access (`LOCKDOWN_DEBUGFS`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DebugfsLockdown {
    /// Normal mode-bit discretionary access control.
    Off = 0,
    /// Writes to debugfs files are denied with `Errno::Eperm` (even for root).
    Integrity = 1,
    /// Both reads and writes to debugfs files are denied with `Errno::Eperm` (even for root).
    Confidentiality = 2,
}

/// Typed payload stored by a debugfs entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DebugfsKind {
    Dir,
    U32(u32),
    U64(u64),
    Bool(bool),
    Blob {
        data: [u8; MAX_BLOB_LEN],
        len: usize,
    },
    Symlink {
        target: [u8; MAX_NAME_LEN],
        len: usize,
    },
}

impl DebugfsKind {
    const fn tag(&self) -> u8 {
        match self {
            Self::Dir => 0,
            Self::U32(_) => 1,
            Self::U64(_) => 2,
            Self::Bool(_) => 3,
            Self::Blob { .. } => 4,
            Self::Symlink { .. } => 5,
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct Node {
    id: DebugfsId,
    parent: Option<DebugfsId>,
    name: [u8; MAX_NAME_LEN],
    name_len: usize,
    mode: u16,
    uid: Uid,
    gid: Gid,
    kind: DebugfsKind,
}

impl Node {
    fn name_bytes(&self) -> &[u8] {
        self.name.get(..self.name_len).unwrap_or(&[])
    }
}

fn copy_name(src: &[u8]) -> Result<([u8; MAX_NAME_LEN], usize), Errno> {
    if src.is_empty() || src.len() > MAX_NAME_LEN {
        return Err(Errno::Einval);
    }
    if src.contains(&b'/') || src.contains(&0) {
        return Err(Errno::Einval);
    }
    let mut buf = [0u8; MAX_NAME_LEN];
    for (dst, &b) in buf.iter_mut().zip(src.iter()) {
        *dst = b;
    }
    Ok((buf, src.len()))
}

fn copy_target(src: &[u8]) -> Result<([u8; MAX_NAME_LEN], usize), Errno> {
    if src.is_empty() || src.len() > MAX_NAME_LEN || src.contains(&0) {
        return Err(Errno::Einval);
    }
    let mut buf = [0u8; MAX_NAME_LEN];
    for (dst, &b) in buf.iter_mut().zip(src.iter()) {
        *dst = b;
    }
    Ok((buf, src.len()))
}

fn copy_blob(src: &[u8]) -> Result<([u8; MAX_BLOB_LEN], usize), Errno> {
    if src.len() > MAX_BLOB_LEN {
        return Err(Errno::Enospc);
    }
    let mut buf = [0u8; MAX_BLOB_LEN];
    for (dst, &b) in buf.iter_mut().zip(src.iter()) {
        *dst = b;
    }
    Ok((buf, src.len()))
}

fn check_dac(
    mode: u16,
    owner_uid: Uid,
    owner_gid: Gid,
    uid: Uid,
    gid: Gid,
    write: bool,
) -> Result<(), Errno> {
    if uid.0 == 0 {
        return Ok(());
    }
    let shift = if uid == owner_uid {
        6u32
    } else if gid == owner_gid {
        3u32
    } else {
        0u32
    };
    let required = if write { 0o2u16 } else { 0o4u16 };
    if ((mode >> shift) & required) != 0 {
        Ok(())
    } else {
        Err(Errno::Eacces)
    }
}

/// Deterministic fixed-capacity `debugfs` tree.
#[derive(Debug)]
pub struct Debugfs<const MAX_NODES: usize = DEFAULT_MAX_NODES> {
    nodes: [Option<Node>; MAX_NODES],
    node_count: usize,
    next_id: u32,
    lockdown: DebugfsLockdown,
}

impl<const MAX_NODES: usize> Default for Debugfs<MAX_NODES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_NODES: usize> Debugfs<MAX_NODES> {
    /// Creates a new `debugfs` instance with a root directory at [`ROOT_ID`].
    #[must_use]
    pub const fn new() -> Self {
        let mut nodes: [Option<Node>; MAX_NODES] = [const { None }; MAX_NODES];
        let mut count = 0usize;
        if MAX_NODES > 0 {
            let mut root_name = [0u8; MAX_NAME_LEN];
            root_name[0] = b'/';
            nodes[0] = Some(Node {
                id: ROOT_ID,
                parent: None,
                name: root_name,
                name_len: 1,
                mode: 0o755,
                uid: Uid(0),
                gid: Gid(0),
                kind: DebugfsKind::Dir,
            });
            count = 1;
        }
        Self {
            nodes,
            node_count: count,
            next_id: 2,
            lockdown: DebugfsLockdown::Off,
        }
    }

    /// Returns the number of live nodes (including the root directory).
    #[must_use]
    pub const fn node_count(&self) -> usize {
        self.node_count
    }

    /// Returns the active [`DebugfsLockdown`] level.
    #[must_use]
    pub const fn lockdown(&self) -> DebugfsLockdown {
        self.lockdown
    }

    /// Monotonically raises the kernel lockdown level (`Off` -> `Integrity` -> `Confidentiality`).
    ///
    /// Attempting to lower the lockdown level returns `Err(Errno::Eperm)`.
    pub fn set_lockdown(&mut self, level: DebugfsLockdown) -> Result<(), Errno> {
        if (level as u8) < (self.lockdown as u8) {
            return Err(Errno::Eperm);
        }
        self.lockdown = level;
        Ok(())
    }

    fn enforce_lockdown(&self, write: bool) -> Result<(), Errno> {
        match self.lockdown {
            DebugfsLockdown::Off => Ok(()),
            DebugfsLockdown::Integrity => {
                if write {
                    Err(Errno::Eperm)
                } else {
                    Ok(())
                }
            }
            DebugfsLockdown::Confidentiality => Err(Errno::Eperm),
        }
    }

    fn find_index(&self, id: DebugfsId) -> Option<usize> {
        self.nodes
            .iter()
            .position(|slot| matches!(slot, Some(n) if n.id == id))
    }

    fn ensure_parent_dir(&self, parent: DebugfsId) -> Result<(), Errno> {
        let idx = self.find_index(parent).ok_or(Errno::Enoent)?;
        match self.nodes.get(idx).and_then(Option::as_ref) {
            Some(node) if matches!(node.kind, DebugfsKind::Dir) => Ok(()),
            Some(_) => Err(Errno::Enotdir),
            None => Err(Errno::Enoent),
        }
    }

    fn insert_node(
        &mut self,
        parent: DebugfsId,
        name: &[u8],
        mode: u16,
        uid: Uid,
        gid: Gid,
        kind: DebugfsKind,
    ) -> Result<DebugfsId, Errno> {
        self.ensure_parent_dir(parent)?;
        if self.lookup(parent, name).is_ok() {
            return Err(Errno::Eexist);
        }
        let (name_buf, name_len) = copy_name(name)?;
        let free_idx = self
            .nodes
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Enospc)?;
        let id = self.next_id;
        let next = id.checked_add(1).ok_or(Errno::Eoverflow)?;
        self.next_id = next;

        let new_id = DebugfsId(id);
        let slot = self.nodes.get_mut(free_idx).ok_or(Errno::Enospc)?;
        *slot = Some(Node {
            id: new_id,
            parent: Some(parent),
            name: name_buf,
            name_len,
            mode: mode & 0o777,
            uid,
            gid,
            kind,
        });
        self.node_count = self.node_count.saturating_add(1);
        Ok(new_id)
    }

    /// Creates a directory under `parent`.
    pub fn create_dir(
        &mut self,
        parent: DebugfsId,
        name: &[u8],
        mode: u16,
        uid: Uid,
        gid: Gid,
    ) -> Result<DebugfsId, Errno> {
        self.insert_node(parent, name, mode, uid, gid, DebugfsKind::Dir)
    }

    /// Creates a typed `u32` debugfs file under `parent`.
    pub fn create_u32(
        &mut self,
        parent: DebugfsId,
        name: &[u8],
        mode: u16,
        uid: Uid,
        gid: Gid,
        value: u32,
    ) -> Result<DebugfsId, Errno> {
        self.insert_node(parent, name, mode, uid, gid, DebugfsKind::U32(value))
    }

    /// Creates a typed `u64` debugfs file under `parent`.
    pub fn create_u64(
        &mut self,
        parent: DebugfsId,
        name: &[u8],
        mode: u16,
        uid: Uid,
        gid: Gid,
        value: u64,
    ) -> Result<DebugfsId, Errno> {
        self.insert_node(parent, name, mode, uid, gid, DebugfsKind::U64(value))
    }

    /// Creates a typed `bool` debugfs file under `parent`.
    pub fn create_bool(
        &mut self,
        parent: DebugfsId,
        name: &[u8],
        mode: u16,
        uid: Uid,
        gid: Gid,
        value: bool,
    ) -> Result<DebugfsId, Errno> {
        self.insert_node(parent, name, mode, uid, gid, DebugfsKind::Bool(value))
    }

    /// Creates a bounded binary blob debugfs file under `parent`.
    pub fn create_blob(
        &mut self,
        parent: DebugfsId,
        name: &[u8],
        mode: u16,
        uid: Uid,
        gid: Gid,
        initial: &[u8],
    ) -> Result<DebugfsId, Errno> {
        let (data, len) = copy_blob(initial)?;
        self.insert_node(
            parent,
            name,
            mode,
            uid,
            gid,
            DebugfsKind::Blob { data, len },
        )
    }

    /// Creates a symbolic link under `parent`.
    pub fn create_symlink(
        &mut self,
        parent: DebugfsId,
        name: &[u8],
        uid: Uid,
        gid: Gid,
        target: &[u8],
    ) -> Result<DebugfsId, Errno> {
        let (buf, len) = copy_target(target)?;
        self.insert_node(
            parent,
            name,
            0o777,
            uid,
            gid,
            DebugfsKind::Symlink { target: buf, len },
        )
    }

    /// Looks up a child entry by name within `parent`.
    pub fn lookup(&self, parent: DebugfsId, name: &[u8]) -> Result<DebugfsId, Errno> {
        self.ensure_parent_dir(parent)?;
        for node in self.nodes.iter().flatten() {
            if node.parent == Some(parent) && node.name_bytes() == name {
                return Ok(node.id);
            }
        }
        Err(Errno::Enoent)
    }

    /// Reads a `u32` entry, enforcing `LOCKDOWN_DEBUGFS` and DAC mode bits.
    pub fn read_u32(&self, id: DebugfsId, uid: Uid, gid: Gid) -> Result<u32, Errno> {
        self.enforce_lockdown(false)?;
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        let node = self
            .nodes
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        check_dac(node.mode, node.uid, node.gid, uid, gid, false)?;
        match node.kind {
            DebugfsKind::U32(v) => Ok(v),
            _ => Err(Errno::Einval),
        }
    }

    /// Writes a `u32` entry, enforcing `LOCKDOWN_DEBUGFS` and DAC mode bits.
    pub fn write_u32(
        &mut self,
        id: DebugfsId,
        uid: Uid,
        gid: Gid,
        value: u32,
    ) -> Result<(), Errno> {
        self.enforce_lockdown(true)?;
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        let node = self
            .nodes
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        check_dac(node.mode, node.uid, node.gid, uid, gid, true)?;
        match &mut node.kind {
            DebugfsKind::U32(v) => {
                *v = value;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Reads a `u64` entry, enforcing `LOCKDOWN_DEBUGFS` and DAC mode bits.
    pub fn read_u64(&self, id: DebugfsId, uid: Uid, gid: Gid) -> Result<u64, Errno> {
        self.enforce_lockdown(false)?;
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        let node = self
            .nodes
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        check_dac(node.mode, node.uid, node.gid, uid, gid, false)?;
        match node.kind {
            DebugfsKind::U64(v) => Ok(v),
            _ => Err(Errno::Einval),
        }
    }

    /// Writes a `u64` entry, enforcing `LOCKDOWN_DEBUGFS` and DAC mode bits.
    pub fn write_u64(
        &mut self,
        id: DebugfsId,
        uid: Uid,
        gid: Gid,
        value: u64,
    ) -> Result<(), Errno> {
        self.enforce_lockdown(true)?;
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        let node = self
            .nodes
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        check_dac(node.mode, node.uid, node.gid, uid, gid, true)?;
        match &mut node.kind {
            DebugfsKind::U64(v) => {
                *v = value;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Reads a `bool` entry, enforcing `LOCKDOWN_DEBUGFS` and DAC mode bits.
    pub fn read_bool(&self, id: DebugfsId, uid: Uid, gid: Gid) -> Result<bool, Errno> {
        self.enforce_lockdown(false)?;
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        let node = self
            .nodes
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        check_dac(node.mode, node.uid, node.gid, uid, gid, false)?;
        match node.kind {
            DebugfsKind::Bool(v) => Ok(v),
            _ => Err(Errno::Einval),
        }
    }

    /// Writes a `bool` entry, enforcing `LOCKDOWN_DEBUGFS` and DAC mode bits.
    pub fn write_bool(
        &mut self,
        id: DebugfsId,
        uid: Uid,
        gid: Gid,
        value: bool,
    ) -> Result<(), Errno> {
        self.enforce_lockdown(true)?;
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        let node = self
            .nodes
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        check_dac(node.mode, node.uid, node.gid, uid, gid, true)?;
        match &mut node.kind {
            DebugfsKind::Bool(v) => {
                *v = value;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Reads a blob entry into a slice, enforcing `LOCKDOWN_DEBUGFS` and DAC mode bits.
    pub fn read_blob(&self, id: DebugfsId, uid: Uid, gid: Gid) -> Result<&[u8], Errno> {
        self.enforce_lockdown(false)?;
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        let node = self
            .nodes
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        check_dac(node.mode, node.uid, node.gid, uid, gid, false)?;
        match &node.kind {
            DebugfsKind::Blob { data, len } => data.get(..*len).ok_or(Errno::Einval),
            _ => Err(Errno::Einval),
        }
    }

    /// Replaces the contents of a blob entry, enforcing `LOCKDOWN_DEBUGFS` and DAC mode bits.
    pub fn write_blob(
        &mut self,
        id: DebugfsId,
        uid: Uid,
        gid: Gid,
        src: &[u8],
    ) -> Result<(), Errno> {
        self.enforce_lockdown(true)?;
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        let node = self
            .nodes
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        check_dac(node.mode, node.uid, node.gid, uid, gid, true)?;
        let (data, len) = copy_blob(src)?;
        match &mut node.kind {
            DebugfsKind::Blob {
                data: dst,
                len: dst_len,
            } => {
                *dst = data;
                *dst_len = len;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Reads a symlink target path.
    pub fn read_symlink(&self, id: DebugfsId) -> Result<&[u8], Errno> {
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        let node = self
            .nodes
            .get(idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        match &node.kind {
            DebugfsKind::Symlink { target, len } => target.get(..*len).ok_or(Errno::Einval),
            _ => Err(Errno::Einval),
        }
    }

    /// Removes a single file, symlink, or empty directory (cannot remove [`ROOT_ID`]).
    pub fn remove(&mut self, id: DebugfsId) -> Result<(), Errno> {
        if id == ROOT_ID {
            return Err(Errno::Eperm);
        }
        let idx = self.find_index(id).ok_or(Errno::Enoent)?;
        for node in self.nodes.iter().flatten() {
            if node.parent == Some(id) {
                return Err(Errno::Ebusy);
            }
        }
        if let Some(slot) = self.nodes.get_mut(idx) {
            *slot = None;
            self.node_count = self.node_count.saturating_sub(1);
        }
        Ok(())
    }

    /// Recursively removes `id` and all descendant entries, returning the count removed.
    pub fn remove_recursive(&mut self, id: DebugfsId) -> Result<usize, Errno> {
        if id == ROOT_ID {
            return Err(Errno::Eperm);
        }
        if self.find_index(id).is_none() {
            return Err(Errno::Enoent);
        }
        let mut marked = [false; MAX_NODES];
        if let Some(root_idx) = self.find_index(id)
            && let Some(m) = marked.get_mut(root_idx)
        {
            *m = true;
        }
        let mut changed = true;
        while changed {
            changed = false;
            for (i, slot) in self.nodes.iter().enumerate() {
                let already = marked.get(i).copied().unwrap_or(true);
                if already {
                    continue;
                }
                if let Some(node) = slot
                    && let Some(parent_id) = node.parent
                    && let Some(p_idx) = self.find_index(parent_id)
                    && marked.get(p_idx).copied().unwrap_or(false)
                    && let Some(m) = marked.get_mut(i)
                {
                    *m = true;
                    changed = true;
                }
            }
        }
        let mut removed = 0usize;
        for (i, m) in marked.iter().enumerate() {
            if *m
                && let Some(slot) = self.nodes.get_mut(i)
                && slot.take().is_some()
            {
                removed = removed.saturating_add(1);
            }
        }
        self.node_count = self.node_count.saturating_sub(removed);
        Ok(removed)
    }

    /// Verifies structural invariants across the debugfs tree.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.node_count > MAX_NODES {
            return Err(Errno::Eoverflow);
        }
        let mut actual = 0usize;
        for node in self.nodes.iter().flatten() {
            actual = actual.saturating_add(1);
            if node.name_len == 0 || node.name_len > MAX_NAME_LEN {
                return Err(Errno::Einval);
            }
            if let Some(parent) = node.parent {
                if self.find_index(parent).is_none() {
                    return Err(Errno::Einval);
                }
            } else if node.id != ROOT_ID {
                return Err(Errno::Einval);
            }
            match node.kind {
                DebugfsKind::Blob { len, .. } if len > MAX_BLOB_LEN => return Err(Errno::Einval),
                DebugfsKind::Symlink { len, .. } if len == 0 || len > MAX_NAME_LEN => {
                    return Err(Errno::Einval);
                }
                _ => {}
            }
        }
        if actual != self.node_count {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the full debugfs state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u32(u32::from(self.lockdown as u8));
        h.write_u32(self.next_id);
        h.write_u64(u64::try_from(self.node_count).unwrap_or(0));
        for node in self.nodes.iter().flatten() {
            h.write_u32(node.id.raw());
            h.write_u32(node.parent.map_or(0, DebugfsId::raw));
            h.write_bytes(node.name_bytes());
            h.write_u32(u32::from(node.mode));
            h.write_u32(node.uid.0);
            h.write_u32(node.gid.0);
            h.write_u32(u32::from(node.kind.tag()));
            match &node.kind {
                DebugfsKind::Dir => {}
                DebugfsKind::U32(v) => h.write_u32(*v),
                DebugfsKind::U64(v) => h.write_u64(*v),
                DebugfsKind::Bool(v) => h.write_u32(u32::from(*v)),
                DebugfsKind::Blob { data, len } => {
                    h.write_u64(u64::try_from(*len).unwrap_or(0));
                    h.write_bytes(data.get(..*len).unwrap_or(&[]));
                }
                DebugfsKind::Symlink { target, len } => {
                    h.write_u64(u64::try_from(*len).unwrap_or(0));
                    h.write_bytes(target.get(..*len).unwrap_or(&[]));
                }
            }
        }
        h.finish()
    }
}
