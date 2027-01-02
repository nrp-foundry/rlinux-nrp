use ferrux_types::{DeterministicHasher, Errno};

use crate::rcu::MAX_CPUS;

/// Maximum distinct lock classes tracked by [`LockdepGraph`].
pub const MAX_LOCK_CLASSES: usize = 32;

/// Maximum nested lock acquisitions tracked per CPU.
pub const MAX_LOCK_DEPTH: usize = 16;

/// Opaque lock-class identifier (`0..MAX_LOCK_CLASSES`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LockClassId(pub u16);

impl LockClassId {
    #[must_use]
    pub const fn as_index(self) -> Option<usize> {
        let idx = self.0 as usize;
        if idx < MAX_LOCK_CLASSES {
            Some(idx)
        } else {
            None
        }
    }
}

/// Errors reported by [`LockdepGraph`] when validating lock ordering.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum LockdepError {
    InvalidCpu,
    InvalidClass,
    RecursiveLock {
        class: LockClassId,
    },
    CycleDetected {
        from: LockClassId,
        to: LockClassId,
    },
    InvalidRelease {
        expected: LockClassId,
        actual: LockClassId,
    },
    EmptyStack,
    DepthExceeded,
}

/// Deterministic `#![no_std]` lock-order dependency graph (`kernel/locking/lockdep.c`).
///
/// Tracks per-CPU held lock stacks and detects direct (`A -> A`) or transitive (`A -> B -> ... -> A`)
/// AB-BA deadlock cycles before committing new dependency edges.
#[derive(Debug, Clone)]
pub struct LockdepGraph {
    /// Adjacency bitmask matrix: bit `to` of `edges[from]` means `from` was acquired before `to`.
    edges: [u32; MAX_LOCK_CLASSES],
    held: [[Option<LockClassId>; MAX_LOCK_DEPTH]; MAX_CPUS],
    depth: [usize; MAX_CPUS],
}

impl Default for LockdepGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl LockdepGraph {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            edges: [0; MAX_LOCK_CLASSES],
            held: [[None; MAX_LOCK_DEPTH]; MAX_CPUS],
            depth: [0; MAX_CPUS],
        }
    }

    #[must_use]
    pub fn held_depth(&self, cpu: usize) -> usize {
        self.depth.get(cpu).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn has_edge(&self, from: LockClassId, to: LockClassId) -> bool {
        let (Some(fi), Some(ti)) = (from.as_index(), to.as_index()) else {
            return false;
        };
        let Some(&mask) = self.edges.get(fi) else {
            return false;
        };
        (mask & (1u32 << ti)) != 0
    }

    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.iter().map(|m| m.count_ones() as usize).sum()
    }

    /// Attempts to acquire `class` on `cpu`.
    ///
    /// - Rejects recursive locking (`RecursiveLock`).
    /// - Rejects any acquisition that would create a direct or transitive lock-order cycle
    ///   (`CycleDetected`) without mutating the graph or lock stack.
    /// - Otherwise records `held_class -> class` for all locks currently held on `cpu` and pushes
    ///   `class` onto `cpu`'s stack.
    pub fn acquire(&mut self, cpu: usize, class: LockClassId) -> Result<(), LockdepError> {
        if cpu >= MAX_CPUS {
            return Err(LockdepError::InvalidCpu);
        }
        let Some(new_idx) = class.as_index() else {
            return Err(LockdepError::InvalidClass);
        };
        let curr_depth = self
            .depth
            .get(cpu)
            .copied()
            .ok_or(LockdepError::InvalidCpu)?;
        if curr_depth >= MAX_LOCK_DEPTH {
            return Err(LockdepError::DepthExceeded);
        }

        // Reject recursive lock and validate all potential new edges before committing.
        let held_row = self.held.get(cpu).ok_or(LockdepError::InvalidCpu)?;
        for held_opt in held_row.iter().take(curr_depth) {
            let Some(prev) = *held_opt else {
                continue;
            };
            if prev == class {
                return Err(LockdepError::RecursiveLock { class });
            }
            if let Some(prev_idx) = prev.as_index()
                && self.reachable(new_idx, prev_idx)
            {
                return Err(LockdepError::CycleDetected {
                    from: prev,
                    to: class,
                });
            }
        }

        // Commit edges and push lock.
        for held_opt in held_row.iter().take(curr_depth) {
            if let Some(prev) = *held_opt
                && let Some(prev_idx) = prev.as_index()
                && let Some(mask) = self.edges.get_mut(prev_idx)
            {
                *mask |= 1u32 << new_idx;
            }
        }
        if let Some(slot) = self.held.get_mut(cpu).and_then(|r| r.get_mut(curr_depth)) {
            *slot = Some(class);
        }
        if let Some(d) = self.depth.get_mut(cpu) {
            *d = curr_depth.saturating_add(1);
        }
        Ok(())
    }

    /// Releases `class` on `cpu` in strict LIFO order.
    pub fn release(&mut self, cpu: usize, class: LockClassId) -> Result<(), LockdepError> {
        if cpu >= MAX_CPUS {
            return Err(LockdepError::InvalidCpu);
        }
        if class.as_index().is_none() {
            return Err(LockdepError::InvalidClass);
        }
        let curr_depth = self
            .depth
            .get(cpu)
            .copied()
            .ok_or(LockdepError::InvalidCpu)?;
        let Some(top_idx) = curr_depth.checked_sub(1) else {
            return Err(LockdepError::EmptyStack);
        };
        let top_lock = self
            .held
            .get(cpu)
            .and_then(|r| r.get(top_idx))
            .copied()
            .flatten()
            .ok_or(LockdepError::EmptyStack)?;
        if top_lock != class {
            return Err(LockdepError::InvalidRelease {
                expected: top_lock,
                actual: class,
            });
        }
        if let Some(slot) = self.held.get_mut(cpu).and_then(|r| r.get_mut(top_idx)) {
            *slot = None;
        }
        if let Some(d) = self.depth.get_mut(cpu) {
            *d = top_idx;
        }
        Ok(())
    }

    /// Verifies that the dependency graph contains no self-edges, no cycles, and that every CPU's
    /// held stack depth matches its non-empty prefix.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for from in 0..MAX_LOCK_CLASSES {
            let Some(&mask) = self.edges.get(from) else {
                continue;
            };
            if (mask & (1u32 << from)) != 0 {
                return Err(Errno::Einval);
            }
            for to in 0..MAX_LOCK_CLASSES {
                if (mask & (1u32 << to)) != 0 && self.reachable(to, from) {
                    return Err(Errno::Einval);
                }
            }
        }
        for cpu in 0..MAX_CPUS {
            let Some(&d) = self.depth.get(cpu) else {
                return Err(Errno::Einval);
            };
            if d > MAX_LOCK_DEPTH {
                return Err(Errno::Einval);
            }
            let Some(row) = self.held.get(cpu) else {
                return Err(Errno::Einval);
            };
            for (idx, slot) in row.iter().enumerate() {
                if idx < d && slot.is_none() {
                    return Err(Errno::Einval);
                }
                if idx >= d && slot.is_some() {
                    return Err(Errno::Einval);
                }
            }
        }
        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        for &mask in &self.edges {
            hasher.write_u32(mask);
        }
        for cpu in 0..MAX_CPUS {
            let d = self.depth.get(cpu).copied().unwrap_or(0);
            hasher.write_u32(u32::try_from(d).unwrap_or(0));
            if let Some(row) = self.held.get(cpu) {
                for lock in row.iter().take(d).flatten() {
                    hasher.write_u32(u32::from(lock.0));
                }
            }
        }
    }

    /// Iterative DFS checking whether `target` is reachable from `start` via recorded lock edges.
    fn reachable(&self, start: usize, target: usize) -> bool {
        if start == target {
            return true;
        }
        let mut visited: u32 = 1u32 << start;
        let mut stack = [0usize; MAX_LOCK_CLASSES];
        let mut sp: usize = 0;
        if let Some(slot) = stack.get_mut(sp) {
            *slot = start;
            sp = 1;
        }
        while let Some(next_sp) = sp.checked_sub(1) {
            sp = next_sp;
            let Some(&node) = stack.get(sp) else {
                break;
            };
            let Some(&adj) = self.edges.get(node) else {
                continue;
            };
            if (adj & (1u32 << target)) != 0 {
                return true;
            }
            for neighbor in 0..MAX_LOCK_CLASSES {
                let bit = 1u32 << neighbor;
                if (adj & bit) != 0 && (visited & bit) == 0 {
                    visited |= bit;
                    if let Some(slot) = stack.get_mut(sp) {
                        *slot = neighbor;
                        sp = sp.saturating_add(1);
                    }
                }
            }
        }
        false
    }
}
