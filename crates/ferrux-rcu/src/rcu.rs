use ferrux_types::{DeterministicHasher, Errno};

/// Maximum number of logical CPUs tracked in deterministic RCU/SMP state.
pub const MAX_CPUS: usize = 16;

/// Maximum number of pending or ready `call_rcu` callbacks held simultaneously.
pub const MAX_RCU_CALLBACKS: usize = 64;

/// Per-CPU quiescent-state and read-side critical section tracking (`kernel/rcu/tree.c`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RcuCpuState {
    pub online: bool,
    pub read_lock_depth: u32,
    pub quiescent_seen: bool,
    pub qs_count: u64,
    pub passed_gp_seq: u64,
}

impl Default for RcuCpuState {
    fn default() -> Self {
        Self::new(false)
    }
}

impl RcuCpuState {
    #[must_use]
    pub const fn new(online: bool) -> Self {
        Self {
            online,
            read_lock_depth: 0,
            quiescent_seen: false,
            qs_count: 0,
            passed_gp_seq: 0,
        }
    }
}

/// Deferred callback registered via `call_rcu` and released after `target_gp_seq` completes.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RcuCallback {
    pub id: u64,
    pub target_gp_seq: u64,
    pub cpu: usize,
}

/// Deterministic, `#![no_std]` RCU grace-period and callback batching engine (`kernel/rcu/`).
#[derive(Debug, Clone)]
pub struct RcuDomain {
    cpus: [RcuCpuState; MAX_CPUS],
    callbacks: [Option<RcuCallback>; MAX_RCU_CALLBACKS],
    gp_seq: u64,
    completed_gp_seq: u64,
    gp_active: bool,
    cb_len: usize,
}

impl Default for RcuDomain {
    fn default() -> Self {
        Self::new(1)
    }
}

impl RcuDomain {
    /// Creates an RCU domain with CPUs `0..online_cpus.min(MAX_CPUS)` initially online.
    #[must_use]
    pub const fn new(online_cpus: usize) -> Self {
        let mut cpus = [RcuCpuState::new(false); MAX_CPUS];
        let mut i = 0;
        while i < MAX_CPUS {
            if i < online_cpus {
                #[allow(clippy::indexing_slicing)]
                {
                    cpus[i].online = true;
                }
            }
            i = i.saturating_add(1);
        }
        Self {
            cpus,
            callbacks: [None; MAX_RCU_CALLBACKS],
            gp_seq: 0,
            completed_gp_seq: 0,
            gp_active: false,
            cb_len: 0,
        }
    }

    #[must_use]
    pub const fn current_gp_seq(&self) -> u64 {
        self.gp_seq
    }

    #[must_use]
    pub const fn completed_gp_seq(&self) -> u64 {
        self.completed_gp_seq
    }

    #[must_use]
    pub const fn is_gp_active(&self) -> bool {
        self.gp_active
    }

    #[must_use]
    pub const fn callback_count(&self) -> usize {
        self.cb_len
    }

    #[must_use]
    pub fn ready_callback_count(&self) -> usize {
        self.callbacks
            .iter()
            .flatten()
            .filter(|cb| cb.target_gp_seq <= self.completed_gp_seq)
            .count()
    }

    #[must_use]
    pub fn online_cpu_count(&self) -> usize {
        self.cpus.iter().filter(|c| c.online).count()
    }

    #[must_use]
    pub fn cpu_state(&self, cpu: usize) -> Option<RcuCpuState> {
        self.cpus.get(cpu).copied()
    }

    /// Marks `cpu` online or offline. Going offline is rejected while inside an RCU read-side
    /// critical section (`Errno::Ebusy`), and may complete an active grace period if all remaining
    /// online CPUs have reported quiescent states.
    pub fn set_cpu_online(&mut self, cpu: usize, online: bool) -> Result<bool, Errno> {
        let Some(state) = self.cpus.get_mut(cpu) else {
            return Err(Errno::Einval);
        };
        if !online && state.read_lock_depth > 0 {
            return Err(Errno::Ebusy);
        }
        state.online = online;
        if !online {
            state.quiescent_seen = false;
        }
        Ok(self.try_complete_grace_period())
    }

    /// Enters an RCU read-side critical section on `cpu` (`rcu_read_lock`).
    pub fn rcu_read_lock(&mut self, cpu: usize) -> Result<u32, Errno> {
        let Some(state) = self.cpus.get_mut(cpu) else {
            return Err(Errno::Einval);
        };
        if !state.online {
            return Err(Errno::Enodev);
        }
        state.read_lock_depth = state
            .read_lock_depth
            .checked_add(1)
            .ok_or(Errno::Eoverflow)?;
        Ok(state.read_lock_depth)
    }

    /// Exits an RCU read-side critical section on `cpu` (`rcu_read_unlock`).
    /// Returns `Err(Errno::Einval)` on mismatched unlock (`depth == 0`).
    pub fn rcu_read_unlock(&mut self, cpu: usize) -> Result<u32, Errno> {
        let Some(state) = self.cpus.get_mut(cpu) else {
            return Err(Errno::Einval);
        };
        if !state.online {
            return Err(Errno::Enodev);
        }
        state.read_lock_depth = state.read_lock_depth.checked_sub(1).ok_or(Errno::Einval)?;
        Ok(state.read_lock_depth)
    }

    /// Reports a quiescent state on `cpu` for the active grace period.
    ///
    /// Rejects with `Errno::Ebusy` if `cpu` is still inside an RCU read-side critical section.
    /// Returns `Ok(true)` if this report completed the active grace period.
    pub fn report_quiescent_state(&mut self, cpu: usize) -> Result<bool, Errno> {
        let gp_seq = self.gp_seq;
        let gp_active = self.gp_active;
        let Some(state) = self.cpus.get_mut(cpu) else {
            return Err(Errno::Einval);
        };
        if !state.online {
            return Err(Errno::Enodev);
        }
        if state.read_lock_depth > 0 {
            return Err(Errno::Ebusy);
        }
        state.qs_count = state.qs_count.saturating_add(1);
        if gp_active {
            state.quiescent_seen = true;
            state.passed_gp_seq = gp_seq;
            return Ok(self.try_complete_grace_period());
        }
        Ok(false)
    }

    /// Starts a new grace period if none is currently active.
    pub fn start_grace_period(&mut self) -> Result<u64, Errno> {
        if self.gp_active {
            return Ok(self.gp_seq);
        }
        if self.online_cpu_count() == 0 {
            return Err(Errno::Enodev);
        }
        self.gp_seq = self.gp_seq.checked_add(1).ok_or(Errno::Eoverflow)?;
        self.gp_active = true;
        for cpu in &mut self.cpus {
            cpu.quiescent_seen = false;
        }
        Ok(self.gp_seq)
    }

    /// Registers a deferred callback (`call_rcu`) targeting the grace period that must complete
    /// before the callback may be invoked. Automatically starts a grace period if idle.
    pub fn call_rcu(&mut self, cpu: usize, callback_id: u64) -> Result<u64, Errno> {
        let Some(state) = self.cpus.get(cpu) else {
            return Err(Errno::Einval);
        };
        if !state.online {
            return Err(Errno::Enodev);
        }
        let target_gp = if self.gp_active {
            self.gp_seq
        } else {
            self.start_grace_period()?
        };
        let slot = self
            .callbacks
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Errno::Enomem)?;
        *slot = Some(RcuCallback {
            id: callback_id,
            target_gp_seq: target_gp,
            cpu,
        });
        self.cb_len = self.cb_len.saturating_add(1);
        Ok(target_gp)
    }

    /// Returns `true` when all CPUs have passed through a quiescent state for `target_gp_seq`.
    #[must_use]
    pub const fn synchronize_rcu_is_complete(&self, target_gp_seq: u64) -> bool {
        target_gp_seq <= self.completed_gp_seq
    }

    /// Drains ready callbacks (`target_gp_seq <= completed_gp_seq`) in canonical
    /// `(target_gp_seq, id)` order into `out`, returning the count drained.
    pub fn drain_ready_callbacks(&mut self, out: &mut [u64]) -> usize {
        let mut drained = 0usize;
        while drained < out.len() {
            let best_idx = self
                .callbacks
                .iter()
                .enumerate()
                .filter_map(|(idx, slot)| {
                    let cb = (*slot)?;
                    (cb.target_gp_seq <= self.completed_gp_seq)
                        .then_some((idx, (cb.target_gp_seq, cb.id)))
                })
                .min_by_key(|&(_, order)| order)
                .map(|(idx, _)| idx);

            let Some(idx) = best_idx else {
                break;
            };
            let Some(slot) = self.callbacks.get_mut(idx) else {
                break;
            };
            let Some(cb) = slot.take() else {
                break;
            };
            self.cb_len = self.cb_len.saturating_sub(1);
            if let Some(dst) = out.get_mut(drained) {
                *dst = cb.id;
            }
            drained = drained.saturating_add(1);
        }
        drained
    }

    /// Formal invariant check over RCU grace-period state, CPU flags, and callback queue bounds.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.completed_gp_seq > self.gp_seq {
            return Err(Errno::Einval);
        }
        if self.gp_active && self.completed_gp_seq.saturating_add(1) != self.gp_seq {
            return Err(Errno::Einval);
        }
        if !self.gp_active && self.completed_gp_seq != self.gp_seq {
            return Err(Errno::Einval);
        }
        for c in &self.cpus {
            if !c.online && c.read_lock_depth > 0 {
                return Err(Errno::Einval);
            }
            if c.passed_gp_seq > self.gp_seq {
                return Err(Errno::Einval);
            }
        }
        let mut live_cbs = 0usize;
        for cb in self.callbacks.iter().flatten() {
            live_cbs = live_cbs.saturating_add(1);
            if cb.cpu >= MAX_CPUS || cb.target_gp_seq == 0 || cb.target_gp_seq > self.gp_seq {
                return Err(Errno::Einval);
            }
        }
        if live_cbs != self.cb_len {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.gp_seq);
        hasher.write_u64(self.completed_gp_seq);
        hasher.write_u32(u32::from(self.gp_active));
        hasher.write_u32(u32::try_from(self.cb_len).unwrap_or(0));
        for (idx, c) in self.cpus.iter().enumerate() {
            hasher.write_u32(u32::try_from(idx).unwrap_or(0));
            hasher.write_u32(u32::from(c.online));
            hasher.write_u32(c.read_lock_depth);
            hasher.write_u32(u32::from(c.quiescent_seen));
            hasher.write_u64(c.qs_count);
            hasher.write_u64(c.passed_gp_seq);
        }
        for cb in self.callbacks.iter().flatten() {
            hasher.write_u64(cb.id);
            hasher.write_u64(cb.target_gp_seq);
            hasher.write_u32(u32::try_from(cb.cpu).unwrap_or(0));
        }
    }

    fn try_complete_grace_period(&mut self) -> bool {
        if !self.gp_active {
            return false;
        }
        let mut saw_online = false;
        for c in &self.cpus {
            if c.online {
                saw_online = true;
                if !c.quiescent_seen {
                    return false;
                }
            }
        }
        if !saw_online {
            return false;
        }
        self.completed_gp_seq = self.gp_seq;
        self.gp_active = false;
        true
    }
}
