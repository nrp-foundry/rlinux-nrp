// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency
//! model of the Linux workqueue and kthread subsystems (`kernel/workqueue.c`,
//! `kernel/kthread.c`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, LogicalTick};

/// Maximum length in bytes for kthread, worker, and workqueue names.
pub const MAX_NAME_LEN: usize = 32;

/// Unique identifier for a workqueue.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkqueueId(pub u32);

/// Unique identifier for a queued, delayed, running, or retired work item.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkId(pub u32);

/// Unique identifier for a worker pool entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkerId(pub u32);

/// Unique identifier for a kernel thread descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KthreadId(pub u32);

/// Behavioral flags mirroring Linux `WQ_*` workqueue flags.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
#[repr(transparent)]
pub struct WorkqueueFlags(u32);

impl WorkqueueFlags {
    pub const EMPTY: Self = Self(0);
    /// Not bound to a specific CPU (`WQ_UNBOUND`).
    pub const UNBOUND: Self = Self(1 << 0);
    /// Enforce strict single-active FIFO execution (`__WQ_ORDERED`; implies `UNBOUND`).
    pub const ORDERED: Self = Self(1 << 1);
    /// High-priority workqueue scheduled ahead of normal items (`WQ_HIGHPRI`).
    pub const HIGHPRI: Self = Self(1 << 2);
    /// Paused while system freeze is active (`WQ_FREEZABLE`).
    pub const FREEZABLE: Self = Self(1 << 3);

    /// Returns the union of two flag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if all flags in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the raw bit representation.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Lifecycle state of a kernel thread (`kernel/kthread.c`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum KthreadState {
    Created,
    Running,
    Parked,
    Exited { code: i32 },
}

/// Lifecycle state of a worker backing a workqueue pool.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum WorkerState {
    Idle,
    Running { work: WorkId },
    Parked,
    Stopped,
}

/// Lifecycle state of a work item.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum WorkState {
    Queued,
    Delayed { due_tick: LogicalTick },
    Running,
    Completed,
    Canceled,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct FixedName {
    bytes: [u8; MAX_NAME_LEN],
    len: usize,
}

impl FixedName {
    fn from_bytes(src: &[u8]) -> Result<Self, Errno> {
        if src.is_empty() || src.len() > MAX_NAME_LEN {
            return Err(Errno::Einval);
        }
        let mut bytes = [0u8; MAX_NAME_LEN];
        if let Some(dst) = bytes.get_mut(..src.len()) {
            dst.copy_from_slice(src);
        }
        Ok(Self {
            bytes,
            len: src.len(),
        })
    }

    fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.len as u64);
        hasher.write_bytes(self.as_bytes());
    }
}

/// Fixed-capacity kernel thread descriptor.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Kthread {
    pub id: KthreadId,
    name: FixedName,
    pub state: KthreadState,
}

impl Kthread {
    /// Returns the thread name bytes.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        self.name.as_bytes()
    }
}

/// Worker thread entry bound to a [`Kthread`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Worker {
    pub id: WorkerId,
    pub kthread: KthreadId,
    name: FixedName,
    pub cpu: Option<u32>,
    pub highpri: bool,
    pub state: WorkerState,
}

impl Worker {
    /// Returns the worker name bytes.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        self.name.as_bytes()
    }
}

/// Metadata and accounting counters for a workqueue.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct WorkqueueMeta {
    pub id: WorkqueueId,
    name: FixedName,
    pub flags: WorkqueueFlags,
    pub max_active: usize,
    pub active: usize,
    pub frozen: bool,
    pub draining: bool,
    pub completed_count: u64,
    pub canceled_count: u64,
}

impl WorkqueueMeta {
    /// Returns the workqueue name bytes.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        self.name.as_bytes()
    }
}

/// Individual queued, delayed, running, completed, or canceled work item.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct WorkItem {
    pub id: WorkId,
    pub wq: WorkqueueId,
    pub fn_id: u32,
    pub arg: u64,
    pub seq: u64,
    pub state: WorkState,
    pub worker: Option<WorkerId>,
}

/// Deterministic, bounded workqueue and kthread execution engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkqueueSystem<
    const MAX_WQS: usize,
    const MAX_WORK: usize,
    const MAX_WORKERS: usize,
    const MAX_KTHREADS: usize,
> {
    wqs: [Option<WorkqueueMeta>; MAX_WQS],
    work: [Option<WorkItem>; MAX_WORK],
    workers: [Option<Worker>; MAX_WORKERS],
    kthreads: [Option<Kthread>; MAX_KTHREADS],
    next_wq_id: u32,
    next_work_id: u32,
    next_worker_id: u32,
    next_kthread_id: u32,
    next_seq: u64,
    frozen: bool,
}

impl<
    const MAX_WQS: usize,
    const MAX_WORK: usize,
    const MAX_WORKERS: usize,
    const MAX_KTHREADS: usize,
> Default for WorkqueueSystem<MAX_WQS, MAX_WORK, MAX_WORKERS, MAX_KTHREADS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<
    const MAX_WQS: usize,
    const MAX_WORK: usize,
    const MAX_WORKERS: usize,
    const MAX_KTHREADS: usize,
> WorkqueueSystem<MAX_WQS, MAX_WORK, MAX_WORKERS, MAX_KTHREADS>
{
    /// Creates an empty workqueue and kthread subsystem.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            wqs: [None; MAX_WQS],
            work: [None; MAX_WORK],
            workers: [None; MAX_WORKERS],
            kthreads: [None; MAX_KTHREADS],
            next_wq_id: 1,
            next_work_id: 1,
            next_worker_id: 1,
            next_kthread_id: 1,
            next_seq: 1,
            frozen: false,
        }
    }

    /// Returns `true` if freezable workqueues are currently frozen.
    #[must_use]
    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Creates a kernel thread descriptor in [`KthreadState::Created`].
    pub fn create_kthread(&mut self, name: &[u8]) -> Result<KthreadId, Errno> {
        let fixed = FixedName::from_bytes(name)?;
        for slot in &mut self.kthreads {
            if slot.is_none() {
                let id = KthreadId(self.next_kthread_id);
                self.next_kthread_id = self
                    .next_kthread_id
                    .checked_add(1)
                    .ok_or(Errno::Eoverflow)?;
                *slot = Some(Kthread {
                    id,
                    name: fixed,
                    state: KthreadState::Created,
                });
                return Ok(id);
            }
        }
        Err(Errno::Enomem)
    }

    /// Returns a reference to a kthread descriptor by ID.
    #[must_use]
    pub fn kthread(&self, id: KthreadId) -> Option<&Kthread> {
        self.kthreads
            .iter()
            .filter_map(Option::as_ref)
            .find(|k| k.id == id)
    }

    fn kthread_mut(&mut self, id: KthreadId) -> Option<&mut Kthread> {
        self.kthreads
            .iter_mut()
            .filter_map(Option::as_mut)
            .find(|k| k.id == id)
    }

    /// Transitions a created or parked kthread to [`KthreadState::Running`].
    pub fn wake_kthread(&mut self, id: KthreadId) -> Result<(), Errno> {
        let kt = self.kthread_mut(id).ok_or(Errno::Esrch)?;
        match kt.state {
            KthreadState::Created | KthreadState::Parked => {
                kt.state = KthreadState::Running;
                Ok(())
            }
            KthreadState::Running => Ok(()),
            KthreadState::Exited { .. } => Err(Errno::Ebusy),
        }
    }

    /// Transitions a running or created kthread to [`KthreadState::Parked`].
    pub fn park_kthread(&mut self, id: KthreadId) -> Result<(), Errno> {
        let kt = self.kthread_mut(id).ok_or(Errno::Esrch)?;
        match kt.state {
            KthreadState::Created | KthreadState::Running => {
                kt.state = KthreadState::Parked;
                Ok(())
            }
            KthreadState::Parked => Ok(()),
            KthreadState::Exited { .. } => Err(Errno::Ebusy),
        }
    }

    /// Stops a kthread with the given exit code.
    pub fn stop_kthread(&mut self, id: KthreadId, code: i32) -> Result<(), Errno> {
        let kt = self.kthread_mut(id).ok_or(Errno::Esrch)?;
        if matches!(kt.state, KthreadState::Exited { .. }) {
            return Err(Errno::Ebusy);
        }
        kt.state = KthreadState::Exited { code };
        Ok(())
    }

    /// Spawns a worker backed by a new running [`Kthread`].
    pub fn spawn_worker(
        &mut self,
        name: &[u8],
        cpu: Option<u32>,
        highpri: bool,
    ) -> Result<WorkerId, Errno> {
        let fixed = FixedName::from_bytes(name)?;
        let free_idx = self
            .workers
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Enomem)?;
        let kt_id = self.create_kthread(name)?;
        self.wake_kthread(kt_id)?;

        let id = WorkerId(self.next_worker_id);
        self.next_worker_id = self.next_worker_id.checked_add(1).ok_or(Errno::Eoverflow)?;
        let slot = self.workers.get_mut(free_idx).ok_or(Errno::Enomem)?;
        *slot = Some(Worker {
            id,
            kthread: kt_id,
            name: fixed,
            cpu,
            highpri,
            state: WorkerState::Idle,
        });
        Ok(id)
    }

    /// Returns a reference to a worker by ID.
    #[must_use]
    pub fn worker(&self, id: WorkerId) -> Option<&Worker> {
        self.workers
            .iter()
            .filter_map(Option::as_ref)
            .find(|w| w.id == id)
    }

    fn worker_mut(&mut self, id: WorkerId) -> Option<&mut Worker> {
        self.workers
            .iter_mut()
            .filter_map(Option::as_mut)
            .find(|w| w.id == id)
    }

    /// Parks an idle worker and its backing kthread.
    pub fn park_worker(&mut self, id: WorkerId) -> Result<(), Errno> {
        let kt_id = {
            let w = self.worker_mut(id).ok_or(Errno::Esrch)?;
            match w.state {
                WorkerState::Idle => {
                    w.state = WorkerState::Parked;
                    w.kthread
                }
                WorkerState::Parked => w.kthread,
                WorkerState::Running { .. } | WorkerState::Stopped => return Err(Errno::Ebusy),
            }
        };
        self.park_kthread(kt_id)
    }

    /// Stops an idle or parked worker and exits its backing kthread with code `0`.
    pub fn stop_worker(&mut self, id: WorkerId) -> Result<(), Errno> {
        let kt_id = {
            let w = self.worker_mut(id).ok_or(Errno::Esrch)?;
            match w.state {
                WorkerState::Idle | WorkerState::Parked => {
                    w.state = WorkerState::Stopped;
                    w.kthread
                }
                WorkerState::Running { .. } | WorkerState::Stopped => return Err(Errno::Ebusy),
            }
        };
        self.stop_kthread(kt_id, 0)
    }

    /// Creates a workqueue. [`WorkqueueFlags::ORDERED`] implies
    /// [`WorkqueueFlags::UNBOUND`] and forces `max_active = 1`.
    pub fn create_workqueue(
        &mut self,
        name: &[u8],
        flags: WorkqueueFlags,
        max_active: usize,
    ) -> Result<WorkqueueId, Errno> {
        let fixed = FixedName::from_bytes(name)?;
        if max_active == 0 {
            return Err(Errno::Einval);
        }
        let effective_flags = if flags.contains(WorkqueueFlags::ORDERED) {
            flags.union(WorkqueueFlags::UNBOUND)
        } else {
            flags
        };
        let effective_max = if effective_flags.contains(WorkqueueFlags::ORDERED) {
            1
        } else {
            max_active
        };
        let frozen = self.frozen && effective_flags.contains(WorkqueueFlags::FREEZABLE);

        for slot in &mut self.wqs {
            if slot.is_none() {
                let id = WorkqueueId(self.next_wq_id);
                self.next_wq_id = self.next_wq_id.checked_add(1).ok_or(Errno::Eoverflow)?;
                *slot = Some(WorkqueueMeta {
                    id,
                    name: fixed,
                    flags: effective_flags,
                    max_active: effective_max,
                    active: 0,
                    frozen,
                    draining: false,
                    completed_count: 0,
                    canceled_count: 0,
                });
                return Ok(id);
            }
        }
        Err(Errno::Enomem)
    }

    /// Returns metadata for a workqueue by ID.
    #[must_use]
    pub fn workqueue(&self, id: WorkqueueId) -> Option<&WorkqueueMeta> {
        self.wqs
            .iter()
            .filter_map(Option::as_ref)
            .find(|q| q.id == id)
    }

    fn workqueue_mut(&mut self, id: WorkqueueId) -> Option<&mut WorkqueueMeta> {
        self.wqs
            .iter_mut()
            .filter_map(Option::as_mut)
            .find(|q| q.id == id)
    }

    /// Returns a reference to a work item by ID.
    #[must_use]
    pub fn work_item(&self, id: WorkId) -> Option<&WorkItem> {
        self.work
            .iter()
            .filter_map(Option::as_ref)
            .find(|item| item.id == id)
    }

    fn work_item_mut(&mut self, id: WorkId) -> Option<&mut WorkItem> {
        self.work
            .iter_mut()
            .filter_map(Option::as_mut)
            .find(|item| item.id == id)
    }

    /// Enqueues an immediate work item onto `wq`.
    pub fn queue_work(&mut self, wq: WorkqueueId, fn_id: u32, arg: u64) -> Result<WorkId, Errno> {
        self.enqueue_internal(wq, fn_id, arg, WorkState::Queued)
    }

    /// Enqueues a delayed work item onto `wq` due at `now + delay`.
    pub fn queue_delayed_work(
        &mut self,
        wq: WorkqueueId,
        fn_id: u32,
        arg: u64,
        now: LogicalTick,
        delay: u64,
    ) -> Result<WorkId, Errno> {
        let due = now.0.checked_add(delay).ok_or(Errno::Eoverflow)?;
        self.enqueue_internal(
            wq,
            fn_id,
            arg,
            WorkState::Delayed {
                due_tick: LogicalTick(due),
            },
        )
    }

    fn enqueue_internal(
        &mut self,
        wq: WorkqueueId,
        fn_id: u32,
        arg: u64,
        state: WorkState,
    ) -> Result<WorkId, Errno> {
        let meta = self.workqueue(wq).ok_or(Errno::Enoent)?;
        if meta.draining {
            return Err(Errno::Ebusy);
        }
        for slot in &mut self.work {
            if slot.is_none() {
                let id = WorkId(self.next_work_id);
                self.next_work_id = self.next_work_id.checked_add(1).ok_or(Errno::Eoverflow)?;
                let seq = self.next_seq;
                self.next_seq = self.next_seq.checked_add(1).ok_or(Errno::Eoverflow)?;
                *slot = Some(WorkItem {
                    id,
                    wq,
                    fn_id,
                    arg,
                    seq,
                    state,
                    worker: None,
                });
                return Ok(id);
            }
        }
        Err(Errno::Enomem)
    }

    /// Promotes all delayed work items whose `due_tick <= now` to [`WorkState::Queued`].
    pub fn advance_timers(&mut self, now: LogicalTick) -> usize {
        let mut promoted: usize = 0;
        for slot in self.work.iter_mut().flatten() {
            if let WorkState::Delayed { due_tick } = slot.state
                && due_tick.0 <= now.0
            {
                slot.state = WorkState::Queued;
                promoted = promoted.saturating_add(1);
            }
        }
        promoted
    }

    fn find_idle_worker(&self, prefer_highpri: bool) -> Option<usize> {
        let mut fallback: Option<usize> = None;
        let mut idx: usize = 0;
        while idx < MAX_WORKERS {
            if let Some(w) = self.workers.get(idx).and_then(Option::as_ref)
                && w.state == WorkerState::Idle
            {
                if w.highpri == prefer_highpri {
                    return Some(idx);
                }
                if fallback.is_none() {
                    fallback = Some(idx);
                }
            }
            idx = idx.saturating_add(1);
        }
        fallback
    }

    /// Dispatches the highest-priority eligible queued work item to an idle worker.
    ///
    /// High-priority workqueues preempt normal workqueues; ties are broken by FIFO
    /// enqueue order (`seq`).
    pub fn dispatch_next(
        &mut self,
        wq_filter: Option<WorkqueueId>,
        now: LogicalTick,
    ) -> Result<Option<(WorkerId, WorkItem)>, Errno> {
        let _ = self.advance_timers(now);

        let mut best_work_idx: Option<usize> = None;
        let mut best_highpri = false;
        let mut best_seq = u64::MAX;

        let mut idx: usize = 0;
        while idx < MAX_WORK {
            if let Some(item) = self.work.get(idx).and_then(Option::as_ref)
                && item.state == WorkState::Queued
                && wq_filter.is_none_or(|f| f == item.wq)
                && let Some(wq) = self.workqueue(item.wq)
                && !wq.frozen
                && wq.active < wq.max_active
            {
                let item_highpri = wq.flags.contains(WorkqueueFlags::HIGHPRI);
                let is_better = best_work_idx.is_none()
                    || (item_highpri && !best_highpri)
                    || (item_highpri == best_highpri && item.seq < best_seq);
                if is_better && self.find_idle_worker(item_highpri).is_some() {
                    best_work_idx = Some(idx);
                    best_highpri = item_highpri;
                    best_seq = item.seq;
                }
            }
            idx = idx.saturating_add(1);
        }

        let Some(work_idx) = best_work_idx else {
            return Ok(None);
        };
        let Some(worker_idx) = self.find_idle_worker(best_highpri) else {
            return Ok(None);
        };

        let work_slot = self
            .work
            .get_mut(work_idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Enoent)?;
        let worker_slot = self
            .workers
            .get_mut(worker_idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::Esrch)?;
        let wq_id = work_slot.wq;
        let work_id = work_slot.id;
        let worker_id = worker_slot.id;

        work_slot.state = WorkState::Running;
        work_slot.worker = Some(worker_id);
        let snapshot = *work_slot;
        worker_slot.state = WorkerState::Running { work: work_id };

        if let Some(wq) = self.workqueue_mut(wq_id) {
            wq.active = wq.active.saturating_add(1);
        }
        Ok(Some((worker_id, snapshot)))
    }

    /// Marks the work item currently running on `worker_id` as completed and frees the worker.
    pub fn complete_work(&mut self, worker_id: WorkerId) -> Result<WorkId, Errno> {
        let work_id = {
            let worker = self.worker_mut(worker_id).ok_or(Errno::Esrch)?;
            match worker.state {
                WorkerState::Running { work } => {
                    worker.state = WorkerState::Idle;
                    work
                }
                _ => return Err(Errno::Einval),
            }
        };

        let wq_id = {
            let item = self.work_item_mut(work_id).ok_or(Errno::Enoent)?;
            item.state = WorkState::Completed;
            item.worker = None;
            item.wq
        };

        let wq = self.workqueue_mut(wq_id).ok_or(Errno::Enoent)?;
        wq.active = wq.active.saturating_sub(1);
        wq.completed_count = wq.completed_count.saturating_add(1);
        Ok(work_id)
    }

    /// Cancels a queued or delayed work item.
    ///
    /// Returns `Ok(true)` if canceled, `Ok(false)` if already completed or canceled,
    /// and `Err(Errno::Ebusy)` if currently running.
    pub fn cancel_work(&mut self, work_id: WorkId) -> Result<bool, Errno> {
        let wq_id = {
            let item = self.work_item_mut(work_id).ok_or(Errno::Enoent)?;
            match item.state {
                WorkState::Queued | WorkState::Delayed { .. } => {
                    item.state = WorkState::Canceled;
                    item.wq
                }
                WorkState::Running => return Err(Errno::Ebusy),
                WorkState::Completed | WorkState::Canceled => return Ok(false),
            }
        };
        if let Some(wq) = self.workqueue_mut(wq_id) {
            wq.canceled_count = wq.canceled_count.saturating_add(1);
        }
        Ok(true)
    }

    /// Freezes all workqueues marked with [`WorkqueueFlags::FREEZABLE`].
    pub fn freeze_freezable(&mut self) -> usize {
        self.frozen = true;
        let mut count: usize = 0;
        for wq in self.wqs.iter_mut().flatten() {
            if wq.flags.contains(WorkqueueFlags::FREEZABLE) && !wq.frozen {
                wq.frozen = true;
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Thaws all frozen workqueues.
    pub fn thaw_freezable(&mut self) -> usize {
        self.frozen = false;
        let mut count: usize = 0;
        for wq in self.wqs.iter_mut().flatten() {
            if wq.frozen {
                wq.frozen = false;
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Executes all running, queued, and currently-due items on `wq`.
    /// Returns [`Errno::Ebusy`] if `wq` is currently frozen.
    pub fn flush_workqueue(&mut self, wq: WorkqueueId, now: LogicalTick) -> Result<usize, Errno> {
        let meta = self.workqueue(wq).ok_or(Errno::Enoent)?;
        if meta.frozen {
            return Err(Errno::Ebusy);
        }
        let _ = self.advance_timers(now);
        self.run_wq_to_completion(wq, now)
    }

    /// Marks `wq` as draining (rejecting new submissions), completes all running,
    /// queued, and delayed work items on `wq` (even those due after `now`), and
    /// returns the number of items completed during the drain.
    pub fn drain_workqueue(&mut self, wq: WorkqueueId, now: LogicalTick) -> Result<usize, Errno> {
        {
            let meta = self.workqueue_mut(wq).ok_or(Errno::Enoent)?;
            if meta.frozen {
                return Err(Errno::Ebusy);
            }
            meta.draining = true;
        }
        for item in self.work.iter_mut().flatten() {
            if item.wq == wq && matches!(item.state, WorkState::Delayed { .. }) {
                item.state = WorkState::Queued;
            }
        }
        self.run_wq_to_completion(wq, now)
    }

    fn run_wq_to_completion(&mut self, wq: WorkqueueId, now: LogicalTick) -> Result<usize, Errno> {
        let mut completed: usize = 0;
        loop {
            let mut progressed = false;

            // Complete any worker currently running an item belonging to `wq`.
            let running_worker = self.workers.iter().filter_map(Option::as_ref).find(|w| {
                if let WorkerState::Running { work } = w.state {
                    self.work_item(work).is_some_and(|item| item.wq == wq)
                } else {
                    false
                }
            });
            if let Some(w) = running_worker {
                let wid = w.id;
                let _ = self.complete_work(wid)?;
                completed = completed.saturating_add(1);
                progressed = true;
            }

            // Dispatch the next queued item for `wq`.
            if let Some((wid, _)) = self.dispatch_next(Some(wq), now)? {
                let _ = self.complete_work(wid)?;
                completed = completed.saturating_add(1);
                progressed = true;
            }

            if !progressed {
                break;
            }
        }
        Ok(completed)
    }

    /// Verifies structural and accounting invariants across all tables.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for wq in self.wqs.iter().flatten() {
            if wq.max_active == 0 {
                return Err(Errno::Einval);
            }
            if wq.flags.contains(WorkqueueFlags::ORDERED)
                && (!wq.flags.contains(WorkqueueFlags::UNBOUND) || wq.max_active != 1)
            {
                return Err(Errno::Einval);
            }
            if wq.active > wq.max_active {
                return Err(Errno::Einval);
            }

            let mut actual_active: usize = 0;
            let mut actual_completed: u64 = 0;
            let mut actual_canceled: u64 = 0;
            for item in self.work.iter().flatten() {
                if item.wq != wq.id {
                    continue;
                }
                match item.state {
                    WorkState::Running => {
                        actual_active = actual_active.saturating_add(1);
                        let wid = item.worker.ok_or(Errno::Einval)?;
                        let w = self.worker(wid).ok_or(Errno::Einval)?;
                        if w.state != (WorkerState::Running { work: item.id }) {
                            return Err(Errno::Einval);
                        }
                    }
                    WorkState::Completed => {
                        actual_completed = actual_completed.saturating_add(1);
                        if item.worker.is_some() {
                            return Err(Errno::Einval);
                        }
                    }
                    WorkState::Canceled => {
                        actual_canceled = actual_canceled.saturating_add(1);
                        if item.worker.is_some() {
                            return Err(Errno::Einval);
                        }
                    }
                    WorkState::Queued | WorkState::Delayed { .. } => {
                        if item.worker.is_some() {
                            return Err(Errno::Einval);
                        }
                    }
                }
            }
            if actual_active != wq.active
                || actual_completed != wq.completed_count
                || actual_canceled != wq.canceled_count
            {
                return Err(Errno::Einval);
            }
        }

        for w in self.workers.iter().flatten() {
            let kt = self.kthread(w.kthread).ok_or(Errno::Einval)?;
            match w.state {
                WorkerState::Running { work } => {
                    let item = self.work_item(work).ok_or(Errno::Einval)?;
                    if item.state != WorkState::Running || item.worker != Some(w.id) {
                        return Err(Errno::Einval);
                    }
                    if kt.state != KthreadState::Running {
                        return Err(Errno::Einval);
                    }
                }
                WorkerState::Idle => {
                    if kt.state != KthreadState::Running {
                        return Err(Errno::Einval);
                    }
                }
                WorkerState::Parked => {
                    if kt.state != KthreadState::Parked {
                        return Err(Errno::Einval);
                    }
                }
                WorkerState::Stopped => {
                    if !matches!(kt.state, KthreadState::Exited { .. }) {
                        return Err(Errno::Einval);
                    }
                }
            }
        }
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a hash of the full subsystem state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u8(u8::from(self.frozen));
        h.write_u32(self.next_wq_id);
        h.write_u32(self.next_work_id);
        h.write_u32(self.next_worker_id);
        h.write_u32(self.next_kthread_id);
        h.write_u64(self.next_seq);

        for slot in &self.wqs {
            match slot {
                Some(q) => {
                    h.write_u8(1);
                    h.write_u32(q.id.0);
                    q.name.hash_into(&mut h);
                    h.write_u32(q.flags.bits());
                    h.write_u64(q.max_active as u64);
                    h.write_u64(q.active as u64);
                    h.write_u8(u8::from(q.frozen));
                    h.write_u8(u8::from(q.draining));
                    h.write_u64(q.completed_count);
                    h.write_u64(q.canceled_count);
                }
                None => h.write_u8(0),
            }
        }

        for slot in &self.work {
            match slot {
                Some(item) => {
                    h.write_u8(1);
                    h.write_u32(item.id.0);
                    h.write_u32(item.wq.0);
                    h.write_u32(item.fn_id);
                    h.write_u64(item.arg);
                    h.write_u64(item.seq);
                    match item.state {
                        WorkState::Queued => h.write_u8(1),
                        WorkState::Delayed { due_tick } => {
                            h.write_u8(2);
                            h.write_u64(due_tick.0);
                        }
                        WorkState::Running => h.write_u8(3),
                        WorkState::Completed => h.write_u8(4),
                        WorkState::Canceled => h.write_u8(5),
                    }
                    match item.worker {
                        Some(wid) => {
                            h.write_u8(1);
                            h.write_u32(wid.0);
                        }
                        None => h.write_u8(0),
                    }
                }
                None => h.write_u8(0),
            }
        }

        for slot in &self.workers {
            match slot {
                Some(w) => {
                    h.write_u8(1);
                    h.write_u32(w.id.0);
                    h.write_u32(w.kthread.0);
                    w.name.hash_into(&mut h);
                    match w.cpu {
                        Some(c) => {
                            h.write_u8(1);
                            h.write_u32(c);
                        }
                        None => h.write_u8(0),
                    }
                    h.write_u8(u8::from(w.highpri));
                    match w.state {
                        WorkerState::Idle => h.write_u8(1),
                        WorkerState::Running { work } => {
                            h.write_u8(2);
                            h.write_u32(work.0);
                        }
                        WorkerState::Parked => h.write_u8(3),
                        WorkerState::Stopped => h.write_u8(4),
                    }
                }
                None => h.write_u8(0),
            }
        }

        for slot in &self.kthreads {
            match slot {
                Some(k) => {
                    h.write_u8(1);
                    h.write_u32(k.id.0);
                    k.name.hash_into(&mut h);
                    match k.state {
                        KthreadState::Created => h.write_u8(1),
                        KthreadState::Running => h.write_u8(2),
                        KthreadState::Parked => h.write_u8(3),
                        KthreadState::Exited { code } => {
                            h.write_u8(4);
                            h.write_i32(code);
                        }
                    }
                }
                None => h.write_u8(0),
            }
        }

        h.finish()
    }
}
