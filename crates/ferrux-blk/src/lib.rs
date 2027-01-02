// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic, fixed-capacity `blk-mq` block layer model for Ferrux
//! (`block/blk-core.c`, `block/blk-mq.c`).
//!
//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap, zero-dependency
//! implementation reusing `ferrux-types`.
//!
//! Provides:
//! - [`Bio`] and [`ReqOp`] (`Read`, `Write`, `Flush`, `Discard`) with bounds and
//!   [`QueueLimits`] validation.
//! - Multi-queue staging: per-CPU software contexts ([`DEFAULT_MAX_SW_QUEUES`])
//!   mapped deterministically to hardware dispatch queues ([`DEFAULT_MAX_HW_QUEUES`]).
//! - Hardware queue tag allocation with strict `QUEUE_DEPTH` limits (`Errno::Eagain`
//!   when exhausted).
//! - Flush / barrier ordering (`ReqOp::Flush` and `BioFlags::PREFLUSH`): flushes
//!   wait for all prior in-flight writes/discards on the same hardware queue, and
//!   subsequent requests cannot bypass an in-flight flush.
//! - Deterministic completion FIFO, queue freeze/unfreeze, accounting [`QueueStats`],
//!   [`RequestQueue::verify_invariants`], and [`RequestQueue::hash_state`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno};

/// Canonical Linux 512-byte sector size.
pub const SECTOR_SIZE_BYTES: u64 = 512;
/// Default number of per-CPU software staging queues (`blk_mq_ctx`).
pub const DEFAULT_MAX_SW_QUEUES: usize = 4;
/// Default number of hardware dispatch queues (`blk_mq_hw_ctx`).
pub const DEFAULT_MAX_HW_QUEUES: usize = 2;
/// Default per-hardware-queue tag depth.
pub const DEFAULT_QUEUE_DEPTH: usize = 16;
/// Default software queue staging capacity.
pub const DEFAULT_SW_QUEUE_CAP: usize = 16;
/// Default maximum sectors per individual request.
pub const DEFAULT_MAX_SECTORS_PER_REQ: u32 = 256;
/// Default bounded completion FIFO capacity.
pub const DEFAULT_COMPLETION_CAP: usize = 32;

/// Block request operation kind (`enum req_op`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum ReqOp {
    Read,
    Write,
    Flush,
    Discard,
}

impl ReqOp {
    const fn tag(self) -> u32 {
        match self {
            Self::Read => 1,
            Self::Write => 2,
            Self::Flush => 3,
            Self::Discard => 4,
        }
    }

    /// Returns `true` for operations that mutate storage state (`Write`, `Discard`).
    #[must_use]
    pub const fn is_write_like(self) -> bool {
        matches!(self, Self::Write | Self::Discard)
    }

    /// Returns `true` for `ReqOp::Flush`.
    #[must_use]
    pub const fn is_flush(self) -> bool {
        matches!(self, Self::Flush)
    }
}

/// Request flags mirroring Linux `REQ_*` submission modifiers.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct BioFlags(pub u32);

impl BioFlags {
    pub const NONE: Self = Self(0);
    /// Force Unit Access (`REQ_FUA`): bypass volatile write cache.
    pub const FUA: u32 = 1 << 0;
    /// Preflush barrier (`REQ_PREFLUSH`): drain prior writes before dispatch.
    pub const PREFLUSH: u32 = 1 << 1;
    /// Synchronous request (`REQ_SYNC`).
    pub const SYNC: u32 = 1 << 2;

    #[must_use]
    pub const fn has_preflush(self) -> bool {
        (self.0 & Self::PREFLUSH) != 0
    }

    #[must_use]
    pub const fn has_fua(self) -> bool {
        (self.0 & Self::FUA) != 0
    }

    #[must_use]
    pub const fn is_sync(self) -> bool {
        (self.0 & Self::SYNC) != 0
    }
}

/// Block I/O submission unit (`struct bio`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Bio {
    pub id: u64,
    pub op: ReqOp,
    pub sector: u64,
    pub nr_sectors: u32,
    pub flags: BioFlags,
    pub cpu: usize,
}

impl Bio {
    /// Creates a new [`Bio`] with default flags.
    #[must_use]
    pub const fn new(id: u64, op: ReqOp, sector: u64, nr_sectors: u32, cpu: usize) -> Self {
        Self {
            id,
            op,
            sector,
            nr_sectors,
            flags: BioFlags::NONE,
            cpu,
        }
    }

    /// Attaches [`BioFlags`] to this [`Bio`].
    #[must_use]
    pub const fn with_flags(mut self, flags: BioFlags) -> Self {
        self.flags = flags;
        self
    }
}

/// Hardware queue request tag allocated by `blk-mq`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestTag(pub u16);

/// Lifecycle state of a block request.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum RequestState {
    Staged,
    Dispatched,
    Completed,
}

impl RequestState {
    const fn tag(self) -> u32 {
        match self {
            Self::Staged => 1,
            Self::Dispatched => 2,
            Self::Completed => 3,
        }
    }
}

/// Active block request tracked in software or hardware queues.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Request {
    pub id: u64,
    pub tag: RequestTag,
    pub op: ReqOp,
    pub sector: u64,
    pub nr_sectors: u32,
    pub flags: BioFlags,
    pub sw_queue: usize,
    pub hw_queue: usize,
    pub state: RequestState,
    pub seq: u64,
}

impl Request {
    fn is_barrier(&self) -> bool {
        self.op.is_flush() || self.flags.has_preflush()
    }

    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.id);
        hasher.write_u32(u32::from(self.tag.0));
        hasher.write_u32(self.op.tag());
        hasher.write_u64(self.sector);
        hasher.write_u32(self.nr_sectors);
        hasher.write_u32(self.flags.0);
        hasher.write_u64(self.sw_queue as u64);
        hasher.write_u64(self.hw_queue as u64);
        hasher.write_u32(self.state.tag());
        hasher.write_u64(self.seq);
    }
}

/// Completion entry emitted into the bounded completion FIFO.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Completion {
    pub id: u64,
    pub tag: RequestTag,
    pub op: ReqOp,
    pub status: Result<(), Errno>,
    pub hw_queue: usize,
    pub seq: u64,
}

impl Completion {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.id);
        hasher.write_u32(u32::from(self.tag.0));
        hasher.write_u32(self.op.tag());
        match self.status {
            Ok(()) => hasher.write_u32(0),
            Err(e) => {
                hasher.write_u32(1);
                hasher.write_u32(e as u32);
            }
        }
        hasher.write_u64(self.hw_queue as u64);
        hasher.write_u64(self.seq);
    }
}

/// Immutable queue geometry and request limits (`struct queue_limits`).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct QueueLimits {
    pub capacity_sectors: u64,
    pub logical_block_size: u32,
    pub max_sectors_per_req: u32,
}

impl QueueLimits {
    /// Creates validated queue limits.
    pub fn new(
        capacity_sectors: u64,
        logical_block_size: u32,
        max_sectors_per_req: u32,
    ) -> Result<Self, Errno> {
        if capacity_sectors == 0
            || max_sectors_per_req == 0
            || logical_block_size < SECTOR_SIZE_BYTES as u32
            || !logical_block_size.is_power_of_two()
        {
            return Err(Errno::Einval);
        }
        Ok(Self {
            capacity_sectors,
            logical_block_size,
            max_sectors_per_req,
        })
    }

    fn validate_bio(&self, bio: &Bio) -> Result<(), Errno> {
        if bio.op.is_flush() {
            if bio.nr_sectors != 0 {
                return Err(Errno::Einval);
            }
            return Ok(());
        }
        if bio.nr_sectors == 0 || bio.nr_sectors > self.max_sectors_per_req {
            return Err(Errno::Einval);
        }
        let end = bio
            .sector
            .checked_add(u64::from(bio.nr_sectors))
            .ok_or(Errno::Eoverflow)?;
        if end > self.capacity_sectors {
            return Err(Errno::Erange);
        }
        Ok(())
    }

    fn verify_invariants(&self) -> bool {
        self.capacity_sectors > 0
            && self.max_sectors_per_req > 0
            && self.logical_block_size >= SECTOR_SIZE_BYTES as u32
            && self.logical_block_size.is_power_of_two()
    }
}

/// Cumulative request accounting counters.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct QueueStats {
    pub submitted: u64,
    pub dispatched: u64,
    pub completed: u64,
    pub errors: u64,
    pub flushes: u64,
    pub discards: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
}

impl QueueStats {
    fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.submitted);
        hasher.write_u64(self.dispatched);
        hasher.write_u64(self.completed);
        hasher.write_u64(self.errors);
        hasher.write_u64(self.flushes);
        hasher.write_u64(self.discards);
        hasher.write_u64(self.bytes_read);
        hasher.write_u64(self.bytes_written);
    }
}

#[derive(Debug, Copy, Clone)]
struct SwQueue<const CAP: usize> {
    slots: [Option<Request>; CAP],
    head: usize,
    tail: usize,
    len: usize,
}

impl<const CAP: usize> SwQueue<CAP> {
    const fn new() -> Self {
        Self {
            slots: [const { None }; CAP],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn push(&mut self, req: Request) -> Result<(), Errno> {
        if CAP == 0 || self.len >= CAP {
            return Err(Errno::Eagain);
        }
        let slot = self.slots.get_mut(self.tail).ok_or(Errno::Eagain)?;
        *slot = Some(req);
        let next = self.tail.saturating_add(1);
        self.tail = if next >= CAP { 0 } else { next };
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    fn peek(&self) -> Option<&Request> {
        if self.len == 0 || CAP == 0 {
            return None;
        }
        self.slots.get(self.head).and_then(Option::as_ref)
    }

    fn pop(&mut self) -> Option<Request> {
        if self.len == 0 || CAP == 0 {
            return None;
        }
        let req = self.slots.get_mut(self.head)?.take();
        let next = self.head.saturating_add(1);
        self.head = if next >= CAP { 0 } else { next };
        self.len = self.len.saturating_sub(1);
        req
    }
}

#[derive(Debug, Copy, Clone)]
struct HwQueue<const DEPTH: usize> {
    tags: [Option<Request>; DEPTH],
    in_flight: usize,
}

impl<const DEPTH: usize> HwQueue<DEPTH> {
    const fn new() -> Self {
        Self {
            tags: [const { None }; DEPTH],
            in_flight: 0,
        }
    }

    fn has_in_flight_write_before(&self, seq: u64) -> bool {
        self.tags
            .iter()
            .flatten()
            .any(|r| r.seq < seq && r.op.is_write_like())
    }

    fn has_in_flight_barrier(&self) -> bool {
        self.tags.iter().flatten().any(Request::is_barrier)
    }

    fn alloc_tag(&mut self, mut req: Request) -> Result<Request, Errno> {
        let Some(tag_idx) = self.tags.iter().position(Option::is_none) else {
            return Err(Errno::Eagain);
        };
        let tag_num = u16::try_from(tag_idx).map_err(|_| Errno::Eoverflow)?;
        req.tag = RequestTag(tag_num);
        req.state = RequestState::Dispatched;
        if let Some(slot) = self.tags.get_mut(tag_idx) {
            *slot = Some(req);
            self.in_flight = self.in_flight.saturating_add(1);
        }
        Ok(req)
    }

    fn complete_tag(&mut self, tag: RequestTag) -> Result<Request, Errno> {
        let idx = usize::from(tag.0);
        let slot = self.tags.get_mut(idx).ok_or(Errno::Einval)?;
        let mut req = slot.take().ok_or(Errno::Enoent)?;
        req.state = RequestState::Completed;
        self.in_flight = self.in_flight.saturating_sub(1);
        Ok(req)
    }
}

/// Deterministic, fixed-capacity Linux `blk-mq` request queue.
#[derive(Debug)]
pub struct RequestQueue<
    const SW_QUEUES: usize = DEFAULT_MAX_SW_QUEUES,
    const HW_QUEUES: usize = DEFAULT_MAX_HW_QUEUES,
    const QUEUE_DEPTH: usize = DEFAULT_QUEUE_DEPTH,
    const SW_CAP: usize = DEFAULT_SW_QUEUE_CAP,
    const COMPLETION_CAP: usize = DEFAULT_COMPLETION_CAP,
> {
    limits: QueueLimits,
    sw_queues: [SwQueue<SW_CAP>; SW_QUEUES],
    hw_queues: [HwQueue<QUEUE_DEPTH>; HW_QUEUES],
    completions: [Option<Completion>; COMPLETION_CAP],
    comp_head: usize,
    comp_tail: usize,
    comp_len: usize,
    next_seq: u64,
    frozen: bool,
    stats: QueueStats,
}

impl<
    const SW_QUEUES: usize,
    const HW_QUEUES: usize,
    const QUEUE_DEPTH: usize,
    const SW_CAP: usize,
    const COMPLETION_CAP: usize,
> RequestQueue<SW_QUEUES, HW_QUEUES, QUEUE_DEPTH, SW_CAP, COMPLETION_CAP>
{
    /// Creates a new `blk-mq` request queue with the given [`QueueLimits`].
    pub fn new(limits: QueueLimits) -> Result<Self, Errno> {
        if SW_QUEUES == 0 || HW_QUEUES == 0 || QUEUE_DEPTH == 0 || COMPLETION_CAP == 0 {
            return Err(Errno::Einval);
        }
        if !limits.verify_invariants() {
            return Err(Errno::Einval);
        }
        Ok(Self {
            limits,
            sw_queues: [const { SwQueue::new() }; SW_QUEUES],
            hw_queues: [const { HwQueue::new() }; HW_QUEUES],
            completions: [const { None }; COMPLETION_CAP],
            comp_head: 0,
            comp_tail: 0,
            comp_len: 0,
            next_seq: 1,
            frozen: false,
            stats: QueueStats::default(),
        })
    }

    /// Creates a `blk-mq` request queue with limits clamped to valid non-zero values.
    ///
    /// Intended for infallible initialization with statically valid queue geometry
    /// (`SW_QUEUES > 0`, `HW_QUEUES > 0`, `QUEUE_DEPTH > 0`, `COMPLETION_CAP > 0`).
    #[must_use]
    pub const fn new_clamped(limits: QueueLimits) -> Self {
        let cap = if limits.capacity_sectors == 0 {
            1
        } else {
            limits.capacity_sectors
        };
        let lbs = if limits.logical_block_size < SECTOR_SIZE_BYTES as u32
            || !limits.logical_block_size.is_power_of_two()
        {
            SECTOR_SIZE_BYTES as u32
        } else {
            limits.logical_block_size
        };
        let max_req = if limits.max_sectors_per_req == 0 {
            1
        } else {
            limits.max_sectors_per_req
        };
        Self {
            limits: QueueLimits {
                capacity_sectors: cap,
                logical_block_size: lbs,
                max_sectors_per_req: max_req,
            },
            sw_queues: [const { SwQueue::new() }; SW_QUEUES],
            hw_queues: [const { HwQueue::new() }; HW_QUEUES],
            completions: [const { None }; COMPLETION_CAP],
            comp_head: 0,
            comp_tail: 0,
            comp_len: 0,
            next_seq: 1,
            frozen: false,
            stats: QueueStats {
                submitted: 0,
                dispatched: 0,
                completed: 0,
                errors: 0,
                flushes: 0,
                discards: 0,
                bytes_read: 0,
                bytes_written: 0,
            },
        }
    }

    /// Returns the immutable [`QueueLimits`] configured for this queue.
    #[must_use]
    pub const fn limits(&self) -> QueueLimits {
        self.limits
    }

    /// Returns cumulative queue statistics.
    #[must_use]
    pub const fn stats(&self) -> QueueStats {
        self.stats
    }

    /// Returns `true` if the queue is currently frozen (`blk_mq_freeze_queue`).
    #[must_use]
    pub const fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// Freezes the queue, rejecting new submissions with `Errno::Eagain`.
    pub fn freeze(&mut self) {
        self.frozen = true;
    }

    /// Unfreezes the queue so submissions resume.
    pub fn unfreeze(&mut self) {
        self.frozen = false;
    }

    /// Total staged requests across all software queues.
    #[must_use]
    pub fn staged_count(&self) -> usize {
        self.sw_queues.iter().map(|q| q.len).sum()
    }

    /// Total in-flight dispatched requests across all hardware queues.
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.hw_queues.iter().map(|q| q.in_flight).sum()
    }

    /// Number of queued completions awaiting drain.
    #[must_use]
    pub const fn completion_len(&self) -> usize {
        self.comp_len
    }

    /// Submits a [`Bio`] into its CPU-affine software staging queue.
    ///
    /// Returns the assigned sequence number on success.
    pub fn submit_bio(&mut self, bio: Bio) -> Result<u64, Errno> {
        if self.frozen {
            return Err(Errno::Eagain);
        }
        if bio.cpu >= SW_QUEUES {
            return Err(Errno::Einval);
        }
        self.limits.validate_bio(&bio)?;

        let sw_idx = bio.cpu;
        let hw_idx = sw_idx.checked_rem(HW_QUEUES).ok_or(Errno::Einval)?;
        let seq = self.next_seq;
        let next = self.next_seq.checked_add(1).ok_or(Errno::Eoverflow)?;

        let req = Request {
            id: bio.id,
            tag: RequestTag(0),
            op: bio.op,
            sector: bio.sector,
            nr_sectors: bio.nr_sectors,
            flags: bio.flags,
            sw_queue: sw_idx,
            hw_queue: hw_idx,
            state: RequestState::Staged,
            seq,
        };
        let swq = self.sw_queues.get_mut(sw_idx).ok_or(Errno::Einval)?;
        swq.push(req)?;
        self.next_seq = next;
        self.stats.submitted = self.stats.submitted.saturating_add(1);
        Ok(seq)
    }

    /// Dispatches the next eligible staged request onto `hw_queue`, enforcing tag limits
    /// and flush/barrier ordering.
    ///
    /// Selects the lowest-`seq` eligible request across software queues mapped to `hw_queue`.
    pub fn dispatch_next(&mut self, hw_queue: usize) -> Result<Option<Request>, Errno> {
        if hw_queue >= HW_QUEUES {
            return Err(Errno::Einval);
        }
        let hw_blocked_by_barrier = self
            .hw_queues
            .get(hw_queue)
            .ok_or(Errno::Einval)?
            .has_in_flight_barrier();
        if hw_blocked_by_barrier {
            return Ok(None);
        }

        let mut best: Option<(usize, u64)> = None;
        for (sw_idx, swq) in self.sw_queues.iter().enumerate() {
            if sw_idx.checked_rem(HW_QUEUES) != Some(hw_queue) {
                continue;
            }
            let Some(head) = swq.peek() else {
                continue;
            };
            if head.is_barrier() {
                let hwq = self.hw_queues.get(hw_queue).ok_or(Errno::Einval)?;
                if hwq.has_in_flight_write_before(head.seq) {
                    continue;
                }
            }
            let take = match best {
                None => true,
                Some((_, best_seq)) => head.seq < best_seq,
            };
            if take {
                best = Some((sw_idx, head.seq));
            }
        }

        let Some((chosen_sw, _)) = best else {
            return Ok(None);
        };

        let hw_in_flight = self.hw_queues.get(hw_queue).ok_or(Errno::Einval)?.in_flight;
        if hw_in_flight >= QUEUE_DEPTH {
            return Err(Errno::Eagain);
        }

        let req = self
            .sw_queues
            .get_mut(chosen_sw)
            .and_then(SwQueue::pop)
            .ok_or(Errno::Enoent)?;

        let hwq = self.hw_queues.get_mut(hw_queue).ok_or(Errno::Einval)?;
        let dispatched = hwq.alloc_tag(req)?;
        self.stats.dispatched = self.stats.dispatched.saturating_add(1);
        Ok(Some(dispatched))
    }

    /// Completes an in-flight request identified by `(hw_queue, tag)` and appends its
    /// [`Completion`] record to the bounded FIFO.
    pub fn complete(
        &mut self,
        hw_queue: usize,
        tag: RequestTag,
        status: Result<(), Errno>,
    ) -> Result<Completion, Errno> {
        if hw_queue >= HW_QUEUES {
            return Err(Errno::Einval);
        }
        if self.comp_len >= COMPLETION_CAP {
            return Err(Errno::Eagain);
        }
        let hwq = self.hw_queues.get_mut(hw_queue).ok_or(Errno::Einval)?;
        let req = hwq.complete_tag(tag)?;

        self.stats.completed = self.stats.completed.saturating_add(1);
        if status.is_err() {
            self.stats.errors = self.stats.errors.saturating_add(1);
        } else {
            let bytes = u64::from(req.nr_sectors).saturating_mul(SECTOR_SIZE_BYTES);
            match req.op {
                ReqOp::Read => {
                    self.stats.bytes_read = self.stats.bytes_read.saturating_add(bytes);
                }
                ReqOp::Write => {
                    self.stats.bytes_written = self.stats.bytes_written.saturating_add(bytes);
                }
                ReqOp::Flush => {
                    self.stats.flushes = self.stats.flushes.saturating_add(1);
                }
                ReqOp::Discard => {
                    self.stats.discards = self.stats.discards.saturating_add(1);
                }
            }
        }

        let comp = Completion {
            id: req.id,
            tag: req.tag,
            op: req.op,
            status,
            hw_queue,
            seq: req.seq,
        };
        if let Some(slot) = self.completions.get_mut(self.comp_tail) {
            *slot = Some(comp);
            let next = self.comp_tail.saturating_add(1);
            self.comp_tail = if next >= COMPLETION_CAP { 0 } else { next };
            self.comp_len = self.comp_len.saturating_add(1);
        }
        Ok(comp)
    }

    /// Pops the oldest completion from the FIFO.
    pub fn pop_completion(&mut self) -> Option<Completion> {
        if self.comp_len == 0 {
            return None;
        }
        let comp = self.completions.get_mut(self.comp_head)?.take();
        let next = self.comp_head.saturating_add(1);
        self.comp_head = if next >= COMPLETION_CAP { 0 } else { next };
        self.comp_len = self.comp_len.saturating_sub(1);
        comp
    }

    /// Verifies internal queue limits, tag counts, and barrier invariants.
    #[must_use]
    pub fn verify_invariants(&self) -> bool {
        if !self.limits.verify_invariants() || self.next_seq == 0 {
            return false;
        }
        if self.comp_len > COMPLETION_CAP {
            return false;
        }
        for swq in &self.sw_queues {
            if swq.len > SW_CAP {
                return false;
            }
        }
        for (hw_idx, hwq) in self.hw_queues.iter().enumerate() {
            let actual = hwq.tags.iter().flatten().count();
            if actual != hwq.in_flight || actual > QUEUE_DEPTH {
                return false;
            }
            for (tag_idx, req) in hwq.tags.iter().enumerate() {
                if let Some(r) = req
                    && (r.hw_queue != hw_idx
                        || usize::from(r.tag.0) != tag_idx
                        || r.state != RequestState::Dispatched)
                {
                    return false;
                }
            }
        }
        true
    }

    /// Computes a deterministic 64-bit FNV-1a digest of the entire queue state.
    #[must_use]
    pub fn hash_state(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_u64(self.limits.capacity_sectors);
        h.write_u32(self.limits.logical_block_size);
        h.write_u32(self.limits.max_sectors_per_req);
        h.write_u64(self.next_seq);
        h.write_u32(u32::from(self.frozen));
        self.stats.hash_into(&mut h);

        for swq in &self.sw_queues {
            h.write_u64(swq.len as u64);
            let mut cursor = swq.head;
            for _ in 0..swq.len {
                if let Some(Some(req)) = swq.slots.get(cursor) {
                    req.hash_into(&mut h);
                }
                let next = cursor.saturating_add(1);
                cursor = if next >= SW_CAP { 0 } else { next };
            }
        }

        for hwq in &self.hw_queues {
            h.write_u64(hwq.in_flight as u64);
            for slot in &hwq.tags {
                match slot {
                    None => h.write_u32(0),
                    Some(req) => {
                        h.write_u32(1);
                        req.hash_into(&mut h);
                    }
                }
            }
        }

        h.write_u64(self.comp_len as u64);
        let mut cursor = self.comp_head;
        for _ in 0..self.comp_len {
            if let Some(Some(comp)) = self.completions.get(cursor) {
                comp.hash_into(&mut h);
            }
            let next = cursor.saturating_add(1);
            cursor = if next >= COMPLETION_CAP { 0 } else { next };
        }
        h.finish()
    }
}
