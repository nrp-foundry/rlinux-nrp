#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_types::{DeterministicHasher, Errno, Pid};

/// Fixed slot capacity of the deterministic ftrace ring buffer.
pub const RING_BUFFER_CAPACITY: usize = 64;

/// Maximum inline payload size carried by a single [`TraceEvent`].
pub const MAX_TRACE_PAYLOAD: usize = 32;

/// Number of distinct trace event IDs tracked in [`TraceFilter`] (`0..32`).
pub const MAX_TRACE_EVENTS: usize = 32;

/// Fixed byte length of the serialized [`TraceEvent`] header (`seq + ts + cpu + pid + id + len`).
pub const TRACE_HEADER_SIZE: usize = 24;

/// Built-in Linux ftrace event class identifiers.
pub const EVENT_SCHED_SWITCH: u8 = 0;
pub const EVENT_SCHED_WAKEUP: u8 = 1;
pub const EVENT_SYSCALL_ENTER: u8 = 2;
pub const EVENT_SYSCALL_EXIT: u8 = 3;
pub const EVENT_IRQ_ENTRY: u8 = 4;
pub const EVENT_IRQ_EXIT: u8 = 5;
pub const EVENT_MM_PAGE_ALLOC: u8 = 6;
pub const EVENT_MM_PAGE_FREE: u8 = 7;

/// Ring-buffer overflow policy matching Linux `kernel/trace/ring_buffer.c`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RingBufferMode {
    /// Drops the oldest buffered event and increments `overrun_events`.
    Overwrite,
    /// Drops the incoming event and increments `dropped_events`.
    Discard,
}

/// Deterministic trace event record with fixed-size header and inline payload.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TraceEvent {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub cpu: u16,
    pub pid: Pid,
    pub event_id: u8,
    pub payload_len: u8,
    pub payload: [u8; MAX_TRACE_PAYLOAD],
}

impl TraceEvent {
    /// Constructs a validated [`TraceEvent`], rejecting out-of-range `event_id` or oversized payload.
    pub fn new(
        seq: u64,
        timestamp_ns: u64,
        cpu: u16,
        pid: Pid,
        event_id: u8,
        data: &[u8],
    ) -> Result<Self, Errno> {
        if usize::from(event_id) >= MAX_TRACE_EVENTS || data.len() > MAX_TRACE_PAYLOAD {
            return Err(Errno::Einval);
        }
        let mut payload = [0u8; MAX_TRACE_PAYLOAD];
        for (dst, src) in payload.iter_mut().zip(data.iter()) {
            *dst = *src;
        }
        let payload_len = u8::try_from(data.len()).map_err(|_| Errno::Einval)?;
        Ok(Self {
            seq,
            timestamp_ns,
            cpu,
            pid,
            event_id,
            payload_len,
            payload,
        })
    }

    #[must_use]
    pub fn payload_slice(&self) -> &[u8] {
        self.payload
            .get(..usize::from(self.payload_len))
            .unwrap_or(&[])
    }

    /// Encodes the event header and payload bytes in canonical little-endian format into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Errno> {
        let len = usize::from(self.payload_len);
        if len > MAX_TRACE_PAYLOAD {
            return Err(Errno::Einval);
        }
        let total = TRACE_HEADER_SIZE.saturating_add(len);
        let dst = out.get_mut(..total).ok_or(Errno::Enospc)?;

        write_slice(dst, 0, &self.seq.to_le_bytes())?;
        write_slice(dst, 8, &self.timestamp_ns.to_le_bytes())?;
        write_slice(dst, 16, &self.cpu.to_le_bytes())?;
        write_slice(dst, 18, &self.pid.0.to_le_bytes())?;
        if let Some(slot) = dst.get_mut(22) {
            *slot = self.event_id;
        }
        if let Some(slot) = dst.get_mut(23) {
            *slot = self.payload_len;
        }
        write_slice(dst, TRACE_HEADER_SIZE, self.payload_slice())?;
        Ok(total)
    }

    /// Decodes a canonical little-endian [`TraceEvent`] from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, Errno> {
        if buf.len() < TRACE_HEADER_SIZE {
            return Err(Errno::Einval);
        }
        let seq = read_u64_le(buf, 0)?;
        let timestamp_ns = read_u64_le(buf, 8)?;
        let cpu = read_u16_le(buf, 16)?;
        let pid = Pid(read_u32_le(buf, 18)?);
        let event_id = buf.get(22).copied().ok_or(Errno::Einval)?;
        let payload_len = buf.get(23).copied().ok_or(Errno::Einval)?;
        let len = usize::from(payload_len);
        let total = TRACE_HEADER_SIZE.saturating_add(len);
        if buf.len() < total {
            return Err(Errno::Einval);
        }
        let data = buf.get(TRACE_HEADER_SIZE..total).ok_or(Errno::Einval)?;
        Self::new(seq, timestamp_ns, cpu, pid, event_id, data)
    }

    pub fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.seq);
        hasher.write_u64(self.timestamp_ns);
        hasher.write_u32(u32::from(self.cpu));
        hasher.write_u32(self.pid.0);
        hasher.write_bytes(&[self.event_id, self.payload_len]);
        hasher.write_bytes(self.payload_slice());
    }
}

/// Per-event enable/disable filter and master `tracing_on` toggle.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TraceFilter {
    pub enabled_mask: u32,
    pub tracing_on: bool,
}

impl Default for TraceFilter {
    fn default() -> Self {
        Self::all_enabled()
    }
}

impl TraceFilter {
    #[must_use]
    pub const fn all_enabled() -> Self {
        Self {
            enabled_mask: u32::MAX,
            tracing_on: true,
        }
    }

    #[must_use]
    pub const fn all_disabled() -> Self {
        Self {
            enabled_mask: 0,
            tracing_on: true,
        }
    }

    pub const fn enable(&mut self, event_id: u8) -> Result<(), Errno> {
        if (event_id as usize) >= MAX_TRACE_EVENTS {
            return Err(Errno::Einval);
        }
        self.enabled_mask |= 1u32 << event_id;
        Ok(())
    }

    pub const fn disable(&mut self, event_id: u8) -> Result<(), Errno> {
        if (event_id as usize) >= MAX_TRACE_EVENTS {
            return Err(Errno::Einval);
        }
        self.enabled_mask &= !(1u32 << event_id);
        Ok(())
    }

    #[must_use]
    pub const fn is_enabled(&self, event_id: u8) -> bool {
        if (event_id as usize) >= MAX_TRACE_EVENTS {
            return false;
        }
        (self.enabled_mask & (1u32 << event_id)) != 0
    }

    #[must_use]
    pub const fn allows(&self, event_id: u8) -> bool {
        self.tracing_on && self.is_enabled(event_id)
    }

    pub const fn set_tracing_on(&mut self, on: bool) {
        self.tracing_on = on;
    }
}

/// Fixed-size deterministic ftrace ring buffer (`kernel/trace/ring_buffer.c`).
#[derive(Debug, Clone)]
pub struct TraceRingBuffer {
    slots: [Option<TraceEvent>; RING_BUFFER_CAPACITY],
    head: usize,
    tail: usize,
    len: usize,
    mode: RingBufferMode,
    next_seq: u64,
    overrun_events: u64,
    dropped_events: u64,
    filtered_events: u64,
    filter: TraceFilter,
}

impl Default for TraceRingBuffer {
    fn default() -> Self {
        Self::new(RingBufferMode::Overwrite)
    }
}

impl TraceRingBuffer {
    #[must_use]
    pub const fn new(mode: RingBufferMode) -> Self {
        Self {
            slots: [None; RING_BUFFER_CAPACITY],
            head: 0,
            tail: 0,
            len: 0,
            mode,
            next_seq: 1,
            overrun_events: 0,
            dropped_events: 0,
            filtered_events: 0,
            filter: TraceFilter::all_enabled(),
        }
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        RING_BUFFER_CAPACITY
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
    pub const fn mode(&self) -> RingBufferMode {
        self.mode
    }

    pub const fn set_mode(&mut self, mode: RingBufferMode) {
        self.mode = mode;
    }

    #[must_use]
    pub const fn filter(&self) -> &TraceFilter {
        &self.filter
    }

    pub const fn filter_mut(&mut self) -> &mut TraceFilter {
        &mut self.filter
    }

    #[must_use]
    pub const fn overrun_events(&self) -> u64 {
        self.overrun_events
    }

    #[must_use]
    pub const fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    #[must_use]
    pub const fn filtered_events(&self) -> u64 {
        self.filtered_events
    }

    #[must_use]
    pub const fn lost_events(&self) -> u64 {
        self.overrun_events.saturating_add(self.dropped_events)
    }

    /// Records a trace event if allowed by the current [`TraceFilter`].
    ///
    /// - Returns `Ok(false)` when filtered out (`tracing_on == false` or event disabled) or
    ///   dropped in [`RingBufferMode::Discard`] mode.
    /// - Returns `Ok(true)` when stored in the ring buffer (evicting the oldest event in
    ///   [`RingBufferMode::Overwrite`] mode if full).
    pub fn record(
        &mut self,
        timestamp_ns: u64,
        cpu: u16,
        pid: Pid,
        event_id: u8,
        payload: &[u8],
    ) -> Result<bool, Errno> {
        if usize::from(event_id) >= MAX_TRACE_EVENTS || payload.len() > MAX_TRACE_PAYLOAD {
            return Err(Errno::Einval);
        }
        if !self.filter.allows(event_id) {
            self.filtered_events = self.filtered_events.saturating_add(1);
            return Ok(false);
        }
        if self.len == RING_BUFFER_CAPACITY {
            match self.mode {
                RingBufferMode::Discard => {
                    self.dropped_events = self.dropped_events.saturating_add(1);
                    return Ok(false);
                }
                RingBufferMode::Overwrite => {
                    if let Some(slot) = self.slots.get_mut(self.head) {
                        *slot = None;
                    }
                    self.head = advance_index(self.head);
                    self.len = self.len.saturating_sub(1);
                    self.overrun_events = self.overrun_events.saturating_add(1);
                }
            }
        }

        let seq = self.next_seq;
        let next = self.next_seq.checked_add(1).ok_or(Errno::Eoverflow)?;
        let event = TraceEvent::new(seq, timestamp_ns, cpu, pid, event_id, payload)?;
        if let Some(slot) = self.slots.get_mut(self.tail) {
            *slot = Some(event);
        }
        self.tail = advance_index(self.tail);
        self.len = self.len.saturating_add(1);
        self.next_seq = next;
        Ok(true)
    }

    /// Peeks at the oldest buffered event without consuming it.
    #[must_use]
    pub fn peek(&self) -> Option<&TraceEvent> {
        if self.len == 0 {
            return None;
        }
        self.slots.get(self.head).and_then(|s| s.as_ref())
    }

    /// Pops the oldest buffered event in strict FIFO order.
    pub fn pop(&mut self) -> Option<TraceEvent> {
        if self.len == 0 {
            return None;
        }
        let event = self.slots.get_mut(self.head).and_then(Option::take)?;
        self.head = advance_index(self.head);
        self.len = self.len.saturating_sub(1);
        Some(event)
    }

    /// Drains up to `out.len()` buffered events in strict FIFO order.
    pub fn drain(&mut self, out: &mut [TraceEvent]) -> usize {
        let mut count = 0usize;
        for dst in out.iter_mut() {
            let Some(ev) = self.pop() else {
                break;
            };
            *dst = ev;
            count = count.saturating_add(1);
        }
        count
    }

    /// Clears all buffered events and counters while preserving `mode` and `filter`.
    pub fn reset(&mut self) {
        self.slots = [None; RING_BUFFER_CAPACITY];
        self.head = 0;
        self.tail = 0;
        self.len = 0;
        self.overrun_events = 0;
        self.dropped_events = 0;
        self.filtered_events = 0;
    }

    /// Verifies structural ring-buffer invariants: head/tail bounds, slot occupancy matches `len`,
    /// monotonic sequence ordering from `head` to `tail`, and valid event headers.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if self.head >= RING_BUFFER_CAPACITY
            || self.tail >= RING_BUFFER_CAPACITY
            || self.len > RING_BUFFER_CAPACITY
        {
            return Err(Errno::Einval);
        }
        let expected_tail = self
            .head
            .saturating_add(self.len)
            .checked_rem(RING_BUFFER_CAPACITY)
            .unwrap_or(0);
        if self.tail != expected_tail {
            return Err(Errno::Einval);
        }

        let live_slots = self.slots.iter().flatten().count();
        if live_slots != self.len {
            return Err(Errno::Einval);
        }

        let mut idx = self.head;
        let mut prev_seq = 0u64;
        for _ in 0..self.len {
            let ev = self
                .slots
                .get(idx)
                .and_then(|s| s.as_ref())
                .ok_or(Errno::Einval)?;
            if ev.seq == 0
                || ev.seq >= self.next_seq
                || ev.seq <= prev_seq
                || usize::from(ev.event_id) >= MAX_TRACE_EVENTS
                || usize::from(ev.payload_len) > MAX_TRACE_PAYLOAD
            {
                return Err(Errno::Einval);
            }
            prev_seq = ev.seq;
            idx = advance_index(idx);
        }
        Ok(())
    }

    pub fn hash_state(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(match self.mode {
            RingBufferMode::Overwrite => 1,
            RingBufferMode::Discard => 2,
        });
        hasher.write_u32(self.filter.enabled_mask);
        hasher.write_u32(u32::from(self.filter.tracing_on));
        hasher.write_u64(self.next_seq);
        hasher.write_u64(self.overrun_events);
        hasher.write_u64(self.dropped_events);
        hasher.write_u64(self.filtered_events);
        hasher.write_u32(u32::try_from(self.len).unwrap_or(0));

        let mut idx = self.head;
        for _ in 0..self.len {
            if let Some(ev) = self.slots.get(idx).and_then(|s| s.as_ref()) {
                ev.hash_into(hasher);
            }
            idx = advance_index(idx);
        }
    }
}

const fn advance_index(idx: usize) -> usize {
    let next = idx.saturating_add(1);
    if next >= RING_BUFFER_CAPACITY {
        0
    } else {
        next
    }
}

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), Errno> {
    let end = offset.checked_add(src.len()).ok_or(Errno::Eoverflow)?;
    let target = dst.get_mut(offset..end).ok_or(Errno::Enospc)?;
    target.copy_from_slice(src);
    Ok(())
}

fn read_u16_le(src: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::Einval)?;
    let bytes = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 2] = bytes.try_into().map_err(|_| Errno::Einval)?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(src: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::Einval)?;
    let bytes = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 4] = bytes.try_into().map_err(|_| Errno::Einval)?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(src: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::Einval)?;
    let bytes = src.get(offset..end).ok_or(Errno::Einval)?;
    let arr: [u8; 8] = bytes.try_into().map_err(|_| Errno::Einval)?;
    Ok(u64::from_le_bytes(arr))
}
