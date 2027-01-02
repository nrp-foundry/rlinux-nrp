#![forbid(unsafe_code)]

use ferrux_trace::{
    EVENT_IRQ_ENTRY, EVENT_SCHED_SWITCH, EVENT_SYSCALL_ENTER, MAX_TRACE_EVENTS, MAX_TRACE_PAYLOAD,
    RING_BUFFER_CAPACITY, RingBufferMode, TRACE_HEADER_SIZE, TraceEvent, TraceRingBuffer,
};
use ferrux_types::{DeterministicHasher, Errno, Pid};

fn digest(rb: &TraceRingBuffer) -> u64 {
    let mut h = DeterministicHasher::new();
    rb.hash_state(&mut h);
    h.finish()
}

#[test]
fn overwrite_mode_evicts_oldest_and_tracks_overruns() -> Result<(), Errno> {
    let mut rb = TraceRingBuffer::new(RingBufferMode::Overwrite);
    let total = RING_BUFFER_CAPACITY + 5;
    for i in 0..total {
        let recorded = rb.record(i as u64 * 10, 0, Pid(i as u32), EVENT_SCHED_SWITCH, b"sw")?;
        assert!(recorded);
    }

    assert_eq!(rb.len(), RING_BUFFER_CAPACITY);
    assert_eq!(rb.overrun_events(), 5);
    assert_eq!(rb.dropped_events(), 0);
    assert_eq!(rb.lost_events(), 5);
    assert_eq!(rb.peek().map(|e| e.seq), Some(6));
    rb.verify_invariants()?;

    let mut out = [TraceEvent::new(1, 0, 0, Pid(0), 0, &[])?; 4];
    assert_eq!(rb.drain(&mut out), 4);
    assert_eq!(out[0].seq, 6);
    assert_eq!(out[3].seq, 9);
    assert_eq!(rb.len(), RING_BUFFER_CAPACITY - 4);
    rb.verify_invariants()?;
    Ok(())
}

#[test]
fn discard_mode_drops_incoming_and_preserves_oldest() -> Result<(), Errno> {
    let mut rb = TraceRingBuffer::new(RingBufferMode::Discard);
    for i in 0..RING_BUFFER_CAPACITY {
        assert!(rb.record(i as u64, 1, Pid(10), EVENT_SYSCALL_ENTER, &[])?);
    }
    assert!(!rb.record(999, 1, Pid(10), EVENT_SYSCALL_ENTER, &[])?);
    assert!(!rb.record(1000, 1, Pid(10), EVENT_SYSCALL_ENTER, &[])?);

    assert_eq!(rb.len(), RING_BUFFER_CAPACITY);
    assert_eq!(rb.overrun_events(), 0);
    assert_eq!(rb.dropped_events(), 2);
    assert_eq!(rb.lost_events(), 2);
    assert_eq!(rb.peek().map(|e| e.seq), Some(1));
    rb.verify_invariants()?;
    Ok(())
}

#[test]
fn filter_and_tracing_on_toggle_suppress_events() -> Result<(), Errno> {
    let mut rb = TraceRingBuffer::new(RingBufferMode::Overwrite);
    assert_eq!(
        rb.filter_mut().disable(MAX_TRACE_EVENTS as u8),
        Err(Errno::Einval)
    );
    rb.filter_mut().disable(EVENT_IRQ_ENTRY)?;

    assert!(!rb.record(1, 0, Pid(1), EVENT_IRQ_ENTRY, b"i")?);
    assert!(rb.record(2, 0, Pid(1), EVENT_SCHED_SWITCH, b"s")?);
    assert_eq!(rb.filtered_events(), 1);
    assert_eq!(rb.len(), 1);

    rb.filter_mut().set_tracing_on(false);
    assert!(!rb.record(3, 0, Pid(1), EVENT_SCHED_SWITCH, b"s")?);
    assert_eq!(rb.filtered_events(), 2);
    assert_eq!(rb.len(), 1);

    rb.filter_mut().set_tracing_on(true);
    rb.filter_mut().enable(EVENT_IRQ_ENTRY)?;
    assert!(rb.record(4, 0, Pid(1), EVENT_IRQ_ENTRY, b"i")?);
    assert_eq!(rb.len(), 2);
    rb.verify_invariants()?;
    Ok(())
}

#[test]
fn trace_event_encode_decode_roundtrip_and_bounds() -> Result<(), Errno> {
    assert_eq!(
        TraceEvent::new(1, 0, 0, Pid(1), MAX_TRACE_EVENTS as u8, &[]),
        Err(Errno::Einval)
    );
    assert_eq!(
        TraceEvent::new(1, 0, 0, Pid(1), 0, &[0u8; MAX_TRACE_PAYLOAD + 1]),
        Err(Errno::Einval)
    );

    let ev = TraceEvent::new(42, 123_456, 3, Pid(77), EVENT_SYSCALL_ENTER, b"read")?;
    let mut small = [0u8; TRACE_HEADER_SIZE];
    assert_eq!(ev.encode(&mut small), Err(Errno::Enospc));

    let mut buf = [0u8; TRACE_HEADER_SIZE + MAX_TRACE_PAYLOAD];
    let n = ev.encode(&mut buf)?;
    assert_eq!(n, TRACE_HEADER_SIZE + 4);
    let decoded = TraceEvent::decode(buf.get(..n).ok_or(Errno::Einval)?)?;
    assert_eq!(decoded, ev);
    assert_eq!(decoded.payload_slice(), b"read");
    assert_eq!(
        TraceEvent::decode(buf.get(..TRACE_HEADER_SIZE - 1).ok_or(Errno::Einval)?),
        Err(Errno::Einval)
    );
    Ok(())
}

#[test]
fn reset_and_deterministic_state_hash() -> Result<(), Errno> {
    let run = || -> Result<u64, Errno> {
        let mut rb = TraceRingBuffer::new(RingBufferMode::Overwrite);
        rb.record(10, 0, Pid(1), EVENT_SCHED_SWITCH, b"a")?;
        rb.record(20, 1, Pid(2), EVENT_SYSCALL_ENTER, b"b")?;
        let _ = rb.pop();
        Ok(digest(&rb))
    };
    assert_eq!(run()?, run()?);

    let mut rb = TraceRingBuffer::new(RingBufferMode::Discard);
    rb.filter_mut().disable(EVENT_IRQ_ENTRY)?;
    rb.record(1, 0, Pid(1), EVENT_SCHED_SWITCH, b"x")?;
    rb.reset();
    assert!(rb.is_empty());
    assert_eq!(rb.lost_events(), 0);
    assert_eq!(rb.mode(), RingBufferMode::Discard);
    assert!(!rb.filter().is_enabled(EVENT_IRQ_ENTRY));
    rb.verify_invariants()?;
    Ok(())
}
