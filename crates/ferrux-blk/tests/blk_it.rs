use ferrux_blk::{
    Bio, BioFlags, QueueLimits, ReqOp, RequestQueue, RequestState, RequestTag, SECTOR_SIZE_BYTES,
};
use ferrux_types::Errno;

fn test_limits() -> Result<QueueLimits, Errno> {
    QueueLimits::new(1024, 512, 64)
}

#[test]
fn queue_limits_and_bio_validation() {
    assert_eq!(QueueLimits::new(0, 512, 64), Err(Errno::Einval));
    assert_eq!(QueueLimits::new(1024, 256, 64), Err(Errno::Einval));
    assert_eq!(QueueLimits::new(1024, 513, 64), Err(Errno::Einval));
    assert_eq!(QueueLimits::new(1024, 512, 0), Err(Errno::Einval));

    let Ok(limits) = test_limits() else { return };
    let Ok(mut q): Result<RequestQueue<2, 1, 4, 8, 8>, Errno> = RequestQueue::new(limits) else {
        return;
    };

    // Out-of-range CPU rejected
    assert_eq!(
        q.submit_bio(Bio::new(1, ReqOp::Read, 0, 1, 2)),
        Err(Errno::Einval)
    );
    // Zero-sector read rejected
    assert_eq!(
        q.submit_bio(Bio::new(2, ReqOp::Read, 0, 0, 0)),
        Err(Errno::Einval)
    );
    // Exceeds max_sectors_per_req
    assert_eq!(
        q.submit_bio(Bio::new(3, ReqOp::Write, 0, 65, 0)),
        Err(Errno::Einval)
    );
    // Exceeds device capacity
    assert_eq!(
        q.submit_bio(Bio::new(4, ReqOp::Read, 1020, 8, 0)),
        Err(Errno::Erange)
    );
    // Overflow sector + nr_sectors
    assert_eq!(
        q.submit_bio(Bio::new(5, ReqOp::Read, u64::MAX, 2, 0)),
        Err(Errno::Eoverflow)
    );
    // Flush must carry 0 sectors
    assert_eq!(
        q.submit_bio(Bio::new(6, ReqOp::Flush, 0, 1, 0)),
        Err(Errno::Einval)
    );
    assert!(q.verify_invariants());
}

#[test]
fn tag_depth_limits_and_fifo_completion() {
    let Ok(limits) = test_limits() else { return };
    let Ok(mut q): Result<RequestQueue<2, 1, 2, 8, 8>, Errno> = RequestQueue::new(limits) else {
        return;
    };

    assert_eq!(q.submit_bio(Bio::new(10, ReqOp::Read, 0, 4, 0)), Ok(1));
    assert_eq!(q.submit_bio(Bio::new(11, ReqOp::Read, 4, 4, 1)), Ok(2));
    assert_eq!(q.submit_bio(Bio::new(12, ReqOp::Write, 8, 2, 0)), Ok(3));
    assert_eq!(q.staged_count(), 3);

    let d1 = q.dispatch_next(0);
    let d2 = q.dispatch_next(0);
    assert!(
        matches!(d1, Ok(Some(r)) if r.id == 10 && r.tag == RequestTag(0) && r.state == RequestState::Dispatched)
    );
    assert!(matches!(d2, Ok(Some(r)) if r.id == 11 && r.tag == RequestTag(1)));
    assert_eq!(q.dispatch_next(0), Err(Errno::Eagain));
    assert_eq!(q.in_flight_count(), 2);

    // Complete tag 0 -> frees slot so req 12 can dispatch
    assert!(q.complete(0, RequestTag(0), Ok(())).is_ok());
    assert!(q.complete(0, RequestTag(0), Ok(())).is_err());
    let d3 = q.dispatch_next(0);
    assert!(matches!(d3, Ok(Some(r)) if r.id == 12 && r.tag == RequestTag(0)));

    assert!(q.complete(0, RequestTag(1), Err(Errno::Eio)).is_ok());
    assert!(q.complete(0, RequestTag(0), Ok(())).is_ok());

    let c1 = q.pop_completion();
    let c2 = q.pop_completion();
    let c3 = q.pop_completion();
    assert_eq!(c1.map(|c| (c.id, c.status)), Some((10, Ok(()))));
    assert_eq!(c2.map(|c| (c.id, c.status)), Some((11, Err(Errno::Eio))));
    assert_eq!(c3.map(|c| (c.id, c.status)), Some((12, Ok(()))));
    assert_eq!(q.pop_completion(), None);

    let stats = q.stats();
    assert_eq!(stats.submitted, 3);
    assert_eq!(stats.dispatched, 3);
    assert_eq!(stats.completed, 3);
    assert_eq!(stats.errors, 1);
    assert_eq!(stats.bytes_read, 4 * SECTOR_SIZE_BYTES);
    assert_eq!(stats.bytes_written, 2 * SECTOR_SIZE_BYTES);
    assert!(q.verify_invariants());
}

#[test]
fn flush_barrier_enforces_write_drain_and_blocks_bypass() {
    let Ok(limits) = test_limits() else { return };
    let Ok(mut q): Result<RequestQueue<2, 1, 4, 8, 8>, Errno> = RequestQueue::new(limits) else {
        return;
    };

    assert_eq!(q.submit_bio(Bio::new(1, ReqOp::Write, 0, 2, 0)), Ok(1));
    assert_eq!(q.submit_bio(Bio::new(2, ReqOp::Flush, 0, 0, 0)), Ok(2));
    assert_eq!(q.submit_bio(Bio::new(3, ReqOp::Read, 0, 1, 1)), Ok(3));

    // Write 1 dispatches immediately.
    let d1 = q.dispatch_next(0);
    assert!(matches!(d1, Ok(Some(r)) if r.id == 1));
    // Flush 2 waits on write 1, so Read 3 (later seq) may dispatch onto free tag?
    // Actually Read 3 is on swq 1 (seq 3) and has no barrier; Flush 2 waits until Write 1 completes.
    let d_read = q.dispatch_next(0);
    assert!(matches!(d_read, Ok(Some(r)) if r.id == 3));
    assert_eq!(q.dispatch_next(0), Ok(None));

    // Once Write 1 completes, Flush 2 is eligible and dispatches.
    assert!(q.complete(0, RequestTag(0), Ok(())).is_ok());
    let d_flush = q.dispatch_next(0);
    assert!(matches!(d_flush, Ok(Some(r)) if r.id == 2 && r.op == ReqOp::Flush));

    // While Flush 2 is in-flight, subsequent requests cannot bypass it.
    assert_eq!(
        q.submit_bio(Bio::new(4, ReqOp::Read, 10, 1, 0).with_flags(BioFlags(BioFlags::SYNC))),
        Ok(4)
    );
    assert_eq!(q.dispatch_next(0), Ok(None));

    // Completing Flush 2 releases Read 4.
    assert!(q.complete(0, RequestTag(0), Ok(())).is_ok());
    let d4 = q.dispatch_next(0);
    assert!(matches!(d4, Ok(Some(r)) if r.id == 4));
    assert_eq!(q.stats().flushes, 1);
    assert!(q.verify_invariants());
}

#[test]
fn freeze_unfreeze_and_deterministic_state_hash() {
    let Ok(limits) = test_limits() else { return };
    let Ok(mut q1): Result<RequestQueue<2, 1, 4, 8, 8>, Errno> = RequestQueue::new(limits) else {
        return;
    };
    let Ok(mut q2): Result<RequestQueue<2, 1, 4, 8, 8>, Errno> = RequestQueue::new(limits) else {
        return;
    };

    assert_eq!(q1.hash_state(), q2.hash_state());
    q1.freeze();
    assert!(q1.is_frozen());
    assert_eq!(
        q1.submit_bio(Bio::new(1, ReqOp::Read, 0, 1, 0)),
        Err(Errno::Eagain)
    );
    assert_ne!(q1.hash_state(), q2.hash_state());
    q1.unfreeze();
    assert_eq!(q1.submit_bio(Bio::new(1, ReqOp::Read, 0, 1, 0)), Ok(1));
    assert_eq!(q2.submit_bio(Bio::new(1, ReqOp::Read, 0, 1, 0)), Ok(1));
    assert_eq!(q1.hash_state(), q2.hash_state());
}
