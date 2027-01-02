use ferrux_blk::{Bio, BioFlags, ReqOp};
use ferrux_kernel::{DeterministicKernel, KERNEL_BLK_SECTOR_BYTES, KERNEL_BLK_SECTORS};
use ferrux_types::Errno;

fn with_large_stack<F, R>(f: F) -> Option<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(f)
        .ok()?
        .join()
        .ok()
}

#[test]
fn kernel_blk_write_dispatch_readback_and_discard() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        let mut payload = [0xA5u8; KERNEL_BLK_SECTOR_BYTES];
        if let Some(head) = payload.get_mut(..8) {
            head.copy_from_slice(b"FERRUX!!");
        }

        let wid = k.blk.submit_write_sector(3, &payload, BioFlags::NONE, 0)?;
        assert_eq!(k.blk.queue.staged_count(), 1);
        let comp = k.blk.step_dispatch_and_complete(0)?.ok_or(Errno::Eagain)?;
        assert_eq!(comp.id, wid);
        assert_eq!(comp.op, ReqOp::Write);
        assert_eq!(comp.status, Ok(()));
        assert_eq!(k.blk.read_sector(3)?, &payload);

        let rid = k.blk.submit_read(3, 1, 0)?;
        let rcomp = k.blk.step_dispatch_and_complete(0)?.ok_or(Errno::Eagain)?;
        assert_eq!(rcomp.id, rid);
        assert_eq!(rcomp.status, Ok(()));

        let did = k.blk.submit_discard(3, 1, 0)?;
        let dcomp = k.blk.step_dispatch_and_complete(0)?.ok_or(Errno::Eagain)?;
        assert_eq!(dcomp.id, did);
        assert_eq!(dcomp.status, Ok(()));
        assert_eq!(k.blk.read_sector(3)?, &[0u8; KERNEL_BLK_SECTOR_BYTES]);

        assert_eq!(k.blk.stats().completed, 3);
        k.verify_all_invariants()?;
        Ok(())
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn kernel_blk_flush_barrier_orders_prior_write() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        let data = [0x5Au8; KERNEL_BLK_SECTOR_BYTES];
        let w_id = k.blk.submit_write_sector(0, &data, BioFlags::NONE, 0)?;
        let f_id = k.blk.submit_flush(0)?;

        // Dispatch write without completing yet so flush must block behind it.
        let req_w = k.blk.queue.dispatch_next(0)?.ok_or(Errno::Eagain)?;
        assert_eq!(req_w.id, w_id);
        assert_eq!(k.blk.queue.dispatch_next(0)?, None);

        // Complete write, then flush dispatches cleanly.
        let _ = k.blk.queue.complete(0, req_w.tag, Ok(()))?;
        let req_f = k.blk.queue.dispatch_next(0)?.ok_or(Errno::Eagain)?;
        assert_eq!(req_f.id, f_id);
        assert_eq!(req_f.op, ReqOp::Flush);
        let _ = k.blk.queue.complete(0, req_f.tag, Ok(()))?;

        k.verify_all_invariants()?;
        Ok(())
    });
    assert_eq!(res, Some(Ok(())));
}

#[test]
fn kernel_blk_sync_all_and_digest_determinism() {
    let run = || -> Result<u64, Errno> {
        let mut k = DeterministicKernel::new();
        let d0 = k.state_digest();
        let payload = [0x33u8; KERNEL_BLK_SECTOR_BYTES];
        let _ = k.blk.submit_write_sector(1, &payload, BioFlags::NONE, 1)?;
        let _ = k.blk.submit_write_sector(2, &payload, BioFlags::NONE, 2)?;
        let drained = k.blk.sync_all(0)?;
        assert_eq!(drained, 3); // 2 writes + 1 flush barrier
        assert_eq!(k.blk.read_sector(1)?, &payload);
        assert_eq!(k.blk.read_sector(2)?, &payload);
        let d1 = k.state_digest();
        assert_ne!(d0, d1);
        k.verify_all_invariants()?;
        Ok(d1)
    };
    let h1 = with_large_stack(run);
    let h2 = with_large_stack(run);
    assert!(matches!(h1, Some(Ok(_))));
    assert_eq!(h1, h2);
}

#[test]
fn kernel_blk_rejects_out_of_range_sector() {
    let res = with_large_stack(|| -> Result<(), Errno> {
        let mut k = DeterministicKernel::new();
        let payload = [0x11u8; KERNEL_BLK_SECTOR_BYTES];
        assert_eq!(
            k.blk
                .submit_write_sector(KERNEL_BLK_SECTORS as u64, &payload, BioFlags::NONE, 0),
            Err(Errno::Erange)
        );
        assert_eq!(
            k.blk.submit_read(KERNEL_BLK_SECTORS as u64, 1, 0),
            Err(Errno::Erange)
        );
        assert_eq!(
            k.blk.queue.submit_bio(Bio::new(99, ReqOp::Read, 0, 1, 99)),
            Err(Errno::Einval)
        );
        k.verify_all_invariants()?;
        Ok(())
    });
    assert_eq!(res, Some(Ok(())));
}
