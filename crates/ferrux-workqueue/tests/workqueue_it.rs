use ferrux_types::{Errno, LogicalTick};
use ferrux_workqueue::{KthreadState, WorkState, WorkerState, WorkqueueFlags, WorkqueueSystem};

#[test]
fn ordered_workqueue_enforces_single_active_fifo() -> Result<(), Errno> {
    let mut sys: WorkqueueSystem<4, 16, 4, 8> = WorkqueueSystem::new();
    let _w1 = sys.spawn_worker(b"kworker/0:0", Some(0), false)?;
    let _w2 = sys.spawn_worker(b"kworker/0:1", Some(0), false)?;

    // Ordered implies Unbound and caps max_active to 1 even if caller passes 4.
    let wq = sys.create_workqueue(b"ordered_wq", WorkqueueFlags::ORDERED, 4)?;
    let meta = sys.workqueue(wq).ok_or(Errno::Enoent)?;
    assert!(meta.flags.contains(WorkqueueFlags::UNBOUND));
    assert_eq!(meta.max_active, 1);

    let j1 = sys.queue_work(wq, 10, 1)?;
    let j2 = sys.queue_work(wq, 10, 2)?;

    let (worker_id, dispatched) = sys
        .dispatch_next(None, LogicalTick(0))?
        .ok_or(Errno::Eagain)?;
    assert_eq!(dispatched.id, j1);
    assert_eq!(sys.workqueue(wq).map(|q| q.active), Some(1));

    // Second item must wait because Ordered allows only 1 active job.
    assert!(sys.dispatch_next(None, LogicalTick(0))?.is_none());

    assert_eq!(sys.complete_work(worker_id)?, j1);
    let (worker_id2, dispatched2) = sys
        .dispatch_next(None, LogicalTick(0))?
        .ok_or(Errno::Eagain)?;
    assert_eq!(dispatched2.id, j2);
    assert_eq!(sys.complete_work(worker_id2)?, j2);
    sys.verify_invariants()?;
    Ok(())
}

#[test]
fn highpri_preempts_normal_and_freezable_pauses() -> Result<(), Errno> {
    let mut sys: WorkqueueSystem<4, 16, 4, 8> = WorkqueueSystem::new();
    let _wn = sys.spawn_worker(b"kworker/u0", None, false)?;
    let _wh = sys.spawn_worker(b"kworker/u0H", None, true)?;

    let normal = sys.create_workqueue(b"norm", WorkqueueFlags::FREEZABLE, 2)?;
    let high = sys.create_workqueue(
        b"high",
        WorkqueueFlags::HIGHPRI.union(WorkqueueFlags::UNBOUND),
        2,
    )?;

    let jn = sys.queue_work(normal, 1, 100)?;
    let jh = sys.queue_work(high, 2, 200)?;

    // High-priority dispatches ahead of earlier-enqueued normal item.
    let (wh_id, item) = sys
        .dispatch_next(None, LogicalTick(0))?
        .ok_or(Errno::Eagain)?;
    assert_eq!(item.id, jh);
    assert_eq!(sys.worker(wh_id).map(|w| w.highpri), Some(true));
    assert_eq!(sys.complete_work(wh_id)?, jh);

    // Freeze blocks freezable workqueue dispatch and flush.
    assert_eq!(sys.freeze_freezable(), 1);
    assert!(sys.is_frozen());
    assert!(sys.dispatch_next(None, LogicalTick(0))?.is_none());
    assert_eq!(
        sys.flush_workqueue(normal, LogicalTick(0)),
        Err(Errno::Ebusy)
    );

    // Thaw resumes normal dispatch.
    assert_eq!(sys.thaw_freezable(), 1);
    assert!(!sys.is_frozen());
    assert_eq!(sys.flush_workqueue(normal, LogicalTick(0))?, 1);
    assert_eq!(
        sys.work_item(jn).map(|i| i.state),
        Some(WorkState::Completed)
    );
    sys.verify_invariants()?;
    Ok(())
}

#[test]
fn delayed_work_cancel_and_drain_lifecycle() -> Result<(), Errno> {
    let mut sys: WorkqueueSystem<4, 16, 2, 4> = WorkqueueSystem::new();
    let _w = sys.spawn_worker(b"kworker/d0", None, false)?;
    let wq = sys.create_workqueue(b"events", WorkqueueFlags::UNBOUND, 2)?;

    let d1 = sys.queue_delayed_work(wq, 3, 1, LogicalTick(10), 50)?;
    let d2 = sys.queue_delayed_work(wq, 3, 2, LogicalTick(10), 100)?;
    let d_cancel = sys.queue_delayed_work(wq, 3, 3, LogicalTick(10), 20)?;

    // Not due at tick 50.
    assert_eq!(sys.advance_timers(LogicalTick(50)), 1); // promotes d_cancel (due 30)
    assert_eq!(
        sys.work_item(d1).map(|i| i.state),
        Some(WorkState::Delayed {
            due_tick: LogicalTick(60)
        })
    );
    assert!(sys.cancel_work(d_cancel)?);
    assert!(!sys.cancel_work(d_cancel)?);
    assert_eq!(
        sys.work_item(d_cancel).map(|i| i.state),
        Some(WorkState::Canceled)
    );

    // Cannot cancel a running item.
    let d_run = sys.queue_work(wq, 4, 99)?;
    let (wid, _) = sys
        .dispatch_next(Some(wq), LogicalTick(50))?
        .ok_or(Errno::Eagain)?;
    assert_eq!(sys.cancel_work(d_run), Err(Errno::Ebusy));
    assert_eq!(
        sys.worker(wid).map(|w| w.state),
        Some(WorkerState::Running { work: d_run })
    );

    // Drain finishes running d_run and delayed d1/d2, then rejects new work.
    assert_eq!(sys.drain_workqueue(wq, LogicalTick(50))?, 3);
    assert_eq!(
        sys.work_item(d1).map(|i| i.state),
        Some(WorkState::Completed)
    );
    assert_eq!(
        sys.work_item(d2).map(|i| i.state),
        Some(WorkState::Completed)
    );
    assert_eq!(sys.queue_work(wq, 4, 100), Err(Errno::Ebusy));
    assert_eq!(sys.workqueue(wq).map(|q| q.canceled_count), Some(1));
    assert_eq!(sys.workqueue(wq).map(|q| q.completed_count), Some(3));
    sys.verify_invariants()?;
    Ok(())
}

#[test]
fn kthread_and_worker_lifecycle_and_hash_determinism() -> Result<(), Errno> {
    let build = || -> Result<u64, Errno> {
        let mut sys: WorkqueueSystem<4, 8, 2, 4> = WorkqueueSystem::new();
        let w = sys.spawn_worker(b"kworker/0:0", Some(0), false)?;
        let wq = sys.create_workqueue(b"sys", WorkqueueFlags::EMPTY, 1)?;
        let _ = sys.queue_work(wq, 7, 42)?;
        let _ = sys.flush_workqueue(wq, LogicalTick(5))?;
        sys.park_worker(w)?;
        let kt_id = sys.worker(w).ok_or(Errno::Esrch)?.kthread;
        assert_eq!(
            sys.kthread(kt_id).map(|k| k.state),
            Some(KthreadState::Parked)
        );
        sys.stop_worker(w)?;
        assert_eq!(
            sys.kthread(kt_id).map(|k| k.state),
            Some(KthreadState::Exited { code: 0 })
        );
        sys.verify_invariants()?;
        Ok(sys.hash_state())
    };

    let h1 = build()?;
    let h2 = build()?;
    assert_eq!(h1, h2);
    Ok(())
}
