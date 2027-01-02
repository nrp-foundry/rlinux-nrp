#![forbid(unsafe_code)]

use ferrux_rcu::{
    CpuMask, LockClassId, LockdepError, LockdepGraph, MAX_CPUS, MAX_RCU_CALLBACKS, RcuDomain,
    SmpIpiQueue,
};
use ferrux_types::{DeterministicHasher, Errno};

fn rcu_digest(rcu: &RcuDomain) -> u64 {
    let mut h = DeterministicHasher::new();
    rcu.hash_state(&mut h);
    h.finish()
}

fn lockdep_digest(ld: &LockdepGraph) -> u64 {
    let mut h = DeterministicHasher::new();
    ld.hash_state(&mut h);
    h.finish()
}

#[test]
fn rcu_read_lock_nesting_and_quiescent_state_checks() -> Result<(), Errno> {
    let mut rcu = RcuDomain::new(2);
    assert_eq!(rcu.online_cpu_count(), 2);
    assert_eq!(rcu.rcu_read_unlock(0), Err(Errno::Einval));
    assert_eq!(rcu.rcu_read_lock(MAX_CPUS), Err(Errno::Einval));
    assert_eq!(rcu.rcu_read_lock(2), Err(Errno::Enodev));

    let gp = rcu.start_grace_period()?;
    assert_eq!(gp, 1);
    assert!(rcu.is_gp_active());

    assert_eq!(rcu.rcu_read_lock(0)?, 1);
    assert_eq!(rcu.rcu_read_lock(0)?, 2);
    // Cannot report QS or go offline while nested inside read-side critical section.
    assert_eq!(rcu.report_quiescent_state(0), Err(Errno::Ebusy));
    assert_eq!(rcu.set_cpu_online(0, false), Err(Errno::Ebusy));

    assert_eq!(rcu.rcu_read_unlock(0)?, 1);
    assert_eq!(rcu.report_quiescent_state(0), Err(Errno::Ebusy));

    assert_eq!(rcu.rcu_read_unlock(0)?, 0);
    assert!(!rcu.report_quiescent_state(0)?);
    assert!(!rcu.synchronize_rcu_is_complete(gp));

    // Once CPU 1 reports its quiescent state, GP 1 completes.
    assert!(rcu.report_quiescent_state(1)?);
    assert!(!rcu.is_gp_active());
    assert!(rcu.synchronize_rcu_is_complete(gp));
    rcu.verify_invariants()?;
    Ok(())
}

#[test]
fn rcu_call_rcu_batching_drains_in_canonical_order_and_bounds_capacity() -> Result<(), Errno> {
    let mut rcu = RcuDomain::new(2);
    let gp1 = rcu.call_rcu(0, 200)?;
    let gp1_b = rcu.call_rcu(1, 100)?;
    assert_eq!(gp1, gp1_b);
    assert_eq!(rcu.callback_count(), 2);
    assert_eq!(rcu.ready_callback_count(), 0);

    // Not ready before both CPUs pass through QS.
    assert!(!rcu.report_quiescent_state(0)?);
    let mut out = [0u64; 4];
    assert_eq!(rcu.drain_ready_callbacks(&mut out), 0);

    // Taking CPU 1 offline completes GP 1 without waiting for a QS on CPU 1.
    assert!(rcu.set_cpu_online(1, false)?);
    assert_eq!(rcu.ready_callback_count(), 2);
    assert_eq!(rcu.drain_ready_callbacks(&mut out), 2);
    assert_eq!(out[..2], [100, 200]);
    assert_eq!(rcu.callback_count(), 0);

    // Saturate callback queue to MAX_RCU_CALLBACKS.
    for i in 0..MAX_RCU_CALLBACKS {
        let _ = rcu.call_rcu(0, i as u64)?;
    }
    assert_eq!(rcu.call_rcu(0, 999), Err(Errno::Enomem));
    rcu.verify_invariants()?;
    Ok(())
}

#[test]
fn smp_cpumask_and_ipi_broadcast_ack_lifecycle() -> Result<(), Errno> {
    let mut mask = CpuMask::from_online_count(4);
    assert_eq!(mask.count(), 4);
    assert!(mask.contains(0));
    assert!(mask.contains(3));
    assert!(!mask.contains(4));
    assert_eq!(mask.set(MAX_CPUS), Err(Errno::Einval));

    let mut q = SmpIpiQueue::new();
    // Self-only call with exclude_self=true is a no-op returning None.
    let mut self_mask = CpuMask::empty();
    self_mask.set(1)?;
    assert_eq!(q.smp_call_function_many(1, self_mask, true, 7)?, None);

    let seq = q.smp_call_function_many(0, mask, true, 42)?;
    assert_eq!(seq, Some(1));
    assert_eq!(q.pending_count(), 1);
    q.verify_invariants()?;

    // Source CPU 0 was excluded, so acking it retires nothing.
    assert_eq!(q.ack_cpu(0)?, 0);
    assert_eq!(q.ack_cpu(1)?, 1);
    assert_eq!(q.ack_cpu(2)?, 1);
    assert_eq!(q.pending_count(), 1);
    assert_eq!(q.ack_cpu(3)?, 1);
    assert_eq!(q.pending_count(), 0);
    q.verify_invariants()?;

    let mut h = DeterministicHasher::new();
    q.hash_state(&mut h);
    let digest = h.finish();
    assert_ne!(digest, 0);
    Ok(())
}

#[test]
fn lockdep_detects_direct_and_transitive_abba_cycles() -> Result<(), Errno> {
    let a = LockClassId(0);
    let b = LockClassId(1);
    let c = LockClassId(2);
    let mut ld = LockdepGraph::new();

    // CPU 0 acquires A -> B -> C.
    assert_eq!(ld.acquire(0, a), Ok(()));
    assert_eq!(ld.acquire(0, b), Ok(()));
    assert_eq!(ld.acquire(0, c), Ok(()));
    assert_eq!(ld.held_depth(0), 3);

    // Recursive acquire rejected.
    assert_eq!(
        ld.acquire(0, b),
        Err(LockdepError::RecursiveLock { class: b })
    );
    // Non-LIFO release rejected.
    assert_eq!(
        ld.release(0, b),
        Err(LockdepError::InvalidRelease {
            expected: c,
            actual: b,
        })
    );
    assert_eq!(ld.release(0, c), Ok(()));
    assert_eq!(ld.release(0, b), Ok(()));
    assert_eq!(ld.release(0, a), Ok(()));
    assert_eq!(ld.held_depth(0), 0);

    // CPU 1 acquires C, then attempts A (transitive C -> A -> B -> C cycle!).
    assert_eq!(ld.acquire(1, c), Ok(()));
    assert_eq!(
        ld.acquire(1, a),
        Err(LockdepError::CycleDetected { from: c, to: a })
    );
    // Cycle edge must NOT have been committed.
    assert!(!ld.has_edge(c, a));
    assert_eq!(ld.held_depth(1), 1);
    assert_eq!(ld.release(1, c), Ok(()));

    ld.verify_invariants()?;
    Ok(())
}

#[test]
fn rcu_and_lockdep_state_hashing_is_deterministic() -> Result<(), Errno> {
    let run_rcu = || -> Result<u64, Errno> {
        let mut rcu = RcuDomain::new(3);
        let _ = rcu.call_rcu(0, 1)?;
        let _ = rcu.report_quiescent_state(0)?;
        let _ = rcu.report_quiescent_state(1)?;
        Ok(rcu_digest(&rcu))
    };
    assert_eq!(run_rcu()?, run_rcu()?);

    let run_ld = || -> u64 {
        let mut ld = LockdepGraph::new();
        let _ = ld.acquire(0, LockClassId(0));
        let _ = ld.acquire(0, LockClassId(1));
        let _ = ld.release(0, LockClassId(1));
        let _ = ld.release(0, LockClassId(0));
        lockdep_digest(&ld)
    };
    assert_eq!(run_ld(), run_ld());
    Ok(())
}
