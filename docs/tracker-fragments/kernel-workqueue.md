# Tracker Fragment: `kernel/workqueue.c` & `kernel/kthread.c`

Branch: `feat/kernel-workqueue` (base `8c344930b7f59b824e2456409cfe2c14a01859d2`)
Owned paths: `crates/ferrux-workqueue/`, `docs/tracker-fragments/kernel-workqueue.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `kernel/workqueue.c` | `crates/ferrux-workqueue/src/lib.rs`, `crates/ferrux-workqueue/tests/workqueue_it.rs`, `crates/ferrux-workqueue/README.md` | Not Started | **Partial** | Added `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency workqueue subsystem with `WorkqueueFlags` (`UNBOUND`, `ORDERED`, `HIGHPRI`, `FREEZABLE`), `WorkItem` and delayed work scheduling, `queue_work`, `queue_delayed_work`, `advance_timers`, `dispatch_next`, `complete_work`, `cancel_work`, `flush_workqueue`, `drain_workqueue`, `freeze_freezable`/`thaw_freezable`, `verify_invariants`, and FNV-1a `hash_state`. |
| `kernel/kthread.c` | `crates/ferrux-workqueue/src/lib.rs` | Not Started | **Partial** | Added fixed-capacity `Kthread` descriptors and lifecycle transitions (`create_kthread`, `wake_kthread`, `park_kthread`, `stop_kthread`) backing bounded worker pools (`spawn_worker`, `park_worker`, `stop_worker`). |

## Explicit Remaining Gaps

- Not yet added to root `Cargo.toml` workspace members (deferred to avoid parallel sibling collisions).
- Not yet wired into `ferrux-kernel` / `ferrux-sched` / `ferrux-timer`.
- No SMP CPU-hotplug migration or dynamic pool scaling (`rescuer` thread).

## Verification

- Isolated `/tmp/ferrux-wq` workspace:
  - `cargo test -p ferrux-workqueue`: **4 passed; 0 failed; 0 ignored**
  - `cargo clippy -p ferrux-workqueue --all-targets -- -D warnings`: **0 warnings / exit 0**
