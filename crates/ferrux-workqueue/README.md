# `ferrux-workqueue`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency model of the Linux workqueue and kthread subsystems (`kernel/workqueue.c`, `kernel/kthread.c`).

## Features

- `WorkqueueFlags`: `UNBOUND`, `ORDERED` (implies `UNBOUND` and caps `max_active = 1`), `HIGHPRI` (dispatched ahead of normal workqueues), and `FREEZABLE` (paused during `freeze_freezable()`).
- Immediate and delayed work scheduling: `queue_work`, `queue_delayed_work`, `advance_timers`, `dispatch_next`, `complete_work`, `cancel_work`, `flush_workqueue`, and `drain_workqueue`.
- Bounded worker pool backed by explicit `Kthread` descriptors (`create_kthread`, `wake_kthread`, `park_kthread`, `stop_kthread`, `spawn_worker`, `park_worker`, `stop_worker`).
- Structural and accounting invariant verification (`verify_invariants`) and deterministic 64-bit FNV-1a state hashing (`hash_state`).

## Verification

```bash
cargo test -p ferrux-workqueue
cargo clippy -p ferrux-workqueue --all-targets -- -D warnings
```
