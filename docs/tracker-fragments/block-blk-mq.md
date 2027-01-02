# Tracker Fragment — `block/blk-core.c`, `block/blk-mq.c`

- **Branch:** `feat/block-blk-mq`
- **Base:** `8c344930b7f59b824e2456409cfe2c14a01859d2`
- **Crate Owned:** `crates/ferrux-blk`
- **Status:** Partial (core `blk-mq` state machine, root `Cargo.toml` registration, and `ferrux-kernel` `KernelBlockSubsystem` wiring complete; `ferrux-drivers-virtio`/`ferrux-block::nvme`/VFS syscall wiring pending)

## What Changed

- **`crates/ferrux-blk`:** New zero-dependency `#![no_std]`, `#![forbid(unsafe_code)]` crate reusing `ferrux-types` (`Errno`, `DeterministicHasher`). Implements `ReqOp` (`Read`, `Write`, `Flush`, `Discard`), `BioFlags` (`FUA`, `PREFLUSH`, `SYNC`), `Bio`, `QueueLimits`, `RequestTag`, `Request`, `Completion`, `QueueStats`, and `RequestQueue<SW_QUEUES, HW_QUEUES, QUEUE_DEPTH, SW_CAP, COMPLETION_CAP>` with per-CPU staging queues, hardware dispatch tag pools, flush/barrier ordering, `freeze`/`unfreeze`, bounded completion FIFO, `verify_invariants`, and `hash_state`.
- **Workspace & Kernel Integration:** Registered in root `Cargo.toml` (PR #250) and wired into `DeterministicKernel` via `crates/ferrux-kernel/src/blk.rs` (`KernelBlockSubsystem`) with `verify_all_invariants()` and `state_digest()` integration and 4 integration tests in `crates/ferrux-kernel/tests/it/blk_wiring.rs`.
- **Tests & Docs:** Added `crates/ferrux-blk/tests/blk_it.rs` (4 integration tests) and `crates/ferrux-blk/README.md`.

## Remaining Wiring Steps

1. Adapt `ferrux-drivers-virtio` and `ferrux-block::nvme` submission/completion paths to consume `RequestQueue::dispatch_next` and `RequestQueue::complete`.
2. Wire block device `read`/`write`/`fsync` paths in `ferrux-kernel` / `ferrux-vfs` through `KernelBlockSubsystem`.
