# `ferrux-trace`

Zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` Rust replacement for Linux `kernel/trace/` (`trace.c`, `ring_buffer.c`).

## Features

- `TraceRingBuffer`: fixed-size (`RING_BUFFER_CAPACITY = 64`) deterministic ring buffer supporting both `RingBufferMode::Overwrite` (drops oldest, counts `overrun_events`) and `RingBufferMode::Discard` (drops incoming, counts `dropped_events`), plus bounded `drain()`, `peek()`, `pop()`, `reset()`, `verify_invariants()`, and `hash_state()`.
- `TraceEvent`: fixed-size header (`seq`, `timestamp_ns`, `cpu`, `pid`, `event_id`, `payload_len`) and inline payload (`MAX_TRACE_PAYLOAD = 32`) with canonical little-endian `encode()` / `decode()`.
- `TraceFilter`: 32-bit per-event enable/disable mask and master `tracing_on` toggle, counting `filtered_events`.

## Verification

```sh
cargo test -p ferrux-trace
cargo clippy -p ferrux-trace --all-targets -- -D warnings
```
