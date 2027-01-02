# Tracker Fragment: Kernel Tracing (`ferrux-trace`)

Branch: `feat/kernel-trace` (base `8c344930b7f59b824e2456409cfe2c14a01859d2`).

| Linux File | Ferrux Crate | Status | Notes |
|---|---|---|---|
| `kernel/trace/` (`trace.c`, `ring_buffer.c`) | `crates/ferrux-trace` | Partial (standalone crate complete; unwired) | Added `TraceRingBuffer` (fixed-size `Overwrite`/`Discard` modes, lost-event counters, bounded reader `drain`, `reset`, `verify_invariants`, `hash_state`), `TraceEvent` (little-endian `encode`/`decode`, bounded payload), and `TraceFilter` (32-bit per-event mask + `tracing_on`). |
