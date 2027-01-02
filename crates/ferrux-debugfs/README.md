# ferrux-debugfs

Deterministic `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Linux `debugfs` (`fs/debugfs/`) virtual filesystem model.

## Implemented Semantics

- Tree of directories, typed `u32`/`u64`/`bool` files, bounded binary blobs (`MAX_BLOB_LEN = 256`), and symbolic links (`MAX_NAME_LEN = 64`).
- Monotonic `LOCKDOWN_DEBUGFS` enforcement (`DebugfsLockdown::Off` -> `Integrity` -> `Confidentiality`): `Integrity` denies writes with `Errno::Eperm`; `Confidentiality` denies both reads and writes with `Errno::Eperm` (even for root).
- POSIX discretionary mode/permission checks (`Errno::Eacces` for unprivileged callers; root bypasses DAC but not lockdown).
- Single-node `remove` (rejecting non-empty dirs with `Errno::Ebusy` and root with `Errno::Eperm`) and `remove_recursive`.
- `verify_invariants()` and deterministic FNV-1a `hash_state()`.

## Verification

Verified in an isolated workspace with workspace lints (`unsafe_code = "forbid"`, `unwrap_used`/`expect_used`/`panic`/`indexing_slicing`/`arithmetic_side_effects = "deny"`):

```sh
cargo test -p ferrux-debugfs
cargo clippy -p ferrux-debugfs --all-targets -- -D warnings
```
