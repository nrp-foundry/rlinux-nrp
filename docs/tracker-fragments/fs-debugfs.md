# Tracker Fragment: `fs/debugfs/` (`ferrux-debugfs`)

Branch: `feat/fs-debugfs` (base `8c344930b7f59b824e2456409cfe2c14a01859d2`)
Owned paths: `crates/ferrux-debugfs/`, `docs/tracker-fragments/fs-debugfs.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `fs/debugfs/` | `crates/ferrux-debugfs/Cargo.toml`, `crates/ferrux-debugfs/src/lib.rs`, `crates/ferrux-debugfs/tests/debugfs_it.rs`, `crates/ferrux-debugfs/README.md` | Not Started | **Partial** | Added `#![no_std]`, `#![forbid(unsafe_code)]`, zero-third-party-dep `ferrux-debugfs` crate reusing `ferrux-types`: tree of dirs, typed `u32`/`u64`/`bool` files, bounded binary blobs, and symlinks; monotonic `LOCKDOWN_DEBUGFS` enforcement (`Off` -> `Integrity` -> `Confidentiality`) blocking writes/reads with `Errno::Eperm` even for root; POSIX DAC mode checks (`Errno::Eacces`); `remove` (`Errno::Ebusy` on non-empty dir) and `remove_recursive`; `verify_invariants()`; and deterministic FNV-1a `hash_state()`. |

## Explicit Remaining Gaps

- Root `Cargo.toml` was intentionally left untouched to avoid sibling merge conflicts; register `crates/ferrux-debugfs` in root workspace members during sequential merge integration.
- `ferrux-types::Errno` does not yet include `Enotempty`, so non-empty directory removal currently returns `Errno::Ebusy`.
- VFS mount integration (`mount -t debugfs`) and dynamic callback-backed debugfs files (`seq_file`) remain open.

## Verification

- Isolated `/tmp/ferrux-debugfs-ws` workspace with exact root `[workspace.lints]`:
  - `cargo test -p ferrux-debugfs`: **3 passed; 0 failed; 0 ignored**
  - `cargo clippy -p ferrux-debugfs --all-targets -- -D warnings`: **0 warnings / exit 0**
