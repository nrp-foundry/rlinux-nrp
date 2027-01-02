# Tracker Fragment: `fs/ext4/` & `fs/jbd2/`

Branch: `feat/fs-ext4`
Owned paths: `crates/ferrux-ext4/`, `docs/tracker-fragments/fs-ext4.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `fs/ext4/`, `fs/jbd2/` | `crates/ferrux-ext4/Cargo.toml`, `crates/ferrux-ext4/src/lib.rs`, `crates/ferrux-ext4/src/extent.rs`, `crates/ferrux-ext4/src/journal.rs`, `crates/ferrux-ext4/tests/ext4_it.rs`, `crates/ferrux-ext4/README.md` | Not Started | **Partial** | Added `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency ext4/JBD2 crate with superblock parsing & feature validation, sorted non-overlapping `ExtentTree` with contiguous coalescing, `Jbd2Journal` commit/abort/crash-recovery replay/checkpoint, `Ext4Volume` sparse reads + journaled writes + truncate/delete reclamation, `verify_invariants`, and FNV-1a `hash_state`. |

## Explicit Remaining Gaps

- VFS mount/inode/dentry adapter wiring into `ferrux-vfs` / `ferrux-mount` / `ferrux-kernel` remains open.
- HTree directory indexing and CRC32C metadata checksum verification are not yet implemented.
- Multi-level extent index nodes (`depth > 0`) are not yet modeled.
