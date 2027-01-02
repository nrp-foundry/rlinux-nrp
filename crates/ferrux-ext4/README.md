# `ferrux-ext4`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency model of Linux ext4 and JBD2 semantics (`fs/ext4/`, `fs/jbd2/`).

## Features

- **Superblock validation (`Ext4Superblock::parse`):** validates `EXT4_SUPER_MAGIC` (`0xEF53`), block size (`1024`/`2048`/`4096`), power-of-two inode size (`>= 128`), and extent/journal/metadata checksum feature flags.
- **Extent trees (`ExtentTree`):** sorted, non-overlapping logical-to-physical mappings with `EXT4_EXTENT_MAGIC` (`0xF30A`), contiguous coalescing, overlap rejection (`Errno::Eexist`), and truncation reclamation.
- **JBD2 journaling (`Jbd2Journal`):** `begin_tx`, `journal_write`, `commit_tx`, `abort_tx`, crash-recovery `replay_into` (replays only committed transactions in sequence order), and `checkpoint`.
- **In-memory volume (`Ext4Volume`):** inode table, block bitmap, sparse hole reads, journaled writes, truncate/delete block reclamation, `verify_invariants`, and FNV-1a `hash_state`.

## Verification

```bash
cargo test -p ferrux-ext4
cargo clippy -p ferrux-ext4 --all-targets -- -D warnings
```
