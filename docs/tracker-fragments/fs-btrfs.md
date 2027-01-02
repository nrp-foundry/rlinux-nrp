# Tracker Fragment: Btrfs (`fs-btrfs`)

**Branch:** `feat/fs-btrfs` (base `main` at `8c344930b7f59b824e2456409cfe2c14a01859d2`)
**Scope:** `crates/ferrux-btrfs/`, `docs/tracker-fragments/fs-btrfs.md` (zero edits to root `Cargo.toml`, `ferrux-procnet*`, or `.github/workflows/`).

## Verified Status

Implemented standalone `#![no_std]`, `#![forbid(unsafe_code)]`, heap-free, zero-third-party-dep `ferrux-btrfs` reusing `ferrux-types`:

- **`crates/ferrux-btrfs/src/btree.rs`**: `BtrfsKey`, `BtrfsItem`, `BtrfsNode`, `BtrfsNodeKind`, `BtrfsNodePool` (`BTREE_ORDER = 4`, `MAX_TREE_NODES = 64`), CoW `insert_cow` with recursive node splits, `lookup`, `collect_items`, per-node checksums, `verify_all`, and `hash_into`.
- **`crates/ferrux-btrfs/src/lib.rs`**: `BtrfsFs`, `Extent` (`MAX_EXTENTS = 64`, `MAX_EXTENT_BYTES = 256`), `Subvolume` (`MAX_SUBVOLS = 8`), `create_subvolume`, `create_snapshot`, `write_extent`, `read_extent`, `lookup_extent_id`, `delete_subvolume`, `flip_extent_byte_raw`, `verify_invariants`, and `hash_state`.
- **`crates/ferrux-btrfs/tests/btrfs_it.rs`** and **`crates/ferrux-btrfs/README.md`** added.

## Test & Lint Results (Isolated `/tmp` Workspace)

- `cargo test -p ferrux-btrfs`: **5 passed; 0 failed; 0 ignored** (`tests/btrfs_it.rs`, 0 unit tests, 0 doc-tests)
- `cargo clippy -p ferrux-btrfs --all-targets -- -D warnings`: **0 warnings; 0 errors**

## Follow-Up Wiring Notes

1. Add `"crates/ferrux-btrfs"` to workspace `members` in root `Cargo.toml`.
2. Wire `BtrfsFs` into `ferrux-mount` / `ferrux-kernel` when CoW root/subvolume mounts are enabled.
3. Update `docs/LINUX_REWRITE_TRACKER.md` row for `fs/btrfs/`.
