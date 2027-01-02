# `ferrux-btrfs`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, heap-free Linux Btrfs (`fs/btrfs/`) core crate for Ferrux.

## Modules

- **`btree.rs`** (`fs/btrfs/ctree.c` fidelity):
  - `BtrfsKey` ordered by `(objectid, key_type, offset)`, `BtrfsItem`, `BtrfsNode` (`Leaf` / `Internal`, `BTREE_ORDER = 4`), and `BtrfsNodePool` (`MAX_TREE_NODES = 64`).
  - Copy-on-write path updates and deterministic splitting so earlier snapshot roots remain immutable.
  - Per-node FNV-1a checksums verified on lookup, item collection, and invariant audit.
- **`lib.rs`**:
  - `BtrfsFs` managing monotonic transaction `generation`, immutable data `Extent`s (`MAX_EXTENTS = 64`, `MAX_EXTENT_BYTES = 256`) with exact `ref_count` tracking and per-extent checksums, and `Subvolume` / snapshot handles (`MAX_SUBVOLS = 8`).
  - Read-only snapshots (`Errno::Erofs` on write), CoW divergence on live writes, extent reclamation on subvolume deletion, `verify_invariants`, and `hash_state`.

## Verification

Run in an isolated workspace containing `ferrux-types` and `ferrux-btrfs`:

```sh
cargo test -p ferrux-btrfs
cargo clippy -p ferrux-btrfs --all-targets -- -D warnings
```
