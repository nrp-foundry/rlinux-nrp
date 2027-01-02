# Tracker Fragment: `fs/fat/`

Branch: `feat/fs-fat` (base `8c344930b7f59b824e2456409cfe2c14a01859d2`)
Owned paths: `crates/ferrux-fat/`, `docs/tracker-fragments/fs-fat.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `fs/fat/` (FAT32/VFAT) | `crates/ferrux-fat/src/lib.rs`, `crates/ferrux-fat/tests/fat_it.rs`, `crates/ferrux-fat/README.md` | Not Started | **Partial** | Added `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency FAT32/VFAT crate with `Bpb::parse` geometry validation, `FatTable` cluster chain traversal with `Errno::Eloop` cycle detection and atomic `alloc_chain`/`free_chain`, 8.3 SFN and VFAT LFN directory entry parsing with `sfn_checksum`, `FatVolume` `read_file`/`write_file`/`truncate_file`/`delete_file`, `verify_invariants`, and FNV-1a `hash_state`. |

## Explicit Remaining Gaps

- Not yet added to root `Cargo.toml` workspace members (deferred to avoid parallel sibling collisions).
- Not yet wired into `ferrux-vfs` mount/inode/dentry dispatch.
- Full Unicode UTF-16 surrogate pair decoding in LFN entries (non-ASCII code units currently map to `?`).
- No directory entry serialization / `mkdir` / `unlink` / timestamp (`FAT` date/time) encoding yet.

## Verification

- Isolated `/tmp/ferrux-fat-ws` workspace:
  - `cargo test -p ferrux-fat`: **4 passed; 0 failed; 0 ignored**
  - `cargo clippy -p ferrux-fat --all-targets -- -D warnings`: **0 warnings / exit 0**
