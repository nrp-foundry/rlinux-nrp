# `ferrux-fat`

Deterministic, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency model of Linux FAT32/VFAT filesystem semantics (`fs/fat/`).

## Features

- **BPB superblock parsing & validation (`Bpb::parse`):** boot signature `0xAA55`, sector/cluster geometry, FAT32 threshold check, and `cluster_to_sector` bounds checks.
- **FAT32 cluster chain table (`FatTable`):** 28-bit entry masking preserving upper 4 reserved bits, `follow_chain` with cycle detection (`Errno::Eloop`) and bad-cluster rejection (`Errno::Eio`), atomic `alloc_chain`, and `free_chain`.
- **Directory entry parsing (`parse_dir_entries`):** 8.3 SFN decoding, VFAT LFN UTF-16LE reassembly with standard `sfn_checksum` verification, deleted (`0xE5`) and volume-ID skipping.
- **In-memory FAT32 volume (`FatVolume`):** `read_file`, `write_file` (with chain extension), `truncate_file` (with tail zeroing and cluster reclamation), `delete_file`, `verify_invariants`, and FNV-1a `hash_state`.

## Verification

```bash
cargo test -p ferrux-fat
cargo clippy -p ferrux-fat --all-targets -- -D warnings
```
