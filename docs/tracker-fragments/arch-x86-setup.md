# Tracker Fragment: `arch/x86/kernel/setup.c` (`ferrux-hal-x86-64`)

Branch: `feat/arch-x86-setup`
Owned paths: `crates/ferrux-hal-x86-64/src/setup.rs`, `crates/ferrux-hal-x86-64/src/lib.rs`, `crates/ferrux-hal-x86-64/tests/setup_arch_it.rs`, `docs/tracker-fragments/arch-x86-setup.md`

## Verified Status Updates

| Linux Path | Ferrux Path(s) | Previous Status | Updated Status | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `arch/x86/kernel/setup.c` | `crates/ferrux-hal-x86-64/src/setup.rs`, `crates/ferrux-hal-x86-64/tests/setup_arch_it.rs` | Not Started | **Partial** | Added `#![no_std]`, `#![forbid(unsafe_code)]`, zero-new-dep `setup_arch` and `E820Table` sanitizer modeling Linux `e820__map_sanitize()` priority overlap splitting/coalescing, `BootParams` header/protocol validation, page-aligned low-1-MiB/kernel/initrd reservations, `find_usable_region`, `max_pfn`, `verify_invariants`, and deterministic FNV-1a `hash_state`. |

## Explicit Remaining Gaps

- No bare-metal multiboot/EFI stub entry binary or QEMU runner wired to `setup_arch` yet.
- `ferrux-hal-x86-64` remains unwired from `ferrux-kernel`.
