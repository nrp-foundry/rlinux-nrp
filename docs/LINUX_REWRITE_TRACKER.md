# Ferrux — Linux Kernel Rust Rewrite Tracker

**Baseline Commit:** [7882f412c469702406af6978712289bf3c3600a6](https://github.com/stkeights/ferrux/commit/7882f412c469702406af6978712289bf3c3600a6) (`main`, after PR #238 consolidation, PRs #240–#249, and PR #250 workspace registration)
**Previous Baseline:** [4a23fd245566fd9eb2c538fefc1cb0a145b1c273](https://github.com/stkeights/ferrux/commit/4a23fd245566fd9eb2c538fefc1cb0a145b1c273) (`main`, Wave 1 consolidation)
**Architecture Reference:** [Linux Kernel Rust Rewrite Map & Subsystem Comparison](https://docs.google.com/document/d/1kC7Ulv5YN-QT0MF71jlnVmcm2l1GaDxd3639H6WG1vY/edit)
**Safety Backup Branch:** `backup/pre-reset-6a5dce98` (points to pre-reset HEAD `6a5dce98c04acac55225ac6d1dd56296413eb096`, preserving history prior to removing the 404 post-`09dc080c` synthetic `ferrux-procnet*` crates).

**Scope Note:** This tracker scopes strictly to real **core Linux kernel subsystems and files** across 9 domains (`include/uapi/`, `arch/x86/`, `init/` & `kernel/`, `mm/`, `fs/`, `ipc/`, `net/`, `block/` & core `drivers/`, and `lib/`). Zero synthetic `/proc/net` template families (`ferrux-procnet*`) are tracked here.

## Summary Status at `7882f412`

- **Tracked Core Linux Entries:** 59
  - **Completed:** 10
  - **Partial:** 49 *(`arch/x86/kernel/setup.c` moved from Not Started to Partial)*
  - **Not Started:** 0
- **Repository Inventory at `7882f412`:**
  - **Root `src/`:** 162 files (158 `.rs` files; 137 excluding `_tests.rs`, `_kunit_data.rs`, and `_tables.rs`)
  - **`crates/` directories:** 56 crates total (0 `ferrux-procnet*` crates)
  - **Root `Cargo.toml` workspace members:** 57 (`.` + 56 crates — 100% registered)
  - **Wired into `ferrux-kernel/Cargo.toml` (14 crates):** `ferrux-types`, `ferrux-abi`, `ferrux-mm`, `ferrux-sched`, `ferrux-vfs`, `ferrux-signal`, `ferrux-ipc`, `ferrux-elf`, `ferrux-timer`, `ferrux-net`, `ferrux-futex`, `ferrux-epoll`, `ferrux-proc`, `ferrux-blk`
  - **Present in `crates/` but NOT in root `Cargo.toml`:** 0
  - **Binary crate with no `src/lib.rs`:** `ferrux-sim`
- **Workspace Verification (PR #250):**
  - `cargo fmt --all -- --check`: clean
  - `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings, exit 0
  - `cargo test --workspace`: **1459 passed; 0 failed; 0 ignored**

## PR #238 Architectural Consolidation Summary

Prior to PR #240, PR #238 (`refactor(arch): split >1500-line modules, consolidate to 47 crates, Grade A`) consolidated fine-grained standalone crates into cohesive domain crates and removed `ferrux-systemdunit`:

- `ferrux-ns`, `ferrux-cgroup`, `ferrux-cpuset`, `ferrux-rlimit` -> `crates/ferrux-isolation`
- `ferrux-audit`, `ferrux-cred`, `ferrux-keyring`, `ferrux-landlock`, `ferrux-seccomp` -> `crates/ferrux-security`
- `ferrux-clk`, `ferrux-cpufreq`, `ferrux-edac`, `ferrux-gpio`, `ferrux-irq`, `ferrux-pinctrl`, `ferrux-power`, `ferrux-pwm`, `ferrux-regulator`, `ferrux-rtc`, `ferrux-thermal`, `ferrux-watchdog` -> `crates/ferrux-soc`
- `ferrux-dm`, `ferrux-ioprio`, `ferrux-loop`, `ferrux-nvme` -> `crates/ferrux-block`
- `ferrux-pcie-aer` -> `crates/ferrux-pci`
- `ferrux-tpm-eventlog`, `ferrux-efivar`, `ferrux-smbios`, `ferrux-tpm`, `ferrux-wmi` -> `crates/ferrux-firmware`
- `ferrux-devtmpfs`, `ferrux-initramfs`, `ferrux-procfs`, `ferrux-sysfs`, `ferrux-tmpfs` -> `crates/ferrux-pseudofs`
- `ferrux-msg`, `ferrux-mqueue`, `ferrux-sem`, `ferrux-shm` -> `crates/ferrux-sysv-ipc`
- `ferrux-perf`, `ferrux-ptrace`, `ferrux-kmsg`, `ferrux-pstore`, `ferrux-sysctl` -> `crates/ferrux-diag`
- `ferrux-pty` -> `crates/ferrux-tty`
- `ferrux-drm`, `ferrux-evdev`, `ferrux-fb`, `ferrux-hid`, `ferrux-alsa` -> `crates/ferrux-media-input`
- `ferrux-usb`, `ferrux-i2c`, `ferrux-spi`, `ferrux-can`, `ferrux-extcon`, `ferrux-hv`, `ferrux-hwmon`, `ferrux-mdio`, `ferrux-mmc`, `ferrux-nvmem` -> `crates/ferrux-bus`
- `ferrux-aio`, `ferrux-fanotify`, `ferrux-flock`, `ferrux-inotify`, `ferrux-memfd`, `ferrux-pidfd`, `ferrux-quota`, `ferrux-signalfd`, `ferrux-splice`, `ferrux-swap`, `ferrux-timerfd`, `ferrux-xattr` -> `crates/ferrux-fs-extras`
- `ferrux-systemdunit` removed from the kernel rewrite workspace (userspace unit parser).

## Wave Consolidation Status (34 Merged Fragments / Historical Held-Back Patches)

All 34 tracker fragments under `docs/tracker-fragments/` on `main` are consolidated below (fragment files are retained as audit records).

### Wave 1 Fragments (Pre-`4a23fd24`, 7 Merged)

| PR | Branch | Merge Commit | Fragment File | Consolidated Scope |
| :--- | :--- | :--- | :--- | :--- |
| #204 | `feat/io-uring-epoll-readiness` | `08ea254d` | `io-uring-epoll-readiness.md` | `ferrux-epoll` readiness module; `ferrux-io-uring` validated SQE/CQE dispatcher |
| #206 | `feat/kernel-fork-execve` | `de2836a2` | `kernel-fork-execve.md` | `ferrux-kernel` `sys_fork`, `sys_clone`, `sys_execve`, `ProcessStateTable`, `AuxvBuilder` |
| #207 | `feat/mm-cow-faults` | `83666c06` | `mm-cow-faults.md` | `ferrux-mm` CoW page faults & refcounted frames; `ferrux-swap` (`ferrux-fs-extras`) |
| #208 | `feat/drivers-tty-pty-console` | `77aab83e` | `drivers-tty-pty-console.md` | `ferrux-tty` `CharDevice`/`ConsoleDevice`/`TtyDevice`; `pty` & `ferrux-uart` adapters |
| #209 | `feat/fs-ext2-mount-initramfs` | `833de1d1` | `fs-ext2-mount-initramfs.md` | `ferrux-ext2`/`initramfs` `vfs_adapter`; `ferrux-mount` `RootMount` unification |
| #210 | `feat/ipc-subsystem-wiring` | `fb5f1cd7` | `ipc-subsystem-wiring.md` | `ferrux-sysv-ipc` (`shm`, `msg`, `mqueue`, `sem`) and `ferrux-eventfd` invariant/hash/errno |
| #211 | `feat/fs-virtual-mounts` | `4a23fd24` | `fs-virtual-mounts.md` | `ferrux-pseudofs` (`tmpfs`, `devtmpfs`, `procfs`) deterministic VFS mount adapters |

### Wave 2 Fragments (PRs #214–#234, 17 Merged)

| PR | Branch | Fragment File | Consolidated Scope |
| :--- | :--- | :--- | :--- |
| #214 | `feat/sched-fair-hardening` | `sched-fair-hardening.md` | `ferrux-sched` EEVDF/CFS weights, `calc_delta_fair`, wakeup preemption, `RunqueueView`/`FairSchedulerOps` |
| #215 | `feat/drivers-pci-aer` | `drivers-pci-aer.md` | `ferrux-pci` BAR sizing/alignment, ECAM ext-caps, PCIe AER bounded decoding |
| #217 | `feat/kernel-time-hrtimers` | `kernel-time-hrtimers.md` | `ferrux-timer` & `timerfd` (`ferrux-fs-extras`) `u128` rollover, drift checks, epoll readiness |
| #218 | `feat/security-cap-seccomp` | `security-cap-seccomp.md` | `ferrux-security` (`cred`, `seccomp`) `PR_SET_NO_NEW_PRIVS`, exec cap clamp, fail-closed stack limits |
| #219 | `feat/drivers-irq-acpi` | `drivers-irq-acpi.md` | `ferrux-acpi` RSDT/XSDT/MADT parsing; `ferrux-soc::irq` CPU affinity & per-CPU dispatch |
| #220 | `feat/fs-sysfs-kernfs` | `fs-sysfs-kernfs.md` | `ferrux-pseudofs::kernfs` deterministic kernfs node store |
| #221 | `feat/drivers-usb` | `drivers-usb.md` | `ferrux-bus::usb` USB 2.0 descriptor/endpoint validation & setup decoding |
| #222 | `feat/security-landlock-nnp` | `security-landlock.md` | `ferrux-security::landlock` `PR_SET_NO_NEW_PRIVS` enforcement & invariants |
| #224 | `feat/futex-robust-pi-waitv` | `futex-robust-pi-waitv.md` | `ferrux-futex` `robust`, `pi`, and `waitv` modules |
| #226 | `feat/security-crypto-lane-docs` | `security-crypto-lane.md` | Security & crypto lane docs (`cred`, `seccomp`, `landlock`, `keyring`) |
| #227 | `feat/fs-epoll-select` | `fs-epoll-select.md` | `ferrux-epoll::select` `PollFd`, `do_poll`, `FdSet`, `do_select` |
| #228 | `feat/drivers-drm` | `drivers-drm.md` | `ferrux-media-input::drm` atomic `page_flip`, `disable_crtc`, busy-FB destroy, stride checks |
| #229 | `feat/drivers-hid` | `drivers-hid.md` | `ferrux-media-input::hid` report flags, `Push`/`Pop` global state stack, streaming iterator |
| #230 | `feat/kernel-signal-wiring` | `kernel-signal-wiring.md` | `ferrux-signal` 64-bit `SigSet`, RT queuing, `SigAltStack`, `SignalProvider` traits |
| #232 | `feat/kernel-perf-events` | `kernel-perf-events.md` | `ferrux-diag::perf` `PerfIoctl`, scaled reads, group teardown, invariants |
| #233 | `feat/kernel-signalfd-semantics` | `kernel-signalfd-semantics.md` | `ferrux-fs-extras::signalfd` uncatchable mask sanitization & RT vs standard coalescing |
| #234 | `feat/kernel-ptrace-options` | `kernel-ptrace-options.md` | `ferrux-diag::ptrace` `PTRACE_O_*`, `PTRACE_INTERRUPT`, pending signal take |

### Wave 3 Fragments (PRs #240–#249, 10 Merged & Registered in PR #250)

| PR | Branch | Merge Commit | Fragment File | Crate | Tests | Consolidated Scope |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| #240 | `feat/kernel-rcu-locking` | `35b2d16` | `kernel-rcu-locking.md` | `crates/ferrux-rcu` | pass | `RcuDomain`, `SmpIpiQueue`, `LockdepGraph` AB-BA cycle detection |
| #241 | `feat/block-blk-mq` | `2fbb112` | `block-blk-mq.md` | `crates/ferrux-blk` | pass | `RequestQueue` `blk-mq` staging, tag pools, flush/barrier ordering, completion FIFO |
| #242 | `feat/security-lsm` | `1863479` | `security-lsm.md` | `crates/ferrux-lsm` | pass | SELinux/AppArmor `SecurityContext`, AVC cache, `TypeTransition`, audit ring |
| #244 | `feat/fs-overlayfs` | `9e7d44e` | `fs-overlayfs.md` | `crates/ferrux-overlayfs` | pass | Upper/work/lower layers, copy-up, whiteouts, opaque dirs, merged `readdir` |
| #245 | `feat/kernel-trace` | `3bdcb7f` | `kernel-trace.md` | `crates/ferrux-trace` | 5/5 | `TraceRingBuffer` overwrite/discard, `TraceEvent` LE encode/decode, `TraceFilter` |
| #246 | `feat/fs-debugfs` | `4b6cf45` | `fs-debugfs.md` | `crates/ferrux-debugfs` | 3/3 | `LOCKDOWN_DEBUGFS`, typed `u32`/`u64`/`bool`/blob entries, DAC, recursive remove |
| #248 | `feat/fs-btrfs` | `c189874` | `fs-btrfs.md` | `crates/ferrux-btrfs` | 5/5 | CoW B-tree node pool & splits, immutable extents with refcounts, snapshots |
| #247 | `feat/fs-fat` | `559ca37` | `fs-fat.md` | `crates/ferrux-fat` | 4/4 | FAT32 BPB, 28-bit chains + `Eloop` detection, SFN/LFN parser, `FatVolume` |
| #243 | `feat/kernel-workqueue` | `ba86731` | `kernel-workqueue.md` | `crates/ferrux-workqueue` | 4/4 | `WorkqueueFlags`, delayed work, freeze/thaw, flush/drain, `Kthread` worker pool |
| #249 | `feat/fs-ext4` | `3da5713` | `fs-ext4.md` | `crates/ferrux-ext4` | 5/5 | `Ext4Superblock`, `ExtentTree` coalescing, `Jbd2Journal` replay, `Ext4Volume` |

### Unavailable Historical Held-Back Patches

The following pre-#238 exported `.patch` artifacts were not present on disk in this environment (and Google Drive returned 403 `RATE_LIMIT_EXCEEDED`): `drivers-virtio-nvme-blk.patch` (PR #205), `net-tcpip-netlink-wiring.patch`, `hal-x86-64-adapters.patch`, `fs-vfs-namei-dcache` (PR #213), `kernel-ns-cgroup.patch` (PR #216), `drivers-platform-power-clk.patch` (PR #223), `kernel-audit-ptrace.patch` (PR #225), `mm-core-hardening`, and `net-sockets-lane`. Note that PR #243 (`ferrux-workqueue`) and PR #247 (`ferrux-fat`) were completed directly from their pushed integration tests and merged; `ferrux-ext4` (PR #249) was implemented fresh on `feat/fs-ext4`.

## Next Real Task Queue (`rlinux-nrp` Critical Path)

1. **Implement `arch/x86/kernel/setup.c` (`crates/ferrux-hal-x86-64/src/setup.rs`):** Move the final **Not Started** entry to **Partial** with `E820Table` overlap sanitization, `BootParams` validation, low-1-MiB/kernel/initrd reservations, and `SetupArchPlan`.
2. **Wire `ferrux-blk` into `ferrux-kernel` (`block/blk-core.c`, `block/blk-mq.c`):** Add `KernelBlockSubsystem` backed by `RequestQueue` in `ferrux-kernel` (`wired` count 13 -> 14).
3. **Finish `fork`/`clone` & `execve` cross-crate integration (`kernel/fork.c`, `fs/binfmt_elf.c`, `mm/memory.c`):** Wire `ferrux-mm` CoW frame sharing and `ferrux-vfs` `OpenFile` refcounts into `ferrux-kernel`, write initial `argv`/`envp`/`auxv` stack bytes into `SafeFrame` pages, and support `CLONE_THREAD` / `PT_INTERP`.
4. **Wire readiness, `io_uring`, virtual mounts, TTY/PTY, and IPC into `ferrux-kernel`:** Connect `ReadinessProvider`, `ferrux-io-uring`, `ferrux-pseudofs`, `ferrux-mount`, `ferrux-tty`, `ferrux-sysv-ipc`, and `ferrux-eventfd`.
5. **Wire storage/networking/security subsystems into `ferrux-kernel`:** Connect `ferrux-drivers-virtio`, `ferrux-block`, `ferrux-tcpip`, `ferrux-netlink`, `ferrux-lsm`, `ferrux-rcu`, `ferrux-trace`, and `ferrux-workqueue`.

## Core Linux Kernel Rewrite Matrix

### 1. `include/uapi/` — Syscall ABI, Errno & Core Types

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `include/uapi/asm-generic/unistd.h`, `arch/x86/entry/syscalls/syscall_64.tbl` | `src/uapi.rs`, `crates/ferrux-abi` (wired) | Partial | Core syscall numbers, `SyscallReq`/`SyscallResp`, `UtsName` typed; ~450+ Linux syscalls not yet mapped. |
| `include/uapi/asm-generic/errno.h`, `errno-base.h` | `src/errno.rs`, `crates/ferrux-types` (wired) | Completed | Typed `Errno` enum with POSIX/Linux coverage; `#![forbid(unsafe_code)]`. |
| `include/uapi/linux/types.h` | `src/uapi.rs`, `crates/ferrux-types` (wired) | Completed | `Pid`, `Fd`, `Uid`, `Gid`, `VirtAddr`, `GenId`, `PhysAddr` newtypes. |
| `include/uapi/linux/elf.h` | `src/elf64.rs`, `crates/ferrux-elf` (wired) | Partial | Static `ET_EXEC`/`ET_DYN` ELF64 loader; no `PT_INTERP` or dynamic relocations. |

### 2. `arch/x86/` — Entry, GDT/TSS, Paging, Traps & HAL TCB

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `arch/x86/entry/entry_64.S` | `crates/ferrux-hal-x86-64` (unwired) | Partial | Safe Ring-B model exists; not wired into `ferrux-kernel` or bare-metal boot. |
| `arch/x86/kernel/cpu/common.c` (GDT/TSS) | `crates/ferrux-hal-x86-64` (unwired) | Partial | Crate exists; Ring-0 descriptor table load backend pending. |
| `arch/x86/mm/init_64.c` (paging, CR3) | `crates/ferrux-hal-x86-64` (unwired) | Partial | Page-table descriptors exist; live CR3/TLB flush backend pending. |
| `arch/x86/kernel/traps.c`, `arch/x86/kernel/idt.c` | `src/hal_tcb.rs`, `crates/ferrux-hal-tcb`, `crates/ferrux-hal-x86-64` | Partial | `UserContext`, `HardwareSubstrate`, `HardwareEffect` defined; HAL crates not wired into `ferrux-kernel`. |
| `arch/x86/kernel/setup.c` (boot / firmware handoff) | `crates/ferrux-hal-x86-64/src/setup.rs` | Partial | Added `setup_arch`, `BootParams`, `E820Table` overlap sanitizer & coalescer, low-1-MiB/kernel/initrd reservations, `max_pfn`, `find_usable_region`, invariants, and FNV-1a hash. No bare-metal stub or QEMU boot harness yet. |

### 3. `init/` & `kernel/` — Process Lifecycle, Scheduling, Futex, Signals, RCU, Trace & Workqueues

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `init/main.c` | `crates/ferrux-kernel/src/lib.rs` | Partial | `DeterministicKernel::step()` and `verify_all_invariants()` wired across 13 crates; no bare-metal `kmain` or QEMU boot target. |
| `kernel/fork.c` (`fork`/`vfork`/`clone`/`clone3`) | `crates/ferrux-kernel/src/process.rs` | Partial | PR #206: `sys_fork()`, `sys_clone()`, `ProcessStateTable`, `CLONE_SETTLS`, `CLONE_PARENT`, `sys_wait4`. Gaps: cross-crate CoW/OpenFile sharing, `CLONE_THREAD`/`CLONE_CHILD_CLEARTID`. |
| `kernel/exit.c` (`do_exit`, `wait4`) | `crates/ferrux-kernel/src/lib.rs`, `crates/ferrux-sched` | Completed | Releases `mm` and `fd_table` immediately, retains zombie until `sys_wait4` or `reap_all_zombies`. |
| `kernel/sched/core.c`, `kernel/sched/fair.c` (EEVDF) | `crates/ferrux-sched` (wired) | Partial | PR #214: 40-entry `SCHED_PRIO_TO_WEIGHT`/`WMULT`, `calc_delta_fair`, `eevdf_deadline`, `check_wakeup_preempt`, `RunqueueView`/`FairSchedulerOps`. Lacks SMP load balancing & cgroup bandwidth wiring. |
| `kernel/futex/core.c` | `crates/ferrux-futex` (wired) | Partial | PR #224: added `robust`, `pi`, and `waitv` modules alongside core futexes. Kernel syscall wiring for new modules pending. |
| `kernel/signal.c` | `crates/ferrux-signal` (wired), `crates/ferrux-fs-extras::signalfd` | Partial | PR #230/#233: 64-bit `SigSet`, RT queuing, `SigAltStack`, `SignalProvider` traits, `signalfd` uncatchable sanitization. Userspace frame trampoline & `signalfd4` wiring pending. |
| `kernel/time/timer.c`, `hrtimer.c` | `crates/ferrux-timer` (wired), `crates/ferrux-fs-extras::timerfd` | Partial | PR #217: `u128` phase-preserving rollover, `ClockDriftReport`, `timerfd` epoll readiness. No hardware APIC/HPET/TSC timer source. |
| `kernel/nsproxy.c`, `kernel/cgroup/cgroup.c` | `crates/ferrux-isolation`, `crates/ferrux-security::cred`, `crates/ferrux-fs-extras::pidfd` | Partial | Consolidated by PR #238; unwired in `ferrux-kernel`. |
| `kernel/bpf/core.c`, `kernel/seccomp.c`, `security/` | `crates/ferrux-bpf`, `crates/ferrux-security` | Partial | PR #218/#222/#226: `PR_SET_NO_NEW_PRIVS`, exec cap clamping, fail-closed seccomp stack limits, Landlock checks. Unwired in `ferrux-kernel`. |
| `security/selinux/`, `security/apparmor/` | `crates/ferrux-lsm` (workspace, unwired) | Partial | PR #242: `SecurityContext`, `ObjectClass`/`PermMask`, AVC cache, `TypeTransition`, audit ring, invariants, FNV-1a hash. PolicyDB/glob parsing & kernel LSM hooks pending. |
| `kernel/rcu/`, `kernel/smp.c`, `kernel/locking/` | `crates/ferrux-rcu` (workspace, unwired) | Partial | PR #240: `RcuDomain`, `SmpIpiQueue`, `LockdepGraph` AB-BA cycle detection. Unwired in `ferrux-kernel`. |
| `kernel/trace/` (`trace.c`, `ring_buffer.c`) | `crates/ferrux-trace` (workspace, unwired) | Partial | PR #245: `TraceRingBuffer` overwrite/discard, `TraceEvent` LE codec, `TraceFilter`. Unwired in `ferrux-kernel`. |
| `kernel/workqueue.c`, `kernel/kthread.c` | `crates/ferrux-workqueue` (workspace, unwired) | Partial | PR #243: `WorkqueueFlags`, delayed work, freeze/thaw, flush/drain, `Kthread` worker pool. Unwired in `ferrux-kernel`. |

### 4. `mm/` — Virtual Memory, Maple Tree, Page Allocator & Faults

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `mm/vma.c`, `lib/maple_tree.c` | `src/maple.rs`, `crates/ferrux-mm` (wired) | Partial | PR #207: `cow_mask`, `is_page_cow`, `effective_page_prot`, invariant checks. No hardware PTE synchronization. |
| `mm/mmap.c` (`mmap`, `brk`, `mprotect`, `munmap`) | `crates/ferrux-mm` (wired) | Partial | PR #207: overflow guards & CoW marking on `mprotect`. Full `ferrux-kernel` syscall coverage pending. |
| `mm/page_alloc.c` (buddy allocator) | `crates/ferrux-mm` (wired) | Partial | PR #207: refcounted logical frame pool. Bare-metal physical memory map ingestion pending. |
| `mm/memory.c` (page faults, CoW) | `crates/ferrux-mm` (wired) | Partial | PR #207: `clone_space_cow`, `frame_refcounts`, `handle_page_fault`. `fork()` wiring & HW fault trap pending. |
| `mm/filemap.c`, `mm/swapfile.c` | `crates/ferrux-fs-extras::swap` (unwired) | Partial | PR #207: per-slot refcounts & `SwapAllocator` trait; consolidated in PR #238. Unwired in `ferrux-kernel`. |

### 5. `fs/` — VFS, Pipe, Binfmt ELF, Epoll, `io_uring`, Virtual FS & On-Disk FS

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `fs/open.c`, `fs/read_write.c`, `fs/file.c` | `crates/ferrux-vfs` (wired) | Partial | Lowest-slot FD table; lacks full `stat`/`getdents64`, symlink/special-device variants, and mount tree wiring. |
| `fs/pipe.c` (`pipe`, `pipe2`) | `src/ipc.rs`, `crates/ferrux-ipc`, `ferrux-vfs`, `ferrux-kernel` | Completed | `InodeKind::Pipe` wired to `sys_pipe`, `Read`/`Write`/`Close`/`fstat`/`lseek`. |
| `fs/binfmt_elf.c` (`execve` ELF loader) | `src/elf64.rs`, `crates/ferrux-elf` (wired), `ferrux-kernel/src/process.rs` | Partial | PR #206: static `ET_EXEC`/PIE `ET_DYN` with `AuxvBuilder`. No `PT_INTERP`, shebang, or stack bytes written to `SafeFrame`. |
| `fs/ramfs/inode.c`, `mm/shmem.c`, `fs/sysfs/` | `crates/ferrux-pseudofs` (unwired) | Partial | PR #211/#220: `tmpfs`, `devtmpfs`, and `kernfs` adapters consolidated in `ferrux-pseudofs`. Kernel wiring pending. |
| `fs/eventpoll.c`, `fs/select.c` | `crates/ferrux-epoll` (wired) | Partial | PR #204/#227: `readiness` module + `select` (`PollFd`, `do_poll`, `FdSet`, `do_select`). Live source wiring pending. |
| `io_uring/io_uring.c` | `crates/ferrux-io-uring` (unwired) | Partial | PR #204: validated SQE/CQE dispatcher. Unwired in `ferrux-kernel`. |
| `fs/proc/` (core: `stat`, `meminfo`, `maps`, `cmdline`, `mounts`) | `crates/ferrux-proc` (wired), `crates/ferrux-pseudofs` (unwired) | Partial | PR #211: `CORE_VIEWS` ready. Zero synthetic `ferrux-procnet*` crates. |
| `fs/ext2/`, `fs/namei.c`, `fs/namespace.c` | `crates/ferrux-ext2`, `ferrux-mount`, `ferrux-pseudofs` (unwired) | Partial | PR #209: `vfs_adapter` and `RootMount` unification. Kernel wiring pending. |
| `fs/overlayfs/` | `crates/ferrux-overlayfs` (workspace, unwired) | Partial | PR #244: upper/work/lower stack, copy-up, whiteouts, opaque dirs, merged `readdir`. Unwired in `ferrux-mount`/`ferrux-kernel`. |
| `fs/debugfs/` | `crates/ferrux-debugfs` (workspace, unwired) | Partial | PR #246: `LOCKDOWN_DEBUGFS`, typed entries, DAC checks, recursive remove. VFS mount wiring pending. |
| `fs/btrfs/` | `crates/ferrux-btrfs` (workspace, unwired) | Partial | PR #248: CoW B-tree node pool & splits, refcounted immutable extents, snapshots, checksums. Unwired in `ferrux-mount`/`ferrux-kernel`. |
| `fs/fat/` (FAT32/VFAT) | `crates/ferrux-fat` (workspace, unwired) | Partial | PR #247: BPB validation, 28-bit chains + `Eloop`, SFN/LFN parsing, `FatVolume`. VFS wiring & UTF-16 surrogates pending. |
| `fs/ext4/`, `fs/jbd2/` | `crates/ferrux-ext4` (workspace, unwired) | Partial | PR #249: `Ext4Superblock`, `ExtentTree` coalescing, `Jbd2Journal` replay, `Ext4Volume`. VFS wiring & HTree/CRC32C pending. |

### 6. `ipc/` — SysV IPC & Eventfd

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `ipc/shm.c` | `crates/ferrux-sysv-ipc::shm` (unwired) | Partial | PR #210/#238: `detach_all_for_pid`, invariants, hash. Kernel `shmat`/`shmdt`/`do_exit` wiring pending. |
| `ipc/msg.c` | `crates/ferrux-sysv-ipc::{msg,mqueue}` (unwired) | Partial | PR #210/#238: `poll_events`, `close_process`, invariants, hash. Kernel dispatch pending. |
| `ipc/sem.c` | `crates/ferrux-sysv-ipc::sem` (unwired) | Partial | PR #210/#238: invariants, hash. Kernel dispatch & `do_exit` cleanup pending. |
| `fs/eventfd.c` | `crates/ferrux-eventfd` (unwired) | Partial | PR #210: `EventTable` unified interface. `FdTable`/`epoll` wiring pending. |

### 7. `net/` — Sockets, `AF_UNIX`, IPv4/IPv6, TCP/UDP & Netlink

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `net/socket.c` | `crates/ferrux-net` (wired) | Partial | Wired into `ferrux-kernel`; lacks full VFS `FdTable` integration and `SCM_RIGHTS`. |
| `net/unix/af_unix.c` | `crates/ferrux-net` (wired) | Partial | In-kernel stream/dgram stub; no `SCM_RIGHTS` FD passing. |
| `net/ipv4/ip_input.c`, `net/ipv6/ip6_input.c` | `crates/ferrux-tcpip` (unwired) | Partial | Split into modular files by PR #238; not wired into `ferrux-kernel`. |
| `net/ipv4/tcp.c`, `net/ipv4/udp.c` | `crates/ferrux-tcpip` (unwired) | Partial | Standalone crate; not wired to NIC drivers or `ferrux-kernel`. |
| `net/netlink/af_netlink.c` | `crates/ferrux-netlink` (unwired) | Partial | Standalone crate; not wired into `ferrux-kernel`. |

### 8. `block/` & Core `drivers/` (`virtio`, `tty`, `nvme`, `pci`, `acpi`, `usb`, `drm`, `hid`)

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `block/blk-core.c`, `block/blk-mq.c` | `crates/ferrux-blk` (wired), `crates/ferrux-kernel/src/blk.rs` | Partial | PR #241/PR #250 + `feat/kernel-blk-mq-wiring`: `RequestQueue` wired into `DeterministicKernel` via `KernelBlockSubsystem` (invariants + `state_digest`). `ferrux-drivers-virtio`/`ferrux-block::nvme`/VFS syscall routing pending. |
| `drivers/virtio/virtio.c`, `virtio_blk.c`, `virtio_net.c` | `crates/ferrux-drivers-virtio` (unwired) | Partial | Consolidated by PR #238; MMIO/DMA/`ferrux-kernel` wiring pending. |
| `drivers/tty/tty_io.c`, `n_tty.c`, `pty.c` | `crates/ferrux-tty`, `crates/ferrux-uart` (unwired) | Partial | PR #208/#238: `CharDevice`/`ConsoleDevice`/`TtyDevice` traits, `PtyMaster`/`PtySlave`, `Uart16550`. Kernel/ioctl wiring pending. |
| `drivers/nvme/host/core.c` | `crates/ferrux-block::nvme` (unwired) | Partial | Consolidated by PR #238; `ferrux-blk`/PCI/DMA wiring pending. |

### 9. `lib/` — Kernel Primitives Ported in Root `src/`

| Upstream `torvalds/linux` File | Ferrux Path / Crate | Status | Notes & Remaining Gaps |
| :--- | :--- | :--- | :--- |
| `lib/rbtree.c`, `lib/interval_tree.c` | `src/rbtree.rs`, `src/interval_tree.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/maple_tree.c`, `lib/xarray.c` | `src/maple.rs`, `src/xarray.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/idr.c`, `lib/bitmap.c`, `lib/sbitmap.c` | `src/idr.rs`, `src/ida.rs`, `src/bitmap.rs`, `src/sbitmap.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/list_sort.c`, `lib/sort.c`, `lib/bsearch.c`, `lib/kfifo.c` | `src/list.rs`, `src/list_sort.rs`, `src/sort.rs`, `src/bsearch.rs`, `src/kfifo.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate. |
| `lib/vsprintf.c`, `lib/string.c`, `lib/kstrtox.c`, `lib/seq_buf.c` | `src/vsprintf*.rs`, `src/string.rs`, `src/kstrtox.rs`, `src/seq_buf.rs`, `src/seq_file.rs` | Completed | Zero-unsafe ported modules with KUnit-style test vectors. |
| `lib/crypto/`, `lib/zstd/`, `lib/zlib_*`, `lib/lz4/` | `src/crc32.rs`, `src/sha256.rs`, `src/xxhash.rs`, `src/zstd*.rs`, `src/zlib_*.rs`, `src/lz4*.rs`, `src/aes*.rs` | Completed | Zero-unsafe ported modules in root `ferrux` crate (part of 158 `.rs` files in `src/`). |

## Complete `crates/` Inventory at `7882f412` (56 Crates — 100% Registered)

**Core & Wired in `ferrux-kernel` (14):** `ferrux-abi`, `ferrux-blk`, `ferrux-elf`, `ferrux-epoll`, `ferrux-futex`, `ferrux-ipc`, `ferrux-mm`, `ferrux-net`, `ferrux-proc`, `ferrux-sched`, `ferrux-signal`, `ferrux-timer`, `ferrux-types`, `ferrux-vfs`

**Workspace Crates — Not Wired into `ferrux-kernel` (42):** `ferrux-acpi`, `ferrux-block`, `ferrux-bpf`, `ferrux-btrfs`, `ferrux-bus`, `ferrux-csprng`, `ferrux-debugfs`, `ferrux-diag`, `ferrux-dma`, `ferrux-drivers-virtio`, `ferrux-ds`, `ferrux-eventfd`, `ferrux-ext2`, `ferrux-ext4`, `ferrux-fat`, `ferrux-firmware`, `ferrux-fs-extras`, `ferrux-hal-aarch64`, `ferrux-hal-rv64gc`, `ferrux-hal-tcb`, `ferrux-hal-x86-64`, `ferrux-io-uring`, `ferrux-isolation`, `ferrux-kernel` (orchestrator), `ferrux-lsm`, `ferrux-media-input`, `ferrux-mount`, `ferrux-netlink`, `ferrux-overlayfs`, `ferrux-pci`, `ferrux-pseudofs`, `ferrux-rcu`, `ferrux-security`, `ferrux-sim` (binary), `ferrux-soc`, `ferrux-sysv-ipc`, `ferrux-tcpip`, `ferrux-trace`, `ferrux-traits`, `ferrux-tty`, `ferrux-uart`, `ferrux-workqueue`
