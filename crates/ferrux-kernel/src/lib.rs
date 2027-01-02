#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use ferrux_abi::{EffectBatch, HardwareEffect, ProtFlags, SyscallReq, SyscallResp, UtsName};
use ferrux_elf::{Elf64Image, ElfArch};
pub use ferrux_epoll::{EpollEvent, EpollFlags, EpollId};
use ferrux_epoll::{EpollInstance, EpollTable};
pub use ferrux_futex::FutexKey;
use ferrux_futex::FutexTable;
use ferrux_ipc::{Pipe, PipeArena};
pub mod blk;
pub mod process;

pub use blk::{
    KERNEL_BLK_SECTOR_BYTES, KERNEL_BLK_SECTORS, KERNEL_BLK_STAGING_SLOTS, KernelBlockSubsystem,
};
pub use process::{
    ArgString, CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_FS, CLONE_PARENT,
    CLONE_SETTLS, CLONE_SIGHAND, CLONE_THREAD, CLONE_VM, CloneFlags, DEFAULT_PIE_LOAD_BIAS,
    DEFAULT_USER_STACK_SIZE, DEFAULT_USER_STACK_TOP, ExecImageState, FdDescriptor,
    MAX_EXEC_ARG_BYTES, MAX_EXEC_ARGS, MAX_EXEC_ENVS, MAX_FD_DESCRIPTORS, MAX_VMA_DESCRIPTORS,
    ProcessState, ProcessStateTable, VmaDescriptor,
};

pub use ferrux_mm::MprotectPolicy;
use ferrux_mm::{DEFAULT_BRK_BASE, MemoryManager};
use ferrux_net::SocketArena;
pub use ferrux_net::{ShutdownHow, SocketId, SocketType};
use ferrux_proc::{ProcMeta, ProcTable};
use ferrux_sched::{SYSCALL_FUEL_COST_NS, Scheduler, TaskState};
use ferrux_signal::SignalTable;
pub use ferrux_signal::{SigDisposition, Signal};
use ferrux_timer::{
    ClockId as TimerClockId, FiredTimer, ItimerWhich, TimerEntry, TimerId, TimerWheel,
};
use ferrux_types::{
    DeterministicHasher, Errno, Fd, GenId, Gid, LogicalTick, Pid, Timespec, Uid, VirtAddr,
};
use ferrux_vfs::VfsState;
pub use ferrux_vfs::{FD_CLOEXEC, FcntlCmd, FileStat, O_CLOEXEC};

/// External event driving the Sans-IO deterministic kernel state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelEvent<'a> {
    /// Hardware or simulated monotonic timer interrupt tick.
    TimerTick { delta_ns: u64 },
    /// System call trapped from the currently running user task.
    Syscall(SyscallReq<'a>),
}

/// Complete deterministic outcome of a single `DeterministicKernel::step` transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepOutcome {
    pub active_pid: Option<Pid>,
    pub syscall_result: Option<Result<SyscallResp, Errno>>,
    pub effects: EffectBatch,
    pub clock: LogicalTick,
}

/// Top-level `#![forbid(unsafe_code)]`, `#![no_std]` Sans-IO Linux Kernel Core.
#[derive(Debug, Default)]
pub struct DeterministicKernel {
    pub clock: LogicalTick,
    pub sched: Scheduler,
    pub mm: MemoryManager,
    pub vfs: VfsState,
    pub signals: SignalTable,
    pub pipes: PipeArena,
    pub timers: TimerWheel,
    pub sockets: SocketArena,
    pub futex: FutexTable,
    pub epoll: EpollTable,
    pub procs: ProcTable,
    pub proc_states: ProcessStateTable,
    pub blk: KernelBlockSubsystem,
    pub(crate) pending_effects: EffectBatch,
}

impl DeterministicKernel {
    #[must_use]
    pub fn new() -> Self {
        Self {
            clock: LogicalTick(0),
            sched: Scheduler::new(),
            mm: MemoryManager::new(),
            vfs: VfsState::new(),
            signals: SignalTable::new(),
            pipes: PipeArena::new(),
            timers: TimerWheel::new(),
            sockets: SocketArena::new(),
            futex: FutexTable::new(),
            epoll: EpollTable::new(),
            procs: ProcTable::new(),
            proc_states: ProcessStateTable::new(),
            blk: KernelBlockSubsystem::new(),
            pending_effects: EffectBatch::new(),
        }
    }

    /// Drains any hardware effects queued by direct syscall helpers (such as `sys_execve`).
    pub fn take_pending_effects(&mut self) -> EffectBatch {
        core::mem::take(&mut self.pending_effects)
    }

    pub(crate) fn close_pipe_end(&mut self, pipe_id: GenId<Pipe>, readable: bool, writable: bool) {
        if readable {
            let _ = self.pipes.close_read(pipe_id);
        }
        if writable {
            let _ = self.pipes.close_write(pipe_id);
        }
    }

    /// Spawns a new isolated user process with its own virtual address space, POSIX FD table,
    /// and signal table entry.
    pub fn spawn_process(&mut self, uid: Uid, gid: Gid) -> Result<Pid, Errno> {
        let placeholder_pid = Pid(0);
        let space_id = self.mm.create_space(placeholder_pid)?;
        let fd_table = match self.vfs.create_fd_table() {
            Ok(t) => t,
            Err(e) => {
                let _ = self.mm.destroy_space(space_id);
                return Err(e);
            }
        };
        match self.sched.spawn_task(uid, gid, space_id, fd_table) {
            Ok((pid, task_id)) => {
                if let Err(e) = self.mm.set_space_owner(space_id, pid) {
                    let _ = self.sched.remove_task(task_id);
                    let _ = self.vfs.destroy_fd_table(fd_table);
                    let _ = self.mm.destroy_space(space_id);
                    return Err(e);
                }
                if let Err(e) = self.signals.register_process(pid) {
                    let _ = self.sched.remove_task(task_id);
                    let _ = self.vfs.destroy_fd_table(fd_table);
                    let _ = self.mm.destroy_space(space_id);
                    return Err(e);
                }
                let state = ProcessState::new(pid, Pid(0), uid, gid, VirtAddr(DEFAULT_BRK_BASE));
                if let Err(e) = self.proc_states.insert(state) {
                    let _ = self.signals.unregister_process(pid);
                    let _ = self.sched.remove_task(task_id);
                    let _ = self.vfs.destroy_fd_table(fd_table);
                    let _ = self.mm.destroy_space(space_id);
                    return Err(e);
                }
                Ok(pid)
            }
            Err(e) => {
                let _ = self.vfs.destroy_fd_table(fd_table);
                let _ = self.mm.destroy_space(space_id);
                Err(e)
            }
        }
    }

    /// Pure, deterministic kernel state transition function.
    pub fn step(&mut self, event: KernelEvent<'_>) -> Result<StepOutcome, Errno> {
        let mut effects = EffectBatch::new();
        for eff in self.pending_effects.iter().cloned() {
            effects.push(eff)?;
        }
        self.pending_effects = EffectBatch::new();

        let prev_pid = self.sched.current_task().map(|t| t.pid);

        let syscall_result = match event {
            KernelEvent::TimerTick { delta_ns } => {
                self.clock.0 = self.clock.0.saturating_add(delta_ns);
                let _ = self.sched.account_and_reschedule(delta_ns);
                let _ = self.sched.wake_due_tasks(self.clock.0);
                None
            }
            KernelEvent::Syscall(req) => {
                self.clock.0 = self.clock.0.saturating_add(SYSCALL_FUEL_COST_NS);
                Some(self.dispatch_syscall(req, &mut effects))
            }
        };

        let next_pid = self.sched.current_task().map(|t| t.pid);
        if next_pid != prev_pid {
            if let Some(pid) = next_pid {
                effects.push(HardwareEffect::SwitchAddressSpace { next_pid: pid })?;
            } else {
                effects.push(HardwareEffect::HaltIfNoRunnableTasks)?;
            }
        }

        Ok(StepOutcome {
            active_pid: next_pid,
            syscall_result,
            effects,
            clock: self.clock,
        })
    }

    /// Forwards `mprotect(2)` for the currently running process's address space.
    pub fn sys_mprotect(
        &mut self,
        addr: VirtAddr,
        len: u64,
        prot: ProtFlags,
        policy: MprotectPolicy,
    ) -> Result<(), Errno> {
        let (pid, space_id) = {
            let task = self.sched.current_task().ok_or(Errno::Esrch)?;
            (task.pid, task.address_space)
        };
        self.mm.sys_mprotect(space_id, addr, len, prot, policy)?;
        if let Some(state) = self.proc_states.get_mut(pid) {
            state.update_vma_prot(addr, len, prot);
        }
        Ok(())
    }

    /// Forwards `fstat(2)` for the currently running process's FD table.
    pub fn sys_fstat(&self, fd: Fd) -> Result<FileStat, Errno> {
        let fd_table = self.sched.current_task().ok_or(Errno::Esrch)?.fd_table;
        self.vfs.sys_fstat(fd_table, fd)
    }

    /// Forwards `dup3(2)` for the currently running process's FD table, propagating any
    /// closed pipe-end notification when `newfd` overwrote the last reference to a pipe end.
    pub fn sys_dup3(&mut self, oldfd: Fd, newfd: Fd, flags: u32) -> Result<Fd, Errno> {
        let (pid, fd_table) = {
            let task = self.sched.current_task().ok_or(Errno::Esrch)?;
            (task.pid, task.fd_table)
        };
        let (res_fd, closed_pipe) = self.vfs.dup3_fd(fd_table, oldfd, newfd, flags)?;
        if let Some((pipe_id, readable, writable)) = closed_pipe {
            self.close_pipe_end(pipe_id, readable, writable);
        }
        if let Some(state) = self.proc_states.get_mut(pid) {
            let base = state.get_fd(oldfd).copied().unwrap_or(FdDescriptor {
                fd: res_fd,
                cloexec: false,
                flags: 0,
                is_pipe: false,
                pipe_id: None,
                pipe_readable: false,
                pipe_writable: false,
            });
            state.record_fd(FdDescriptor {
                fd: res_fd,
                cloexec: (flags & ferrux_vfs::O_CLOEXEC) != 0,
                ..base
            });
        }
        Ok(res_fd)
    }

    /// Forwards `fcntl(2)` for the currently running process's FD table.
    pub fn sys_fcntl(&mut self, fd: Fd, cmd: FcntlCmd) -> Result<u32, Errno> {
        let (pid, fd_table) = {
            let task = self.sched.current_task().ok_or(Errno::Esrch)?;
            (task.pid, task.fd_table)
        };
        let val = self.vfs.sys_fcntl(fd_table, fd, cmd)?;
        if let Some(state) = self.proc_states.get_mut(pid) {
            match cmd {
                FcntlCmd::SetFd(raw) => {
                    if let Some(desc) = state.get_fd(fd).copied() {
                        state.record_fd(FdDescriptor {
                            cloexec: (raw & ferrux_vfs::FD_CLOEXEC) != 0,
                            ..desc
                        });
                    }
                }
                FcntlCmd::SetFl(new_flags) => {
                    if let Some(desc) = state.get_fd(fd).copied() {
                        state.record_fd(FdDescriptor {
                            flags: new_flags,
                            ..desc
                        });
                    }
                }
                FcntlCmd::DupFd(_) | FcntlCmd::DupFdCloexec(_) => {
                    let dup_fd = Fd(val);
                    let cloexec = matches!(cmd, FcntlCmd::DupFdCloexec(_));
                    let base = state.get_fd(fd).copied().unwrap_or(FdDescriptor {
                        fd: dup_fd,
                        cloexec,
                        flags: 0,
                        is_pipe: false,
                        pipe_id: None,
                        pipe_readable: false,
                        pipe_writable: false,
                    });
                    state.record_fd(FdDescriptor {
                        fd: dup_fd,
                        cloexec,
                        ..base
                    });
                }
                FcntlCmd::GetFd | FcntlCmd::GetFl => {}
            }
        }
        Ok(val)
    }

    /// Reaps an exited child process (`wait4(2)` semantics) and removes its signal table entry.
    pub fn sys_wait4(&mut self, target: Option<Pid>) -> Result<Option<(Pid, i32)>, Errno> {
        let reaped = self.sched.reap_exited(target)?;
        if let Some((pid, _status)) = reaped {
            let _ = self.signals.unregister_process(pid);
            let _ = self.proc_states.remove(pid);
        }
        Ok(reaped)
    }

    /// Returns `true` if `pid` has exited and is retained as a zombie awaiting [`Self::sys_wait4`].
    #[must_use]
    pub fn is_zombie(&self, pid: Pid) -> bool {
        self.zombie_status(pid).is_some()
    }

    /// Returns the recorded exit status if `pid` is currently an unreaped zombie.
    #[must_use]
    pub fn zombie_status(&self, pid: Pid) -> Option<i32> {
        match self.sched.lookup_by_pid(pid)?.1.state {
            TaskState::Exited(status) => Some(status),
            TaskState::Runnable | TaskState::Running | TaskState::Sleeping { .. } => None,
        }
    }

    /// Reaps all currently exited zombie processes in canonical lowest-PID order,
    /// removing each process's signal table entry. Returns the number of reaped zombies.
    pub fn reap_all_zombies(&mut self) -> Result<usize, Errno> {
        let mut reaped_count: usize = 0;
        loop {
            match self.sys_wait4(None) {
                Ok(Some(_)) => {
                    reaped_count = reaped_count.saturating_add(1);
                }
                Ok(None) | Err(Errno::Echild) => return Ok(reaped_count),
                Err(e) => return Err(e),
            }
        }
    }

    /// Sends `sig` from the currently running process to `target` (`kill(2)` semantics).
    pub fn sys_kill(&mut self, target: Pid, sig: Signal) -> Result<bool, Errno> {
        let sender = self.sched.current_task().ok_or(Errno::Esrch)?.pid;
        self.signals.kill(target, sig, sender)
    }

    /// Puts the currently running process to sleep for `duration_ns` (`nanosleep(2)` semantics).
    pub fn sys_nanosleep(&mut self, duration_ns: u64) -> Result<Option<Pid>, Errno> {
        let pid = self.sched.current_task().ok_or(Errno::Esrch)?.pid;
        let wake_at_ns = self.clock.0.saturating_add(duration_ns);
        self.sched.sleep_until(pid, wake_at_ns)
    }

    /// Allocates a new anonymous pipe in the kernel's [`PipeArena`].
    ///
    /// Prefer [`Self::sys_pipe`] or [`Self::pipe_create_fds`] for full VFS FD-table binding.
    pub fn pipe_create(&mut self) -> Result<GenId<Pipe>, Errno> {
        self.pipes.create_pipe()
    }

    /// Allocates a new anonymous pipe in [`PipeArena`] and binds its read/write ends to the
    /// two lowest free FD slots of the currently running process (`pipe(2)` semantics).
    pub fn pipe_create_fds(&mut self) -> Result<(Fd, Fd, GenId<Pipe>), Errno> {
        let (pid, fd_table) = {
            let task = self.sched.current_task().ok_or(Errno::Esrch)?;
            (task.pid, task.fd_table)
        };
        let pipe_id = self.pipes.create_pipe()?;
        match self.vfs.insert_pipe_pair(fd_table, pipe_id) {
            Ok((read_fd, write_fd)) => {
                if let Some(state) = self.proc_states.get_mut(pid) {
                    state.record_fd(FdDescriptor {
                        fd: read_fd,
                        cloexec: false,
                        flags: 0,
                        is_pipe: true,
                        pipe_id: Some(pipe_id),
                        pipe_readable: true,
                        pipe_writable: false,
                    });
                    state.record_fd(FdDescriptor {
                        fd: write_fd,
                        cloexec: false,
                        flags: 0,
                        is_pipe: true,
                        pipe_id: Some(pipe_id),
                        pipe_readable: false,
                        pipe_writable: true,
                    });
                }
                Ok((read_fd, write_fd, pipe_id))
            }
            Err(e) => {
                let _ = self.pipes.remove(pipe_id);
                Err(e)
            }
        }
    }

    /// Creates a POSIX anonymous pipe bound to `(read_fd, write_fd)` in the active process.
    pub fn sys_pipe(&mut self) -> Result<(Fd, Fd), Errno> {
        let (read_fd, write_fd, _pipe_id) = self.pipe_create_fds()?;
        Ok((read_fd, write_fd))
    }

    /// Parses and validates a static little-endian `x86_64` ELF64 image via `ferrux-elf`.
    pub fn parse_elf64(bytes: &[u8]) -> Result<Elf64Image, Errno> {
        ferrux_elf::parse_elf64(bytes)
    }

    /// Parses and validates a little-endian ELF64 image for `expected_arch` via `ferrux-elf`.
    pub fn parse_elf64_for_arch(bytes: &[u8], expected_arch: ElfArch) -> Result<Elf64Image, Errno> {
        ferrux_elf::parse_elf64_for_arch(bytes, expected_arch)
    }

    /// Returns the kernel-side [`ProcessState`] snapshot for `pid`, if live.
    #[must_use]
    pub fn process_state(&self, pid: Pid) -> Option<&ProcessState> {
        self.proc_states.get(pid)
    }

    /// Returns the loaded [`ExecImageState`] for `pid`, if it has called [`Self::sys_execve`].
    #[must_use]
    pub fn exec_image(&self, pid: Pid) -> Option<&ExecImageState> {
        self.proc_states
            .get(pid)
            .and_then(|s| s.exec_image.as_ref())
    }

    /// Clones the currently running process (`fork(2)` semantics).
    pub fn sys_fork(&mut self) -> Result<Pid, Errno> {
        self.sys_clone(CloneFlags::FORK, None, None)
    }

    /// Arms a timer in [`TimerWheel`] for the currently running process.
    pub fn timer_arm(
        &mut self,
        clock: TimerClockId,
        deadline: LogicalTick,
        interval_ns: u64,
        signal_num: u32,
        tag: u64,
    ) -> Result<TimerId, Errno> {
        let owner = self.sched.current_task().ok_or(Errno::Esrch)?.pid;
        self.timers
            .arm(clock, owner, deadline, interval_ns, signal_num, tag)
    }

    /// Arms a timer relative to the kernel's current logical clock for the running process.
    pub fn timer_arm_after(
        &mut self,
        clock: TimerClockId,
        delay_ns: u64,
        interval_ns: u64,
        signal_num: u32,
    ) -> Result<TimerId, Errno> {
        let owner = self.sched.current_task().ok_or(Errno::Esrch)?.pid;
        self.timers
            .arm_after(clock, owner, self.clock, delay_ns, interval_ns, signal_num)
    }

    /// Cancels an armed timer by handle.
    pub fn timer_cancel(&mut self, id: TimerId) -> Result<TimerEntry, Errno> {
        self.timers.cancel(id)
    }

    /// Configures a POSIX interval timer (`ITIMER_REAL`, `ITIMER_VIRTUAL`, `ITIMER_PROF`)
    /// for the currently running process relative to the kernel's logical clock.
    pub fn timer_set_itimer(
        &mut self,
        which: ItimerWhich,
        value_ns: u64,
        interval_ns: u64,
    ) -> Result<(Option<TimerId>, Option<TimerEntry>), Errno> {
        let owner = self.sched.current_task().ok_or(Errno::Esrch)?.pid;
        self.timers
            .set_itimer(owner, which, self.clock, value_ns, interval_ns)
    }

    /// Fires due timers on `clock` at the kernel's current logical clock into `out`.
    pub fn timer_fire_due(
        &mut self,
        clock: TimerClockId,
        out: &mut [Option<FiredTimer>],
    ) -> Result<usize, Errno> {
        self.timers.fire_due(clock, self.clock, out)
    }

    /// Creates a connected bidirectional pair of `AF_UNIX` sockets in [`SocketArena`].
    pub fn socketpair(&mut self, sock_type: SocketType) -> Result<(SocketId, SocketId), Errno> {
        self.sockets.socketpair(sock_type)
    }

    /// Sends bytes or a datagram from `id` to its connected peer.
    pub fn socket_send(&mut self, id: SocketId, src: &[u8]) -> Result<usize, Errno> {
        self.sockets.send(id, src)
    }

    /// Receives bytes or a datagram from `id`.
    pub fn socket_recv(&mut self, id: SocketId, dst: &mut [u8]) -> Result<usize, Errno> {
        self.sockets.recv(id, dst)
    }

    /// Shuts down part or all of a connected socket.
    pub fn socket_shutdown(&mut self, id: SocketId, how: ShutdownHow) -> Result<(), Errno> {
        self.sockets.shutdown(id, how)
    }

    /// Closes a socket handle and unlinks it from its peer.
    pub fn socket_close(&mut self, id: SocketId) -> Result<(), Errno> {
        self.sockets.close(id)
    }

    /// Blocks the currently running process on `key` when `current_val == expected_val` (`FUTEX_WAIT`).
    pub fn futex_wait(
        &mut self,
        key: FutexKey,
        current_val: u32,
        expected_val: u32,
    ) -> Result<(), Errno> {
        let pid = self.sched.current_task().ok_or(Errno::Esrch)?.pid;
        self.futex.wait(key, pid, current_val, expected_val)
    }

    /// Wakes up to `max_wake` waiters on `key` in FIFO order (`FUTEX_WAKE`).
    pub fn futex_wake(
        &mut self,
        key: FutexKey,
        max_wake: usize,
        out: &mut [Pid],
    ) -> Result<usize, Errno> {
        self.futex.wake(key, max_wake, out)
    }

    /// Wakes waiters on `from_key` and requeues remaining waiters to `to_key` (`FUTEX_REQUEUE`).
    pub fn futex_requeue(
        &mut self,
        from_key: FutexKey,
        to_key: FutexKey,
        max_wake: usize,
        max_requeue: usize,
        woken_out: &mut [Pid],
    ) -> Result<(usize, usize), Errno> {
        self.futex
            .requeue(from_key, to_key, max_wake, max_requeue, woken_out)
    }

    /// Cancels a specific task from the futex wait table.
    pub fn futex_cancel_waiter(&mut self, pid: Pid) -> bool {
        self.futex.cancel_waiter(pid)
    }

    /// Creates a new epoll instance in [`EpollTable`].
    pub fn epoll_create(&mut self) -> Result<EpollId, Errno> {
        self.epoll.create()
    }

    /// Registers `fd` with `event` on epoll instance `id` (`EPOLL_CTL_ADD`).
    pub fn epoll_ctl_add(&mut self, id: EpollId, fd: Fd, event: EpollEvent) -> Result<(), Errno> {
        self.epoll.ctl_add(id, fd, event)
    }

    /// Modifies the interest mask and user data for `fd` on epoll instance `id` (`EPOLL_CTL_MOD`).
    pub fn epoll_ctl_mod(&mut self, id: EpollId, fd: Fd, event: EpollEvent) -> Result<(), Errno> {
        self.epoll.ctl_mod(id, fd, event)
    }

    /// Removes `fd` from epoll instance `id` (`EPOLL_CTL_DEL`).
    pub fn epoll_ctl_del(&mut self, id: EpollId, fd: Fd) -> Result<(), Errno> {
        self.epoll.ctl_del(id, fd)
    }

    /// Polls ready events from epoll instance `id` into `out`.
    pub fn epoll_poll_ready(
        &mut self,
        id: EpollId,
        readiness: impl FnMut(Fd) -> EpollFlags,
        out: &mut [EpollEvent],
    ) -> Result<usize, Errno> {
        self.epoll.poll_ready(id, readiness, out)
    }

    /// Destroys epoll instance `id`, invalidating stale handles.
    pub fn epoll_remove(&mut self, id: EpollId) -> Option<EpollInstance> {
        self.epoll.remove(id)
    }

    /// Registers a root process entry in [`ProcTable`].
    pub fn proc_register_root(
        &mut self,
        pid: Pid,
        uid: Uid,
        gid: Gid,
    ) -> Result<GenId<ProcMeta>, Errno> {
        self.procs.register_root(pid, uid, gid)
    }

    /// Registers a child process in [`ProcTable`] inheriting parent metadata.
    pub fn proc_spawn_child(
        &mut self,
        parent_pid: Pid,
        child_pid: Pid,
    ) -> Result<GenId<ProcMeta>, Errno> {
        self.procs.spawn_child(parent_pid, child_pid)
    }

    /// Returns the parent PID of the currently running process from [`ProcTable`].
    pub fn sys_getppid(&self) -> Result<Pid, Errno> {
        let pid = self.sched.current_task().ok_or(Errno::Esrch)?.pid;
        self.procs.getppid(pid)
    }

    /// Returns the process group ID of `pid` from [`ProcTable`].
    pub fn sys_getpgid(&self, pid: Pid) -> Result<Pid, Errno> {
        self.procs.getpgid(pid)
    }

    /// Sets the process group ID of `pid` in [`ProcTable`].
    pub fn sys_setpgid(&mut self, pid: Pid, new_pgid: Pid) -> Result<(), Errno> {
        self.procs.setpgid(pid, new_pgid)
    }

    /// Returns the current working directory of the currently running process.
    pub fn sys_getcwd(&self) -> Result<&str, Errno> {
        let pid = self.sched.current_task().ok_or(Errno::Esrch)?.pid;
        self.procs.get_cwd(pid)
    }

    /// Sets the current working directory of the currently running process.
    pub fn sys_chdir(&mut self, path: &str) -> Result<(), Errno> {
        let pid = self.sched.current_task().ok_or(Errno::Esrch)?.pid;
        self.procs.set_cwd(pid, path)
    }

    fn dispatch_syscall(
        &mut self,
        req: SyscallReq<'_>,
        effects: &mut EffectBatch,
    ) -> Result<SyscallResp, Errno> {
        let is_yield = matches!(req, SyscallReq::SchedYield);
        let is_exit = matches!(req, SyscallReq::Exit { .. });
        let resp = self.dispatch_syscall_inner(req, effects);
        // Always charge scheduler fuel on both successful and failing syscalls so a process
        // spamming invalid syscalls cannot starve other runnable tasks.
        if !is_yield && !(is_exit && resp.is_ok()) {
            let _ = self.sched.account_and_reschedule(SYSCALL_FUEL_COST_NS);
        }
        resp
    }

    fn dispatch_syscall_inner(
        &mut self,
        req: SyscallReq<'_>,
        effects: &mut EffectBatch,
    ) -> Result<SyscallResp, Errno> {
        let (curr_pid, space_id, fd_table) = {
            let task = self.sched.current_task().ok_or(Errno::Esrch)?;
            (task.pid, task.address_space, task.fd_table)
        };

        match req {
            SyscallReq::GetPid => Ok(SyscallResp::Pid(curr_pid)),
            SyscallReq::Uname => Ok(SyscallResp::Uts(UtsName::deterministic_default())),
            SyscallReq::ClockGetTime { .. } => {
                Ok(SyscallResp::Time(Timespec::from_nanos(self.clock.0)))
            }
            SyscallReq::SchedYield => {
                let _ = self.sched.sys_sched_yield();
                Ok(SyscallResp::Unit)
            }
            SyscallReq::Brk { new_brk } => {
                let addr = self.mm.sys_brk(space_id, new_brk)?;
                if let Some(state) = self.proc_states.get_mut(curr_pid) {
                    state.brk_current = addr;
                }
                Ok(SyscallResp::Addr(addr))
            }
            SyscallReq::MmapAnon { hint, len, prot } => {
                let addr = self.mm.sys_mmap_anon(space_id, hint, len, prot)?;
                if let Some(aligned_len) = VirtAddr(len).align_up_page()
                    && let Some(state) = self.proc_states.get_mut(curr_pid)
                {
                    let _ = state.record_vma(VmaDescriptor {
                        start: addr,
                        len: aligned_len.0,
                        prot,
                    });
                }
                Ok(SyscallResp::Addr(addr))
            }
            SyscallReq::Munmap { addr, len } => {
                self.mm.sys_munmap(space_id, addr, len)?;
                if let Some(aligned_len) = VirtAddr(len).align_up_page()
                    && let Some(state) = self.proc_states.get_mut(curr_pid)
                {
                    state.remove_vma(addr, aligned_len.0);
                }
                effects.push(HardwareEffect::FlushTlbRange {
                    pid: curr_pid,
                    start: addr,
                    len,
                })?;
                Ok(SyscallResp::Unit)
            }
            SyscallReq::OpenAt { path, flags } => {
                let fd = self.vfs.sys_openat(fd_table, path, flags)?;
                if let Some(state) = self.proc_states.get_mut(curr_pid) {
                    state.record_fd(FdDescriptor {
                        fd,
                        cloexec: false,
                        flags: 0,
                        is_pipe: false,
                        pipe_id: None,
                        pipe_readable: false,
                        pipe_writable: false,
                    });
                }
                Ok(SyscallResp::Fd(fd))
            }
            SyscallReq::Close { fd } => {
                if let Some((pipe_id, readable, writable)) = self.vfs.close_fd(fd_table, fd)? {
                    self.close_pipe_end(pipe_id, readable, writable);
                }
                if let Some(state) = self.proc_states.get_mut(curr_pid) {
                    let _ = state.clear_fd(fd);
                }
                Ok(SyscallResp::Unit)
            }
            SyscallReq::Read { fd, len } => {
                if let Some((pipe_id, readable, _writable)) =
                    self.vfs.pipe_id_for_fd(fd_table, fd)?
                {
                    if !readable {
                        return Err(Errno::Ebadf);
                    }
                    let capped = len.min(256);
                    let mut bytes = [0u8; 256];
                    let count = if let Some(dst) = bytes.get_mut(..capped) {
                        self.pipes.read(pipe_id, dst)?
                    } else {
                        0
                    };
                    Ok(SyscallResp::ReadData { bytes, len: count })
                } else {
                    let (bytes, count) = self.vfs.sys_read(fd_table, fd, len)?;
                    Ok(SyscallResp::ReadData { bytes, len: count })
                }
            }
            SyscallReq::Write { fd, data } => {
                if let Some((pipe_id, _readable, writable)) =
                    self.vfs.pipe_id_for_fd(fd_table, fd)?
                {
                    if !writable {
                        return Err(Errno::Ebadf);
                    }
                    let count = self.pipes.write(pipe_id, data)?;
                    Ok(SyscallResp::Count(count))
                } else {
                    let count = self.vfs.sys_write(fd_table, fd, data, effects)?;
                    Ok(SyscallResp::Count(count))
                }
            }
            SyscallReq::Lseek { fd, offset, whence } => {
                let pos = self.vfs.sys_lseek(fd_table, fd, offset, whence)?;
                Ok(SyscallResp::Offset(pos))
            }
            SyscallReq::Exit { status } => {
                let (exited_pid, mm_id, fd_id, _next) = self.sched.sys_exit(status)?;
                // Address space, FD table (including pipe ends), timers, and futex waiters are
                // released immediately on exit while task slot + signal entry stay as a zombie
                // until `sys_wait4` or `reap_all_zombies` reaps it.
                let closed_pipes = self.vfs.destroy_fd_table(fd_id)?;
                for &(pipe_id, readable, writable) in closed_pipes.iter() {
                    self.close_pipe_end(pipe_id, readable, writable);
                }
                self.mm.destroy_space(mm_id)?;
                let _ = self.timers.cancel_for_pid(exited_pid);
                while self.futex.cancel_waiter(exited_pid) {}
                Ok(SyscallResp::Exited {
                    pid: exited_pid,
                    status,
                })
            }
        }
    }

    /// Global machine-checked invariant audit across Scheduler, MemoryManager, VFS,
    /// SignalTable, PipeArena, TimerWheel, SocketArena, FutexTable, EpollTable, and ProcTable.
    pub fn verify_all_invariants(&self) -> Result<(), Errno> {
        self.sched.verify_invariants()?;
        self.mm.verify_invariants()?;
        self.vfs.verify_invariants()?;
        self.signals.verify_invariants()?;
        self.pipes.verify_invariants()?;
        self.timers.verify_invariants().map_err(|_| Errno::Einval)?;
        if !self.sockets.verify_invariants() {
            return Err(Errno::Einval);
        }
        self.futex.verify_invariants()?;
        self.epoll.verify_invariants()?;
        self.procs.verify_invariants()?;
        self.proc_states.verify_invariants()?;
        self.blk.verify_invariants()?;
        Ok(())
    }

    /// Computes a platform-independent FNV-1a 64-bit digest over all deterministic kernel subsystems.
    #[must_use]
    pub fn state_digest(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.clock.0);
        self.sched.hash_state(&mut hasher);
        self.mm.hash_state(&mut hasher);
        self.vfs.hash_state(&mut hasher);
        self.signals.hash_state(&mut hasher);
        self.pipes.hash_state(&mut hasher);
        hasher.write_u64(self.timers.hash_state());
        hasher.write_u64(self.sockets.hash_state());
        self.futex.hash_state(&mut hasher);
        self.epoll.hash_state(&mut hasher);
        hasher.write_u64(self.procs.hash_state());
        self.proc_states.hash_state(&mut hasher);
        self.blk.hash_into(&mut hasher);
        hasher.finish()
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use ferrux_abi::ProtFlags;
    use ferrux_types::VirtAddr;

    #[kani::proof]
    #[kani::unwind(65)]
    fn proof_mmap_preserves_vma_non_overlap() {
        let mut kernel = DeterministicKernel::new();
        if kernel.spawn_process(Uid(1000), Gid(1000)).is_ok() {
            let len1: u64 = kani::any();
            let len2: u64 = kani::any();
            kani::assume(len1 <= 16384);
            kani::assume(len2 <= 16384);
            let prot = ProtFlags {
                read: true,
                write: true,
                exec: false,
            };
            let _ = kernel.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
                hint: VirtAddr(0),
                len: len1,
                prot,
            }));
            let _ = kernel.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
                hint: VirtAddr(0),
                len: len2,
                prot,
            }));
            assert!(kernel.verify_all_invariants().is_ok());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrux_abi::{ClockId, OpenFlags, Whence};
    use ferrux_signal::{DefaultAction, DeliveryOutcome};

    fn with_large_stack<F, R>(f: F) -> Option<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(f)
            .ok()
            .and_then(|handle| handle.join().ok())
    }

    #[test]
    fn vfs_mm_and_sched_preserve_invariants_and_determinism() {
        let run_scenario = || -> Result<u64, Errno> {
            let mut k = DeterministicKernel::new();
            let p1 = k.spawn_process(Uid(0), Gid(0))?;
            let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
            assert_eq!(p1, Pid(1));
            assert_eq!(p2, Pid(2));

            let flags = OpenFlags::decode(OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
            let out_open = k.step(KernelEvent::Syscall(SyscallReq::OpenAt {
                path: b"/tmp_note",
                flags,
            }))?;
            assert_eq!(out_open.syscall_result, Some(Ok(SyscallResp::Fd(Fd(3)))));

            let _ = k.step(KernelEvent::Syscall(SyscallReq::Write {
                fd: Fd(3),
                data: b"safe-rust-linux",
            }))?;
            let _ = k.step(KernelEvent::Syscall(SyscallReq::Lseek {
                fd: Fd(3),
                offset: 0,
                whence: Whence::SeekSet,
            }))?;

            let prot = ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)?;
            let _ = k.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
                hint: VirtAddr(0),
                len: 8192,
                prot,
            }))?;
            let _ = k.step(KernelEvent::TimerTick {
                delta_ns: 1_000_000,
            })?;
            k.verify_all_invariants()?;
            Ok(k.state_digest())
        };

        let digest_a = with_large_stack(run_scenario);
        let digest_b = with_large_stack(run_scenario);
        assert!(matches!(digest_a, Some(Ok(_))));
        assert_eq!(digest_a, digest_b);
    }

    #[test]
    fn wait4_reaps_exited_process_and_unregisters_signals() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            let p1 = k.spawn_process(Uid(1000), Gid(1000))?;
            let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
            assert_eq!(p1, Pid(1));
            assert_eq!(p2, Pid(2));

            assert_eq!(k.sys_wait4(Some(p1))?, None);
            let exit_out = k.step(KernelEvent::Syscall(SyscallReq::Exit { status: 42 }))?;
            assert_eq!(
                exit_out.syscall_result,
                Some(Ok(SyscallResp::Exited {
                    pid: p1,
                    status: 42,
                }))
            );
            assert_eq!(k.sys_wait4(Some(p1))?, Some((p1, 42)));
            assert_eq!(k.sys_wait4(Some(p1)), Err(Errno::Echild));
            assert!(k.signals.get(p1).is_none());
            assert!(k.signals.get(p2).is_some());
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }

    #[test]
    fn exit_leaves_zombie_until_wait4_reaps_and_reap_all_drains_canonically() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            assert_eq!(k.reap_all_zombies()?, 0);

            let p1 = k.spawn_process(Uid(1000), Gid(1000))?;
            let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
            let p3 = k.spawn_process(Uid(1000), Gid(1000))?;

            assert!(!k.is_zombie(p1));
            assert_eq!(k.zombie_status(p1), None);
            assert!(!k.is_zombie(Pid(999)));

            let _ = k.step(KernelEvent::Syscall(SyscallReq::Exit { status: 11 }))?;
            let _ = k.step(KernelEvent::Syscall(SyscallReq::Exit { status: 22 }))?;

            // Exited tasks stay zombies with signal entries until reaped.
            assert!(k.is_zombie(p1));
            assert_eq!(k.zombie_status(p1), Some(11));
            assert!(k.is_zombie(p2));
            assert_eq!(k.zombie_status(p2), Some(22));
            assert!(!k.is_zombie(p3));
            assert!(k.signals.get(p1).is_some());
            assert!(k.signals.get(p2).is_some());

            // Drain zombies cleanly without disturbing live p3.
            assert_eq!(k.reap_all_zombies()?, 2);
            assert!(!k.is_zombie(p1));
            assert!(!k.is_zombie(p2));
            assert!(k.signals.get(p1).is_none());
            assert!(k.signals.get(p2).is_none());
            assert!(k.signals.get(p3).is_some());
            assert_eq!(k.reap_all_zombies()?, 0);

            let _ = k.step(KernelEvent::Syscall(SyscallReq::Exit { status: 0 }))?;
            assert!(k.is_zombie(p3));
            assert_eq!(k.reap_all_zombies()?, 1);
            assert_eq!(k.reap_all_zombies()?, 0);
            assert!(k.signals.get(p3).is_none());
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }

    #[test]
    fn all_thirteen_syscalls_dispatch_and_preserve_invariants() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            let p1 = k.spawn_process(Uid(0), Gid(0))?;

            let pid_out = k.step(KernelEvent::Syscall(SyscallReq::GetPid))?;
            assert_eq!(pid_out.syscall_result, Some(Ok(SyscallResp::Pid(p1))));

            let uts_out = k.step(KernelEvent::Syscall(SyscallReq::Uname))?;
            assert_eq!(
                uts_out.syscall_result,
                Some(Ok(SyscallResp::Uts(UtsName::deterministic_default())))
            );

            let clk_out = k.step(KernelEvent::Syscall(SyscallReq::ClockGetTime {
                clock: ClockId::Monotonic,
            }))?;
            assert_eq!(
                clk_out.syscall_result,
                Some(Ok(SyscallResp::Time(Timespec::from_nanos(clk_out.clock.0))))
            );

            let yield_out = k.step(KernelEvent::Syscall(SyscallReq::SchedYield))?;
            assert_eq!(yield_out.syscall_result, Some(Ok(SyscallResp::Unit)));
            assert_eq!(yield_out.active_pid, Some(p1));

            let brk_out = k.step(KernelEvent::Syscall(SyscallReq::Brk {
                new_brk: Some(VirtAddr(0x0040_2000)),
            }))?;
            assert!(matches!(
                brk_out.syscall_result,
                Some(Ok(SyscallResp::Addr(_)))
            ));

            let prot = ProtFlags::decode(ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)?;
            let mmap_out = k.step(KernelEvent::Syscall(SyscallReq::MmapAnon {
                hint: VirtAddr(0),
                len: 4096,
                prot,
            }))?;
            let mapped_addr = match mmap_out.syscall_result {
                Some(Ok(SyscallResp::Addr(addr))) => addr,
                _ => return Err(Errno::Eio),
            };
            let munmap_out = k.step(KernelEvent::Syscall(SyscallReq::Munmap {
                addr: mapped_addr,
                len: 4096,
            }))?;
            assert_eq!(munmap_out.syscall_result, Some(Ok(SyscallResp::Unit)));
            assert!(
                munmap_out
                    .effects
                    .iter()
                    .any(|eff| matches!(eff, HardwareEffect::FlushTlbRange { .. }))
            );

            let flags = OpenFlags::decode(OpenFlags::O_CREAT | OpenFlags::O_RDWR)?;
            let open_out = k.step(KernelEvent::Syscall(SyscallReq::OpenAt {
                path: b"/dispatch_check",
                flags,
            }))?;
            let fd = match open_out.syscall_result {
                Some(Ok(SyscallResp::Fd(fd))) => fd,
                _ => return Err(Errno::Eio),
            };
            let write_out = k.step(KernelEvent::Syscall(SyscallReq::Write {
                fd,
                data: b"phase1-ok",
            }))?;
            assert_eq!(write_out.syscall_result, Some(Ok(SyscallResp::Count(9))));

            let seek_out = k.step(KernelEvent::Syscall(SyscallReq::Lseek {
                fd,
                offset: 0,
                whence: Whence::SeekSet,
            }))?;
            assert_eq!(seek_out.syscall_result, Some(Ok(SyscallResp::Offset(0))));

            let read_out = k.step(KernelEvent::Syscall(SyscallReq::Read { fd, len: 16 }))?;
            match read_out.syscall_result {
                Some(Ok(SyscallResp::ReadData { bytes, len })) => {
                    assert_eq!(len, 9);
                    assert_eq!(bytes.get(..9), Some(b"phase1-ok".as_slice()));
                }
                _ => return Err(Errno::Eio),
            }

            let close_out = k.step(KernelEvent::Syscall(SyscallReq::Close { fd }))?;
            assert_eq!(close_out.syscall_result, Some(Ok(SyscallResp::Unit)));

            let exit_out = k.step(KernelEvent::Syscall(SyscallReq::Exit { status: 7 }))?;
            assert!(matches!(
                exit_out.syscall_result,
                Some(Ok(SyscallResp::Exited { status: 7, .. }))
            ));
            assert_eq!(k.reap_all_zombies()?, 1);
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }

    #[test]
    fn phase1_helpers_return_esrch_without_active_process() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            let prot = ProtFlags::decode(ProtFlags::PROT_READ)?;
            assert_eq!(
                k.sys_mprotect(VirtAddr(0x1000), 4096, prot, MprotectPolicy::EnforceWx),
                Err(Errno::Esrch)
            );
            assert_eq!(k.sys_fstat(Fd(0)), Err(Errno::Esrch));
            assert_eq!(k.sys_dup3(Fd(0), Fd(4), 0), Err(Errno::Esrch));
            assert_eq!(k.sys_fcntl(Fd(0), FcntlCmd::GetFl), Err(Errno::Esrch));
            assert_eq!(k.sys_kill(Pid(1), Signal::Sigusr1), Err(Errno::Esrch));
            assert_eq!(k.sys_nanosleep(1_000), Err(Errno::Esrch));
            assert_eq!(k.sys_wait4(None), Err(Errno::Echild));
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }

    #[test]
    fn kill_delivers_signal_with_sender_metadata() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            let p1 = k.spawn_process(Uid(0), Gid(0))?;
            let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
            let digest_before = k.state_digest();

            assert!(k.sys_kill(p2, Signal::Sigusr1)?);
            let digest_after = k.state_digest();
            assert_ne!(digest_before, digest_after);

            assert_eq!(
                k.signals.deliver_next(p2)?,
                DeliveryOutcome::Default {
                    signal: Signal::Sigusr1,
                    action: DefaultAction::Terminate,
                    sender: p1,
                }
            );
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }

    #[test]
    fn nanosleep_wakes_on_timer_tick() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            let p1 = k.spawn_process(Uid(1000), Gid(1000))?;
            let p2 = k.spawn_process(Uid(1000), Gid(1000))?;
            assert_eq!(k.sched.current_task().map(|t| t.pid), Some(p1));

            assert_eq!(k.sys_nanosleep(500_000)?, Some(p2));
            assert_eq!(k.sched.sleeping_count(), 1);
            assert_eq!(k.sched.current_task().map(|t| t.pid), Some(p2));

            let _ = k.step(KernelEvent::TimerTick { delta_ns: 200_000 })?;
            assert_eq!(k.sched.sleeping_count(), 1);
            k.verify_all_invariants()?;

            let _ = k.step(KernelEvent::TimerTick { delta_ns: 400_000 })?;
            assert_eq!(k.sched.sleeping_count(), 0);
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }

    #[test]
    fn pipe_create_round_trip_updates_digest_and_invariants() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            let digest_empty = k.state_digest();
            let pipe_id = k.pipe_create()?;
            assert_eq!(k.pipes.write(pipe_id, b"ferrux-kernel-pipe")?, 18);
            let digest_written = k.state_digest();
            assert_ne!(digest_empty, digest_written);

            let mut buf = [0u8; 32];
            let n = k.pipes.read(pipe_id, &mut buf)?;
            assert_eq!(n, 18);
            assert_eq!(buf.get(..18), Some(b"ferrux-kernel-pipe".as_slice()));

            k.pipes.close_write(pipe_id)?;
            k.pipes.close_read(pipe_id)?;
            assert!(k.pipes.is_empty());
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }

    #[test]
    fn sys_pipe_binds_vfs_fds_round_trips_and_enforces_eof_epipe() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            assert_eq!(k.sys_pipe(), Err(Errno::Esrch));

            let _p1 = k.spawn_process(Uid(1000), Gid(1000))?;
            let (rfd, wfd) = k.sys_pipe()?;
            assert_eq!(rfd, Fd(3));
            assert_eq!(wfd, Fd(4));
            assert_eq!(k.sys_fstat(rfd)?.mode, ferrux_vfs::S_IFIFO | 0o600);
            k.verify_all_invariants()?;

            // Direction checks: writing to read end and reading from write end fail with EBADF.
            let bad_w = k.step(KernelEvent::Syscall(SyscallReq::Write {
                fd: rfd,
                data: b"no",
            }))?;
            assert_eq!(bad_w.syscall_result, Some(Err(Errno::Ebadf)));
            let bad_r = k.step(KernelEvent::Syscall(SyscallReq::Read { fd: wfd, len: 8 }))?;
            assert_eq!(bad_r.syscall_result, Some(Err(Errno::Ebadf)));

            // Round-trip through VFS FD table -> PipeArena.
            let w_out = k.step(KernelEvent::Syscall(SyscallReq::Write {
                fd: wfd,
                data: b"pipe-vfs-ok",
            }))?;
            assert_eq!(w_out.syscall_result, Some(Ok(SyscallResp::Count(11))));

            let r_out = k.step(KernelEvent::Syscall(SyscallReq::Read { fd: rfd, len: 32 }))?;
            match r_out.syscall_result {
                Some(Ok(SyscallResp::ReadData { bytes, len })) => {
                    assert_eq!(len, 11);
                    assert_eq!(bytes.get(..11), Some(b"pipe-vfs-ok".as_slice()));
                }
                _ => return Err(Errno::Eio),
            }

            // Closing write end produces EOF (0 bytes) on subsequent reads.
            let _ = k.step(KernelEvent::Syscall(SyscallReq::Close { fd: wfd }))?;
            let eof_out = k.step(KernelEvent::Syscall(SyscallReq::Read { fd: rfd, len: 16 }))?;
            assert!(matches!(
                eof_out.syscall_result,
                Some(Ok(SyscallResp::ReadData { len: 0, .. }))
            ));
            let _ = k.step(KernelEvent::Syscall(SyscallReq::Close { fd: rfd }))?;
            assert!(k.pipes.is_empty());
            k.verify_all_invariants()?;

            // Closing read end first causes EPIPE on subsequent writes.
            let (r2, w2) = k.sys_pipe()?;
            assert_eq!(r2, Fd(3));
            assert_eq!(w2, Fd(4));
            let _ = k.step(KernelEvent::Syscall(SyscallReq::Close { fd: r2 }))?;
            let epipe_out = k.step(KernelEvent::Syscall(SyscallReq::Write {
                fd: w2,
                data: b"x",
            }))?;
            assert_eq!(epipe_out.syscall_result, Some(Err(Errno::Epipe)));
            let _ = k.step(KernelEvent::Syscall(SyscallReq::Close { fd: w2 }))?;
            assert!(k.pipes.is_empty());
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }

    #[test]
    fn phase2_crates_wire_into_digest_invariants_and_helpers() {
        let result = with_large_stack(|| -> Result<(), Errno> {
            let mut k = DeterministicKernel::new();
            let p1 = k.spawn_process(Uid(0), Gid(0))?;
            let d0 = k.state_digest();

            // ferrux-elf
            assert_eq!(
                DeterministicKernel::parse_elf64(b"not-elf"),
                Err(Errno::Enoexec)
            );
            assert_eq!(
                DeterministicKernel::parse_elf64_for_arch(b"not-elf", ElfArch::AArch64),
                Err(Errno::Enoexec)
            );

            // ferrux-timer
            let tid = k.timer_arm_after(TimerClockId::Monotonic, 1_000, 0, 14)?;
            let d1 = k.state_digest();
            assert_ne!(d0, d1);
            let mut fired: [Option<FiredTimer>; 4] = [None; 4];
            assert_eq!(k.timer_fire_due(TimerClockId::Monotonic, &mut fired)?, 0);
            let _ = k.timer_cancel(tid)?;
            let _ = k.timer_set_itimer(ItimerWhich::Real, 500, 0)?;
            k.verify_all_invariants()?;

            // ferrux-net
            let (sa, sb) = k.socketpair(SocketType::Stream)?;
            assert_eq!(k.socket_send(sa, b"ping")?, 4);
            let mut sbuf = [0u8; 8];
            let n = k.socket_recv(sb, &mut sbuf)?;
            assert_eq!(sbuf.get(..n), Some(b"ping".as_slice()));
            let d2 = k.state_digest();
            assert_ne!(d1, d2);
            k.socket_shutdown(sa, ShutdownHow::Write)?;
            k.socket_close(sa)?;
            k.socket_close(sb)?;
            k.verify_all_invariants()?;

            // ferrux-futex
            let fkey = FutexKey::private(p1, VirtAddr(0x2000));
            k.futex_wait(fkey, 7, 7)?;
            let d3 = k.state_digest();
            assert_ne!(d2, d3);
            let mut woken = [Pid(0); 2];
            assert_eq!(k.futex_wake(fkey, 1, &mut woken)?, 1);
            assert_eq!(woken.first().copied(), Some(p1));
            k.verify_all_invariants()?;

            // ferrux-epoll
            let eid = k.epoll_create()?;
            k.epoll_ctl_add(eid, Fd(3), EpollEvent::new(EpollFlags::EPOLLIN, 33))?;
            let d4 = k.state_digest();
            assert_ne!(d3, d4);
            let mut events = [EpollEvent::empty(); 2];
            assert_eq!(
                k.epoll_poll_ready(eid, |_| EpollFlags::EPOLLIN, &mut events)?,
                1
            );
            k.epoll_ctl_del(eid, Fd(3))?;
            assert!(k.epoll_remove(eid).is_some());
            k.verify_all_invariants()?;

            // ferrux-proc
            let _ = k.proc_register_root(p1, Uid(0), Gid(0))?;
            let _ = k.proc_spawn_child(p1, Pid(2))?;
            assert_eq!(k.sys_getppid()?, Pid(0));
            assert_eq!(k.sys_getpgid(p1)?, p1);
            k.sys_chdir("/tmp")?;
            assert_eq!(k.sys_getcwd()?, "/tmp");
            let d5 = k.state_digest();
            assert_ne!(d4, d5);
            k.verify_all_invariants()
        });
        assert_eq!(result, Some(Ok(())));
    }
}
