// SPDX-License-Identifier: GPL-2.0-only
//! Kernel block subsystem wiring `ferrux-blk` (`block/blk-core.c`, `block/blk-mq.c`)
//! into [`crate::DeterministicKernel`].

use ferrux_blk::{Bio, BioFlags, Completion, QueueLimits, QueueStats, ReqOp, RequestQueue};
use ferrux_types::{DeterministicHasher, Errno};

/// Number of 512-byte sectors in the deterministic kernel backing store (16 KiB).
pub const KERNEL_BLK_SECTORS: usize = 32;
/// Sector size in bytes matching Linux 512-byte sector accounting.
pub const KERNEL_BLK_SECTOR_BYTES: usize = 512;
/// Maximum concurrent staged write payloads held awaiting dispatch completion.
pub const KERNEL_BLK_STAGING_SLOTS: usize = 8;

/// Maximum sectors per individual block request in the default kernel queue.
const KERNEL_BLK_MAX_SECTORS_PER_REQ: u32 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
struct WriteStagingSlot {
    bio_id: u64,
    sector: usize,
    data: [u8; KERNEL_BLK_SECTOR_BYTES],
}

/// Deterministic `blk-mq`-backed block device subsystem embedded in [`crate::DeterministicKernel`].
#[derive(Debug)]
pub struct KernelBlockSubsystem {
    pub queue: RequestQueue<4, 2, 16, 16, 32>,
    sectors: [[u8; KERNEL_BLK_SECTOR_BYTES]; KERNEL_BLK_SECTORS],
    staging: [Option<WriteStagingSlot>; KERNEL_BLK_STAGING_SLOTS],
    next_bio_id: u64,
}

impl Default for KernelBlockSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelBlockSubsystem {
    /// Creates a new deterministic kernel block subsystem with 32 512-byte sectors.
    #[must_use]
    pub const fn new() -> Self {
        let limits = QueueLimits {
            capacity_sectors: KERNEL_BLK_SECTORS as u64,
            logical_block_size: KERNEL_BLK_SECTOR_BYTES as u32,
            max_sectors_per_req: KERNEL_BLK_MAX_SECTORS_PER_REQ,
        };
        Self {
            queue: RequestQueue::new_clamped(limits),
            sectors: [[0u8; KERNEL_BLK_SECTOR_BYTES]; KERNEL_BLK_SECTORS],
            staging: [const { None }; KERNEL_BLK_STAGING_SLOTS],
            next_bio_id: 1,
        }
    }

    fn alloc_bio_id(&mut self) -> Result<u64, Errno> {
        let id = self.next_bio_id;
        self.next_bio_id = self.next_bio_id.checked_add(1).ok_or(Errno::Eoverflow)?;
        Ok(id)
    }

    /// Submits a block read request for `[sector, sector + nr_sectors)`.
    pub fn submit_read(&mut self, sector: u64, nr_sectors: u32, cpu: usize) -> Result<u64, Errno> {
        let id = self.alloc_bio_id()?;
        let _seq = self
            .queue
            .submit_bio(Bio::new(id, ReqOp::Read, sector, nr_sectors, cpu))?;
        Ok(id)
    }

    /// Submits a single-sector write request with optional `REQ_*` barrier flags.
    pub fn submit_write_sector(
        &mut self,
        sector: u64,
        data: &[u8; KERNEL_BLK_SECTOR_BYTES],
        flags: BioFlags,
        cpu: usize,
    ) -> Result<u64, Errno> {
        let sector_idx = usize::try_from(sector).map_err(|_| Errno::Erange)?;
        if sector_idx >= KERNEL_BLK_SECTORS {
            return Err(Errno::Erange);
        }
        let slot_idx = self
            .staging
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::Eagain)?;

        let id = self.alloc_bio_id()?;
        let bio = Bio::new(id, ReqOp::Write, sector, 1, cpu).with_flags(flags);
        self.queue.submit_bio(bio)?;

        let slot = self.staging.get_mut(slot_idx).ok_or(Errno::Eagain)?;
        *slot = Some(WriteStagingSlot {
            bio_id: id,
            sector: sector_idx,
            data: *data,
        });
        Ok(id)
    }

    /// Submits a write-cache flush barrier (`ReqOp::Flush` with `REQ_PREFLUSH`).
    pub fn submit_flush(&mut self, cpu: usize) -> Result<u64, Errno> {
        let id = self.alloc_bio_id()?;
        let bio = Bio::new(id, ReqOp::Flush, 0, 0, cpu).with_flags(BioFlags(BioFlags::PREFLUSH));
        self.queue.submit_bio(bio)?;
        Ok(id)
    }

    /// Submits a discard/TRIM request zeroing `[sector, sector + nr_sectors)`.
    pub fn submit_discard(
        &mut self,
        sector: u64,
        nr_sectors: u32,
        cpu: usize,
    ) -> Result<u64, Errno> {
        let id = self.alloc_bio_id()?;
        self.queue
            .submit_bio(Bio::new(id, ReqOp::Discard, sector, nr_sectors, cpu))?;
        Ok(id)
    }

    /// Dispatches the next eligible request on `hw_queue`, executes it against the
    /// deterministic backing store, and completes its hardware tag.
    pub fn step_dispatch_and_complete(
        &mut self,
        hw_queue: usize,
    ) -> Result<Option<Completion>, Errno> {
        let Some(req) = self.queue.dispatch_next(hw_queue)? else {
            return Ok(None);
        };

        let status = match req.op {
            ReqOp::Read => {
                let start = usize::try_from(req.sector).map_err(|_| Errno::Erange)?;
                let count = usize::try_from(req.nr_sectors).map_err(|_| Errno::Einval)?;
                let end = start.checked_add(count).ok_or(Errno::Eoverflow)?;
                if end <= KERNEL_BLK_SECTORS {
                    Ok(())
                } else {
                    Err(Errno::Erange)
                }
            }
            ReqOp::Write => {
                let mut found: Option<(usize, [u8; KERNEL_BLK_SECTOR_BYTES])> = None;
                for slot in &mut self.staging {
                    if let Some(entry) = slot
                        && entry.bio_id == req.id
                    {
                        found = Some((entry.sector, entry.data));
                        *slot = None;
                        break;
                    }
                }
                match found {
                    Some((sector_idx, bytes)) => {
                        if let Some(dst) = self.sectors.get_mut(sector_idx) {
                            dst.copy_from_slice(&bytes);
                            Ok(())
                        } else {
                            Err(Errno::Erange)
                        }
                    }
                    None => Err(Errno::Eio),
                }
            }
            ReqOp::Discard => {
                let start = usize::try_from(req.sector).map_err(|_| Errno::Erange)?;
                let count = usize::try_from(req.nr_sectors).map_err(|_| Errno::Einval)?;
                let end = start.checked_add(count).ok_or(Errno::Eoverflow)?;
                if end > KERNEL_BLK_SECTORS {
                    Err(Errno::Erange)
                } else {
                    let mut idx = start;
                    while idx < end {
                        if let Some(dst) = self.sectors.get_mut(idx) {
                            dst.fill(0);
                        }
                        idx = idx.saturating_add(1);
                    }
                    Ok(())
                }
            }
            ReqOp::Flush => Ok(()),
        };

        let comp = self.queue.complete(hw_queue, req.tag, status)?;
        Ok(Some(comp))
    }

    /// Submits a `PREFLUSH` barrier on `cpu` and drains both hardware queues to completion.
    pub fn sync_all(&mut self, cpu: usize) -> Result<usize, Errno> {
        let _flush_id = self.submit_flush(cpu)?;
        let mut completed: usize = 0;
        loop {
            let mut progressed = false;
            for hw in 0..2 {
                if self.step_dispatch_and_complete(hw)?.is_some() {
                    completed = completed.saturating_add(1);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(completed)
    }

    /// Reads the raw bytes of a single backing sector.
    pub fn read_sector(&self, sector: u64) -> Result<&[u8; KERNEL_BLK_SECTOR_BYTES], Errno> {
        let idx = usize::try_from(sector).map_err(|_| Errno::Erange)?;
        self.sectors.get(idx).ok_or(Errno::Erange)
    }

    /// Returns cumulative `blk-mq` queue statistics.
    #[must_use]
    pub const fn stats(&self) -> QueueStats {
        self.queue.stats()
    }

    /// Verifies `blk-mq` queue invariants and staging slot consistency.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        if !self.queue.verify_invariants() {
            return Err(Errno::Einval);
        }
        if self.next_bio_id == 0 {
            return Err(Errno::Einval);
        }
        for entry in self.staging.iter().flatten() {
            if entry.sector >= KERNEL_BLK_SECTORS || entry.bio_id == 0 {
                return Err(Errno::Einval);
            }
        }
        Ok(())
    }

    /// Mixes queue, backing sector, and staging state into a [`DeterministicHasher`].
    pub fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.queue.hash_state());
        hasher.write_u64(self.next_bio_id);
        for sector in &self.sectors {
            hasher.write_bytes(sector);
        }
        for slot in &self.staging {
            match slot {
                Some(entry) => {
                    hasher.write_u8(1);
                    hasher.write_u64(entry.bio_id);
                    hasher.write_u64(entry.sector as u64);
                    hasher.write_bytes(&entry.data);
                }
                None => hasher.write_u8(0),
            }
        }
    }
}
