// SPDX-License-Identifier: GPL-2.0-only
//! Linux `fs/jbd2/` journaling model supporting atomic commit and crash replay.

use ferrux_types::{DeterministicHasher, Errno};

/// Identifier for a JBD2 journal transaction.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TxId(pub u64);

/// Lifecycle state of a JBD2 transaction.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum TxState {
    Running,
    Committed,
    Aborted,
    Checkpointed,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct TxRecord {
    id: TxId,
    state: TxState,
    block_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct JournalBlock<const BLOCK_SIZE: usize> {
    tx_id: TxId,
    target_block: usize,
    data: [u8; BLOCK_SIZE],
    active: bool,
}

impl<const BLOCK_SIZE: usize> JournalBlock<BLOCK_SIZE> {
    const fn empty() -> Self {
        Self {
            tx_id: TxId(0),
            target_block: 0,
            data: [0u8; BLOCK_SIZE],
            active: false,
        }
    }
}

/// Fixed-capacity JBD2 write-ahead journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jbd2Journal<const MAX_TXS: usize, const MAX_BLOCKS: usize, const BLOCK_SIZE: usize> {
    txs: [Option<TxRecord>; MAX_TXS],
    blocks: [JournalBlock<BLOCK_SIZE>; MAX_BLOCKS],
    next_tx_id: u64,
    last_replayed_tx: u64,
}

impl<const MAX_TXS: usize, const MAX_BLOCKS: usize, const BLOCK_SIZE: usize> Default
    for Jbd2Journal<MAX_TXS, MAX_BLOCKS, BLOCK_SIZE>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_TXS: usize, const MAX_BLOCKS: usize, const BLOCK_SIZE: usize>
    Jbd2Journal<MAX_TXS, MAX_BLOCKS, BLOCK_SIZE>
{
    /// Creates an empty JBD2 journal.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            txs: [None; MAX_TXS],
            blocks: [const { JournalBlock::empty() }; MAX_BLOCKS],
            next_tx_id: 1,
            last_replayed_tx: 0,
        }
    }

    /// Starts a new running transaction.
    pub fn begin_tx(&mut self) -> Result<TxId, Errno> {
        for slot in &mut self.txs {
            if slot.is_none() {
                let id = TxId(self.next_tx_id);
                self.next_tx_id = self.next_tx_id.checked_add(1).ok_or(Errno::Eoverflow)?;
                *slot = Some(TxRecord {
                    id,
                    state: TxState::Running,
                    block_count: 0,
                });
                return Ok(id);
            }
        }
        Err(Errno::Enospc)
    }

    /// Returns the current state of `tx`.
    #[must_use]
    pub fn tx_state(&self, tx: TxId) -> Option<TxState> {
        self.txs
            .iter()
            .filter_map(Option::as_ref)
            .find(|r| r.id == tx)
            .map(|r| r.state)
    }

    /// Logs a full block write into a running transaction.
    pub fn journal_write(
        &mut self,
        tx: TxId,
        target_block: usize,
        data: &[u8],
    ) -> Result<(), Errno> {
        if data.len() > BLOCK_SIZE {
            return Err(Errno::Einval);
        }
        let tx_idx = self
            .txs
            .iter()
            .position(|slot| slot.is_some_and(|r| r.id == tx))
            .ok_or(Errno::Enoent)?;
        let tx_rec = self
            .txs
            .get(tx_idx)
            .and_then(Option::as_ref)
            .ok_or(Errno::Enoent)?;
        if tx_rec.state != TxState::Running {
            return Err(Errno::Ebusy);
        }

        // Reuse existing journal block slot for same (tx, target_block) if present.
        let existing_idx = self
            .blocks
            .iter()
            .position(|b| b.active && b.tx_id == tx && b.target_block == target_block);
        let slot_idx = if let Some(idx) = existing_idx {
            idx
        } else {
            self.blocks
                .iter()
                .position(|b| !b.active)
                .ok_or(Errno::Enospc)?
        };

        let blk = self.blocks.get_mut(slot_idx).ok_or(Errno::Enospc)?;
        let is_new = !blk.active;
        blk.tx_id = tx;
        blk.target_block = target_block;
        blk.data.fill(0);
        if let Some(dst) = blk.data.get_mut(..data.len()) {
            dst.copy_from_slice(data);
        }
        blk.active = true;

        if is_new && let Some(rec) = self.txs.get_mut(tx_idx).and_then(Option::as_mut) {
            rec.block_count = rec.block_count.saturating_add(1);
        }
        Ok(())
    }

    /// Commits a running transaction so its writes survive crash replay.
    pub fn commit_tx(&mut self, tx: TxId) -> Result<(), Errno> {
        let rec = self
            .txs
            .iter_mut()
            .filter_map(Option::as_mut)
            .find(|r| r.id == tx)
            .ok_or(Errno::Enoent)?;
        if rec.state != TxState::Running {
            return Err(Errno::Ebusy);
        }
        rec.state = TxState::Committed;
        Ok(())
    }

    /// Aborts a running transaction and discards its staged journal blocks.
    pub fn abort_tx(&mut self, tx: TxId) -> Result<(), Errno> {
        let rec = self
            .txs
            .iter_mut()
            .filter_map(Option::as_mut)
            .find(|r| r.id == tx)
            .ok_or(Errno::Enoent)?;
        if rec.state != TxState::Running {
            return Err(Errno::Ebusy);
        }
        rec.state = TxState::Aborted;
        rec.block_count = 0;
        for blk in &mut self.blocks {
            if blk.active && blk.tx_id == tx {
                *blk = JournalBlock::empty();
            }
        }
        Ok(())
    }

    /// Replays all committed transactions in ascending sequence order into `storage`,
    /// discarding any uncommitted (`Running`) or `Aborted` transactions.
    ///
    /// Returns `(replayed_tx_count, replayed_block_count)`.
    pub fn replay_into<const STORAGE_BLOCKS: usize>(
        &mut self,
        storage: &mut [[u8; BLOCK_SIZE]; STORAGE_BLOCKS],
    ) -> Result<(usize, usize), Errno> {
        let mut order = [0u64; MAX_TXS];
        let mut committed_len: usize = 0;
        for rec in self.txs.iter().flatten() {
            if rec.state == TxState::Committed
                && let Some(dst) = order.get_mut(committed_len)
            {
                *dst = rec.id.0;
                committed_len = committed_len.saturating_add(1);
            }
        }

        // Insertion sort committed transaction IDs for deterministic replay order.
        let mut i: usize = 1;
        while i < committed_len {
            let key = *order.get(i).ok_or(Errno::Eio)?;
            let mut j = i;
            while j > 0 {
                let prev = *order.get(j.saturating_sub(1)).ok_or(Errno::Eio)?;
                if prev <= key {
                    break;
                }
                if let Some(dst) = order.get_mut(j) {
                    *dst = prev;
                }
                j = j.saturating_sub(1);
            }
            if let Some(dst) = order.get_mut(j) {
                *dst = key;
            }
            i = i.saturating_add(1);
        }

        let mut replayed_blocks: usize = 0;
        let mut idx: usize = 0;
        while idx < committed_len {
            let tx_id = TxId(*order.get(idx).ok_or(Errno::Eio)?);
            for blk in &self.blocks {
                if blk.active && blk.tx_id == tx_id {
                    let dst = storage.get_mut(blk.target_block).ok_or(Errno::Eio)?;
                    dst.copy_from_slice(&blk.data);
                    replayed_blocks = replayed_blocks.saturating_add(1);
                }
            }
            self.last_replayed_tx = self.last_replayed_tx.max(tx_id.0);
            idx = idx.saturating_add(1);
        }

        // Discard all uncommitted/aborted transactions as part of crash recovery.
        for rec_opt in &mut self.txs {
            if let Some(rec) = rec_opt
                && matches!(rec.state, TxState::Running | TxState::Aborted)
            {
                *rec_opt = None;
            }
        }
        for blk in &mut self.blocks {
            if blk.active {
                let committed = self
                    .txs
                    .iter()
                    .filter_map(Option::as_ref)
                    .any(|r| r.id == blk.tx_id && r.state == TxState::Committed);
                if !committed {
                    *blk = JournalBlock::empty();
                }
            }
        }

        Ok((committed_len, replayed_blocks))
    }

    /// Retires all committed and aborted transactions and reclaims their journal slots.
    pub fn checkpoint(&mut self) -> usize {
        let mut retired: usize = 0;
        for rec_opt in &mut self.txs {
            if let Some(rec) = rec_opt
                && matches!(rec.state, TxState::Committed | TxState::Aborted)
            {
                let tid = rec.id;
                for blk in &mut self.blocks {
                    if blk.active && blk.tx_id == tid {
                        *blk = JournalBlock::empty();
                    }
                }
                *rec_opt = None;
                retired = retired.saturating_add(1);
            }
        }
        retired
    }

    /// Verifies journal block ownership and per-transaction block count invariants.
    pub fn verify_invariants(&self) -> Result<(), Errno> {
        for rec in self.txs.iter().flatten() {
            let mut count: usize = 0;
            for blk in &self.blocks {
                if blk.active && blk.tx_id == rec.id {
                    count = count.saturating_add(1);
                }
            }
            if rec.state == TxState::Aborted && count != 0 {
                return Err(Errno::Eio);
            }
            if count != rec.block_count {
                return Err(Errno::Eio);
            }
        }
        for blk in &self.blocks {
            if blk.active && self.tx_state(blk.tx_id).is_none() {
                return Err(Errno::Eio);
            }
        }
        Ok(())
    }

    /// Mixes journal state into a [`DeterministicHasher`].
    pub fn hash_into(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u64(self.next_tx_id);
        hasher.write_u64(self.last_replayed_tx);
        for rec_opt in &self.txs {
            match rec_opt {
                Some(rec) => {
                    hasher.write_u8(1);
                    hasher.write_u64(rec.id.0);
                    hasher.write_u8(match rec.state {
                        TxState::Running => 1,
                        TxState::Committed => 2,
                        TxState::Aborted => 3,
                        TxState::Checkpointed => 4,
                    });
                    hasher.write_u64(rec.block_count as u64);
                }
                None => hasher.write_u8(0),
            }
        }
        for blk in &self.blocks {
            if blk.active {
                hasher.write_u8(1);
                hasher.write_u64(blk.tx_id.0);
                hasher.write_u64(blk.target_block as u64);
                hasher.write_bytes(&blk.data);
            } else {
                hasher.write_u8(0);
            }
        }
    }
}
