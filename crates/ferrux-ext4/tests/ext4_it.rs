use ferrux_ext4::{
    EXT4_EXTENT_MAGIC, EXT4_FEATURE_COMPAT_HAS_JOURNAL, EXT4_FEATURE_INCOMPAT_EXTENTS,
    EXT4_FEATURE_RO_COMPAT_METADATA_CSUM, EXT4_SUPER_MAGIC, EXT4_SUPERBLOCK_MIN_LEN,
    Ext4Superblock, Ext4Volume, ExtentEntry, ExtentTree, Jbd2Journal, S_IFREG, TxState,
};
use ferrux_types::Errno;

fn make_valid_superblock() -> [u8; EXT4_SUPERBLOCK_MIN_LEN] {
    let mut sb = [0u8; EXT4_SUPERBLOCK_MIN_LEN];
    if let Some(d) = sb.get_mut(0x00..0x04) {
        d.copy_from_slice(&1024u32.to_le_bytes()); // inodes_count
    }
    if let Some(d) = sb.get_mut(0x04..0x08) {
        d.copy_from_slice(&4096u32.to_le_bytes()); // blocks_count
    }
    if let Some(d) = sb.get_mut(0x0C..0x10) {
        d.copy_from_slice(&3500u32.to_le_bytes()); // free_blocks_count
    }
    if let Some(d) = sb.get_mut(0x10..0x14) {
        d.copy_from_slice(&1000u32.to_le_bytes()); // free_inodes_count
    }
    if let Some(d) = sb.get_mut(0x18..0x1C) {
        d.copy_from_slice(&2u32.to_le_bytes()); // log_block_size -> 4096
    }
    if let Some(d) = sb.get_mut(0x20..0x24) {
        d.copy_from_slice(&4096u32.to_le_bytes()); // blocks_per_group
    }
    if let Some(d) = sb.get_mut(0x28..0x2C) {
        d.copy_from_slice(&1024u32.to_le_bytes()); // inodes_per_group
    }
    if let Some(d) = sb.get_mut(0x38..0x3A) {
        d.copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
    }
    if let Some(d) = sb.get_mut(0x58..0x5A) {
        d.copy_from_slice(&256u16.to_le_bytes()); // inode_size
    }
    if let Some(d) = sb.get_mut(0x5C..0x60) {
        d.copy_from_slice(&EXT4_FEATURE_COMPAT_HAS_JOURNAL.to_le_bytes());
    }
    if let Some(d) = sb.get_mut(0x60..0x64) {
        d.copy_from_slice(&EXT4_FEATURE_INCOMPAT_EXTENTS.to_le_bytes());
    }
    if let Some(d) = sb.get_mut(0x64..0x68) {
        d.copy_from_slice(&EXT4_FEATURE_RO_COMPAT_METADATA_CSUM.to_le_bytes());
    }
    sb
}

#[test]
fn superblock_parse_and_feature_validation() -> Result<(), Errno> {
    let raw = make_valid_superblock();
    let sb = Ext4Superblock::parse(&raw)?;
    assert_eq!(sb.block_size, 4096);
    assert_eq!(sb.inode_size, 256);
    assert!(sb.has_extents());
    assert!(sb.has_journal());
    assert!(sb.has_metadata_csum());

    let mut bad_magic = raw;
    if let Some(d) = bad_magic.get_mut(0x38..0x3A) {
        d.copy_from_slice(&0x1234u16.to_le_bytes());
    }
    assert_eq!(Ext4Superblock::parse(&bad_magic), Err(Errno::Einval));

    let mut bad_inode_size = raw;
    if let Some(d) = bad_inode_size.get_mut(0x58..0x5A) {
        d.copy_from_slice(&192u16.to_le_bytes());
    }
    assert_eq!(Ext4Superblock::parse(&bad_inode_size), Err(Errno::Einval));
    Ok(())
}

#[test]
fn extent_tree_merge_overlap_and_truncate() -> Result<(), Errno> {
    let mut tree: ExtentTree<8> = ExtentTree::new();
    assert_eq!(tree.header().magic, EXT4_EXTENT_MAGIC);

    tree.insert(ExtentEntry {
        logical_block: 0,
        len: 2,
        phys_block: 10,
    })?;
    tree.insert(ExtentEntry {
        logical_block: 2,
        len: 3,
        phys_block: 12,
    })?;
    // Contiguous logical & physical extents must coalesce into one entry.
    assert_eq!(tree.len(), 1);
    assert_eq!(tree.lookup(0), Some(10));
    assert_eq!(tree.lookup(4), Some(14));
    assert_eq!(tree.lookup(5), None);

    // Overlapping extent must be rejected with Eexist.
    assert_eq!(
        tree.insert(ExtentEntry {
            logical_block: 3,
            len: 2,
            phys_block: 50,
        }),
        Err(Errno::Eexist)
    );

    let mut freed = [(0u64, 0u16); 4];
    let n = tree.truncate(3, &mut freed)?;
    assert_eq!(n, 1);
    assert_eq!(freed.first().copied(), Some((13, 2)));
    assert_eq!(tree.lookup(2), Some(12));
    assert_eq!(tree.lookup(3), None);
    tree.verify_invariants()?;
    Ok(())
}

#[test]
fn jbd2_commit_and_abort_crash_recovery() -> Result<(), Errno> {
    let mut storage = [[0u8; 8]; 4];
    let mut journal: Jbd2Journal<4, 8, 8> = Jbd2Journal::new();

    let t1 = journal.begin_tx()?;
    journal.journal_write(t1, 1, b"COMMITED")?;
    journal.commit_tx(t1)?;
    assert_eq!(journal.tx_state(t1), Some(TxState::Committed));

    // Uncommitted transaction should be discarded on replay.
    let t2 = journal.begin_tx()?;
    journal.journal_write(t2, 1, b"DIRTY!!!")?;
    journal.journal_write(t2, 2, b"UNCOMMIT")?;

    // Aborted transaction should also be discarded.
    let t3 = journal.begin_tx()?;
    journal.journal_write(t3, 3, b"ABORTED!")?;
    journal.abort_tx(t3)?;
    assert_eq!(journal.tx_state(t3), Some(TxState::Aborted));

    let (tx_count, blk_count) = journal.replay_into(&mut storage)?;
    assert_eq!(tx_count, 1);
    assert_eq!(blk_count, 1);
    assert_eq!(storage.get(1), Some(b"COMMITED"));
    assert_eq!(storage.get(2), Some(&[0u8; 8]));
    assert_eq!(storage.get(3), Some(&[0u8; 8]));
    assert_eq!(journal.checkpoint(), 1);
    journal.verify_invariants()?;
    Ok(())
}

#[test]
fn volume_write_read_truncate_delete_reclaims_blocks() -> Result<(), Errno> {
    let mut vol: Ext4Volume<4, 16, 8, 8, 4> = Ext4Volume::new();
    let ino = vol.create_inode(S_IFREG | 0o644)?;
    let size = vol.write_file(ino, 0, b"0123456789ABCDEF")?;
    assert_eq!(size, 16);
    assert_eq!(vol.free_block_count(), 14);

    let mut out = [0u8; 16];
    assert_eq!(vol.read_file(ino, 0, &mut out)?, 16);
    assert_eq!(&out, b"0123456789ABCDEF");

    vol.truncate_file(ino, 6)?;
    assert_eq!(vol.free_block_count(), 15);
    let mut short = [0u8; 8];
    assert_eq!(vol.read_file(ino, 0, &mut short)?, 6);
    assert_eq!(short.get(..6), Some(b"012345".as_slice()));

    vol.delete_inode(ino)?;
    assert_eq!(vol.inode_count(), 0);
    assert_eq!(vol.free_block_count(), 16);
    vol.verify_invariants()?;
    Ok(())
}

#[test]
fn volume_deterministic_hash_replay() -> Result<(), Errno> {
    let build = || -> Result<u64, Errno> {
        let mut vol: Ext4Volume<4, 16, 8, 8, 4> = Ext4Volume::new();
        let a = vol.create_inode(S_IFREG | 0o644)?;
        let b = vol.create_inode(S_IFREG | 0o600)?;
        let _ = vol.write_file(a, 0, b"hello ext4")?;
        let _ = vol.write_file(b, 8, b"sparse")?;
        let mut hole = [1u8; 8];
        assert_eq!(vol.read_file(b, 0, &mut hole)?, 8);
        assert_eq!(hole, [0u8; 8]);
        vol.verify_invariants()?;
        Ok(vol.hash_state())
    };
    let h1 = build()?;
    let h2 = build()?;
    assert_eq!(h1, h2);
    Ok(())
}
