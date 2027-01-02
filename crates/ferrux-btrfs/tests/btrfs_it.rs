#![forbid(unsafe_code)]

use ferrux_btrfs::{BTREE_ORDER, BtrfsFs, BtrfsKey};
use ferrux_types::{DeterministicHasher, Errno};

fn read_all(
    fs: &BtrfsFs,
    sv: ferrux_btrfs::SubvolId,
    oid: u64,
    off: u64,
) -> Result<Vec<u8>, Errno> {
    let mut buf = [0u8; 256];
    let n = fs.read_extent(sv, oid, off, &mut buf)?;
    Ok(buf.get(..n).unwrap_or(&[]).to_vec())
}

#[test]
fn btrfs_key_ordering_matches_linux_tuple() {
    let k1 = BtrfsKey::extent_data(1, 0);
    let k2 = BtrfsKey::extent_data(1, 4096);
    let k3 = BtrfsKey {
        objectid: 1,
        key_type: 109,
        offset: 0,
    };
    let k4 = BtrfsKey::extent_data(2, 0);
    assert!(k1 < k2);
    assert!(k2 < k3);
    assert!(k3 < k4);
}

#[test]
fn cow_btree_splits_preserve_lookup_and_generation() -> Result<(), Errno> {
    let mut fs = BtrfsFs::new();
    let sv = fs.create_subvolume(false)?;
    let initial_gen = fs.generation();

    // Insert enough keys to force multiple leaf splits (BTREE_ORDER = 4).
    let count = BTREE_ORDER * 3;
    for i in 0..count {
        let oid = u64::try_from(i).map_err(|_| Errno::Eoverflow)?;
        let payload = format!("item-{i}");
        let _ = fs.write_extent(sv, oid, 0, payload.as_bytes())?;
    }

    assert!(fs.generation() > initial_gen);
    for i in 0..count {
        let oid = u64::try_from(i).map_err(|_| Errno::Eoverflow)?;
        let expected = format!("item-{i}");
        assert_eq!(read_all(&fs, sv, oid, 0)?, expected.as_bytes());
    }
    assert_eq!(fs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn snapshots_share_immutable_extents_and_cow_diverges_cleanly() -> Result<(), Errno> {
    let mut fs = BtrfsFs::new();
    let live = fs.create_subvolume(false)?;
    let ext_orig = fs.write_extent(live, 256, 0, b"v1-data")?;
    assert_eq!(fs.extent(ext_orig).map(|e| e.ref_count), Some(1));

    // Read-only snapshot shares exact same ExtentId (ref_count == 2).
    let snap = fs.create_snapshot(live, true)?;
    assert_eq!(fs.lookup_extent_id(snap, 256, 0)?, Some(ext_orig));
    assert_eq!(fs.extent(ext_orig).map(|e| e.ref_count), Some(2));
    assert_eq!(fs.extent_count(), 1);

    // Writing to read-only snapshot fails with EROFS.
    assert_eq!(fs.write_extent(snap, 256, 0, b"bad"), Err(Errno::Erofs));

    // Overwriting live subvolume allocates a new extent; snapshot keeps original.
    let ext_v2 = fs.write_extent(live, 256, 0, b"v2-updated")?;
    assert_ne!(ext_v2, ext_orig);
    assert_eq!(fs.extent(ext_orig).map(|e| e.ref_count), Some(1));
    assert_eq!(fs.extent(ext_v2).map(|e| e.ref_count), Some(1));
    assert_eq!(read_all(&fs, live, 256, 0)?, b"v2-updated");
    assert_eq!(read_all(&fs, snap, 256, 0)?, b"v1-data");
    assert_eq!(fs.verify_invariants(), Ok(()));

    // Deleting snapshot frees original extent completely.
    fs.delete_subvolume(snap)?;
    assert!(fs.extent(ext_orig).is_none());
    assert_eq!(fs.extent_count(), 1);

    fs.delete_subvolume(live)?;
    assert_eq!(fs.extent_count(), 0);
    assert_eq!(fs.subvol_count(), 0);
    assert_eq!(fs.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn checksum_corruption_is_detected_on_read_and_audit() -> Result<(), Errno> {
    let mut fs = BtrfsFs::new();
    let sv = fs.create_subvolume(false)?;
    let ext = fs.write_extent(sv, 10, 0, b"integrity-check")?;

    fs.flip_extent_byte_raw(ext, 3)?;
    assert_eq!(read_all(&fs, sv, 10, 0), Err(Errno::Eio));
    assert_eq!(fs.verify_invariants(), Err(Errno::Eio));
    Ok(())
}

#[test]
fn identical_btrfs_sequences_produce_identical_hashes() -> Result<(), Errno> {
    fn run() -> Result<u64, Errno> {
        let mut fs = BtrfsFs::new();
        let sv = fs.create_subvolume(false)?;
        let _ = fs.write_extent(sv, 1, 0, b"alpha")?;
        let snap = fs.create_snapshot(sv, true)?;
        let _ = fs.write_extent(sv, 1, 0, b"beta")?;
        let _ = snap;
        assert_eq!(fs.verify_invariants(), Ok(()));
        let mut h = DeterministicHasher::new();
        fs.hash_state(&mut h);
        Ok(h.finish())
    }

    assert_eq!(run()?, run()?);
    Ok(())
}
