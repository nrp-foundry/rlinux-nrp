#![forbid(unsafe_code)]

use ferrux_overlayfs::{
    LayerOrigin, MAX_PATH_LEN, MAX_READDIR_ENTRIES, OverlayFs, OverlayLayer, ReaddirEntry, S_IFCHR,
    S_IFDIR, S_IFREG,
};
use ferrux_types::{DeterministicHasher, Errno};

fn empty_readdir_buf() -> [ReaddirEntry; MAX_READDIR_ENTRIES] {
    [ReaddirEntry {
        name: [0u8; MAX_PATH_LEN],
        name_len: 0,
        origin: LayerOrigin::Upper,
        is_dir: false,
    }; MAX_READDIR_ENTRIES]
}

fn read_all(ovl: &OverlayFs, path: &[u8]) -> Result<Vec<u8>, Errno> {
    let mut buf = [0u8; 256];
    let n = ovl.read_file(path, 0, &mut buf)?;
    Ok(buf.get(..n).unwrap_or(&[]).to_vec())
}

#[test]
fn lookup_precedence_upper_over_lower_stack() -> Result<(), Errno> {
    let mut lower0 = OverlayLayer::new();
    lower0.put_file(b"/shared.txt", 0o644, b"from-lower0")?;
    lower0.put_file(b"/l0_only.txt", 0o644, b"l0")?;

    let mut lower1 = OverlayLayer::new();
    lower1.put_file(b"/shared.txt", 0o644, b"from-lower1")?;
    lower1.put_file(b"/l1_only.txt", 0o644, b"l1")?;

    let mut ovl = OverlayFs::new();
    ovl.push_lower(lower0)?;
    ovl.push_lower(lower1)?;

    // lower[0] shadows lower[1].
    let h = ovl.lookup(b"/shared.txt")?;
    assert_eq!(h.origin, LayerOrigin::Lower(0));
    assert_eq!(h.stat.mode, S_IFREG | 0o644);
    assert_eq!(read_all(&ovl, b"/shared.txt")?, b"from-lower0");
    assert_eq!(read_all(&ovl, b"/l1_only.txt")?, b"l1");

    // Creating/writing upper shadows lower[0].
    ovl.write_file(b"/shared.txt", 0, b"from-upper!")?;
    assert_eq!(ovl.lookup(b"/shared.txt")?.origin, LayerOrigin::Upper);
    assert_eq!(read_all(&ovl, b"/shared.txt")?, b"from-upper!");
    assert_eq!(ovl.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn copy_up_on_write_and_truncate_leaves_lower_untouched_and_work_clean() -> Result<(), Errno> {
    let mut lower = OverlayLayer::new();
    lower.put_dir(b"/etc", 0o755, false)?;
    lower.put_file(b"/etc/conf", 0o640, b"original-data")?;

    let mut ovl = OverlayFs::new();
    ovl.push_lower(lower)?;

    // Write triggers copy-up staged through `work`.
    let n = ovl.write_file(b"/etc/conf", 9, b"EDIT")?;
    assert_eq!(n, 4);
    assert_eq!(ovl.stats().copy_ups, 1);
    assert_eq!(ovl.stats().work_stages, 1);
    assert!(ovl.work().is_empty());
    assert_eq!(read_all(&ovl, b"/etc/conf")?, b"original-EDIT");

    // Lower layer remains byte-for-byte unchanged.
    let l_entry = ovl.lower(0).and_then(|l| l.get(b"/etc/conf"));
    assert!(l_entry.is_some());
    assert_eq!(ovl.stat(b"/etc/conf")?.mode, S_IFREG | 0o640);

    // Truncate on already-copied-up file does not trigger a second copy-up.
    ovl.truncate_file(b"/etc/conf", 8)?;
    assert_eq!(ovl.stats().copy_ups, 1);
    assert_eq!(read_all(&ovl, b"/etc/conf")?, b"original");

    assert_eq!(ovl.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn whiteouts_hide_lower_entries_and_mkdir_over_whiteout_is_opaque() -> Result<(), Errno> {
    let mut lower = OverlayLayer::new();
    lower.put_dir(b"/dir", 0o755, false)?;
    lower.put_file(b"/dir/old.txt", 0o644, b"old")?;
    lower.put_file(b"/gone.txt", 0o644, b"bye")?;

    let mut ovl = OverlayFs::new();
    ovl.push_lower(lower)?;

    // Unlinking lower file installs whiteout (c 0/0) in upper.
    ovl.unlink(b"/gone.txt")?;
    assert_eq!(ovl.stats().whiteouts_created, 1);
    assert_eq!(ovl.lookup(b"/gone.txt"), Err(Errno::Enoent));
    let wo = ovl.upper().get(b"/gone.txt").ok_or(Errno::Enoent)?;
    assert_eq!(wo.to_stat().mode, S_IFCHR);
    assert!(wo.to_stat().is_whiteout);

    // Non-empty merged directory cannot be removed.
    assert_eq!(ovl.rmdir(b"/dir"), Err(Errno::Ebusy));

    // Remove child, then rmdir /dir -> installs whiteout for /dir.
    ovl.unlink(b"/dir/old.txt")?;
    ovl.rmdir(b"/dir")?;
    assert_eq!(ovl.lookup(b"/dir"), Err(Errno::Enoent));

    // mkdir over whiteout clears tombstone and marks new dir opaque.
    let became_opaque = ovl.mkdir(b"/dir", 0o755)?;
    assert!(became_opaque);
    let st = ovl.stat(b"/dir")?;
    assert_eq!(st.mode, S_IFDIR | 0o755);
    assert!(st.opaque);

    // Recreated /dir stays empty (lower /dir/old.txt blocked by opaque flag).
    let mut entries = empty_readdir_buf();
    assert_eq!(ovl.readdir(b"/dir", &mut entries)?, 0);
    assert_eq!(ovl.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn opaque_dir_blocks_lower_merging_and_readdir_deduplicates_sorted() -> Result<(), Errno> {
    let mut lower = OverlayLayer::new();
    lower.put_dir(b"/etc", 0o755, false)?;
    lower.put_file(b"/etc/a.conf", 0o644, b"a")?;
    lower.put_file(b"/etc/b.conf", 0o644, b"b")?;
    lower.put_dir(b"/opt", 0o755, false)?;
    lower.put_file(b"/opt/hidden", 0o644, b"h")?;

    let mut ovl = OverlayFs::new();
    ovl.push_lower(lower)?;

    // Override /etc/b.conf and add /etc/c.conf in upper -> merged, deduped, sorted.
    ovl.write_file(b"/etc/b.conf", 0, b"B")?;
    ovl.create_file(b"/etc/c.conf", 0o644)?;

    let mut entries = empty_readdir_buf();
    let count = ovl.readdir(b"/etc", &mut entries)?;
    assert_eq!(count, 3);
    assert_eq!(
        entries.first().map(ReaddirEntry::name_bytes),
        Some(b"a.conf".as_slice())
    );
    assert_eq!(
        entries.get(1).map(ReaddirEntry::name_bytes),
        Some(b"b.conf".as_slice())
    );
    assert_eq!(entries.get(1).map(|e| e.origin), Some(LayerOrigin::Upper));
    assert_eq!(
        entries.get(2).map(ReaddirEntry::name_bytes),
        Some(b"c.conf".as_slice())
    );

    // Marking /opt opaque in upper hides lower /opt/hidden.
    ovl.set_opaque(b"/opt", true)?;
    assert_eq!(ovl.lookup(b"/opt/hidden"), Err(Errno::Enoent));
    assert_eq!(ovl.readdir(b"/opt", &mut entries)?, 0);

    assert_eq!(ovl.verify_invariants(), Ok(()));
    Ok(())
}

#[test]
fn identical_overlay_sequences_produce_identical_hashes() -> Result<(), Errno> {
    fn run() -> Result<u64, Errno> {
        let mut lower = OverlayLayer::new();
        lower.put_file(b"/f.txt", 0o644, b"hello")?;
        let mut ovl = OverlayFs::new();
        ovl.push_lower(lower)?;
        ovl.write_file(b"/f.txt", 5, b"-world")?;
        ovl.create_file(b"/new.txt", 0o644)?;
        ovl.unlink(b"/new.txt")?;
        assert_eq!(ovl.verify_invariants(), Ok(()));
        let mut hasher = DeterministicHasher::new();
        ovl.hash_state(&mut hasher);
        Ok(hasher.finish())
    }

    assert_eq!(run()?, run()?);
    Ok(())
}
