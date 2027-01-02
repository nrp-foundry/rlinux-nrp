use ferrux_debugfs::{Debugfs, DebugfsLockdown, ROOT_ID};
use ferrux_types::{Errno, Gid, Uid};

#[test]
fn typed_entries_symlink_and_lookup() {
    let mut dfs: Debugfs<16> = Debugfs::new();
    let root = Uid(0);
    let grp = Gid(0);
    let dir = dfs.create_dir(ROOT_ID, b"tracing", 0o755, root, grp);
    assert!(dir.is_ok());
    let dir_id = dir.unwrap_or(ROOT_ID);

    assert_eq!(dfs.lookup(ROOT_ID, b"tracing"), Ok(dir_id));
    assert_eq!(
        dfs.create_dir(ROOT_ID, b"tracing", 0o755, root, grp),
        Err(Errno::Eexist)
    );

    let u32_id = dfs
        .create_u32(dir_id, b"count", 0o644, root, grp, 7)
        .unwrap_or(ROOT_ID);
    let u64_id = dfs
        .create_u64(dir_id, b"tsc", 0o644, root, grp, 99)
        .unwrap_or(ROOT_ID);
    let bool_id = dfs
        .create_bool(dir_id, b"enabled", 0o644, root, grp, true)
        .unwrap_or(ROOT_ID);
    let blob_id = dfs
        .create_blob(dir_id, b"raw", 0o644, root, grp, b"abc")
        .unwrap_or(ROOT_ID);
    let sym_id = dfs
        .create_symlink(dir_id, b"link", root, grp, b"count")
        .unwrap_or(ROOT_ID);

    assert_eq!(dfs.read_u32(u32_id, root, grp), Ok(7));
    assert_eq!(dfs.write_u32(u32_id, root, grp, 42), Ok(()));
    assert_eq!(dfs.read_u32(u32_id, root, grp), Ok(42));

    assert_eq!(dfs.read_u64(u64_id, root, grp), Ok(99));
    assert_eq!(dfs.write_u64(u64_id, root, grp, 12345), Ok(()));
    assert_eq!(dfs.read_u64(u64_id, root, grp), Ok(12345));

    assert_eq!(dfs.read_bool(bool_id, root, grp), Ok(true));
    assert_eq!(dfs.write_bool(bool_id, root, grp, false), Ok(()));
    assert_eq!(dfs.read_bool(bool_id, root, grp), Ok(false));

    assert_eq!(dfs.read_blob(blob_id, root, grp), Ok(b"abc".as_slice()));
    assert_eq!(dfs.write_blob(blob_id, root, grp, b"xyz123"), Ok(()));
    assert_eq!(dfs.read_blob(blob_id, root, grp), Ok(b"xyz123".as_slice()));

    assert_eq!(dfs.read_symlink(sym_id), Ok(b"count".as_slice()));
    assert_eq!(dfs.read_u64(u32_id, root, grp), Err(Errno::Einval));
    assert_eq!(dfs.verify_invariants(), Ok(()));
}

#[test]
fn dac_permissions_and_lockdown_enforcement() {
    let mut dfs: Debugfs<8> = Debugfs::new();
    let root = Uid(0);
    let user = Uid(1000);
    let grp = Gid(0);
    let id = dfs
        .create_u32(ROOT_ID, b"secret", 0o600, root, grp, 55)
        .unwrap_or(ROOT_ID);

    // Unprivileged denied by mode 0o600; root allowed.
    assert_eq!(dfs.read_u32(id, user, Gid(1000)), Err(Errno::Eacces));
    assert_eq!(dfs.write_u32(id, user, Gid(1000), 1), Err(Errno::Eacces));
    assert_eq!(dfs.read_u32(id, root, grp), Ok(55));

    // LOCKDOWN_DEBUGFS Integrity: writes denied even for root; reads still permitted.
    assert_eq!(dfs.set_lockdown(DebugfsLockdown::Integrity), Ok(()));
    assert_eq!(dfs.read_u32(id, root, grp), Ok(55));
    assert_eq!(dfs.write_u32(id, root, grp, 99), Err(Errno::Eperm));
    assert_eq!(dfs.set_lockdown(DebugfsLockdown::Off), Err(Errno::Eperm));

    // LOCKDOWN_DEBUGFS Confidentiality: both reads and writes denied even for root.
    assert_eq!(dfs.set_lockdown(DebugfsLockdown::Confidentiality), Ok(()));
    assert_eq!(dfs.read_u32(id, root, grp), Err(Errno::Eperm));
    assert_eq!(dfs.write_u32(id, root, grp, 99), Err(Errno::Eperm));
    assert_eq!(
        dfs.set_lockdown(DebugfsLockdown::Integrity),
        Err(Errno::Eperm)
    );
    assert_eq!(dfs.verify_invariants(), Ok(()));
}

#[test]
fn recursive_remove_and_deterministic_hash() {
    let mut dfs: Debugfs<16> = Debugfs::new();
    let root = Uid(0);
    let grp = Gid(0);
    let h0 = dfs.hash_state();

    let dir = dfs
        .create_dir(ROOT_ID, b"sub", 0o755, root, grp)
        .unwrap_or(ROOT_ID);
    let nested = dfs
        .create_dir(dir, b"inner", 0o755, root, grp)
        .unwrap_or(ROOT_ID);
    let _leaf = dfs
        .create_bool(nested, b"flag", 0o644, root, grp, true)
        .unwrap_or(ROOT_ID);
    assert_ne!(dfs.hash_state(), h0);
    assert_eq!(dfs.node_count(), 4);

    assert_eq!(dfs.remove(ROOT_ID), Err(Errno::Eperm));
    assert_eq!(dfs.remove(dir), Err(Errno::Ebusy));
    assert_eq!(dfs.remove_recursive(dir), Ok(3));
    assert_eq!(dfs.node_count(), 1);
    assert_eq!(dfs.verify_invariants(), Ok(()));
}
