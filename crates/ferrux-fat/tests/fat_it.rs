use ferrux_fat::{
    ATTR_ARCHIVE, ATTR_LFN, BOOT_SECTOR_SIZE, Bpb, DIR_ENTRY_SIZE, DirEntry, FAT_ENTRY_BAD,
    FAT_ENTRY_EOC, FatTable, FatVolume, LFN_LAST_LONG_ENTRY, parse_dir_entries, sfn_checksum,
};
use ferrux_types::Errno;

fn make_valid_fat32_bpb() -> [u8; BOOT_SECTOR_SIZE] {
    let mut s = [0u8; BOOT_SECTOR_SIZE];
    s[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes_per_sector
    s[13] = 8; // sectors_per_cluster
    s[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved_sectors
    s[16] = 2; // num_fats
    s[17..19].copy_from_slice(&0u16.to_le_bytes()); // root_entry_count (0 for FAT32)
    s[21] = 0xF8; // media
    s[22..24].copy_from_slice(&0u16.to_le_bytes()); // fat_size_16 (0 for FAT32)
    s[32..36].copy_from_slice(&600_000u32.to_le_bytes()); // total_sectors_32
    s[36..40].copy_from_slice(&512u32.to_le_bytes()); // fat_size_32
    s[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster
    s[48..50].copy_from_slice(&1u16.to_le_bytes()); // fs_info_sector
    s[50..52].copy_from_slice(&6u16.to_le_bytes()); // backup_boot_sector
    s[510..512].copy_from_slice(&0xAA55u16.to_le_bytes());
    s
}

#[test]
fn bpb_parse_and_bounds_validation() -> Result<(), Errno> {
    let raw = make_valid_fat32_bpb();
    let bpb = Bpb::parse(&raw)?;
    assert_eq!(bpb.bytes_per_sector, 512);
    assert_eq!(bpb.sectors_per_cluster, 8);
    assert_eq!(bpb.cluster_bytes(), 4096);
    assert_eq!(bpb.first_data_sector, 32 + 2 * 512);
    assert!(bpb.meets_fat32_cluster_threshold());
    assert_eq!(bpb.cluster_to_sector(2)?, 1056);
    assert_eq!(bpb.cluster_to_sector(1), Err(Errno::Einval));

    // Corrupt boot signature.
    let mut bad_sig = raw;
    bad_sig[510] = 0x00;
    assert_eq!(Bpb::parse(&bad_sig), Err(Errno::Einval));

    // Non-power-of-two sectors_per_cluster.
    let mut bad_spc = raw;
    bad_spc[13] = 3;
    assert_eq!(Bpb::parse(&bad_spc), Err(Errno::Einval));

    // Root cluster out of bounds.
    let mut bad_root = raw;
    bad_root[44..48].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(Bpb::parse(&bad_root), Err(Errno::Einval));
    Ok(())
}

#[test]
fn fat_chain_loop_detection_and_alloc_free() -> Result<(), Errno> {
    let mut fat: FatTable<16> = FatTable::new();
    assert_eq!(fat.free_cluster_count(), 14);

    let head = fat.alloc_chain(3)?;
    assert_eq!(fat.free_cluster_count(), 11);
    let mut chain = [0u32; 16];
    let len = fat.follow_chain(head, &mut chain)?;
    assert_eq!(len, 3);

    // Inject a cycle: last -> head -> must return Err(Errno::Eloop).
    let last = chain[2];
    fat.set_entry(last, head)?;
    assert_eq!(fat.follow_chain(head, &mut chain), Err(Errno::Eloop));
    assert_eq!(fat.free_chain(head), Err(Errno::Eloop));

    // Restore EOC and free cleanly.
    fat.set_entry(last, FAT_ENTRY_EOC)?;
    assert_eq!(fat.free_chain(head)?, 3);
    assert_eq!(fat.free_cluster_count(), 14);

    // Bad cluster marker returns EIO during traversal.
    let bad = fat.alloc_cluster()?;
    fat.set_entry(bad, FAT_ENTRY_BAD)?;
    assert_eq!(fat.follow_chain(bad, &mut chain), Err(Errno::Eio));
    fat.verify_invariants()?;
    Ok(())
}

#[test]
fn sfn_and_lfn_directory_entry_parsing() -> Result<(), Errno> {
    let mut buf = [0u8; DIR_ENTRY_SIZE * 4];
    let raw_sfn: [u8; 11] = *b"HELLO~1 TXT";
    let cksum = sfn_checksum(&raw_sfn);

    // Entry 0: LFN entry (single entry containing "hello_wor.txt").
    let mut lfn = [0u8; DIR_ENTRY_SIZE];
    lfn[0] = LFN_LAST_LONG_ENTRY | 1;
    lfn[11] = ATTR_LFN;
    lfn[13] = cksum;
    let chars = "hello_wor.txt";
    let offsets = [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for (off, ch) in offsets.into_iter().zip(chars.bytes()) {
        let bytes = u16::from(ch).to_le_bytes();
        if let Some(dst) = lfn.get_mut(off..off.saturating_add(2)) {
            dst.copy_from_slice(&bytes);
        }
    }
    buf[0..DIR_ENTRY_SIZE].copy_from_slice(&lfn);

    // Entry 1: Matching SFN entry.
    let mut sfn = [0u8; DIR_ENTRY_SIZE];
    sfn[0..11].copy_from_slice(&raw_sfn);
    sfn[11] = ATTR_ARCHIVE;
    sfn[20..22].copy_from_slice(&0u16.to_le_bytes()); // cluster hi
    sfn[26..28].copy_from_slice(&5u16.to_le_bytes()); // cluster lo
    sfn[28..32].copy_from_slice(&123u32.to_le_bytes()); // file size
    buf[DIR_ENTRY_SIZE..DIR_ENTRY_SIZE * 2].copy_from_slice(&sfn);

    // Entry 2: Plain 8.3 SFN entry without LFN.
    let mut plain = [0u8; DIR_ENTRY_SIZE];
    plain[0..11].copy_from_slice(b"README  MD ");
    plain[11] = ATTR_ARCHIVE;
    plain[26..28].copy_from_slice(&6u16.to_le_bytes());
    plain[28..32].copy_from_slice(&42u32.to_le_bytes());
    buf[DIR_ENTRY_SIZE * 2..DIR_ENTRY_SIZE * 3].copy_from_slice(&plain);

    let mut out = [DirEntry::default(); 4];
    let n = parse_dir_entries(&buf, &mut out)?;
    assert_eq!(n, 2);
    assert!(out[0].used_lfn);
    assert_eq!(out[0].name(), b"hello_wor.txt");
    assert_eq!(out[0].first_cluster, 5);
    assert_eq!(out[0].file_size, 123);
    assert!(!out[1].used_lfn);
    assert_eq!(out[1].name(), b"README.MD");
    assert_eq!(out[1].first_cluster, 6);
    assert_eq!(out[1].file_size, 42);
    Ok(())
}

#[test]
fn volume_read_write_truncate_delete_and_hash() -> Result<(), Errno> {
    let mut vol: FatVolume<16, 8> = FatVolume::new();
    let payload = b"0123456789ABCDEF"; // 16 bytes -> 2 clusters of 8 bytes.

    let (head, size) = vol.write_file(0, 0, 0, payload)?;
    assert_eq!(size, 16);
    assert_eq!(vol.fat.free_cluster_count(), 12);

    let mut readback = [0u8; 16];
    assert_eq!(vol.read_file(head, size, 0, &mut readback)?, 16);
    assert_eq!(&readback, payload);

    // Shrink to 5 bytes -> frees second cluster.
    let (head2, size2) = vol.truncate_file(head, size, 5)?;
    assert_eq!(head2, head);
    assert_eq!(size2, 5);
    assert_eq!(vol.fat.free_cluster_count(), 13);

    let mut short = [0u8; 8];
    assert_eq!(vol.read_file(head2, size2, 0, &mut short)?, 5);
    assert_eq!(&short[..5], b"01234");

    // Hash changes deterministically on delete.
    let h_before = vol.hash_state();
    assert_eq!(vol.delete_file(head2)?, 1);
    assert_eq!(vol.fat.free_cluster_count(), 14);
    assert_ne!(vol.hash_state(), h_before);
    vol.verify_invariants()?;
    Ok(())
}
