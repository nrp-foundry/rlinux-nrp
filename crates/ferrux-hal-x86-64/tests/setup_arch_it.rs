use ferrux_hal_tcb::PhysAddr;
use ferrux_hal_x86_64::{
    BOOT_HEADER_MAGIC, BootParams, E820Entry, E820Table, E820Type, LOW_MEM_RESERVE_END, setup_arch,
};
use ferrux_types::{Errno, PAGE_SIZE};

#[test]
fn setup_arch_valid_handoff_reserves_low_mem_kernel_and_initrd() -> Result<(), Errno> {
    let mut e820 = E820Table::new();
    e820.push(E820Entry::new(0x0000_0000, 0x0400_0000, E820Type::Ram))?; // 64 MiB

    let mut params = BootParams::new(0x0020_0000, 0x0040_0000, b"console=ttyS0 quiet", e820)?;
    params.initrd_start = PhysAddr(0x0100_0000);
    params.initrd_size = 0x0010_0000;
    params.acpi_rsdp = Some(PhysAddr(0x000F_0000));

    let plan = setup_arch(&params)?;
    assert_eq!(plan.cmdline(), b"console=ttyS0 quiet");
    assert_eq!(plan.max_pfn, 0x0400_0000 / PAGE_SIZE);
    assert_eq!(plan.acpi_rsdp, Some(PhysAddr(0x000F_0000)));
    assert_eq!(
        plan.initrd_range,
        Some((PhysAddr(0x0100_0000), 0x0010_0000))
    );

    // 64 MiB - 1 MiB (low) - 2 MiB (kernel) - 1 MiB (initrd) = 60 MiB usable.
    assert_eq!(plan.usable_ram_bytes, 60 * 1024 * 1024);

    // Allocations must skip reserved low memory and kernel range.
    let alloc = plan.e820.find_usable_region(0, PAGE_SIZE, PAGE_SIZE);
    assert_eq!(alloc, Some(PhysAddr(LOW_MEM_RESERVE_END)));

    let post_kernel = plan
        .e820
        .find_usable_region(0x0020_0000, PAGE_SIZE, PAGE_SIZE);
    assert_eq!(post_kernel, Some(PhysAddr(0x0040_0000)));
    plan.verify_invariants()?;
    Ok(())
}

#[test]
fn e820_sanitize_resolves_overlaps_and_coalesces_adjacent_ram() -> Result<(), Errno> {
    let mut e820 = E820Table::new();
    // Out-of-order, adjacent, zero-size, and overlapping entries.
    e820.push(E820Entry::new(0x0020_0000, 0x0020_0000, E820Type::Ram))?;
    e820.push(E820Entry::new(0x0010_0000, 0x0010_0000, E820Type::Ram))?;
    e820.push(E820Entry::new(0x0018_0000, 0x0004_0000, E820Type::Acpi))?;
    e820.push(E820Entry::new(0x0019_0000, 0x0001_0000, E820Type::Reserved))?;
    e820.push(E820Entry::new(0x0050_0000, 0, E820Type::Ram))?;

    e820.sanitize()?;
    // Expected segments:
    // [0x100000, 0x180000) Ram
    // [0x180000, 0x190000) Acpi
    // [0x190000, 0x1a0000) Reserved (beats Acpi)
    // [0x1a0000, 0x1c0000) Acpi
    // [0x1c0000, 0x400000) Ram (coalesced across 0x200000)
    assert_eq!(e820.len(), 5);
    assert_eq!(
        e820.get(0),
        Some(E820Entry::new(0x0010_0000, 0x0008_0000, E820Type::Ram))
    );
    assert_eq!(
        e820.get(1),
        Some(E820Entry::new(0x0018_0000, 0x0001_0000, E820Type::Acpi))
    );
    assert_eq!(
        e820.get(2),
        Some(E820Entry::new(0x0019_0000, 0x0001_0000, E820Type::Reserved))
    );
    assert_eq!(
        e820.get(3),
        Some(E820Entry::new(0x001A_0000, 0x0002_0000, E820Type::Acpi))
    );
    assert_eq!(
        e820.get(4),
        Some(E820Entry::new(0x001C_0000, 0x0024_0000, E820Type::Ram))
    );
    e820.verify_invariants()?;
    Ok(())
}

#[test]
fn setup_arch_rejects_bad_magic_old_protocol_and_overflow() -> Result<(), Errno> {
    let mut e820 = E820Table::new();
    e820.push(E820Entry::new(0, 0x0200_0000, E820Type::Ram))?;
    let base = BootParams::new(0x0020_0000, 0x0030_0000, b"", e820)?;

    let mut bad_magic = base.clone();
    bad_magic.magic = BOOT_HEADER_MAGIC ^ 1;
    assert_eq!(setup_arch(&bad_magic), Err(Errno::Einval));

    let mut old_proto = base.clone();
    old_proto.protocol_version = 0x0199;
    assert_eq!(setup_arch(&old_proto), Err(Errno::Einval));

    let mut bad_kernel = base.clone();
    bad_kernel.kernel_end = bad_kernel.kernel_start;
    assert_eq!(setup_arch(&bad_kernel), Err(Errno::Einval));

    let mut overflow_e820 = E820Table::new();
    overflow_e820.push(E820Entry::new(u64::MAX - 10, 100, E820Type::Ram))?;
    let overflow_params = BootParams::new(0x0020_0000, 0x0030_0000, b"", overflow_e820)?;
    assert_eq!(setup_arch(&overflow_params), Err(Errno::Eoverflow));
    Ok(())
}

#[test]
fn setup_arch_returns_enomem_when_no_usable_ram_remains() -> Result<(), Errno> {
    let mut e820 = E820Table::new();
    e820.push(E820Entry::new(0, 0x0020_0000, E820Type::Ram))?;
    // Low 1 MiB + kernel [0x100000, 0x200000) consumes all available RAM.
    let params = BootParams::new(0x0010_0000, 0x0020_0000, b"", e820)?;
    assert_eq!(setup_arch(&params), Err(Errno::Enomem));
    Ok(())
}

#[test]
fn setup_arch_hash_is_deterministic_across_entry_order() -> Result<(), Errno> {
    let mut t1 = E820Table::new();
    t1.push(E820Entry::new(0x0000_0000, 0x0100_0000, E820Type::Ram))?;
    t1.push(E820Entry::new(0x0100_0000, 0x0100_0000, E820Type::Ram))?;
    t1.push(E820Entry::new(0x0080_0000, 0x0001_0000, E820Type::Reserved))?;

    let mut t2 = E820Table::new();
    t2.push(E820Entry::new(0x0080_0000, 0x0001_0000, E820Type::Reserved))?;
    t2.push(E820Entry::new(0x0100_0000, 0x0100_0000, E820Type::Ram))?;
    t2.push(E820Entry::new(0x0000_0000, 0x0100_0000, E820Type::Ram))?;

    let p1 = setup_arch(&BootParams::new(0x0020_0000, 0x0030_0000, b"ro", t1)?)?;
    let p2 = setup_arch(&BootParams::new(0x0020_0000, 0x0030_0000, b"ro", t2)?)?;
    assert_eq!(p1.hash_state(), p2.hash_state());
    Ok(())
}
