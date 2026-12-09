//! One legacy VT-d domain in the pinned q35 profile.

const BASE: u64 = 0xfed9_0000;
const PAGE_BYTES: u64 = 4096;
const PAGE_WORDS: usize = 512;
const TABLE_PAGES: usize = 5;
const LOW_LIMIT: u64 = 1 << 32;
const POLL_LIMIT: usize = 1024;

const VER: usize = 0x00;
const CAP: usize = 0x08;
const ECAP: usize = 0x10;
const GCMD: usize = 0x18;
const GSTS: usize = 0x1c;
const RTADDR: usize = 0x20;
const CCMD: usize = 0x28;
const FSTS: usize = 0x34;
const FECTL: usize = 0x38;
const IOTLB: usize = 0xf8;

const TE: u32 = 1 << 31;
const SRTP: u32 = 1 << 30;
const READY: u32 = TE | SRTP;
const INV: u64 = 1 << 63;
const CONTEXT_GLOBAL: u64 = 1 << 61;
const CONTEXT_ACTUAL_MASK: u64 = 3 << 59;
const CONTEXT_ACTUAL_GLOBAL: u64 = 1 << 59;
const IOTLB_GLOBAL: u64 = 1 << 60;
const IOTLB_ACTUAL_MASK: u64 = 3 << 57;
const IOTLB_ACTUAL_GLOBAL: u64 = 1 << 57;
#[cfg(any(io02_nvme_dma_revoke, test))]
const IOTLB_COMPLETED_GLOBAL: u64 = IOTLB_GLOBAL | IOTLB_ACTUAL_GLOBAL;

// VT-d legacy root and context entries occupy two qwords each. The three
// second-level paging structures use one qword per entry.
#[repr(C, align(4096))]
struct Tables([u64; PAGE_WORDS * TABLE_PAGES]);

#[cfg(all(io02_nvme_dma_test, not(test)))]
static mut ACTIVE_TABLES: Tables = Tables::empty();

impl Tables {
    const fn empty() -> Self {
        Self([0; PAGE_WORDS * TABLE_PAGES])
    }

    fn build(
        &mut self,
        root: u64,
        asq: u64,
        acq: u64,
        image: core::ops::Range<u64>,
    ) -> Result<(), &'static str> {
        let table_end = owned_end(root, TABLE_PAGES as u64 * PAGE_BYTES, &image)?;
        let asq_end = owned_end(asq, PAGE_BYTES, &image)?;
        let acq_end = owned_end(acq, PAGE_BYTES, &image)?;
        if asq == acq || (asq < table_end && root < asq_end) || (acq < table_end && root < acq_end) {
            return Err("vtd-page-alias");
        }

        self.0.fill(0);
        self.0[2] = (root + PAGE_BYTES) | 1; // Bus 1 only.
        self.0[PAGE_WORDS] = (root + 2 * PAGE_BYTES) | 1; // Devfn 0, multilevel translation.
        self.0[PAGE_WORDS + 1] = 0x101; // Domain 1, adjusted width encoding 1.
        self.0[2 * PAGE_WORDS] = (root + 3 * PAGE_BYTES) | 3;
        self.0[3 * PAGE_WORDS + 8] = (root + 4 * PAGE_BYTES) | 3;
        self.0[4 * PAGE_WORDS] = asq | 1; // IOVA 0x01000000, device read only.
        self.0[4 * PAGE_WORDS + 1] = acq | 2; // IOVA 0x01001000, device write only.
        Ok(())
    }

    #[cfg(any(all(io02_nvme_dma_test, not(io02_nvme_block_read)), test))]
    fn build_dma_test(
        &mut self,
        root: u64,
        asq: u64,
        acq: u64,
        data: u64,
        denied: bool,
        image: core::ops::Range<u64>,
    ) -> Result<(), &'static str> {
        let data_end = owned_end(data, PAGE_BYTES, &image)?;
        let table_end = owned_end(root, TABLE_PAGES as u64 * PAGE_BYTES, &image)?;
        if data == asq || data == acq || (data < table_end && root < data_end) {
            return Err("vtd-data-page-alias");
        }
        self.build(root, asq, acq, image)?;
        // The denied arm keeps the same target but removes device-write access.
        self.0[4 * PAGE_WORDS + 2] = data | if denied { 1 } else { 2 };
        Ok(())
    }

    #[cfg(any(io02_nvme_block_read, test))]
    fn build_block_read(
        &mut self, root: u64, pages: [u64; 6], image: core::ops::Range<u64>,
    ) -> Result<(), &'static str> {
        let table_end = owned_end(root, TABLE_PAGES as u64 * PAGE_BYTES, &image)?;
        // Validate the complete set before changing any table. Equal-sized,
        // aligned pages overlap only when their starting addresses are equal.
        for (index, page) in pages.iter().enumerate() {
            let end = owned_end(*page, PAGE_BYTES, &image)?;
            if (*page < table_end && root < end) || pages[..index].contains(page) {
                return Err("vtd-block-page-alias");
            }
        }
        self.build(root, pages[0], pages[1], image)?;
        for (index, page) in pages.into_iter().enumerate().skip(2) {
            self.0[4 * PAGE_WORDS + index] = page | if index == 3 { 1 } else { 2 };
        }
        Ok(())
    }

    #[cfg(any(io02_nvme_dma_revoke, test))]
    fn dma_geometry_matches(&self, root: u64, asq: u64, acq: u64, payload: u64) -> bool {
        self.0.iter().enumerate().all(|(index, entry)| *entry == match index {
            2 => root + PAGE_BYTES | 1,
            PAGE_WORDS => root + 2 * PAGE_BYTES | 1,
            513 => 0x101,
            1024 => root + 3 * PAGE_BYTES | 3,
            1544 => root + 4 * PAGE_BYTES | 3,
            2048 => asq | 1,
            2049 => acq | 2,
            2050 => payload,
            _ => 0,
        })
    }
}

fn owned_end(
    start: u64,
    bytes: u64,
    image: &core::ops::Range<u64>,
) -> Result<u64, &'static str> {
    let end = start.checked_add(bytes).ok_or("vtd-page-overflow")?;
    if start == 0 || start & (PAGE_BYTES - 1) != 0 || start < image.start
        || end > image.end || end > LOW_LIMIT
    {
        return Err("vtd-page-ownership");
    }
    Ok(end)
}

trait Registers {
    fn read32(&self, offset: usize) -> u32;
    fn read64(&self, offset: usize) -> u64;
    fn write32(&mut self, offset: usize, value: u32);
    fn write64(&mut self, offset: usize, value: u64);
}

#[derive(Debug, PartialEq, Eq)]
struct Observation {
    active: bool,
    root: u64,
    gsts: u32,
}

fn wait_for(
    mut observed: impl FnMut() -> bool,
    reason: &'static str,
) -> Result<(), &'static str> {
    for _ in 0..POLL_LIMIT {
        if observed() {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(reason)
}

fn configure(
    registers: &mut impl Registers,
    prepare_tables: impl FnOnce() -> Result<u64, &'static str>,
) -> Result<Observation, &'static str> {
    let cap = registers.read64(CAP);
    let sagaw = (cap >> 8) & 0x1f;
    // Pin VER and the q35 legacy register layout. ECAP advertises queued
    // invalidation and passthrough capability, neither of which is enabled.
    // Require no write-buffer-flush requirement and one primary fault record.
    if registers.read32(VER) != 0x10 || registers.read64(ECAP) != 0xf42
        || (cap >> 16) & 0x3f != 38 || (cap >> 24) & 0x3ff != 0x22
        || (cap >> 40) & 0xff != 0 || cap & (1 << 4) != 0
        || !matches!(sagaw, 0 | 2)
    {
        return Err("vtd-capability-profile");
    }
    let gsts = registers.read32(GSTS);
    let root = registers.read64(RTADDR);
    if gsts != 0 || root != 0 || registers.read32(FSTS) != 0
        || registers.read32(FECTL) != 1 << 31
        || registers.read64(CCMD) & INV != 0 || registers.read64(IOTLB) & INV != 0
    {
        return Err("vtd-initial-state");
    }
    // QEMU with dma-translation=off advertises no second-level widths. This
    // control must refuse before building tables or programming registers.
    if sagaw == 0 {
        return Ok(Observation { active: false, root, gsts });
    }

    let root = prepare_tables()?;
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    registers.write64(RTADDR, root);
    if registers.read64(RTADDR) != root {
        return Err("vtd-root-readback");
    }
    registers.write32(GCMD, SRTP);
    wait_for(|| registers.read32(GSTS) == SRTP, "vtd-root-latch")?;

    registers.write64(CCMD, INV | CONTEXT_GLOBAL);
    wait_for(|| registers.read64(CCMD) & INV == 0, "vtd-context-invalidate-timeout")?;
    if registers.read64(CCMD) & CONTEXT_ACTUAL_MASK != CONTEXT_ACTUAL_GLOBAL {
        return Err("vtd-context-invalidate-result");
    }
    registers.write64(IOTLB, INV | IOTLB_GLOBAL);
    wait_for(|| registers.read64(IOTLB) & INV == 0, "vtd-iotlb-invalidate-timeout")?;
    if registers.read64(IOTLB) & IOTLB_ACTUAL_MASK != IOTLB_ACTUAL_GLOBAL {
        return Err("vtd-iotlb-invalidate-result");
    }

    registers.write32(GCMD, TE);
    wait_for(|| registers.read32(GSTS) == READY, "vtd-enable-timeout")?;
    let gsts = registers.read32(GSTS);
    if gsts != READY || registers.read64(RTADDR) != root || registers.read32(FSTS) != 0 {
        return Err("vtd-final-readback");
    }
    // Keep the live tables and translation until the VM exits. If any wait
    // failed, the caller halts with BME still off and the pages retained.
    Ok(Observation { active: true, root, gsts })
}

#[cfg(any(io02_nvme_dma_revoke, test))]
fn update_payload(
    registers: &mut impl Registers,
    tables: &mut Tables,
    root: u64,
    asq: u64,
    acq: u64,
    data: u64,
    revoked: bool,
    image: core::ops::Range<u64>,
) -> Result<u64, &'static str> {
    let table_end = owned_end(root, TABLE_PAGES as u64 * PAGE_BYTES, &image)?;
    for page in [asq, acq, data] {
        let end = owned_end(page, PAGE_BYTES, &image)?;
        if page < table_end && root < end { return Err("vtd-update-page-alias"); }
    }
    if asq == acq || data == asq || data == acq {
        return Err("vtd-update-page-alias");
    }
    if !tables.dma_geometry_matches(root, asq, acq, data | 2)
        || registers.read64(RTADDR) != root || registers.read32(GSTS) != READY
        || registers.read32(FSTS) != 0 || registers.read32(FECTL) != 1 << 31
        || registers.read64(CCMD) & INV != 0 || registers.read64(IOTLB) & INV != 0
    {
        return Err("vtd-update-initial-state");
    }
    let payload = if revoked { 0 } else { data | 2 };
    // SAFETY: the caller has stopped BME after completion. Change only the
    // payload leaf; root, context, queue mappings and all pages stay live.
    unsafe { core::ptr::addr_of_mut!(tables.0[4 * PAGE_WORDS + 2]).write_volatile(payload) };
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    registers.write64(IOTLB, INV | IOTLB_GLOBAL);
    wait_for(|| registers.read64(IOTLB) & INV == 0, "vtd-update-invalidate-timeout")?;
    let iotlb = registers.read64(IOTLB);
    if iotlb != IOTLB_COMPLETED_GLOBAL {
        return Err("vtd-update-invalidate-result");
    }
    if !tables.dma_geometry_matches(root, asq, acq, payload)
        || registers.read64(RTADDR) != root || registers.read32(GSTS) != READY
        || registers.read32(FSTS) != 0 || registers.read32(FECTL) != 1 << 31
    {
        return Err("vtd-update-final-state");
    }
    // Even on failure no leaf is restored, and no table/page is released.
    Ok(iotlb)
}

#[cfg(not(test))]
struct Mmio(usize);

#[cfg(not(test))]
impl Registers for Mmio {
    fn read32(&self, offset: usize) -> u32 {
        // SAFETY: run admitted and mapped the sole pinned register page.
        unsafe { core::ptr::without_provenance::<u32>(self.0 + offset).read_volatile() }
    }

    fn read64(&self, offset: usize) -> u64 {
        // SAFETY: the whitelisted qword offsets are aligned in that page.
        unsafe { core::ptr::without_provenance::<u64>(self.0 + offset).read_volatile() }
    }

    fn write32(&mut self, offset: usize, value: u32) {
        // SAFETY: this image owns the admitted remapper after firmware exit.
        unsafe { core::ptr::without_provenance_mut::<u32>(self.0 + offset).write_volatile(value) }
    }

    fn write64(&mut self, offset: usize, value: u64) {
        // SAFETY: the whitelisted qword offsets are aligned in that page.
        unsafe { core::ptr::without_provenance_mut::<u64>(self.0 + offset).write_volatile(value) }
    }
}

#[cfg(all(not(test), not(io02_nvme_dma_test)))]
pub fn run(handoff: &crate::uefi::Handoff, asq: u64, acq: u64) -> Result<(), &'static str> {
    static mut TABLES: Tables = Tables::empty();
    let base = handoff.vtd_base.filter(|base| *base == BASE).ok_or("vtd-mmio-profile")?;
    // SAFETY: the sole BSP already owns CR3 and validated the handoff.
    unsafe { crate::cpu::prepare_vtd_mmio(handoff, base) }?;
    let result = configure(&mut Mmio(base as usize), || {
        let tables = core::ptr::addr_of_mut!(TABLES);
        let root = tables.addr() as u64;
        // SAFETY: called once on the sole BSP, before publishing RTADDR.
        let tables = unsafe { &mut *tables };
        tables.build(root, asq, acq, handoff.image.start..handoff.image.end)?;
        Ok(root)
    })?;
    let status = if result.active { "ready" } else { "blocked" };
    let Observation { root, gsts, .. } = result;
    crate::diagnostics::print(format_args!(
        "TESSRYN_IO02_VTD status={status} base={base:#010x} sid=0x0100 root={root:#018x} gsts={gsts:#010x} bme=0\n"
    ));
    Ok(())
}

#[cfg(all(io02_nvme_dma_test, not(io02_nvme_block_read), not(test)))]
pub fn activate_dma_test(
    handoff: &crate::uefi::Handoff,
    asq: u64,
    acq: u64,
    data: u64,
    denied: bool,
) -> Result<u64, &'static str> {
    let base = handoff.vtd_base.filter(|base| *base == BASE).ok_or("vtd-mmio-profile")?;
    // SAFETY: the sole BSP owns this admitted remapper page and its live CR3.
    unsafe { crate::cpu::prepare_vtd_mmio(handoff, base) }?;
    let result = configure(&mut Mmio(base as usize), || {
        let tables = core::ptr::addr_of_mut!(ACTIVE_TABLES);
        let root = tables.addr() as u64;
        // SAFETY: this image invokes the probe once, before enabling BME.
        unsafe { &mut *tables }.build_dma_test(
            root, asq, acq, data, denied, handoff.image.start..handoff.image.end,
        )?;
        Ok(root)
    })?;
    if !result.active {
        return Err("dma-vtd-translation-unavailable");
    }
    crate::diagnostics::print(format_args!(
        "TESSRYN_IO02_VTD status=ready base={base:#010x} sid=0x0100 root={:#018x} gsts={:#010x} bme=0\n",
        result.root, result.gsts,
    ));
    Ok(result.root)
}

#[cfg(all(io02_nvme_block_read, not(test)))]
pub fn activate_block_read(
    handoff: &crate::uefi::Handoff, pages: [u64; 6],
) -> Result<u64, &'static str> {
    let base = handoff.vtd_base.filter(|base| *base == BASE).ok_or("vtd-mmio-profile")?;
    // SAFETY: this one-shot BSP image owns the admitted remapper and CR3.
    unsafe { crate::cpu::prepare_vtd_mmio(handoff, base) }?;
    let result = configure(&mut Mmio(base as usize), || {
        let tables = core::ptr::addr_of_mut!(ACTIVE_TABLES);
        let root = tables.addr() as u64;
        // SAFETY: all tables remain static and device-inaccessible through exit.
        unsafe { &mut *tables }.build_block_read(root, pages, handoff.image.start..handoff.image.end)?;
        Ok(root)
    })?;
    if !result.active { return Err("read-vtd-translation-unavailable"); }
    crate::diagnostics::print(format_args!(
        "TESSRYN_IO02_VTD status=ready base={base:#010x} sid=0x0100 root={:#018x} gsts={:#010x} bme=0\n",
        result.root, result.gsts,
    ));
    Ok(result.root)
}

/// Update the single payload leaf of this image's already active test domain.
///
/// SAFETY: the sole BSP must have observed the first command's completion,
/// cleared the admitted endpoint's BME bit and verified its readback. It must
/// retain all pages and keep BME off if any validation or invalidation fails.
#[cfg(all(io02_nvme_dma_revoke, not(test)))]
pub unsafe fn update_dma_test_payload(
    handoff: &crate::uefi::Handoff,
    root: u64,
    asq: u64,
    acq: u64,
    data: u64,
    revoked: bool,
) -> Result<u64, &'static str> {
    let tables = core::ptr::addr_of_mut!(ACTIVE_TABLES);
    if root != tables.addr() as u64 || handoff.vtd_base != Some(BASE) {
        return Err("vtd-update-domain-ownership");
    }
    // SAFETY: this one-shot BSP experiment owns this exact static; no Rust
    // reference survives activation, and the device has no mapping to it.
    update_payload(&mut Mmio(BASE as usize), unsafe { &mut *tables }, root, asq, acq,
                   data, revoked, handoff.image.start..handoff.image.end)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: u64 = 0x120_000;
    const ASQ: u64 = 0x130_000;
    const ACQ: u64 = 0x131_000;

    #[test]
    fn only_one_requester_and_two_least_privilege_leaves_are_present() {
        assert_eq!(BASE, 0xfed9_0000);
        assert_eq!(core::mem::size_of::<Tables>(), 5 * 4096);
        assert_eq!(core::mem::align_of::<Tables>(), 4096);
        let mut tables = Tables::empty();
        tables.0.fill(u64::MAX);
        tables.build(ROOT, ASQ, ACQ, 0x100_000..0x200_000).unwrap();
        let populated: Vec<_> = tables.0.into_iter().enumerate().filter(|(_, value)| *value != 0).collect();
        assert_eq!(populated, [
            (2, 0x121_001),
            (512, 0x122_001),
            (513, 0x101),
            (1024, 0x123_003),
            (1544, 0x124_003),
            (2048, 0x130_001),
            (2049, 0x131_002),
        ]);
    }

    #[test]
    fn block_read_maps_exactly_six_directional_pages_and_refuses_every_alias_before_mutation() {
        let pages = [ASQ, ACQ, ACQ + PAGE_BYTES, ACQ + 2 * PAGE_BYTES,
                     ACQ + 3 * PAGE_BYTES, ACQ + 4 * PAGE_BYTES];
        let mut tables = Tables::empty();
        tables.build_block_read(ROOT, pages, 0x100_000..0x200_000).unwrap();
        let leaves = &tables.0[4 * PAGE_WORDS..];
        assert_eq!(&leaves[..6], &[pages[0] | 1, pages[1] | 2, pages[2] | 2,
                                 pages[3] | 1, pages[4] | 2, pages[5] | 2]);
        assert!(leaves[6..].iter().all(|entry| *entry == 0));
        for index in 0..6 {
            for alias in [ROOT, ROOT + 4 * PAGE_BYTES, pages[(index + 1) % 6],
                          pages[index] + 1, 0x200_000, u64::MAX & !4095] {
                let mut invalid = pages;
                invalid[index] = alias;
                let mut tables = Tables::empty();
                tables.0.fill(0x55aa);
                assert!(tables.build_block_read(ROOT, invalid, 0x100_000..0x200_000).is_err());
                assert!(tables.0.iter().all(|entry| *entry == 0x55aa));
            }
        }
    }

    #[test]
    fn dma_target_adds_only_the_case_specific_leaf_and_refuses_aliases() {
        const DATA: u64 = ACQ + PAGE_BYTES;
        for denied in [false, true] {
            let mut tables = Tables::empty();
            tables.build_dma_test(ROOT, ASQ, ACQ, DATA, denied, 0x100_000..0x200_000).unwrap();
            assert_eq!(tables.0[4 * PAGE_WORDS + 2], DATA | if denied { 1 } else { 2 });
            tables.0[4 * PAGE_WORDS + 2] = 0;
            let mut reference = Tables::empty();
            reference.build(ROOT, ASQ, ACQ, 0x100_000..0x200_000).unwrap();
            assert_eq!(tables.0, reference.0);
        }
        for data in [ROOT, ROOT + 4 * PAGE_BYTES, ASQ, ACQ, DATA + 1, 0x200_000] {
            let mut tables = Tables::empty();
            assert!(tables.build_dma_test(ROOT, ASQ, ACQ, data, false, 0x100_000..0x200_000).is_err());
            assert!(tables.0.iter().all(|entry| *entry == 0));
        }
    }

    #[test]
    fn rejects_aliases_bad_alignment_and_non_image_pages_before_table_changes() {
        let mut tables = Tables::empty();
        let image = 0x100_000..0x200_000;
        for (root, asq, acq) in [
            (0, ASQ, ACQ),
            (ROOT + 1, ASQ, ACQ),
            (ROOT, ASQ, ACQ - 1),
            (ROOT, ASQ, ASQ),
            (ROOT, ROOT + 4096, ACQ),
            (ROOT, ASQ, ROOT + 4 * 4096),
            (0x1fc_000, ASQ, ACQ),
            (ROOT, ASQ, image.end),
            (u64::MAX & !0xfff, ASQ, ACQ),
        ] {
            assert!(tables.build(root, asq, acq, image.clone()).is_err());
            assert!(tables.0.iter().all(|entry| *entry == 0));
        }
        assert!(tables.build(LOW_LIMIT, ASQ, ACQ, 0x100_000..LOW_LIMIT + 0x5000).is_err());
    }

    #[derive(Default)]
    struct Fake {
        sagaw: u64,
        root: u64,
        gsts: u32,
        fault: u32,
        context: u64,
        iotlb: u64,
        iotlb_result: Option<u64>,
        writes: Vec<(usize, u64)>,
        stall: Option<usize>,
    }

    impl Registers for Fake {
        fn read32(&self, offset: usize) -> u32 {
            match offset {
                VER => 0x10,
                GSTS => self.gsts,
                FSTS => self.fault,
                FECTL => 1 << 31,
                _ => panic!("unexpected dword read"),
            }
        }

        fn read64(&self, offset: usize) -> u64 {
            match offset {
                CAP => (0x22 << 24) | (38 << 16) | (self.sagaw << 8),
                ECAP => 0xf42,
                RTADDR => self.root,
                CCMD => self.context,
                IOTLB => self.iotlb,
                _ => panic!("unexpected qword read"),
            }
        }

        fn write32(&mut self, offset: usize, value: u32) {
            assert_eq!(offset, GCMD);
            self.writes.push((offset, value.into()));
            self.gsts |= match value {
                SRTP => SRTP,
                TE if self.stall == Some(GCMD) => 0,
                TE => TE,
                _ => panic!("unexpected global command"),
            };
        }

        fn write64(&mut self, offset: usize, value: u64) {
            self.writes.push((offset, value));
            match offset {
                RTADDR if self.stall == Some(RTADDR) => (),
                RTADDR => self.root = value,
                CCMD => self.context = if self.stall == Some(CCMD) { value } else { CONTEXT_ACTUAL_GLOBAL },
                IOTLB => self.iotlb = if self.stall == Some(IOTLB) { value }
                    else { self.iotlb_result.unwrap_or(IOTLB_COMPLETED_GLOBAL) },
                _ => panic!("unexpected qword write"),
            }
        }
    }

    #[test]
    fn unsupported_profile_refuses_without_preparing_tables_or_writing() {
        let mut registers = Fake::default();
        assert_eq!(
            configure(&mut registers, || panic!("blocked path must not prepare tables")),
            Ok(Observation { active: false, root: 0, gsts: 0 }),
        );
        assert!(registers.writes.is_empty());
    }

    #[test]
    fn ready_latches_root_and_invalidates_before_enabling() {
        let mut registers = Fake { sagaw: 2, ..Fake::default() };
        assert_eq!(
            configure(&mut registers, || Ok(ROOT)),
            Ok(Observation { active: true, root: ROOT, gsts: 0xc000_0000 }),
        );
        assert_eq!(registers.writes, [
            (0x20, ROOT),
            (0x18, 0x4000_0000),
            (0x28, 0xa000_0000_0000_0000),
            (0xf8, 0x9000_0000_0000_0000),
            (0x18, 0x8000_0000),
        ]);
    }

    #[test]
    fn inherited_state_and_unknown_width_refuse_before_any_writes() {
        for mut registers in [
            Fake { sagaw: 2, root: ROOT, ..Fake::default() },
            Fake { gsts: TE, ..Fake::default() },
            Fake { fault: 1, ..Fake::default() },
            Fake { sagaw: 4, ..Fake::default() },
        ] {
            assert!(configure(&mut registers, || panic!("unadmitted profile")).is_err());
            assert!(registers.writes.is_empty());
        }
    }

    #[test]
    fn failing_readbacks_and_timeouts_stop_at_the_failed_stage() {
        for (offset, error, writes) in [
            (RTADDR, "vtd-root-readback", 1),
            (CCMD, "vtd-context-invalidate-timeout", 3),
            (IOTLB, "vtd-iotlb-invalidate-timeout", 4),
            (GCMD, "vtd-enable-timeout", 5),
        ] {
            let mut registers = Fake { sagaw: 2, stall: Some(offset), ..Fake::default() };
            assert_eq!(configure(&mut registers, || Ok(ROOT)), Err(error));
            assert_eq!(registers.writes.len(), writes);
        }
    }

    fn active_dma() -> (Fake, Tables) {
        let registers = Fake { sagaw: 2, root: ROOT, gsts: READY,
                               context: CONTEXT_ACTUAL_GLOBAL,
                               iotlb: IOTLB_COMPLETED_GLOBAL, ..Fake::default() };
        let mut tables = Tables::empty();
        tables.build_dma_test(ROOT, ASQ, ACQ, ACQ + PAGE_BYTES, false,
                              0x100_000..0x200_000).unwrap();
        (registers, tables)
    }

    #[test]
    fn payload_update_changes_only_its_leaf_and_acknowledges_global_invalidation() {
        for revoked in [false, true] {
            let (mut registers, mut tables) = active_dma();
            let before = tables.0;
            assert_eq!(update_payload(&mut registers, &mut tables, ROOT, ASQ, ACQ,
                       ACQ + PAGE_BYTES, revoked, 0x100_000..0x200_000),
                       Ok(IOTLB_COMPLETED_GLOBAL));
            assert_eq!(registers.writes, [(IOTLB, INV | IOTLB_GLOBAL)]);
            for (index, (old, new)) in before.into_iter().zip(tables.0).enumerate() {
                if revoked && index == 4 * PAGE_WORDS + 2 { assert_eq!(new, 0); }
                else { assert_eq!(new, old); }
            }
            assert_eq!(registers.root, ROOT);
            assert_eq!(registers.gsts, READY);
        }
    }

    #[test]
    fn invalidation_timeout_keeps_revoked_leaf_and_every_queue_mapping_reserved() {
        let (mut registers, mut tables) = active_dma();
        registers.stall = Some(IOTLB);
        assert_eq!(update_payload(&mut registers, &mut tables, ROOT, ASQ, ACQ,
                   ACQ + PAGE_BYTES, true, 0x100_000..0x200_000),
                   Err("vtd-update-invalidate-timeout"));
        assert!(tables.dma_geometry_matches(ROOT, ASQ, ACQ, 0));
        assert_eq!(registers.root, ROOT);
        assert_eq!(registers.gsts, READY);
        assert_eq!(registers.writes, [(IOTLB, INV | IOTLB_GLOBAL)]);
    }

    #[test]
    fn invalidation_requires_the_exact_pinned_global_completion_readback() {
        for result in [0, IOTLB_ACTUAL_GLOBAL, IOTLB_GLOBAL | (2 << 57),
                       IOTLB_COMPLETED_GLOBAL | 1] {
            let (mut registers, mut tables) = active_dma();
            registers.iotlb_result = Some(result);
            assert_eq!(update_payload(&mut registers, &mut tables, ROOT, ASQ, ACQ,
                       ACQ + PAGE_BYTES, true, 0x100_000..0x200_000),
                       Err("vtd-update-invalidate-result"));
            assert!(tables.dma_geometry_matches(ROOT, ASQ, ACQ, 0));
            assert_eq!(registers.root, ROOT);
            assert_eq!(registers.gsts, READY);
        }
    }

    #[test]
    fn changed_geometry_or_live_state_refuses_before_mutating_the_mapping() {
        for corrupt in 0..6 {
            let (mut registers, mut tables) = active_dma();
            match corrupt {
                0 => tables.0[2048] ^= 2,
                1 => tables.0[20] = 1,
                2 => tables.0[2050] &= !2,
                3 => registers.root += PAGE_BYTES,
                4 => registers.gsts &= !TE,
                5 => registers.fault = 2,
                _ => unreachable!(),
            }
            let before = tables.0;
            assert_eq!(update_payload(&mut registers, &mut tables, ROOT, ASQ, ACQ,
                       ACQ + PAGE_BYTES, true, 0x100_000..0x200_000),
                       Err("vtd-update-initial-state"));
            assert_eq!(tables.0, before);
            assert!(registers.writes.is_empty());
        }
    }
}
