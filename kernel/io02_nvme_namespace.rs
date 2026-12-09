//! Read-only admission of one fixed emulated namespace's Identify response.
//!
//! This parser returns geometry, never I/O or installation authority. The caller
//! owns the sole 4 KiB response page and retains it through VM exit.

const PAGE_BYTES: usize = 4096;
const EXPECTED_BLOCKS: u64 = 16384;
const EXPECTED_EUI64: u64 = 0x5453_5352_594e_0001;
const SUPPORTED_LBA_BYTES: u64 = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Geometry {
    pub nsze: u64,
    pub ncap: u64,
    pub nuse: u64,
    pub lba_bytes: u64,
    pub capacity_bytes: u64,
    pub eui64: u64,
}

/// Indices passed to `byte` are always within the one Identify response page.
/// An inactive fixed NSID is accepted only when the entire page is zero.
pub(crate) fn identify(mut byte: impl FnMut(usize) -> u8) -> Result<Option<Geometry>, &'static str> {
    if (0..PAGE_BYTES).all(|index| byte(index) == 0) { return Ok(None); }
    fn le64(byte: &mut impl FnMut(usize) -> u8, offset: usize) -> u64 {
        let mut value = 0;
        for index in 0..8 { value |= u64::from(byte(offset + index)) << (index * 8); }
        value
    }
    let nsze = le64(&mut byte, 0);
    let ncap = le64(&mut byte, 8);
    let nuse = le64(&mut byte, 16);
    if nsze == 0 || ncap == 0 || ncap > nsze || nuse > ncap {
        return Err("namespace-capacity");
    }
    let nlbaf = byte(25);
    let flbas = byte(26);
    // This slice admits the original 16-format encoding and no metadata,
    // extended format-index bits, or active protection information.
    if nlbaf > 15 || flbas & 0xf0 != 0 || flbas > nlbaf || byte(29) != 0 {
        return Err("namespace-format-selection");
    }
    let format = 128 + usize::from(flbas) * 4;
    let metadata_bytes = u16::from(byte(format)) | (u16::from(byte(format + 1)) << 8);
    let lbads = byte(format + 2);
    let lba_bytes = 1u64.checked_shl(u32::from(lbads)).ok_or("namespace-lba-size")?;
    if metadata_bytes != 0 || lba_bytes != SUPPORTED_LBA_BYTES {
        return Err("namespace-lba-format");
    }
    let capacity_bytes = ncap.checked_mul(lba_bytes).ok_or("namespace-byte-capacity-overflow")?;
    let mut eui64 = 0;
    for index in 0..8 { eui64 = (eui64 << 8) | u64::from(byte(120 + index)); }
    if eui64 != EXPECTED_EUI64 { return Err("namespace-identity"); }
    if nsze != EXPECTED_BLOCKS || ncap != EXPECTED_BLOCKS || nuse != EXPECTED_BLOCKS {
        return Err("namespace-profile-capacity");
    }
    Ok(Some(Geometry { nsze, ncap, nuse, lba_bytes, capacity_bytes, eui64 }))
}

#[cfg(not(test))]
pub(crate) fn report(geometry: Option<Geometry>) {
    let state = if geometry.is_some() { "present" } else { "absent" };
    let geometry = geometry.unwrap_or(Geometry {
        nsze: 0, ncap: 0, nuse: 0, lba_bytes: 0, capacity_bytes: 0, eui64: 0,
    });
    crate::diagnostics::print(format_args!(
        "TESSRYN_IO02_NAMESPACE nsid=1 state={state} nsze={} ncap={} nuse={} lba_bytes={} capacity_bytes={} eui64={:#018x}\n",
        geometry.nsze, geometry.ncap, geometry.nuse, geometry.lba_bytes,
        geometry.capacity_bytes, geometry.eui64,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response() -> [u8; PAGE_BYTES] {
        let mut page = [0; PAGE_BYTES];
        for offset in [0, 8, 16] { page[offset..offset + 8].copy_from_slice(&EXPECTED_BLOCKS.to_le_bytes()); }
        page[25] = 7; // Other supported controller formats are not selected.
        page[128 + 2] = 9;
        page[120..128].copy_from_slice(&EXPECTED_EUI64.to_be_bytes());
        page
    }
    fn parse(page: &[u8; PAGE_BYTES]) -> Result<Option<Geometry>, &'static str> {
        identify(|index| page[index])
    }

    #[test]
    fn fixed_namespace_identity_and_capacity_are_admitted() {
        assert_eq!(parse(&response()), Ok(Some(Geometry {
            nsze: 16384, ncap: 16384, nuse: 16384, lba_bytes: 512,
            capacity_bytes: 8388608, eui64: EXPECTED_EUI64,
        })));
    }

    #[test]
    fn inactive_namespace_requires_the_entire_zero_page() {
        assert_eq!(parse(&[0; PAGE_BYTES]), Ok(None));
        for index in [24, 127, PAGE_BYTES - 1] {
            let mut page = [0; PAGE_BYTES];
            page[index] = 1;
            assert!(parse(&page).is_err());
        }
    }

    #[test]
    fn capacity_relationships_profile_and_byte_overflow_are_rejected() {
        for (offset, value) in [(0, 0), (8, 0), (8, 16385), (16, 16385), (0, 16385), (16, 1)] {
            let mut page = response();
            page[offset..offset + 8].copy_from_slice(&u64::to_le_bytes(value));
            assert!(parse(&page).is_err());
        }
        let mut page = response();
        for offset in [0, 8, 16] { page[offset..offset + 8].copy_from_slice(&u64::MAX.to_le_bytes()); }
        assert_eq!(parse(&page), Err("namespace-byte-capacity-overflow"));
    }

    #[test]
    fn only_supported_selected_format_without_metadata_or_protection_is_admitted() {
        for (offset, value) in [(25, 16), (26, 8), (26, 0x10), (26, 0x20),
                                (29, 1), (128, 8), (129, 1), (130, 12), (130, 64), (130, 0)] {
            let mut page = response();
            page[offset] = value;
            assert!(parse(&page).is_err(), "offset {offset} value {value}");
        }
        let mut page = response();
        page[26] = 7;
        page[128 + 7 * 4 + 2] = 9;
        assert!(parse(&page).is_ok());
        page[128 + 7 * 4 + 2] = 12;
        assert_eq!(parse(&page), Err("namespace-lba-format"));
    }

    #[test]
    fn identity_is_exact_and_uses_nvme_network_byte_order() {
        let mut page = response();
        page[120..128].copy_from_slice(&EXPECTED_EUI64.to_le_bytes());
        assert_eq!(parse(&page), Err("namespace-identity"));
        page[120..128].copy_from_slice(&(EXPECTED_EUI64 ^ 1).to_be_bytes());
        assert_eq!(parse(&page), Err("namespace-identity"));
    }
}
