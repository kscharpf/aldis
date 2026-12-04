//! C ABI of the Operational Control Field of `ccsds-core` (132.0-B-3 §4.1.5, 732.0-B-5 §4.1.5,
//! 732.1-B-3 §4.1.5; CMN-010, CMN-011; M2 plan D14).
//!
//! [`ccsds_ocf_classify`] tells which report four OCF octets hold, by bits 0–1, as
//! `Ocf::decode` does; [`ccsds_ocf_check`] checks that they hold a given report, as the checked
//! constructors of `Type1Report`, `ProjectSpecificReport`, and `FsrReport` do. The OCF is a
//! four-octet input buffer (CABI-011): a frame view gives its offset and length in the frame
//! (CABI-012), and any other length is a CABI-022 violation. The CLCW stays opaque here: the
//! TC C ABI decodes it (CMN-011).

use metal_ccsds::core::Result;
use metal_ccsds::core::ocf::{FsrReport, OCF_LEN, Ocf, ProjectSpecificReport, Type1Report};

use crate::abi::{self, invalid_argument};
use crate::mirror::{mirror, parse};

/// Length of the Operational Control Field in octets (132.0 §4.1.5.1, 732.0 §4.1.5.1,
/// 732.1 §4.1.5.2; CMN-010).
pub const CCSDS_OCF_LEN: u32 = 4;

/// The report an Operational Control Field holds (CMN-010).
///
/// A `uint32_t` argument or field is one of the enumerators below; the type itself is not a
/// field type of the header (OI-57 convention 2; CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_ocf_report {
    /// Report: Type Flag (bit 0) `0`, a Type-1 Report, the CLCW, or on USLP a CLCW or a PLCW
    /// (132.0 §4.1.5.4 a, 732.0 §4.1.5.4 a, 732.1 §4.1.5.2.1 a; CMN-010, CMN-011).
    CCSDS_OCF_CLCW = 0,
    /// Report: bits 0–1 `10`, a project-specific Type-2 Report (132.0 §4.1.5.5 a, 732.0 §4.1.5.5 a,
    /// 732.1 §4.1.5.2.2 a; CMN-010).
    CCSDS_OCF_PROJECT_SPECIFIC = 1,
    /// Report: bits 0–1 `11`, a Type-2 Report holding an SDLS Frame Security Report
    /// (132.0 §4.1.5.5 b, 732.0 §4.1.5.5 b, 732.1 §4.1.5.2.2 b; CMN-010).
    CCSDS_OCF_SDLS_FSR = 2,
}
mirror!(pub ccsds_ocf_report: u32 { CCSDS_OCF_CLCW, CCSDS_OCF_PROJECT_SPECIFIC, CCSDS_OCF_SDLS_FSR });

const _: () = assert!(CCSDS_OCF_LEN == 4 && OCF_LEN == 4);

/// The four octets of an OCF buffer (CABI-011, CABI-022).
///
/// # Safety
/// As for `abi::bytes`.
#[expect(unsafe_code, reason = "checked access to caller memory (CABI-022)")]
unsafe fn octets(ocf: *const u8, ocf_len: usize) -> Result<[u8; OCF_LEN]> {
    // SAFETY: forwarded from the caller.
    let bytes = unsafe { abi::bytes(ocf, ocf_len)? };
    <[u8; OCF_LEN]>::try_from(bytes).map_err(|_| invalid_argument())
}

/// The `CCSDS_OCF_*` constant of a report.
const fn report(ocf: Ocf) -> u32 {
    match ocf {
        Ocf::Clcw(_) => CCSDS_OCF_CLCW,
        Ocf::ProjectSpecific(_) => CCSDS_OCF_PROJECT_SPECIFIC,
        Ocf::SdlsFsr(_) => CCSDS_OCF_SDLS_FSR,
    }
}

/// Classifies the four OCF octets at `ocf` by bits 0–1 (CMN-010).
///
/// `report` receives `CCSDS_OCF_CLCW`, `CCSDS_OCF_PROJECT_SPECIFIC`, or `CCSDS_OCF_SDLS_FSR`
/// (132.0 §4.1.5.4–5, 732.0 §4.1.5.4–5, 732.1 §4.1.5.2.1–2). Every four octets are an OCF, and
/// the CLCW is not decoded (CMN-011).
///
/// # Errors
/// CABI-022 violations only: `ocf_len` other than `CCSDS_OCF_LEN`, `ocf` `NULL`, or `report`
/// `NULL` or misaligned.
///
/// # Safety
/// `ocf` is valid for reads of `ocf_len` octets; `report` is valid for one write; `err` is
/// `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_ocf_classify(
    ocf: *const u8,
    ocf_len: usize,
    report: *mut u32,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `ocf` is valid for reads of `ocf_len` octets as `# Safety` states.
        let octets = unsafe { octets(ocf, ocf_len) }?;
        // SAFETY: `report` is valid for one write as `# Safety` states; `abi::out_disjoint` checks
        // NULL, alignment, and overlap.
        unsafe { abi::out_disjoint(report, &[(ocf, ocf_len)]) }?
            .set(self::report(Ocf::decode(octets)));
        Ok(())
    })
}

/// Checks that the four OCF octets at `ocf` hold the report `report` (CMN-010).
///
/// `report` is an `CCSDS_OCF_*` constant. A writer checks its report so before it places it in
/// a frame (132.0 §4.1.5.4–5, 732.0 §4.1.5.4–5, 732.1 §4.1.5.2.1–2).
///
/// # Errors
/// `CCSDS_ERR_INVALID_FIELD` naming `CCSDS_FIELD_OCF_TYPE_FLAG` when the Type Flag is not the
/// report's, or `CCSDS_FIELD_OCF_REPORT_USE` when bit 1 of a Type-2 Report is not, with the
/// expected and found bit; CABI-022 violations (no field): `ocf_len` other than
/// `CCSDS_OCF_LEN`, `ocf` `NULL`, or `report` not an `CCSDS_OCF_*` constant.
///
/// # Safety
/// `ocf` is valid for reads of `ocf_len` octets; `err` is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_ocf_check(
    ocf: *const u8,
    ocf_len: usize,
    report: u32,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `ocf` is valid for reads of `ocf_len` octets as `# Safety` states.
        let octets = unsafe { octets(ocf, ocf_len) }?;
        match parse::<ccsds_ocf_report>(report)? {
            ccsds_ocf_report::CCSDS_OCF_CLCW => Type1Report::try_from(octets).map(drop),
            ccsds_ocf_report::CCSDS_OCF_PROJECT_SPECIFIC => {
                ProjectSpecificReport::try_from(octets).map(drop)
            }
            ccsds_ocf_report::CCSDS_OCF_SDLS_FSR => FsrReport::try_from(octets).map(drop),
        }
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[expect(unsafe_code, reason = "the tests call the C entry points")]
mod tests {
    use super::*;
    use crate::ccsds_error_detail_t;
    use crate::error::{CCSDS_DETAIL_EXPECTED, CCSDS_ERR_INVALID_FIELD, CCSDS_OK};
    use crate::field::{CCSDS_FIELD_OCF_REPORT_USE, CCSDS_FIELD_OCF_TYPE_FLAG};

    fn classify(octets: &[u8]) -> (u32, u32) {
        let mut r = u32::MAX;
        // SAFETY: `octets` and `r` are live locals.
        let status = unsafe {
            ccsds_ocf_classify(
                octets.as_ptr(),
                octets.len(),
                &raw mut r,
                core::ptr::null_mut(),
            )
        };
        (status, r)
    }

    fn check(octets: &[u8], report: u32) -> (u32, ccsds_error_detail_t) {
        let mut d = ccsds_error_detail_t::default();
        // SAFETY: `octets` and `d` are live locals.
        let status = unsafe { ccsds_ocf_check(octets.as_ptr(), octets.len(), report, &raw mut d) };
        (status, d)
    }

    #[test]
    fn bits_0_and_1_select_the_report() {
        // req: CMN-010, CMN-011
        assert_eq!(
            classify(&[0x01, 0x14, 0x0C, 0x2A]),
            (CCSDS_OK, CCSDS_OCF_CLCW)
        );
        assert_eq!(
            classify(&[0x7F, 0xFF, 0xFF, 0xFF]),
            (CCSDS_OK, CCSDS_OCF_CLCW)
        );
        assert_eq!(
            classify(&[0x80, 0, 0, 0]),
            (CCSDS_OK, CCSDS_OCF_PROJECT_SPECIFIC)
        );
        assert_eq!(classify(&[0xC0, 0, 0, 0]), (CCSDS_OK, CCSDS_OCF_SDLS_FSR));
    }

    #[test]
    fn the_ocf_is_four_octets() {
        // req: CABI-022, CABI-011
        assert_eq!(classify(&[0; 3]), (CCSDS_ERR_INVALID_FIELD, u32::MAX));
        assert_eq!(classify(&[0; 5]), (CCSDS_ERR_INVALID_FIELD, u32::MAX));
        assert_eq!(classify(&[]), (CCSDS_ERR_INVALID_FIELD, u32::MAX));
        let (status, d) = check(&[0; 3], CCSDS_OCF_CLCW);
        assert_eq!((status, d.field), (CCSDS_ERR_INVALID_FIELD, 0));
        let mut r = 0;
        let null = core::ptr::null_mut();
        // SAFETY: NULL input with non-zero length is rejected before any read.
        let s = unsafe { ccsds_ocf_classify(core::ptr::null(), 4, &raw mut r, null) };
        assert_eq!(s, CCSDS_ERR_INVALID_FIELD);
        // SAFETY: NULL output pointer is rejected before any write.
        let s = unsafe { ccsds_ocf_classify([0_u8; 4].as_ptr(), 4, null.cast(), null) };
        assert_eq!(s, CCSDS_ERR_INVALID_FIELD);
    }

    #[test]
    fn check_names_the_bit_that_differs() {
        // req: CMN-010, CABI-021
        let (clcw, ps, fsr) = (
            [0x01, 0x14, 0x0C, 0x2A],
            [0x80, 0x12, 0x34, 0x56],
            [0xC1, 0, 0, 0],
        );
        assert_eq!(check(&clcw, CCSDS_OCF_CLCW).0, CCSDS_OK);
        assert_eq!(check(&ps, CCSDS_OCF_PROJECT_SPECIFIC).0, CCSDS_OK);
        assert_eq!(check(&fsr, CCSDS_OCF_SDLS_FSR).0, CCSDS_OK);
        for (octets, report, field, expected, found) in [
            (ps, CCSDS_OCF_CLCW, CCSDS_FIELD_OCF_TYPE_FLAG, 0, 1),
            (
                clcw,
                CCSDS_OCF_PROJECT_SPECIFIC,
                CCSDS_FIELD_OCF_TYPE_FLAG,
                1,
                0,
            ),
            (
                fsr,
                CCSDS_OCF_PROJECT_SPECIFIC,
                CCSDS_FIELD_OCF_REPORT_USE,
                0,
                1,
            ),
            (clcw, CCSDS_OCF_SDLS_FSR, CCSDS_FIELD_OCF_TYPE_FLAG, 1, 0),
            (ps, CCSDS_OCF_SDLS_FSR, CCSDS_FIELD_OCF_REPORT_USE, 1, 0),
        ] {
            let (status, d) = check(&octets, report);
            assert_eq!(status, CCSDS_ERR_INVALID_FIELD);
            assert_eq!(
                (d.field, d.detail, d.expected, d.found),
                (field, CCSDS_DETAIL_EXPECTED, expected, found)
            );
        }
        let (status, d) = check(&clcw, 3);
        assert_eq!((status, d.field), (CCSDS_ERR_INVALID_FIELD, 0));
    }
}
