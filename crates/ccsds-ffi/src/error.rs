//! Status codes and error detail (c-abi.md §4; CABI-020, CABI-021, GEN-040, GEN-041).
//!
//! Every fallible function returns a `uint32_t`: [`CCSDS_OK`] (0), or the code of the error
//! catalogue (03-api-model.md §9), one `CCSDS_ERR_*` constant per kind, declared by
//! [`ccsds_status`], which `cargo xtask status --write` generates from that table (the module
//! `status`, re-exported here). A code is `ErrorKind::code()` and is never renumbered; the build
//! checks each constant against its `ErrorKind`. An optional [`ccsds_error_detail_t`] receives the
//! kind, the field code, and the detail of the error.

use metal_ccsds::core::{Error, ErrorDetail};

pub use crate::status::*;

/// [`ccsds_error_detail_t::detail`]: the error carries no further detail (GEN-041, CABI-021).
pub const CCSDS_DETAIL_NONE: u16 = 0;
/// [`ccsds_error_detail_t::detail`]: `needed` holds the octets required (GEN-041, CABI-021).
pub const CCSDS_DETAIL_NEEDED: u16 = 1;
/// [`ccsds_error_detail_t::detail`]: `expected` and `found` hold the limit and the value
/// (GEN-041, CABI-021).
pub const CCSDS_DETAIL_EXPECTED: u16 = 2;

/// Detail of a failed call, written only when the call fails (CABI-021, GEN-041).
///
/// Every function takes an optional `ccsds_error_detail_t *` as its last parameter; `NULL`
/// is allowed. The library writes the whole struct when the call fails. A misaligned pointer
/// fails the call with `CCSDS_ERR_INVALID_FIELD` before it does anything, and the detail is not
/// written.
///
/// A violation of CABI-022 (a `NULL` or misaligned pointer, an inconsistent length,
/// overlapping buffers, or an enumeration value with no constant) is
/// `CCSDS_ERR_INVALID_FIELD` with field 0 and no detail.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ccsds_error_detail_t {
    /// The error kind: its catalogue code, the returned status (03 §9).
    pub kind: u32,
    /// The field code of the field catalogue (03 §9.1, API-082), 0 for none.
    pub field: u16,
    /// `CCSDS_DETAIL_NONE`, `CCSDS_DETAIL_NEEDED`, or `CCSDS_DETAIL_EXPECTED`.
    pub detail: u16,
    /// Octets (or bits, where documented) required, for `CCSDS_DETAIL_NEEDED`.
    pub needed: u64,
    /// The value or limit the standard or configuration requires, for `CCSDS_DETAIL_EXPECTED`.
    pub expected: u64,
    /// The value found, for `CCSDS_DETAIL_EXPECTED`.
    pub found: u64,
}

impl From<Error> for ccsds_error_detail_t {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`ErrorDetail` is `#[non_exhaustive]`: a detail a later version adds falls back to the base (GEN-081)"
    )]
    fn from(e: Error) -> Self {
        let base = Self {
            kind: u32::from(e.kind().code()),
            field: e.field().map_or(0, |f| f.code().get()),
            ..Self::default()
        };
        match e.detail() {
            ErrorDetail::Needed(n) => Self {
                detail: CCSDS_DETAIL_NEEDED,
                needed: u64::try_from(n).unwrap_or(u64::MAX),
                ..base
            },
            ErrorDetail::Expected { expected, found } => Self {
                detail: CCSDS_DETAIL_EXPECTED,
                expected,
                found,
                ..base
            },
            // `ErrorDetail::None`, and any detail a later version adds (GEN-081).
            _ => base,
        }
    }
}

/// The status a failed call returns: the catalogue code (CABI-020).
pub(crate) fn status(e: Error) -> u32 {
    u32::from(e.kind().code())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::mirror::Mirror;
    use metal_ccsds::core::{ErrorKind, field};

    #[test]
    fn status_codes_are_the_catalogue() {
        // req: CABI-020, GEN-040
        assert_eq!(CCSDS_OK, 0);
        assert_eq!(ccsds_status::ALL[0], ccsds_status::CCSDS_OK);
        let errors = &ccsds_status::ALL[1..];
        assert_eq!(errors.len(), ErrorKind::ALL.len());
        for (kind, constant) in ErrorKind::ALL.into_iter().zip(errors) {
            assert_eq!(status(Error::new(kind)), constant.code(), "{kind:?}");
            assert_eq!(constant.code(), u32::from(kind.code()));
            // The constant is named for the kind: `CCSDS_ERR_` and the kind in upper snake case.
            let name = kind.name();
            let mut snake = String::from("CCSDS_ERR_");
            for (i, c) in name.chars().enumerate() {
                if c.is_ascii_uppercase() && i > 0 {
                    snake.push('_');
                }
                snake.push(c.to_ascii_uppercase());
            }
            assert_eq!(format!("{constant:?}"), snake, "{kind:?}");
        }
        assert_eq!(CCSDS_ERR_BUFFER_TOO_SMALL, 1);
    }

    #[test]
    fn detail_carries_kind_field_and_values() {
        // req: CABI-021, GEN-041, API-082
        let d = ccsds_error_detail_t::from(Error::out_of_range(field::APID, 2047, 4096));
        assert_eq!(
            d,
            ccsds_error_detail_t {
                kind: 5,
                field: 5,
                detail: CCSDS_DETAIL_EXPECTED,
                needed: 0,
                expected: 2047,
                found: 4096,
            }
        );
        let d = ccsds_error_detail_t::from(Error::incomplete(6));
        assert_eq!(
            (d.kind, d.field, d.detail, d.needed),
            (2, 0, CCSDS_DETAIL_NEEDED, 6)
        );
        let d = ccsds_error_detail_t::from(Error::new(ErrorKind::Malformed));
        assert_eq!((d.kind, d.field, d.detail), (17, 0, CCSDS_DETAIL_NONE));
    }

    #[test]
    fn the_detail_layout_is_fixed() {
        // req: CABI-021
        use core::mem::offset_of;
        assert_eq!(size_of::<ccsds_error_detail_t>(), 32);
        assert_eq!(offset_of!(ccsds_error_detail_t, kind), 0);
        assert_eq!(offset_of!(ccsds_error_detail_t, field), 4);
        assert_eq!(offset_of!(ccsds_error_detail_t, detail), 6);
        assert_eq!(offset_of!(ccsds_error_detail_t, needed), 8);
        assert_eq!(ccsds_error_detail_t::default().detail, CCSDS_DETAIL_NONE);
    }
}
