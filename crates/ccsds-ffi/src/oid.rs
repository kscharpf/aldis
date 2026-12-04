//! C ABI of the Only-Idle-Data generator of `ccsds-core` in caller-owned storage (CMN-020…023).
//!
//! The generator is that of 132.0-B-3 §4.1.4.6.2 and Annex D, 732.0-B-5 §4.1.4.1.5.2, and
//! 732.1-B-3 §4.1.4.1.10 (M2 plan D5, D14; CABI-030…032).
//!
//! An `ccsds_oid_generator_t` follows the handle pattern of the stateful SPP helpers
//! ([`crate::spp_state`]): the caller declares the typed storage struct, `_init` places the
//! generator in it (the pointer to it is the handle), [`ccsds_oid_generator_fill`] uses it, and
//! `_deinit` releases it. `_init` chooses the Fibonacci form, the reference (CMN-020), or the Galois form
//! (CMN-022); both give the same sequence. The generator is in its device start-up state after
//! `_init`, and every fill continues the sequence where the last one stopped (CMN-021,
//! CMN-023): one generator per physical channel, never reinitialized by reconfiguration
//! (CMN-021). It has no build-time capacity.

use metal_ccsds::core::Result;
use metal_ccsds::core::oid::{OidGenerator, OidGeneratorGalois};

use crate::abi;
use crate::handle::{self, Storage};
use crate::mirror::{mirror, parse};

/// The form of an Only Idle Data generator (CMN-020).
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
pub enum ccsds_oid_form {
    /// [`ccsds_oid_generator_init`] `form`: the Fibonacci form, the reference implementation
    /// (132.0 Annex D; CMN-020).
    CCSDS_OID_FIBONACCI = 0,
    /// [`ccsds_oid_generator_init`] `form`: the Galois form, with the seed of 132.0 Annex D
    /// (CMN-022).
    CCSDS_OID_GALOIS = 1,
}
mirror!(pub ccsds_oid_form: u32 { CCSDS_OID_FIBONACCI, CCSDS_OID_GALOIS });

/// 64-bit words of one `ccsds_oid_generator_t` (CABI-031; M2 plan D5, D14).
pub const CCSDS_OID_GENERATOR_WORDS: usize = 4;

/// The state of an `ccsds_oid_generator_t`: the generator in the form `_init` chose.
#[derive(Debug, Clone)]
pub(crate) enum GeneratorState {
    /// The Fibonacci form (CMN-020).
    Fibonacci(OidGenerator),
    /// The Galois form (CMN-022).
    Galois(OidGeneratorGalois),
}

impl GeneratorState {
    /// Fills `buf` with the next `buf.capacity()` octets of the sequence (CMN-023).
    fn fill(&mut self, buf: &mut crate::abi::UninitBuf<'_>) {
        match self {
            Self::Fibonacci(g) => g.fill(buf),
            Self::Galois(g) => g.fill(buf),
        }
    }
}

/// An OID generator in caller storage: the caller declares an object of this type, and the
/// pointer to it is the handle (CMN-020…023, CABI-031, CABI-032).
///
/// The words are the library's: a C caller never reads or writes them.
#[repr(C)]
pub struct ccsds_oid_generator_t {
    /// The slot of [`handle`]: the tag, then the state.
    pub words: [u64; CCSDS_OID_GENERATOR_WORDS],
}

impl Storage for ccsds_oid_generator_t {
    type State = GeneratorState;
    const MAGIC: u32 = 0x414C_4F47; // "ALOG"
}

/// Places an OID generator of the form `form` (`CCSDS_OID_FIBONACCI` or `CCSDS_OID_GALOIS`) in
/// `storage`, in its device start-up state (132.0 §4.1.4.6.2, Annex D; CMN-020, CMN-022).
///
/// `storage` is the handle (CABI-031, CABI-032).
///
/// # Errors
/// `CCSDS_ERR_INVALID_FIELD` for `NULL` or misaligned storage, or a `form` that is no
/// `CCSDS_OID_*` constant; CABI-022 violations.
///
/// # Safety
/// `storage` is valid for writes of one `ccsds_oid_generator_t` and outlives its use; `err` is
/// `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_oid_generator_init(
    storage: *mut ccsds_oid_generator_t,
    form: u32,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        let state = match parse::<ccsds_oid_form>(form)? {
            ccsds_oid_form::CCSDS_OID_FIBONACCI => GeneratorState::Fibonacci(OidGenerator::new()),
            ccsds_oid_form::CCSDS_OID_GALOIS => GeneratorState::Galois(OidGeneratorGalois::new()),
        };
        // SAFETY: `storage` is valid for writes as `# Safety` states; `handle::init` checks NULL
        // and alignment.
        unsafe { handle::init(storage, state) }
    })
}

/// The generator behind `h`; also used by the OID frame writers of the frame codecs
/// ([`crate::tm`]).
///
/// # Safety
/// As for `handle::get`.
#[expect(unsafe_code, reason = "checks a caller handle (CABI-032, GEN-071)")]
pub(crate) unsafe fn generator(
    h: *mut ccsds_oid_generator_t,
) -> Result<handle::Handle<GeneratorState>> {
    // SAFETY: forwarded from the caller.
    unsafe { handle::get(h) }
}

/// Fills the `len` octets at `out` with the next `len` octets of the OID sequence (CMN-023).
///
/// The octets are MSB first, and the generator advances by exactly `len` octets (132.0
/// §4.1.4.6.2; CMN-020, CMN-021). The first 20 octets after `_init` are those of 132.0 Annex D.
///
/// # Errors
/// `CCSDS_ERR_INVALID_HANDLE`; CABI-022 violations, including `out` overlapping the storage. On
/// error the generator is unchanged and `out` unwritten.
///
/// # Safety
/// `h` is a handle from `ccsds_oid_generator_init` whose storage is still valid, or detectably
/// invalid storage; `out` is valid for writes of `len` octets (or `NULL` with `len` 0); `err`
/// is `NULL` or valid for one write.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_oid_generator_fill(
    h: *mut ccsds_oid_generator_t,
    out: *mut u8,
    len: usize,
    err: *mut crate::ccsds_error_detail_t,
) -> u32 {
    // SAFETY: `err` is NULL or valid for one write as `# Safety` states; `abi::err_slot` checks
    // alignment and range.
    unsafe { abi::err_slot(err) }.call(|| {
        // SAFETY: `h` is a valid or detectably invalid handle as `# Safety` states.
        let mut h = unsafe { generator(h) }?;
        // SAFETY: `out` is valid for writes of `len` octets (or NULL with `len` 0) as `# Safety`
        // states; `abi::bytes_uninit` checks NULL, range, and overlap with storage.
        let mut out = unsafe { abi::bytes_uninit(out, len, &[h.range()]) }?;
        h.update(|state| state.fill(&mut out));
        Ok(())
    })
}

/// Releases an OID generator: later calls with `h` fail with `CCSDS_ERR_INVALID_HANDLE`
/// (CABI-032). An invalid handle is ignored.
///
/// # Safety
/// `h` is `NULL`, a handle whose storage is still valid, or detectably invalid storage.
#[expect(
    unsafe_code,
    reason = "C ABI entry point: unmangled, takes raw pointers (GEN-071)"
)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccsds_oid_generator_deinit(h: *mut ccsds_oid_generator_t) {
    // SAFETY: as `# Safety` states; `handle` checks the tag before writing.
    unsafe { handle::deinit(h) }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[expect(unsafe_code, reason = "the tests call the C entry points")]
mod tests {
    use core::ptr::null_mut;

    use super::*;
    use crate::error::{CCSDS_ERR_INVALID_FIELD, CCSDS_ERR_INVALID_HANDLE, CCSDS_OK};

    /// The first 20 octets of the sequence, as 132.0 Annex D prints them.
    const ANNEX_D: [u8; 20] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x6D, 0xB6, 0xD8, 0x61, 0x45, 0x1F, 0x11, 0xF1, 0x97, 0x16, 0x72,
        0x3C, 0xBE, 0x7E, 0x00, 0xB1,
    ];

    fn init(g: &mut ccsds_oid_generator_t, form: u32) -> u32 {
        // SAFETY: `g` is live storage of the published type.
        unsafe { ccsds_oid_generator_init(g, form, null_mut()) }
    }

    const fn storage() -> ccsds_oid_generator_t {
        ccsds_oid_generator_t {
            words: [0; CCSDS_OID_GENERATOR_WORDS],
        }
    }

    #[test]
    fn both_forms_continue_the_annex_d_sequence() {
        // req: CMN-020, CMN-021, CMN-022, CMN-023
        for form in [CCSDS_OID_FIBONACCI, CCSDS_OID_GALOIS] {
            let mut g = storage();
            assert_eq!(init(&mut g, form), CCSDS_OK);
            let h = &raw mut g;
            let (mut a, mut b) = ([0_u8; 7], [0_u8; 13]);
            // SAFETY: `h` is the handle of `g` and `a` is a live 7-byte buffer.
            let status = unsafe { ccsds_oid_generator_fill(h, a.as_mut_ptr(), 7, null_mut()) };
            assert_eq!(status, CCSDS_OK);
            // SAFETY: `h` is the handle of `g` and NULL with length 0 is permitted.
            let status = unsafe { ccsds_oid_generator_fill(h, null_mut(), 0, null_mut()) };
            assert_eq!(status, CCSDS_OK);
            // SAFETY: `h` is the handle of `g` and `b` is a live 13-byte buffer.
            let status = unsafe { ccsds_oid_generator_fill(h, b.as_mut_ptr(), 13, null_mut()) };
            assert_eq!(status, CCSDS_OK);
            assert_eq!((&a[..], &b[..]), (&ANNEX_D[..7], &ANNEX_D[7..]));
        }
    }

    #[test]
    fn init_checks_the_form_and_the_storage() {
        // req: CABI-031, CABI-022
        let mut g = storage();
        assert_eq!(init(&mut g, 2), CCSDS_ERR_INVALID_FIELD);
        // SAFETY: NULL is rejected before any write.
        let status =
            unsafe { ccsds_oid_generator_init(null_mut(), CCSDS_OID_FIBONACCI, null_mut()) };
        assert_eq!(status, CCSDS_ERR_INVALID_FIELD);
    }

    #[test]
    fn handles_are_tagged_and_buffers_checked() {
        // req: CABI-032, CABI-022
        let mut g = storage();
        assert_eq!(init(&mut g, CCSDS_OID_GALOIS), CCSDS_OK);
        let h = &raw mut g;
        let mut buf = [0_u8; 4];
        // SAFETY: NULL output with non-zero length is rejected before any write.
        let s = unsafe { ccsds_oid_generator_fill(h, null_mut(), 1, null_mut()) };
        assert_eq!(s, CCSDS_ERR_INVALID_FIELD);
        // Derived from the handle, so that `h` stays valid (no new borrow of `g`).
        let inside = h.cast::<u8>();
        // SAFETY: output overlapping the handle storage is rejected before any write.
        let s = unsafe { ccsds_oid_generator_fill(h, inside, 4, null_mut()) };
        assert_eq!(s, CCSDS_ERR_INVALID_FIELD);
        // SAFETY: `h` is a valid handle whose storage is still live.
        unsafe { ccsds_oid_generator_deinit(h) };
        // SAFETY: `h` is a deinitialized handle; the invalid tag is rejected before any write.
        let s = unsafe { ccsds_oid_generator_fill(h, buf.as_mut_ptr(), 4, null_mut()) };
        assert_eq!(s, CCSDS_ERR_INVALID_HANDLE);
        assert_eq!(buf, [0; 4]);
    }
}
