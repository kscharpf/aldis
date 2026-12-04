//! Checks at the C boundary: every pointer and length a function receives (CABI-022), and the
//! status and detail it returns (CABI-020, CABI-021).
//!
//! Every access to caller memory goes through this module, except the handle storage of
//! [`crate::handle`]. A pointer is rejected when it is `NULL` (unless its length is 0),
//! misaligned for its type, or when its range wraps the address space; an output buffer is
//! rejected when it overlaps an input buffer of the same call, so that no shared and mutable
//! Rust references alias (GEN-071). Each rejection is `CCSDS_ERR_INVALID_FIELD` with field 0 and
//! no detail. What cannot be checked, that a non-`NULL` pointer is valid for the access, is the
//! caller's part of the contract, stated in every function's `# Safety` section.

use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::ptr::NonNull;

use metal_ccsds::core::{DecodeMode, Error, ErrorKind, OutputBuffer, Result};

use crate::mirror::{mirror, parse};

use crate::error::{CCSDS_ERR_INVALID_FIELD, CCSDS_OK, ccsds_error_detail_t, status};

/// The decode mode argument (API-030; OI-57 convention 2). The argument is a `uint32_t`: an
/// enumerator of this type, which no field of the header uses (CABI-010).
///
/// cbindgen:prefix-with-name=false
/// cbindgen:rename-all=None
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    non_camel_case_types,
    reason = "the variants are the C constants (OI-57 convention 2)"
)]
pub enum ccsds_mode {
    /// Strict decoding, the default (API-030, API-031).
    CCSDS_MODE_STRICT = 0,
    /// Lenient decoding, with anomaly flags (API-030, API-032).
    CCSDS_MODE_LENIENT = 1,
}
mirror!(pub ccsds_mode: u32 { CCSDS_MODE_STRICT, CCSDS_MODE_LENIENT });

/// The error of a CABI-022 violation: `InvalidField` naming no field.
pub(crate) const fn invalid_argument() -> Error {
    Error::new(ErrorKind::InvalidField)
}

/// The decode mode of a `uint32_t` mode argument (API-030; CABI-010, CABI-022).
pub(crate) fn mode(mode: u32) -> Result<DecodeMode> {
    match parse::<ccsds_mode>(mode)? {
        ccsds_mode::CCSDS_MODE_STRICT => Ok(DecodeMode::Strict),
        ccsds_mode::CCSDS_MODE_LENIENT => Ok(DecodeMode::Lenient),
    }
}

/// A `bool` from a `uint8_t` flag: 0 or 1 (CABI-010, CABI-022).
pub(crate) const fn flag(value: u8) -> Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid_argument()),
    }
}

/// A checked location for one `T`, written once (CABI-022).
#[derive(Debug)]
pub(crate) struct Out<'a, T> {
    ptr: NonNull<T>,
    life: PhantomData<&'a mut T>,
}

impl<T> Out<'_, T> {
    /// The checked location, for a caller that builds a large value in place instead of on the
    /// stack (CABI-040): non-null, aligned for `T`, valid for writes of one `T`.
    pub(crate) const fn as_ptr(&self) -> *mut T {
        self.ptr.as_ptr()
    }

    /// Writes `value`.
    #[expect(
        unsafe_code,
        reason = "write through a checked pointer (CABI-022, GEN-071)"
    )]
    pub(crate) const fn set(self, value: T) {
        // SAFETY: `out` checked that `ptr` is non-null, aligned for `T`, and does not wrap;
        // its caller guaranteed that it is valid for a write of `T`.
        unsafe { self.ptr.as_ptr().write(value) }
    }
}

/// The address range `(ptr, size_of::<T>())` of a single `T`, for disjointness checks
/// (`out_disjoint`, `inout`, `bytes_mut`, `bytes_disjoint`) (CABI-022).
pub(crate) const fn ptr_range<T>(ptr: *const T) -> (*const u8, usize) {
    (ptr.cast::<u8>(), size_of::<T>())
}

/// `ptr` as an output location (CABI-022).
///
/// # Errors
/// `InvalidField` (no field) when `ptr` is `NULL`, misaligned, or its range wraps.
///
/// # Safety
/// A non-null, aligned `ptr` must be valid for one write of `T` for `'a`.
#[expect(
    unsafe_code,
    reason = "checked access to caller memory (CABI-022, GEN-071)"
)]
pub(crate) unsafe fn out<'a, T>(ptr: *mut T) -> Result<Out<'a, T>> {
    match NonNull::new(ptr) {
        Some(ptr)
            if ptr.as_ptr().is_aligned()
                && range(ptr.as_ptr().cast::<u8>(), size_of::<T>()).is_some() =>
        {
            Ok(Out {
                ptr,
                life: PhantomData,
            })
        }
        _ => Err(invalid_argument()),
    }
}

/// The `T` that `ptr` points to, read by value (CABI-022).
///
/// # Errors
/// `InvalidField` (no field) when `ptr` is `NULL`, misaligned, or its range wraps.
///
/// # Safety
/// A non-null, aligned `ptr` must be valid for a read of an initialized `T`.
#[expect(
    unsafe_code,
    reason = "checked access to caller memory (CABI-022, GEN-071)"
)]
pub(crate) unsafe fn read<T: Copy>(ptr: *const T) -> Result<T> {
    if ptr.is_null() || !ptr.is_aligned() || range(ptr.cast::<u8>(), size_of::<T>()).is_none() {
        return Err(invalid_argument());
    }
    // SAFETY: non-null, aligned, and non-wrapping, checked above; valid for a read by the
    // caller's contract.
    Ok(unsafe { ptr.read() })
}

/// Borrows `ptr` as `&'a T` without copying `T` onto the stack, after checking that `ptr` is
/// non-null, aligned, non-wrapping, and disjoint from `others` (CABI-022, VER-011).
///
/// # Errors
/// `InvalidField` (no field) when `ptr` is `NULL`, misaligned, its range wraps, or it overlaps
/// one of `others`.
///
/// # Safety
/// A non-null, aligned `ptr` must be valid for shared reads of an initialized `T` for `'a`.
#[expect(
    unsafe_code,
    reason = "checked shared borrow of caller memory (CABI-022, GEN-071)"
)]
pub(crate) unsafe fn as_ref_disjoint<'a, T>(
    ptr: *const T,
    others: &[(*const u8, usize)],
) -> Result<&'a T> {
    if ptr.is_null() || !ptr.is_aligned() {
        return Err(invalid_argument());
    }
    let Some((start, end)) = range(ptr.cast::<u8>(), size_of::<T>()) else {
        return Err(invalid_argument());
    };
    let overlaps = others
        .iter()
        .any(|&(p, len)| len != 0 && range(p, len).is_none_or(|(s, e)| s < end && start < e));
    if overlaps {
        return Err(invalid_argument());
    }
    // SAFETY: non-null, aligned, non-wrapping, and disjoint from `others`, checked above; valid
    // for shared reads by the caller's contract.
    Ok(unsafe { &*ptr })
}

/// `ptr` as an in-out location, disjoint from `inputs` (CABI-022).
///
/// # Errors
/// `InvalidField` (no field) when `ptr` is `NULL` or misaligned, the range wraps, or it
/// overlaps one of `inputs`.
///
/// # Safety
/// A non-null, aligned `ptr` must be valid for reads and writes of `T` during `'a`.
#[expect(
    unsafe_code,
    reason = "checked access to caller memory (CABI-022, GEN-071)"
)]
pub(crate) unsafe fn inout<'a, T: Copy>(
    ptr: *mut T,
    inputs: &[(*const u8, usize)],
) -> Result<&'a mut T> {
    if ptr.is_null() || !ptr.is_aligned() {
        return Err(invalid_argument());
    }
    let size = core::mem::size_of::<T>();
    let Some((start, end)) = range(ptr.cast::<u8>(), size) else {
        return Err(invalid_argument());
    };
    let overlaps = inputs
        .iter()
        .any(|&(p, len)| len != 0 && range(p, len).is_none_or(|(s, e)| s < end && start < e));
    if overlaps {
        return Err(invalid_argument());
    }
    // SAFETY: non-null, aligned, and disjoint from inputs, checked above; valid for reads and writes by caller contract.
    Ok(unsafe { &mut *ptr })
}

/// `ptr` as an output location disjoint from `inputs` (CABI-022).
///
/// # Errors
/// `InvalidField` (no field) when `ptr` is `NULL` or misaligned, the range wraps, or it
/// overlaps one of `inputs`.
///
/// # Safety
/// A non-null, aligned `ptr` must be valid for one write of `T` for `'a`.
#[expect(
    unsafe_code,
    reason = "checked access to caller memory (CABI-022, GEN-071)"
)]
pub(crate) unsafe fn out_disjoint<'a, T>(
    ptr: *mut T,
    inputs: &[(*const u8, usize)],
) -> Result<Out<'a, T>> {
    // SAFETY: caller guaranteed ptr is valid for one write of T.
    let out = unsafe { out(ptr) }?;
    let size = core::mem::size_of::<T>();
    let Some((start, end)) = range(ptr.cast::<u8>(), size) else {
        return Err(invalid_argument());
    };
    let overlaps = inputs
        .iter()
        .any(|&(p, len)| len != 0 && range(p, len).is_none_or(|(s, e)| s < end && start < e));
    if overlaps {
        return Err(invalid_argument());
    }
    Ok(out)
}

/// An array of configuration structs in caller memory (CABI-022; M2 plan D14): `len` structs,
/// `size_of::<T>()` octets apart, as a C array of the struct.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Configs<'a, T> {
    ptr: *const T,
    len: usize,
    life: PhantomData<&'a T>,
}

impl<T: Copy> Configs<'_, T> {
    /// The number of structs.
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// The struct at index `i`, read by value.
    ///
    /// # Errors
    /// `InvalidField` (no field) when `i` is not below [`len`](Self::len).
    #[expect(
        unsafe_code,
        reason = "reads caller memory that `configs` checked (CABI-022, GEN-071)"
    )]
    pub(crate) const fn get(&self, i: usize) -> Result<T> {
        if i >= self.len {
            return Err(invalid_argument());
        }
        // SAFETY: `configs` checked that the `len × size_of::<T>()` octets at `ptr` form one
        // range that neither wraps nor exceeds `isize::MAX`. With `i < len`, the offset lies
        // inside that range.
        let elem = unsafe { self.ptr.add(i) };
        // SAFETY: `ptr` is aligned for `T` (checked by `configs`), and the caller guaranteed
        // the `len` elements are valid for reads of initialized `T`.
        Ok(unsafe { elem.read() })
    }
}

/// The `len` configuration structs at `ptr` as an array (CABI-022; M2 plan D14). `NULL` is
/// allowed for an empty array.
///
/// # Errors
/// `InvalidField` (no field) when `ptr` is `NULL` and `len` is not 0, `ptr` is misaligned, or
/// the `len × size_of::<T>()` octets wrap or exceed `isize::MAX`.
///
/// # Safety
/// For `len` > 0, `ptr` must be valid for reads of `len` initialized `T`, not written during
/// `'a`.
#[expect(
    unsafe_code,
    reason = "checked access to caller memory (CABI-022, GEN-071)"
)]
pub(crate) unsafe fn configs<'a, T: Copy>(ptr: *const T, len: usize) -> Result<Configs<'a, T>> {
    let empty = Configs {
        ptr,
        len: 0,
        life: PhantomData,
    };
    if len == 0 {
        return Ok(empty);
    }
    if ptr.is_null() || !ptr.is_aligned() {
        return Err(invalid_argument());
    }
    let total = size_of::<T>()
        .checked_mul(len)
        .ok_or_else(invalid_argument)?;
    if range(ptr.cast::<u8>(), total).is_none() || isize::try_from(total).is_err() {
        return Err(invalid_argument());
    }
    Ok(Configs { len, ..empty })
}

/// The address range `[start, end)` of `len` octets at `ptr`, if it does not wrap.
fn range(ptr: *const u8, len: usize) -> Option<(usize, usize)> {
    let start = ptr.addr();
    start.checked_add(len).map(|end| (start, end))
}

/// `len` octets at `ptr` as an input buffer: `(const uint8_t *ptr, size_t len)` (CABI-011,
/// CABI-022). `NULL` is allowed for an empty buffer.
///
/// # Errors
/// `InvalidField` (no field) when `ptr` is `NULL` and `len` is not 0, or the range wraps or
/// exceeds `isize::MAX`.
///
/// # Safety
/// For `len` > 0, `ptr` must be valid for reads of `len` initialized octets, not written
/// during `'a`.
#[expect(
    unsafe_code,
    reason = "checked access to caller memory (CABI-022, GEN-071)"
)]
pub(crate) unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() || range(ptr, len).is_none() || isize::try_from(len).is_err() {
        return Err(invalid_argument());
    }
    // SAFETY: non-null, a range that does not wrap and fits `isize`, checked above; valid for
    // reads of `len` octets by the caller's contract. `u8` has no alignment requirement.
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// `ptr` and `len` as an input buffer that overlaps none of `others` (CABI-022).
///
/// An engine lends its state in the caller's storage as `&mut` for the call, so an input buffer
/// must not lie in that storage (c-abi.md §12.2 item 3; GEN-071).
///
/// # Errors
/// As [`bytes`], and `InvalidField` (no field) when the range overlaps one of `others`.
///
/// # Safety
/// As for [`bytes`].
#[expect(
    unsafe_code,
    reason = "checked access to caller memory (CABI-022, GEN-071)"
)]
pub(crate) unsafe fn bytes_disjoint<'a>(
    ptr: *const u8,
    len: usize,
    others: &[(*const u8, usize)],
) -> Result<&'a [u8]> {
    // SAFETY: forwarded from the caller.
    let slice = unsafe { bytes(ptr, len) }?;
    if len != 0 {
        let Some((start, end)) = range(ptr, len) else {
            return Err(invalid_argument());
        };
        let overlaps = others
            .iter()
            .any(|&(p, n)| n != 0 && range(p, n).is_none_or(|(s, e)| s < end && start < e));
        if overlaps {
            return Err(invalid_argument());
        }
    }
    Ok(slice)
}

/// `cap` octets at `ptr` as an in-place read-write buffer: `(uint8_t *ptr, size_t cap)`
/// (CABI-011, CABI-022). `NULL` is allowed for an empty buffer. `inputs` are the call's input
/// buffers, which it must not overlap.
///
/// Reserved for in-place read-write buffers whose bytes are caller-initialized
/// (`ccsds_sync_randomize`). Write-only output buffers must use [`bytes_uninit`] so that
/// uninitialized caller memory is never materialized as `&mut [u8]`.
///
/// # Errors
/// `InvalidField` (no field) when `ptr` is `NULL` and `cap` is not 0, the range wraps or
/// exceeds `isize::MAX`, or it overlaps one of `inputs`.
///
/// # Safety
/// For `cap` > 0, `ptr` must be valid for reads and writes of `cap` initialized octets, accessed
/// through nothing else during `'a`.
#[cfg(any(feature = "sync", test))]
#[expect(
    unsafe_code,
    reason = "checked access to caller memory (CABI-022, GEN-071)"
)]
pub(crate) unsafe fn bytes_mut<'a>(
    ptr: *mut u8,
    cap: usize,
    inputs: &[(*const u8, usize)],
) -> Result<&'a mut [u8]> {
    if cap == 0 {
        return Ok(&mut []);
    }
    let Some((start, end)) = range(ptr, cap) else {
        return Err(invalid_argument());
    };
    if ptr.is_null() || isize::try_from(cap).is_err() {
        return Err(invalid_argument());
    }
    let overlaps = inputs
        .iter()
        .any(|&(p, len)| len != 0 && range(p, len).is_none_or(|(s, e)| s < end && start < e));
    if overlaps {
        return Err(invalid_argument());
    }
    // SAFETY: non-null, a range that does not wrap and fits `isize`, disjoint from every input
    // buffer, checked above; valid, initialized, and exclusive by the caller's contract.
    Ok(unsafe { core::slice::from_raw_parts_mut(ptr, cap) })
}

/// A write-only caller buffer over `MaybeUninit<u8>` (CABI-011, CABI-022, GEN-071).
///
/// Implements [`OutputBuffer`]: [`init_range`](OutputBuffer::init_range) zeroes only the
/// requested sub-range `start..end` and returns `&mut [u8]` over it, leaving bytes outside
/// `start..end` untouched (preserving previously written bytes in `0..start` while leaving an
/// uninitialized tail in `end..capacity` untouched).
pub(crate) struct UninitBuf<'a>(&'a mut [MaybeUninit<u8>]);

impl OutputBuffer for UninitBuf<'_> {
    type Target = Self;

    #[inline]
    fn as_target(&mut self) -> &mut Self {
        self
    }

    #[inline]
    fn capacity(&self) -> usize {
        self.0.len()
    }

    #[expect(
        unsafe_code,
        reason = "initializes only the requested sub-range of caller MaybeUninit<u8> memory (CABI-022, GEN-071)"
    )]
    fn init_range(&mut self, start: usize, end: usize) -> Option<&mut [u8]> {
        let slice = self.0.get_mut(start..end)?;
        let len = slice.len();
        let ptr = slice.as_mut_ptr().cast::<u8>();
        // SAFETY: `slice` is a valid, exclusive `&mut [MaybeUninit<u8>]` of length `len`, so
        // writing `len` zero bytes to `ptr` is in bounds and exclusive.
        unsafe { core::ptr::write_bytes(ptr, 0, len) };
        // SAFETY: `write_bytes` initialized every byte in `0..len` to 0, so `from_raw_parts_mut`
        // over the same non-null, exclusive pointer and length is sound.
        Some(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
    }
}

/// `cap` octets at `ptr` as a write-only output buffer over `MaybeUninit<u8>` (CABI-011,
/// CABI-022, GEN-071). `NULL` is allowed for an empty buffer. `inputs` are the call's input
/// buffers, which it must not overlap.
///
/// # Errors
/// `InvalidField` (no field) when `ptr` is `NULL` and `cap` is not 0, the range wraps or
/// exceeds `isize::MAX`, or it overlaps one of `inputs`.
///
/// # Safety
/// For `cap` > 0, `ptr` must be valid for writes of `cap` octets (which may be uninitialized),
/// accessed through nothing else during `'a`.
#[expect(
    unsafe_code,
    reason = "checked access to caller memory (CABI-022, GEN-071)"
)]
pub(crate) unsafe fn bytes_uninit<'a>(
    ptr: *mut u8,
    cap: usize,
    inputs: &[(*const u8, usize)],
) -> Result<UninitBuf<'a>> {
    if cap == 0 {
        return Ok(UninitBuf(&mut []));
    }
    let Some((start, end)) = range(ptr, cap) else {
        return Err(invalid_argument());
    };
    if ptr.is_null() || isize::try_from(cap).is_err() {
        return Err(invalid_argument());
    }
    let overlaps = inputs
        .iter()
        .any(|&(p, len)| len != 0 && range(p, len).is_none_or(|(s, e)| s < end && start < e));
    if overlaps {
        return Err(invalid_argument());
    }
    // SAFETY: non-null, a range that does not wrap and fits `isize`, disjoint from every input
    // buffer, checked above; valid for writes and exclusive by the caller's contract.
    // `MaybeUninit<u8>` has alignment 1 and requires no prior initialization.
    Ok(UninitBuf(unsafe {
        core::slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), cap)
    }))
}

/// A checked optional error-detail slot for [`ErrorSlot::call`] (CABI-020, CABI-021, CABI-022).
pub(crate) enum ErrorSlot<'a> {
    /// `NULL` or a non-null, aligned, non-wrapping detail pointer.
    Valid(Option<Out<'a, ccsds_error_detail_t>>),
    /// A misaligned or wrapping detail pointer; [`ErrorSlot::call`] rejects it before running `f`.
    Invalid,
}

impl ErrorSlot<'_> {
    /// Runs `f` and reports its result: [`CCSDS_OK`], or the catalogue code with the
    /// detail written to the slot when it is not `NULL` (CABI-020, CABI-021).
    ///
    /// A misaligned or wrapping detail pointer is rejected before `f` runs, with
    /// `CCSDS_ERR_INVALID_FIELD`; the detail is then not written.
    pub(crate) fn call(self, f: impl FnOnce() -> Result<()>) -> u32 {
        let target = match self {
            Self::Valid(t) => t,
            Self::Invalid => return CCSDS_ERR_INVALID_FIELD,
        };
        match f() {
            Ok(()) => CCSDS_OK,
            Err(e) => {
                if let Some(d) = target {
                    d.set(ccsds_error_detail_t::from(e));
                }
                status(e)
            }
        }
    }
}

/// Checks `detail` as an optional error-detail slot for [`ErrorSlot::call`] (CABI-020, CABI-021,
/// CABI-022).
///
/// # Safety
/// A non-null, aligned `detail` must be valid for one write of `ccsds_error_detail_t` for `'a`.
#[expect(
    unsafe_code,
    reason = "checked access to caller memory (CABI-022, GEN-071)"
)]
pub(crate) unsafe fn err_slot<'a>(detail: *mut ccsds_error_detail_t) -> ErrorSlot<'a> {
    match NonNull::new(detail) {
        None => ErrorSlot::Valid(None),
        Some(d)
            if d.as_ptr().is_aligned()
                && range(d.as_ptr().cast::<u8>(), size_of::<ccsds_error_detail_t>()).is_some() =>
        {
            ErrorSlot::Valid(Some(Out {
                ptr: d,
                life: PhantomData,
            }))
        }
        Some(_) => ErrorSlot::Invalid,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[expect(
    unsafe_code,
    reason = "the tests call the unsafe checks with valid and invalid pointers"
)]
mod tests {
    use super::*;
    use crate::error::{CCSDS_DETAIL_NONE, CCSDS_ERR_INCOMPLETE};

    #[test]
    fn buffers_are_checked() {
        // req: CABI-022, CABI-011
        let data = [1_u8, 2, 3];
        // SAFETY: `data` is valid for reads of 3 octets.
        let r = unsafe { bytes(data.as_ptr(), 3) };
        assert_eq!(r, Ok(&data[..]));
        // SAFETY: NULL with length 0 is permitted by `bytes`.
        let r = unsafe { bytes(core::ptr::null(), 0) };
        assert_eq!(r, Ok(&[][..]));
        // SAFETY: NULL with non-zero length is rejected before any dereference.
        let r = unsafe { bytes(core::ptr::null(), 1) };
        assert_eq!(r, Err(invalid_argument()));
        let wrap = core::ptr::without_provenance::<u8>(usize::MAX);
        // SAFETY: a wrapping range is rejected before any dereference.
        let r = unsafe { bytes(wrap, 2) };
        assert_eq!(r, Err(invalid_argument()));
    }

    #[test]
    fn output_buffers_must_not_overlap_inputs() {
        // req: CABI-022
        let mut buf = [0_u8; 8];
        let base = buf.as_mut_ptr();
        // SAFETY: offset 4 is within the 8-byte `buf` allocation.
        let inside = unsafe { base.add(4) }.cast_const();
        // SAFETY: `base..base+4` is valid for writes and disjoint from `inside..inside+4`.
        let r = unsafe { bytes_mut(base, 4, &[(inside, 4)]) };
        assert!(r.is_ok());
        // SAFETY: overlapping input/output ranges are rejected before any slice is created.
        let r = unsafe { bytes_mut(base, 5, &[(inside, 4)]) }.map(|b| b.len());
        assert_eq!(r, Err(invalid_argument()));
        // SAFETY: offset 4 is within the 8-byte `buf` allocation.
        let base_plus_4 = unsafe { base.add(4) };
        // SAFETY: overlapping input/output ranges are rejected before any slice is created.
        let r = unsafe { bytes_mut(base_plus_4, 4, &[(base.cast_const(), 5)]) }.map(|b| b.len());
        assert_eq!(r, Err(invalid_argument()));
        // SAFETY: `base..base+8` is valid for writes; empty NULL input does not overlap.
        let r = unsafe { bytes_mut(base, 8, &[(core::ptr::null(), 0)]) };
        assert!(r.is_ok());
        // SAFETY: NULL with capacity 0 is permitted by `bytes_mut`.
        let r = unsafe { bytes_mut(core::ptr::null_mut(), 0, &[]) }.map(|b| b.len());
        assert_eq!(r, Ok(0));
        // SAFETY: NULL with non-zero capacity is rejected before any dereference.
        let r = unsafe { bytes_mut(core::ptr::null_mut(), 1, &[]) }.map(|b| b.len());
        assert_eq!(r, Err(invalid_argument()));
        let wrap = core::ptr::without_provenance_mut::<u8>(usize::MAX);
        // SAFETY: wrapping output range is rejected before any dereference.
        let r = unsafe { bytes_mut(wrap, 2, &[]) }.map(|b| b.len());
        assert_eq!(r, Err(invalid_argument()));
        let wrapped_input = core::ptr::without_provenance::<u8>(usize::MAX);
        // SAFETY: wrapping input range is rejected before any slice is created.
        let r = unsafe { bytes_mut(base, 1, &[(wrapped_input, 2)]) }.map(|b| b.len());
        assert_eq!(r, Err(invalid_argument()));
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Cfg {
        value: u32,
    }

    #[test]
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "a misaligned pointer, rejected before any access"
    )]
    fn configurations_are_read_by_value() {
        // req: CABI-022
        let ok = Cfg { value: 7 };
        // SAFETY: `&raw const ok` points to a live, aligned `Cfg`.
        let r = unsafe { read(&raw const ok) };
        assert_eq!(r, Ok(ok));
        // SAFETY: NULL is rejected before any read.
        let r = unsafe { read::<Cfg>(core::ptr::null()) };
        assert_eq!(r, Err(invalid_argument()));
        let words = [0_u32; 4];
        let misaligned = words.as_ptr().cast::<u8>().wrapping_add(1).cast::<Cfg>();
        // SAFETY: misaligned pointer is rejected before any read.
        let r = unsafe { read(misaligned) };
        assert_eq!(r, Err(invalid_argument()));
        // SAFETY: misaligned pointer is rejected before any write.
        let r = unsafe { out(misaligned.cast_mut()) };
        assert!(r.is_err());
        // SAFETY: NULL is rejected before any write.
        let r = unsafe { out::<Cfg>(core::ptr::null_mut()) };
        assert!(r.is_err());
    }

    #[test]
    fn configuration_arrays_are_c_arrays() {
        // req: CABI-022
        let cfgs = [Cfg { value: 1 }, Cfg { value: 2 }];
        // SAFETY: `cfgs` is valid for reads of 2 initialized `Cfg` values.
        let array = unsafe { configs(cfgs.as_ptr(), 2) }.unwrap();
        assert_eq!(array.len(), 2);
        assert_eq!(array.get(1), Ok(cfgs[1]));
        assert_eq!(array.get(2), Err(invalid_argument()));
        // SAFETY: NULL with length 0 is permitted by `configs`.
        let r = unsafe { configs::<Cfg>(core::ptr::null(), 0) }.map(|a| a.len());
        assert_eq!(r, Ok(0));
        // SAFETY: NULL with non-zero length is rejected before any read.
        let r = unsafe { configs::<Cfg>(core::ptr::null(), 1) }.map(|a| a.len());
        assert_eq!(r, Err(invalid_argument()));
        // SAFETY: overflowing byte length is rejected before any read.
        let r = unsafe { configs(&raw const cfgs[0], usize::MAX) }.map(|a| a.len());
        assert_eq!(r, Err(invalid_argument()));
    }

    #[test]
    fn modes_and_flags_take_only_their_constants() {
        // req: API-030, CABI-010, CABI-022
        assert_eq!(mode(CCSDS_MODE_STRICT), Ok(DecodeMode::Strict));
        assert_eq!(mode(CCSDS_MODE_LENIENT), Ok(DecodeMode::Lenient));
        assert_eq!(mode(2), Err(invalid_argument()));
        assert_eq!((flag(0), flag(1)), (Ok(false), Ok(true)));
        assert_eq!(flag(2), Err(invalid_argument()));
    }

    #[test]
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "a misaligned pointer, rejected before any access"
    )]
    fn call_reports_status_and_detail() {
        // req: CABI-020, CABI-021
        let mut d = ccsds_error_detail_t::default();
        // SAFETY: `d` is a live, aligned detail struct.
        let slot = unsafe { err_slot(&raw mut d) };
        assert_eq!(slot.call(|| Ok(())), CCSDS_OK);
        assert_eq!(d, ccsds_error_detail_t::default());
        // SAFETY: `d` is a live, aligned detail struct.
        let slot = unsafe { err_slot(&raw mut d) };
        assert_eq!(
            slot.call(|| Err(Error::incomplete(4))),
            CCSDS_ERR_INCOMPLETE
        );
        assert_eq!((d.kind, d.needed), (2, 4));
        // SAFETY: NULL detail pointer is permitted.
        let slot = unsafe { err_slot(core::ptr::null_mut()) };
        assert_eq!(
            slot.call(|| Err(invalid_argument())),
            CCSDS_ERR_INVALID_FIELD
        );
        // SAFETY: `d` is a live, aligned detail struct.
        let slot = unsafe { err_slot(&raw mut d) };
        assert_eq!(slot.call(|| Err(invalid_argument())), 6);
        assert_eq!((d.kind, d.field, d.detail), (6, 0, CCSDS_DETAIL_NONE));
        let words = [0_u64; 8];
        let misaligned = words
            .as_ptr()
            .cast::<u8>()
            .wrapping_add(1)
            .cast::<ccsds_error_detail_t>()
            .cast_mut();
        let mut ran = false;
        // SAFETY: misaligned detail pointer is rejected before any write.
        let slot = unsafe { err_slot(misaligned) };
        assert_eq!(
            slot.call(|| {
                ran = true;
                Ok(())
            }),
            CCSDS_ERR_INVALID_FIELD
        );
        assert!(!ran);
    }

    #[test]
    fn wrapping_pointers_are_rejected() {
        // req: CABI-022, GEN-071
        let cfg_wrap = usize::MAX & !(align_of::<Cfg>() - 1);
        let detail_wrap = usize::MAX & !(align_of::<ccsds_error_detail_t>() - 1);
        // SAFETY: wrapping pointer is rejected before any read.
        let r = unsafe { read(core::ptr::without_provenance::<Cfg>(cfg_wrap)) };
        assert_eq!(r, Err(invalid_argument()));
        // SAFETY: wrapping pointer is rejected before any write.
        let r = unsafe { out(core::ptr::without_provenance_mut::<Cfg>(cfg_wrap)) };
        assert!(r.is_err());
        let mut ran = false;
        // SAFETY: wrapping detail pointer is rejected before any write.
        let slot = unsafe {
            err_slot(core::ptr::without_provenance_mut::<ccsds_error_detail_t>(
                detail_wrap,
            ))
        };
        assert_eq!(
            slot.call(|| {
                ran = true;
                Ok(())
            }),
            CCSDS_ERR_INVALID_FIELD
        );
        assert!(!ran);
    }

    #[test]
    fn out_disjoint_rejects_overlap_via_ptr_range() {
        // req: CABI-022, GEN-071
        let mut pair = [Cfg { value: 1 }, Cfg { value: 2 }];
        let base = pair.as_mut_ptr();
        // SAFETY: overlapping pointer is rejected before any write.
        let r = unsafe { out_disjoint(base, &[ptr_range(base.cast_const())]) };
        assert!(r.is_err());
        // SAFETY: offset 1 is within the 2-element `pair` array.
        let second = unsafe { base.add(1) };
        // SAFETY: `second` is valid for one write and disjoint from `base`.
        let checked = unsafe { out_disjoint(second, &[ptr_range(base.cast_const())]) }.unwrap();
        checked.set(Cfg { value: 9 });
        assert_eq!(pair[1], Cfg { value: 9 });
    }

    #[test]
    fn as_ref_disjoint_checks_null_alignment_wrap_and_overlap() {
        // req: CABI-022, GEN-071, VER-011
        let pair = [Cfg { value: 11 }, Cfg { value: 22 }];
        let base = pair.as_ptr();
        let misaligned = base.wrapping_byte_add(1);
        let cfg_wrap = usize::MAX & !(align_of::<Cfg>() - 1);
        // SAFETY: NULL is rejected before any read.
        let r = unsafe { as_ref_disjoint(core::ptr::null::<Cfg>(), &[]) };
        assert_eq!(r, Err(invalid_argument()));
        // SAFETY: misaligned pointer is rejected before any read.
        let r = unsafe { as_ref_disjoint(misaligned, &[]) };
        assert_eq!(r, Err(invalid_argument()));
        // SAFETY: wrapping pointer is rejected before any read.
        let r = unsafe { as_ref_disjoint(core::ptr::without_provenance::<Cfg>(cfg_wrap), &[]) };
        assert_eq!(r, Err(invalid_argument()));
        // SAFETY: overlapping pointer is rejected before any read.
        let r = unsafe { as_ref_disjoint(base, &[ptr_range(base)]) };
        assert_eq!(r, Err(invalid_argument()));
        // SAFETY: offset 1 is within the 2-element `pair` array.
        let second = unsafe { base.add(1) };
        // SAFETY: `second` is valid for reads and disjoint from `base`.
        let r = unsafe { as_ref_disjoint(second, &[ptr_range(base)]) };
        assert_eq!(r, Ok(&Cfg { value: 22 }));
    }
}
