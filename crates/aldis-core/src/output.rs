//! Output buffer abstraction for write-only caller memory (API-061, CABI-022, GEN-071).
//!
//! Encoders and engines write into a caller-supplied output area without reading bytes they did
//! not write. Rust callers pass `&mut [u8]` or `&mut [u8; N]` directly (coercing to
//! `&mut dyn OutputBuffer`). Foreign callers such as `aldis-ffi` implement [`OutputBuffer`] over
//! `&mut [MaybeUninit<u8>]` so that only the sub-range actually written is initialized, avoiding
//! undefined behaviour from forming `&mut [u8]` over uninitialized caller memory.

/// A caller-supplied output buffer whose uninitialized tail need not be touched before writing
/// (API-061, CABI-022, GEN-071).
///
/// Rust callers pass `&mut [u8]` or `&mut [u8; N]`, which coerce to `&mut dyn OutputBuffer`.
/// Foreign callers implement this trait over `&mut [MaybeUninit<u8>]` so only the range
/// `start..end` that an encoder or engine writes is initialized.
pub trait OutputBuffer {
    /// Total capacity of the buffer in octets.
    fn capacity(&self) -> usize;

    /// Initializes the sub-range `start..end` (if not already initialized) and returns it as a
    /// mutable byte slice, or `None` if `start > end` or `end > self.capacity()`.
    ///
    /// Octets outside `start..end` are left untouched, so multi-step writers (such as
    /// reassemblers) preserve previously written octets in `0..start` while leaving
    /// `end..capacity` uninitialized.
    fn init_range(&mut self, start: usize, end: usize) -> Option<&mut [u8]>;
}

impl OutputBuffer for [u8] {
    fn capacity(&self) -> usize {
        self.len()
    }

    fn init_range(&mut self, start: usize, end: usize) -> Option<&mut [u8]> {
        self.get_mut(start..end)
    }
}

impl<B: OutputBuffer + ?Sized> OutputBuffer for &mut B {
    fn capacity(&self) -> usize {
        (**self).capacity()
    }

    fn init_range(&mut self, start: usize, end: usize) -> Option<&mut [u8]> {
        (**self).init_range(start, end)
    }
}

impl<const N: usize> OutputBuffer for [u8; N] {
    fn capacity(&self) -> usize {
        N
    }

    fn init_range(&mut self, start: usize, end: usize) -> Option<&mut [u8]> {
        self.as_mut_slice().get_mut(start..end)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::OutputBuffer;

    fn exercise_unsized<B: OutputBuffer + ?Sized>(buf: &mut B) {
        assert_eq!(buf.capacity(), 8);
        let sub = buf.init_range(2, 5).expect("valid range");
        sub.copy_from_slice(&[1, 2, 3]);
        assert_eq!(sub, &[1, 2, 3]);
        assert_eq!(buf.init_range(0, 0).expect("empty start"), &[]);
        assert_eq!(buf.init_range(4, 4).expect("empty mid"), &[]);
        assert_eq!(buf.init_range(8, 8).expect("empty end"), &[]);
        assert!(buf.init_range(5, 2).is_none());
        assert!(buf.init_range(0, 9).is_none());
        assert!(buf.init_range(9, 9).is_none());
    }

    #[test]
    fn slice_output_buffer_capacity_and_ranges() {
        // req: API-061, CABI-022, GEN-071
        let mut backing = [0xAA_u8; 8];
        exercise_unsized(backing.as_mut_slice());
        assert_eq!(backing, [0xAA, 0xAA, 1, 2, 3, 0xAA, 0xAA, 0xAA]);

        let mut backing2 = [0xAA_u8; 8];
        let mut slice = backing2.as_mut_slice();
        let buf: &mut dyn OutputBuffer = &mut slice;
        assert_eq!(buf.capacity(), 8);
        let sub = buf.init_range(2, 5).expect("valid range");
        sub.copy_from_slice(&[1, 2, 3]);
        assert!(buf.init_range(5, 2).is_none());
        assert!(buf.init_range(0, 9).is_none());
        assert_eq!(backing2, [0xAA, 0xAA, 1, 2, 3, 0xAA, 0xAA, 0xAA]);
    }

    #[test]
    fn array_output_buffer_capacity_and_ranges() {
        // req: API-061, CABI-022, GEN-071
        let mut backing = [0x55_u8; 4];
        let buf: &mut dyn OutputBuffer = &mut backing;
        assert_eq!(buf.capacity(), 4);

        let sub = buf.init_range(1, 3).expect("valid range");
        sub.copy_from_slice(&[9, 8]);
        assert_eq!(sub, &[9, 8]);

        assert_eq!(buf.init_range(4, 4).expect("empty end"), &[]);
        assert!(buf.init_range(3, 1).is_none());
        assert!(buf.init_range(0, 5).is_none());

        assert_eq!(backing, [0x55, 9, 8, 0x55]);
    }
}
