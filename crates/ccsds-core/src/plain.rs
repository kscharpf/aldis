//! The `Plain` proof: a frame whose SDLS processing is done (RS-023, API-017, API-073, API-074).
//!
//! A frame is `Received` (the octets), then decoded and FECF-checked (a [`Checked`] view when it
//! also matches the managed parameters of its channel), then `Plain`. `Plain<F>` and
//! [`Checked<F>`](crate::checked::Checked) are orthogonal wrappers of a frame `F`, next to
//! [`Lenient`](crate::mode::Lenient): a receiving engine's frame input takes `Plain<F>` and
//! FARM-1's intake takes a checked frame, and `Plain<Checked<F>>` is both.
//!
//! [`Plain`] has no public constructor. A value of it is made only by
//! [`SecuritySlices::into_plain`], which needs a frame with no Security Header or Trailer to
//! take through [`NoSecurity`], or by [`Plain::verify_with`], which verifies an SDLS-protected
//! buffer with a [`SecurityHook`] before decoding it. [`SecuritySlices`] has no type parameter,
//! so a frame type has one implementation, and only the crate that defines the frame can write it
//! (the orphan rule: a foreign trait for a foreign type with no local type in it is refused,
//! E0117): no other crate can make a `Plain` codec frame without the codec's own accessors. The
//! compile-fail example on `ccsds_tm`'s implementation shows the attack.

use core::ops::Deref;

use crate::checked::Checked;
use crate::crc::{verify_fecf, write_fecf};
use crate::error::{Error, ErrorDetail, ErrorKind, Result};
use crate::field;
use crate::finishing::{require_layout, require_unsecured};
use crate::layout::FECF_LEN;
use crate::security::{FrameCtx, NoSecurity, SecuredFields, SecurityHook, SecurityLayout};

/// A frame `F` whose SDLS processing is done (355.0 §2.3; RS-023, API-074).
///
/// Constructed either via [`SecuritySlices::into_plain`] with [`NoSecurity`] on a channel with no
/// Security Header or Trailer, or via [`Plain::verify_with`] with a [`SecurityHook`] on an
/// SDLS-protected channel. It dereferences to the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plain<F> {
    frame: F,
}

impl<F> Plain<F> {
    /// The frame, without the proof that its SDLS processing is done.
    #[must_use]
    pub fn into_frame(self) -> F {
        self.frame
    }

    /// The frame, by reference; usable where `Deref` is not applied implicitly.
    #[must_use]
    pub const fn as_frame(&self) -> &F {
        &self.frame
    }

    /// Verifies an SDLS-protected frame in place with `hook`, then decodes the verified buffer
    /// into a `Plain<F>` proof (355.0 §2.3, §4.2.4; API-074, RS-023).
    ///
    /// When `fecf` is `true`, the wire FECF is checked first (`verify_fecf`, API-074), then
    /// `hook.verify(ctx, buf, fields)` authenticates and decrypts the data field in place, and
    /// the FECF in `buf` is refreshed over the decrypted bytes so `decode(buf)` succeeds with the
    /// channel's strict FECF check. A [`NoSecurity`] hook is rejected for any non-zero Security
    /// Header or Trailer.
    ///
    /// Before calling `hook.verify`, `fields.trailer().end` is checked against the FECF boundary
    /// (or `buf.len()` when `fecf` is `false`). After `hook.verify`, the returned plaintext range
    /// must be non-inverted and lie within `fields.data()`. After `decode(buf)`, when `fecf` is
    /// `true`, `frame.frame_octets().len()` must equal `buf.len()`; in all cases `frame.frame_octets()`
    /// must originate at `buf`, fit within `buf.len()`, and cover `fields.trailer().end`, and the
    /// decoded security header, data field, and security trailer slices must match `fields` in
    /// both length and byte offset within `buf`.
    ///
    /// # Errors
    /// - `InvalidConfig` if `fields` exceeds `SecurityLayout` limits;
    /// - `InvalidField` (`security_header_len`, `security_trailer_len`, or `secured_fields`) if
    ///   `hook.layout()` or the decoded frame's security lengths do not match `fields`, or if
    ///   `fields.trailer().end` exceeds `buf.len()` or overlaps the FECF when `fecf` is `true`;
    /// - `CrcMismatch` if `fecf` is `true` and the wire FECF fails;
    /// - `Security` if `hook.verify` rejects the frame, returns an inverted or out-of-bounds
    ///   plaintext range, if `frame.frame_octets()` does not start at `buf`, exceeds `buf.len()`,
    ///   or is shorter than `fields.trailer().end`, or if the decoded security header, data
    ///   field, or security trailer length/offset does not match `fields`;
    /// - `LengthMismatch` (`frame_len`) if `fecf` is `true` and `frame.frame_octets().len()`
    ///   differs from `buf.len()`;
    /// - or any error returned by `decode`.
    pub fn verify_with<'a, H, D>(
        hook: &mut H,
        ctx: &FrameCtx,
        buf: &'a mut [u8],
        fields: &SecuredFields,
        fecf: bool,
        decode: D,
    ) -> Result<Self>
    where
        F: SecuritySlices,
        H: SecurityHook,
        D: FnOnce(&'a [u8]) -> Result<F>,
    {
        verify_buffer(hook, *ctx, buf, fields, fecf)?;
        let buf_addr = buf.as_ptr().addr();
        let buf_len = buf.len();
        let frame = decode(buf)?;
        check_decoded_security(
            &FrameParts {
                octets: frame.frame_octets(),
                header: frame.security_header(),
                data: frame.data_field(),
                trailer: frame.security_trailer(),
            },
            buf_addr,
            buf_len,
            fields,
            fecf,
        )?;
        Ok(Self { frame })
    }
}

fn verify_buffer(
    hook: &mut dyn SecurityHook,
    ctx: FrameCtx,
    buf: &mut [u8],
    fields: &SecuredFields,
    fecf: bool,
) -> Result<()> {
    let expected = SecurityLayout::new(fields.header().len(), fields.trailer().len())?;
    require_layout(hook.layout(), expected.header_len(), expected.trailer_len())?;
    let fecf_len = if fecf { FECF_LEN } else { 0 };
    let Some(max_end) = buf.len().checked_sub(fecf_len) else {
        return Err(Error::new(ErrorKind::InvalidField).with_field(field::SECURED_FIELDS));
    };
    if fields.trailer().end > max_end {
        return Err(Error::new(ErrorKind::InvalidField).with_field(field::SECURED_FIELDS));
    }
    if fecf {
        verify_fecf(buf)?;
    }
    let plain_range = hook.verify(&ctx, buf, fields)?;
    let data = fields.data();
    if plain_range.start > plain_range.end
        || plain_range.start < data.start
        || plain_range.end > data.end
    {
        return Err(Error::new(ErrorKind::Security));
    }
    if fecf {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "verify_fecf above already proved buf.len() >= FECF_LEN"
        )]
        let _ = write_fecf(buf);
    }
    Ok(())
}

#[expect(
    clippy::as_conversions,
    reason = "usize widens losslessly to u64 on 32- and 64-bit targets"
)]
const fn usize_to_u64(v: usize) -> u64 {
    v as u64
}

struct FrameParts<'a> {
    octets: &'a [u8],
    header: &'a [u8],
    data: &'a [u8],
    trailer: &'a [u8],
}

fn check_decoded_security(
    parts: &FrameParts<'_>,
    buf_addr: usize,
    buf_len: usize,
    fields: &SecuredFields,
    fecf: bool,
) -> Result<()> {
    if fecf && parts.octets.len() != buf_len {
        return Err(Error::new(ErrorKind::LengthMismatch)
            .with_field(field::FRAME_LEN)
            .with_detail(ErrorDetail::Expected {
                expected: usize_to_u64(buf_len),
                found: usize_to_u64(parts.octets.len()),
            }));
    }
    let expected_header = fields.header();
    let expected_data = fields.data();
    let expected_trailer = fields.trailer();
    if parts.octets.len() > buf_len
        || parts.octets.as_ptr().addr() != buf_addr
        || expected_trailer.end > parts.octets.len()
    {
        return Err(Error::new(ErrorKind::Security).with_field(field::SECURED_FIELDS));
    }
    if parts.header.len() != expected_header.len() {
        return Err(Error::new(ErrorKind::InvalidField)
            .with_field(field::SECURITY_HEADER_LEN)
            .with_detail(ErrorDetail::Expected {
                expected: usize_to_u64(expected_header.len()),
                found: usize_to_u64(parts.header.len()),
            }));
    }
    if parts.trailer.len() != expected_trailer.len() {
        return Err(Error::new(ErrorKind::InvalidField)
            .with_field(field::SECURITY_TRAILER_LEN)
            .with_detail(ErrorDetail::Expected {
                expected: usize_to_u64(expected_trailer.len()),
                found: usize_to_u64(parts.trailer.len()),
            }));
    }
    if parts.data.len() != expected_data.len() {
        return Err(Error::new(ErrorKind::Security).with_field(field::SECURED_FIELDS));
    }
    if !parts.header.is_empty()
        && parts.header.as_ptr().addr().checked_sub(buf_addr) != Some(expected_header.start)
    {
        return Err(Error::new(ErrorKind::Security).with_field(field::SECURED_FIELDS));
    }
    if !parts.data.is_empty()
        && parts.data.as_ptr().addr().checked_sub(buf_addr) != Some(expected_data.start)
    {
        return Err(Error::new(ErrorKind::Security).with_field(field::SECURED_FIELDS));
    }
    if !parts.trailer.is_empty()
        && parts.trailer.as_ptr().addr().checked_sub(buf_addr) != Some(expected_trailer.start)
    {
        return Err(Error::new(ErrorKind::Security).with_field(field::SECURED_FIELDS));
    }
    Ok(())
}

impl<F> Deref for Plain<F> {
    type Target = F;

    fn deref(&self) -> &F {
        &self.frame
    }
}

/// A frame that is both checked and plain gives up its channel check where only the SDLS proof
/// matters, such as a receiving engine's frame input (RS-023, API-016, API-017).
///
/// Only the [`Checked`] proof is dropped: the result has the same [`Plain`] proof as the
/// original, so no proof is made, only forgotten.
impl<F> From<Plain<Checked<F>>> for Plain<F> {
    fn from(plain: Plain<Checked<F>>) -> Self {
        Self {
            frame: plain.frame.into_frame(),
        }
    }
}

/// A frame that exposes its full octets and the Security Header and Trailer of its channel
/// (355.0 §2.3; RS-023, API-070, API-074).
///
/// A codec implements the accessors for its frame; callers use
/// [`into_plain`](Self::into_plain) on unsecured channels or [`Plain::verify_with`] on
/// SDLS-protected channels, the only ways to construct a [`Plain`] frame. The trait has no type
/// parameter, so a frame type has at most one implementation, and only the crate that defines
/// the frame can write it (see the module docs). [`Checked<F>`] implements it when `F` does, so
/// `into_plain` takes a frame or a checked frame alike.
pub trait SecuritySlices: Sized {
    /// The whole encoded frame octets borrowed from the input buffer (355.0 §2.3; RS-023,
    /// API-074).
    fn frame_octets(&self) -> &[u8];

    /// The Security Header octets: empty on a channel with no SDLS.
    fn security_header(&self) -> &[u8];

    /// The Transfer Frame Data Field octets covered by SDLS, corresponding to
    /// [`SecuredFields::data`] (355.0 §2.3, §4.1; RS-023, API-074).
    fn data_field(&self) -> &[u8];

    /// The Security Trailer octets: empty on a channel with no SDLS.
    fn security_trailer(&self) -> &[u8];

    /// The decoded-view to `Plain` step for a channel with no SDLS: `hook` is [`NoSecurity`], the
    /// identity, so the frame must have no Security Header or Trailer (RS-023, API-070,
    /// API-074). A channel with SDLS must verify the frame with [`Plain::verify_with`] and a
    /// cryptographic [`SecurityHook`] before an engine sees it.
    ///
    /// # Security
    /// `into_plain(NoSecurity)` performs **no cryptographic verification**: it only checks that
    /// `security_header()` and `security_trailer()` are empty. If a frame from an SDLS-protected
    /// channel is decoded with `SecurityLayout::NONE` (for example via `TmFrame::decode` or an
    /// unconfigured VC), calling `into_plain(NoSecurity)` will succeed and expose unauthenticated
    /// ciphertext and SDLS headers/trailers as plaintext data, bypassing SDLS authenticity and
    /// confidentiality. Use `into_plain(NoSecurity)` only on links without SDLS.
    ///
    /// # Errors
    /// `InvalidField` (`security_header_len`, or `security_trailer_len`) if the frame has a
    /// Security Header or Trailer: [`NoSecurity`] cannot verify it.
    fn into_plain(self, _hook: NoSecurity) -> Result<Plain<Self>> {
        require_unsecured(self.security_header().len(), self.security_trailer().len())?;
        Ok(Plain { frame: self })
    }
}

impl<F: SecuritySlices> SecuritySlices for Checked<F> {
    fn frame_octets(&self) -> &[u8] {
        self.as_frame().frame_octets()
    }

    fn security_header(&self) -> &[u8] {
        self.as_frame().security_header()
    }

    fn data_field(&self) -> &[u8] {
        self.as_frame().data_field()
    }

    fn security_trailer(&self) -> &[u8] {
        self.as_frame().security_trailer()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use core::ops::Range;

    use super::{Plain, SecuritySlices};
    use crate::checked::{Check, Checked, Rejection};
    use crate::crc::{verify_fecf, write_fecf};
    use crate::error::{ErrorDetail, ErrorKind};
    use crate::field;
    use crate::ids::{SpacecraftId, VcId};
    use crate::security::{
        FrameCtx, HookLayout, NoSecurity, SecuredFields, SecurityHook, SecurityLayout,
    };

    /// A frame borrowing its octets, Security Header, Data Field, and Security Trailer.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Demo<'a> {
        frame: &'a [u8],
        header: &'a [u8],
        data: &'a [u8],
        trailer: &'a [u8],
    }

    impl<'a> Demo<'a> {
        const fn new(frame: &'a [u8], header: &'a [u8], data: &'a [u8], trailer: &'a [u8]) -> Self {
            Self {
                frame,
                header,
                data,
                trailer,
            }
        }
    }

    impl SecuritySlices for Demo<'_> {
        fn frame_octets(&self) -> &[u8] {
            self.frame
        }

        fn security_header(&self) -> &[u8] {
            self.header
        }

        fn data_field(&self) -> &[u8] {
            self.data
        }

        fn security_trailer(&self) -> &[u8] {
            self.trailer
        }
    }

    impl Check for Demo<'_> {
        type Reason = ();
        type Lookup = ();

        fn verify(&self, (): &()) -> Result<(), Rejection<()>> {
            Ok(())
        }
    }

    fn tm_ctx() -> FrameCtx {
        FrameCtx::Tm {
            scid: SpacecraftId::<10>::new(1).unwrap(),
            vcid: VcId::<3>::new(0).unwrap(),
        }
    }

    struct FlipHook;
    impl SecurityHook for FlipHook {
        fn layout(&self) -> HookLayout {
            HookLayout::Exact(SecurityLayout::new(2, 2).unwrap())
        }
        fn protect(&mut self, _: &FrameCtx, _: &mut [u8], _: &SecuredFields) -> crate::Result<()> {
            Ok(())
        }
        fn verify(
            &mut self,
            _: &FrameCtx,
            frame: &mut [u8],
            fields: &SecuredFields,
        ) -> crate::Result<Range<usize>> {
            if frame.first() == Some(&0xFF) {
                return Err(crate::Error::new(ErrorKind::Security));
            }
            for b in frame.get_mut(fields.data()).unwrap_or_default() {
                *b ^= 0xAA;
            }
            Ok(fields.data())
        }
    }

    #[test]
    fn a_frame_without_sdls_becomes_plain() {
        // req: RS-023, API-017, API-074
        let plain: Plain<Demo<'_>> = Demo::new(&[1, 2], &[], &[1, 2], &[])
            .into_plain(NoSecurity)
            .unwrap();
        assert_eq!(plain.frame_octets(), &[1, 2]);
        assert_eq!(plain.security_header(), []);
        assert_eq!(plain.data_field(), &[1, 2]);
        assert_eq!(plain.as_frame(), &Demo::new(&[1, 2], &[], &[1, 2], &[]));
        assert_eq!(plain.into_frame(), Demo::new(&[1, 2], &[], &[1, 2], &[]));
    }

    #[test]
    fn a_checked_frame_becomes_plain_and_keeps_its_proof() {
        // req: RS-023, API-016, API-074
        let checked = Demo::new(&[9, 8], &[], &[9, 8], &[]).check(&()).unwrap();
        assert_eq!(checked.frame_octets(), &[9, 8]);
        assert_eq!(checked.data_field(), &[9, 8]);
        let plain: Plain<Checked<Demo<'_>>> = checked.into_plain(NoSecurity).unwrap();
        assert_eq!(
            plain.into_frame().into_frame(),
            Demo::new(&[9, 8], &[], &[9, 8], &[])
        );
    }

    #[test]
    fn a_checked_plain_frame_gives_up_the_check_and_keeps_plain() {
        // req: RS-023, API-016, API-017
        let both: Plain<Checked<Demo<'_>>> = Demo::new(&[], &[], &[], &[])
            .check(&())
            .unwrap()
            .into_plain(NoSecurity)
            .unwrap();
        let plain: Plain<Demo<'_>> = both.into();
        assert_eq!(plain.into_frame(), Demo::new(&[], &[], &[], &[]));
    }

    #[test]
    fn a_frame_with_sdls_fields_does_not() {
        // req: RS-023, API-070
        let e = Demo::new(&[1], &[1], &[], &[])
            .into_plain(NoSecurity)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidField);
        let e = Demo::new(&[1], &[], &[], &[1])
            .into_plain(NoSecurity)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidField);
        let checked = Demo::new(&[1], &[1], &[], &[]).check(&()).unwrap();
        assert!(checked.into_plain(NoSecurity).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "full verify_with error-path test matrix"
    )]
    fn verify_with_checks_fecf_and_hook() {
        // req: RS-023, API-070, API-074
        #[derive(Clone, Copy)]
        enum Outcome {
            Valid,
            ShortHeader,
            ShortTrailer,
            Err,
        }

        fn hrtb<F: for<'a> Fn(&'a [u8]) -> crate::Result<Demo<'a>>>(f: F) -> F {
            f
        }

        let ctx = tm_ctx();
        let fields = SecuredFields::adjacent(2, 2, 2, 2);
        let mut buf = [0x01, 0x02, 0x10, 0x20, 0xAB, 0xCD, 0x30, 0x40, 0, 0];
        write_fecf(&mut buf).unwrap();

        // Single closure type so `verify_with` is monomorphized once across all outcomes.
        let outcome = core::cell::Cell::new(Outcome::Valid);
        let decode_fn = hrtb(|b| {
            assert!(b.len() >= 8);
            match outcome.get() {
                Outcome::Valid => {
                    if b.get(8..10) != Some(&[0, 0]) {
                        verify_fecf(b)?;
                    }
                    Ok(Demo::new(b, &b[2..4], &b[4..6], &b[6..8]))
                }
                Outcome::ShortHeader => Ok(Demo::new(b, &b[2..3], &b[4..6], &b[6..8])),
                Outcome::ShortTrailer => Ok(Demo::new(b, &b[2..4], &b[4..6], &b[6..7])),
                Outcome::Err => Err(crate::Error::new(ErrorKind::Malformed)),
            }
        });

        // NoSecurity is rejected on non-zero security layout.
        assert_eq!(
            Plain::verify_with(&mut NoSecurity, &ctx, &mut buf, &fields, true, decode_fn)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidField
        );

        // Bad wire FECF fails before hook runs.
        buf[9] ^= 1;
        assert_eq!(
            Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &fields, true, decode_fn)
                .unwrap_err()
                .kind(),
            ErrorKind::CrcMismatch
        );
        buf[9] ^= 1;

        // Valid wire FECF + hook verify succeeds (with fecf = true).
        let p =
            Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &fields, true, decode_fn).unwrap();
        assert_eq!(p.security_header(), &[0x10, 0x20]);
        assert_eq!(p.security_trailer(), &[0x30, 0x40]);

        // Decoded header/trailer length mismatch is rejected with distinct field and detail
        // (with fecf = false).
        outcome.set(Outcome::ShortHeader);
        let hdr_err = Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &fields, false, decode_fn)
            .unwrap_err();
        assert_eq!(hdr_err.kind(), ErrorKind::InvalidField);
        assert_eq!(hdr_err.field(), Some(field::SECURITY_HEADER_LEN));
        assert_eq!(
            hdr_err.detail(),
            ErrorDetail::Expected {
                expected: 2,
                found: 1,
            }
        );

        outcome.set(Outcome::ShortTrailer);
        let trl_err = Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &fields, false, decode_fn)
            .unwrap_err();
        assert_eq!(trl_err.kind(), ErrorKind::InvalidField);
        assert_eq!(trl_err.field(), Some(field::SECURITY_TRAILER_LEN));
        assert_eq!(
            trl_err.detail(),
            ErrorDetail::Expected {
                expected: 2,
                found: 1,
            }
        );

        // Decode error propagates.
        outcome.set(Outcome::Err);
        assert_eq!(
            Plain::<Demo<'_>>::verify_with(
                &mut FlipHook,
                &ctx,
                &mut buf,
                &fields,
                false,
                decode_fn
            )
            .unwrap_err()
            .kind(),
            ErrorKind::Malformed
        );

        // Hook error propagates.
        outcome.set(Outcome::Valid);
        buf[0] = 0xFF;
        assert_eq!(
            Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &fields, false, decode_fn)
                .unwrap_err()
                .kind(),
            ErrorKind::Security
        );

        // Header > MAX_HEADER_LEN fails SecurityLayout::new.
        let huge = SecuredFields::adjacent(0, 65, 1, 0);
        assert_eq!(
            Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &huge, false, decode_fn)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidConfig
        );

        // Unsecured 0/0 layout with empty security slices succeeds.
        let none = SecuredFields::adjacent(2, 0, 6, 0);
        let mut plain_buf = [0x01, 0x02, 0x10, 0x20, 0xAB, 0xCD, 0x30, 0x40];
        let p = Plain::verify_with(&mut NoSecurity, &ctx, &mut plain_buf, &none, false, |b| {
            Ok(Demo::new(b, &[], &b[2..8], &[]))
        })
        .unwrap();
        assert_eq!(p.frame_octets().len(), 8);

        // Empty data field with 0/0 layout also succeeds (exercises empty data branch).
        let empty_data = SecuredFields::adjacent(2, 0, 0, 0);
        let p = Plain::verify_with(
            &mut NoSecurity,
            &ctx,
            &mut plain_buf,
            &empty_data,
            false,
            |b| Ok(Demo::new(b, &[], &[], &[])),
        )
        .unwrap();
        assert_eq!(p.data_field(), []);
    }

    #[test]
    fn verify_with_rejects_fields_overlapping_fecf_or_past_buffer() {
        // req: RS-023, API-070, API-074
        let ctx = tm_ctx();
        let mut buf = [0x01, 0x02, 0x10, 0x20, 0xAB, 0xCD, 0x30, 0x40, 0, 0];
        write_fecf(&mut buf).unwrap();

        // Trailer ends at 9, overlapping the 2-octet FECF at 8..10.
        let overlap_fecf = SecuredFields::adjacent(3, 2, 2, 2);
        let e = Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &overlap_fecf, true, |b| {
            assert!(b.len() >= 9);
            Ok(Demo::new(b, &b[3..5], &b[5..7], &b[7..9]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidField);
        assert_eq!(e.field(), Some(field::SECURED_FIELDS));

        // Buffer shorter than FECF_LEN when fecf == true.
        let mut tiny = [0x01];
        let none = SecuredFields::adjacent(0, 0, 0, 0);
        let e = Plain::verify_with(&mut NoSecurity, &ctx, &mut tiny, &none, true, |b| {
            Ok(Demo::new(b, &[], &[], &[]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidField);
        assert_eq!(e.field(), Some(field::SECURED_FIELDS));

        // Trailer extends past buf.len() when fecf == false.
        let past_end = SecuredFields::adjacent(5, 2, 2, 2);
        let e = Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &past_end, false, |b| {
            assert!(b.len() >= 8);
            Ok(Demo::new(b, &b[2..4], &b[4..6], &b[6..8]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidField);
        assert_eq!(e.field(), Some(field::SECURED_FIELDS));
    }

    #[test]
    fn verify_with_rejects_bad_hook_plaintext_range() {
        // req: RS-023, API-073, API-074
        struct BadRangeHook(Range<usize>);
        impl SecurityHook for BadRangeHook {
            fn layout(&self) -> HookLayout {
                HookLayout::Exact(SecurityLayout::new(2, 2).unwrap())
            }
            fn protect(
                &mut self,
                _: &FrameCtx,
                _: &mut [u8],
                _: &SecuredFields,
            ) -> crate::Result<()> {
                Ok(())
            }
            fn verify(
                &mut self,
                _: &FrameCtx,
                _: &mut [u8],
                _: &SecuredFields,
            ) -> crate::Result<Range<usize>> {
                Ok(self.0.clone())
            }
        }

        let ctx = tm_ctx();
        let fields = SecuredFields::adjacent(2, 2, 2, 2); // data is 4..6
        #[expect(
            clippy::reversed_empty_ranges,
            reason = "testing that an inverted plaintext range is rejected"
        )]
        let bad_ranges = [5..4, 3..6, 4..7, 0..10];
        for bad in bad_ranges {
            let mut buf = [0x01, 0x02, 0x10, 0x20, 0xAB, 0xCD, 0x30, 0x40, 0, 0];
            write_fecf(&mut buf).unwrap();
            let mut hook = BadRangeHook(bad.clone());
            let e = Plain::verify_with(&mut hook, &ctx, &mut buf, &fields, true, |b| {
                assert!(b.len() >= 8);
                Ok(Demo::new(b, &b[2..4], &b[4..6], &b[6..8]))
            })
            .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Security, "range {bad:?}");
        }
    }

    #[test]
    fn verify_with_rejects_trailing_bytes_when_fecf_enabled() {
        // req: RS-023, API-074
        let ctx = tm_ctx();
        let fields = SecuredFields::adjacent(2, 2, 2, 2);
        let mut buf = [0x01, 0x02, 0x10, 0x20, 0xAB, 0xCD, 0x30, 0x40, 0, 0];
        write_fecf(&mut buf).unwrap();

        // Decoder consumes only an 8-octet prefix of the 10-octet buffer while fecf == true.
        let e = Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &fields, true, |b| {
            Ok(Demo::new(&b[..8], &b[2..4], &b[4..6], &b[6..8]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::LengthMismatch);
        assert_eq!(e.field(), Some(field::FRAME_LEN));
        assert_eq!(
            e.detail(),
            ErrorDetail::Expected {
                expected: 10,
                found: 8,
            }
        );
    }

    #[test]
    fn verify_with_rejects_security_slice_offset_mismatch() {
        // req: RS-023, API-070, API-074
        let ctx = tm_ctx();
        let fields = SecuredFields::adjacent(2, 2, 2, 2); // header 2..4, data 4..6, trailer 6..8
        let mut buf = [0x01, 0x02, 0x10, 0x20, 0xAB, 0xCD, 0x30, 0x40];

        // Shifted security header slice inside buf (1..3 instead of 2..4).
        let e = Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &fields, false, |b| {
            assert!(b.len() >= 8);
            Ok(Demo::new(b, &b[1..3], &b[4..6], &b[6..8]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Security);
        assert_eq!(e.field(), Some(field::SECURED_FIELDS));

        // Foreign security header slice outside buf.
        let e = Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &fields, false, |b| {
            assert!(b.len() >= 8);
            Ok(Demo::new(b, &[0x10, 0x20], &b[4..6], &b[6..8]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Security);
        assert_eq!(e.field(), Some(field::SECURED_FIELDS));

        // Shifted security trailer slice inside buf (5..7 instead of 6..8).
        let e = Plain::verify_with(&mut FlipHook, &ctx, &mut buf, &fields, false, |b| {
            assert!(b.len() >= 7);
            Ok(Demo::new(b, &b[2..4], &b[4..6], &b[5..7]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Security);
        assert_eq!(e.field(), Some(field::SECURED_FIELDS));
    }

    #[test]
    fn verify_with_rejects_frame_origin_bounds_and_data_mismatch() {
        // req: RS-023, API-070, API-074
        static LONGER: [u8; 16] = [0; 16];
        struct ExactHook(SecurityLayout);
        impl SecurityHook for ExactHook {
            fn layout(&self) -> HookLayout {
                HookLayout::Exact(self.0)
            }
            fn protect(
                &mut self,
                _: &FrameCtx,
                _: &mut [u8],
                _: &SecuredFields,
            ) -> crate::Result<()> {
                Ok(())
            }
            fn verify(
                &mut self,
                _: &FrameCtx,
                _: &mut [u8],
                fields: &SecuredFields,
            ) -> crate::Result<Range<usize>> {
                Ok(fields.data())
            }
        }

        let ctx = tm_ctx();
        let mut buf = [0x01, 0x02, 0x10, 0x20, 0xAB, 0xCD, 0x30, 0x40, 0x50, 0x60];

        // 1. fecf == false with SecurityLayout::new(2, 0) where decode consumes fewer bytes than
        //    fields.trailer().end (6 < 8).
        let hdr_only = SecuredFields::adjacent(2, 2, 4, 0); // header 2..4, data 4..8, trailer 8..8
        let mut hdr_hook = ExactHook(SecurityLayout::new(2, 0).unwrap());
        let e = Plain::verify_with(&mut hdr_hook, &ctx, &mut buf, &hdr_only, false, |b| {
            Ok(Demo::new(&b[..6], &b[2..4], &b[4..6], &[]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Security);
        assert_eq!(e.field(), Some(field::SECURED_FIELDS));

        // 2. decode returning a shifted slice (&buf[1..]).
        let e = Plain::verify_with(&mut hdr_hook, &ctx, &mut buf, &hdr_only, false, |b| {
            assert!(b.len() >= 8);
            Ok(Demo::new(&b[1..], &b[2..4], &b[4..8], &[]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Security);
        assert_eq!(e.field(), Some(field::SECURED_FIELDS));

        // 3. decode returning an unrelated longer static buffer.
        let e = Plain::verify_with(&mut hdr_hook, &ctx, &mut buf, &hdr_only, false, |b| {
            assert!(b.len() >= 8);
            Ok(Demo::new(&LONGER, &b[2..4], &b[4..8], &[]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Security);
        assert_eq!(e.field(), Some(field::SECURED_FIELDS));

        // 4. SecurityLayout::new(2, 0) where fields.data() extends past decoded data_field
        //    (e.g., frame has a 4-octet OCF after the data field, so data_field is 2 octets while
        //    fields.data() is 4 octets).
        let e = Plain::verify_with(&mut hdr_hook, &ctx, &mut buf, &hdr_only, false, |b| {
            assert!(b.len() >= 6);
            Ok(Demo::new(b, &b[2..4], &b[4..6], &[]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Security);
        assert_eq!(e.field(), Some(field::SECURED_FIELDS));

        // 5. SecurityLayout::new(0, 2) where data_field has matching length (4) but shifted
        //    offset relative to fields.data() (3..7 instead of 2..6).
        let trl_only = SecuredFields::adjacent(2, 0, 4, 2); // header 2..2, data 2..6, trailer 6..8
        let mut trl_hook = ExactHook(SecurityLayout::new(0, 2).unwrap());
        let e = Plain::verify_with(&mut trl_hook, &ctx, &mut buf, &trl_only, false, |b| {
            assert!(b.len() >= 8);
            Ok(Demo::new(b, &[], &b[3..7], &b[6..8]))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Security);
        assert_eq!(e.field(), Some(field::SECURED_FIELDS));
    }
}
