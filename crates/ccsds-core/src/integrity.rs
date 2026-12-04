//! Software integrity checksums for long-lived mutable engine state (GEN-015;
//! `docs/hardware-assumptions.md` §4 option (c)).
//!
//! metal-ccsds relies on platform EDAC/ECC memory for full protection against arbitrary single-event
//! upsets (GEN-015). On targets without hardware ECC—or as defense in depth—an integrator can wrap
//! any engine implementing [`StateIntegrity`] in [`GuardedState`], which maintains a CRC-32C
//! ([`StateDigest`]) over the engine's long-lived mutable control state, checks it before each
//! access, and refreshes it after each mutation.
//!
//! Hashing is performed over canonical big-endian field encodings in safe Rust (`no_std`,
//! `#![forbid(unsafe_code)]`, panic-free, deterministic; GEN-010, GEN-020, GEN-032, GEN-070).
//! Ephemeral scratch buffers and payload octets are excluded so the check stays `O(control state)`.

use crate::error::{Error, ErrorKind, Result};

/// Reflected CRC-32C (Castagnoli) generator polynomial (RFC 3720).
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// A 32-bit CRC-32C digest of an engine's long-lived mutable state (GEN-015;
/// `docs/hardware-assumptions.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StateDigest(u32);

impl StateDigest {
    /// Constructs a digest from its raw 32-bit CRC-32C value (GEN-015).
    #[must_use]
    pub const fn from_u32(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw 32-bit CRC-32C value (GEN-015).
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        self.0
    }
}

/// Incremental, `const`-evaluable CRC-32C hasher for canonical engine-state fields (GEN-015,
/// GEN-032; `docs/hardware-assumptions.md` §4).
#[derive(Debug, Clone, Copy)]
pub struct StateHasher {
    crc: u32,
}

impl StateHasher {
    /// Starts a fresh CRC-32C state digest (GEN-015).
    #[must_use]
    pub const fn new() -> Self {
        Self { crc: 0xFFFF_FFFF }
    }

    /// Feeds one octet into the digest (GEN-015).
    #[expect(
        clippy::as_conversions,
        reason = "lossless widening u8 -> u32 in const context"
    )]
    pub const fn update_u8(&mut self, byte: u8) {
        let mut crc = self.crc ^ (byte as u32);
        let mut bit = 0u8;
        // bound: 8 iterations, one per bit of `byte`.
        while bit < 8 {
            // wrap: modular, two's-complement bitmask (0 or u32::MAX) for branchless CRC-32C step
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (CRC32C_POLY & mask);
            bit = bit.saturating_add(1);
        }
        self.crc = crc;
    }

    /// Feeds a boolean as `0` or `1` into the digest (GEN-015).
    pub const fn update_bool(&mut self, value: bool) {
        self.update_u8(if value { 1 } else { 0 });
    }

    /// Feeds a `u16` in big-endian byte order into the digest (GEN-015, GEN-032).
    pub const fn update_u16(&mut self, value: u16) {
        self.update_bytes(&value.to_be_bytes());
    }

    /// Feeds a `u32` in big-endian byte order into the digest (GEN-015, GEN-032).
    pub const fn update_u32(&mut self, value: u32) {
        self.update_bytes(&value.to_be_bytes());
    }

    /// Feeds a `u64` in big-endian byte order into the digest (GEN-015, GEN-032).
    pub const fn update_u64(&mut self, value: u64) {
        self.update_bytes(&value.to_be_bytes());
    }

    /// Feeds a `u128` in big-endian byte order into the digest (GEN-015, GEN-032).
    pub const fn update_u128(&mut self, value: u128) {
        self.update_bytes(&value.to_be_bytes());
    }

    /// Feeds a `usize` widened to big-endian `u64` into the digest (GEN-015, GEN-032).
    #[expect(
        clippy::as_conversions,
        reason = "lossless widening usize -> u64 on <=64-bit targets in const context"
    )]
    pub const fn update_usize(&mut self, value: usize) {
        self.update_u64(value as u64);
    }

    /// Feeds a slice of octets into the digest (GEN-015, GEN-032).
    pub const fn update_bytes(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        // bound: `bytes.len()` iterations (`rest` shrinks by one octet per step).
        while let Some((&b, tail)) = rest.split_first() {
            self.update_u8(b);
            rest = tail;
        }
    }

    /// Finalizes and returns the [`StateDigest`] (GEN-015).
    #[must_use]
    pub const fn finish(self) -> StateDigest {
        StateDigest(self.crc ^ 0xFFFF_FFFF)
    }
}

impl Default for StateHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Long-lived mutable state whose integrity can be summarized by a deterministic [`StateDigest`]
/// (GEN-015; `docs/hardware-assumptions.md` §4 option (c)).
pub trait StateIntegrity {
    /// Computes the current CRC-32C digest of the engine's long-lived mutable state (GEN-015).
    #[must_use]
    fn state_digest(&self) -> StateDigest;
}

/// Opt-in integrity wrapper around a long-lived engine `T` (GEN-015;
/// `docs/hardware-assumptions.md` §4 option (c)).
///
/// Stores the expected [`StateDigest`] alongside `T`. Every read ([`get`](Self::get),
/// [`verify`](Self::verify), [`into_inner`](Self::into_inner)) and mutation
/// ([`update`](Self::update), [`try_update`](Self::try_update)) verifies the stored digest before
/// touching `T` and returns [`ErrorKind::InternalError`] on mismatch; mutations refresh the stored
/// digest before returning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedState<T> {
    inner: T,
    digest: StateDigest,
}

impl<T> GuardedState<T> {
    /// Constructs a guarded wrapper from an engine and a precomputed digest, usable in `const`
    /// context (GEN-015, RS-012).
    #[must_use]
    pub const fn from_parts(inner: T, digest: StateDigest) -> Self {
        Self { inner, digest }
    }

    /// Returns the currently stored [`StateDigest`] without re-hashing `T` (GEN-015).
    #[must_use]
    pub const fn digest(&self) -> StateDigest {
        self.digest
    }
}

impl<T: StateIntegrity> GuardedState<T> {
    /// Wraps `inner` and records its initial [`StateDigest`] (GEN-015).
    #[must_use]
    pub fn new(inner: T) -> Self {
        let digest = inner.state_digest();
        Self { inner, digest }
    }

    /// Verifies that `inner.state_digest()` matches the stored digest (GEN-015).
    ///
    /// # Errors
    /// Returns [`ErrorKind::InternalError`] if the recomputed digest differs from the stored
    /// digest.
    pub fn verify(&self) -> Result<()> {
        if self.inner.state_digest() == self.digest {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::InternalError))
        }
    }

    /// Verifies the stored digest and returns a shared reference to the inner engine (GEN-015).
    ///
    /// # Errors
    /// Returns [`ErrorKind::InternalError`] if the stored digest does not match.
    pub fn get(&self) -> Result<&T> {
        self.verify()?;
        Ok(&self.inner)
    }

    /// Verifies the stored digest, runs `f` on `&mut T`, and refreshes the stored digest
    /// (GEN-015).
    ///
    /// # Errors
    /// Returns [`ErrorKind::InternalError`] without invoking `f` if the stored digest does not
    /// match.
    pub fn update<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> Result<R> {
        self.verify()?;
        let out = f(&mut self.inner);
        self.digest = self.inner.state_digest();
        Ok(out)
    }

    /// Verifies the stored digest, runs a fallible operation `f` on `&mut T`, and refreshes the
    /// stored digest before returning `f`'s result (GEN-015).
    ///
    /// # Errors
    /// Returns [`ErrorKind::InternalError`] without invoking `f` if the stored digest does not
    /// match, or propagates the error returned by `f`.
    pub fn try_update<R>(&mut self, f: impl FnOnce(&mut T) -> Result<R>) -> Result<R> {
        self.verify()?;
        let res = f(&mut self.inner);
        self.digest = self.inner.state_digest();
        res
    }

    /// Verifies the stored digest and unwraps the inner engine (GEN-015).
    ///
    /// # Errors
    /// Returns [`ErrorKind::InternalError`] if the stored digest does not match.
    pub fn into_inner(self) -> Result<T> {
        self.verify()?;
        Ok(self.inner)
    }

    /// Recomputes and stores the digest of `inner` (GEN-015).
    ///
    /// Intended for explicit recovery after re-initializing or resetting state.
    pub fn resync(&mut self) {
        self.digest = self.inner.state_digest();
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{GuardedState, StateDigest, StateHasher, StateIntegrity};
    use crate::error::{Error, ErrorKind};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct CounterState {
        seq: u32,
        flag: bool,
    }

    impl StateIntegrity for CounterState {
        fn state_digest(&self) -> StateDigest {
            let mut h = StateHasher::new();
            h.update_u32(self.seq);
            h.update_bool(self.flag);
            h.finish()
        }
    }

    #[test]
    fn crc32c_matches_rfc3720_check_value_and_empty() {
        // req: GEN-015
        const CHECK: StateDigest = {
            let mut h = StateHasher::new();
            h.update_bytes(b"123456789");
            h.finish()
        };
        assert_eq!(CHECK.to_u32(), 0xE306_9283);
        assert_eq!(StateDigest::from_u32(0xE306_9283), CHECK);

        let empty = StateHasher::default().finish();
        assert_eq!(empty.to_u32(), 0);
    }

    #[test]
    fn hasher_update_methods_are_deterministic_and_sensitive() {
        // req: GEN-015
        let compute = |v: u8| {
            let mut h = StateHasher::new();
            h.update_bool(v & 1 != 0);
            h.update_u8(v);
            h.update_u16(u16::from(v) << 8);
            h.update_u32(u32::from(v) << 16);
            h.update_u64(u64::from(v) << 32);
            h.update_u128(u128::from(v) << 64);
            h.update_usize(usize::from(v));
            h.update_bytes(&[v, !v]);
            h.finish()
        };
        assert_eq!(compute(0x5A), compute(0x5A));
        assert_ne!(compute(0x5A), compute(0x5B));
    }

    #[test]
    fn guarded_state_verifies_updates_and_detects_corruption() {
        // req: GEN-015
        fn bump(s: &mut CounterState) -> u32 {
            s.seq = s.seq.saturating_add(1);
            s.flag = !s.flag;
            s.seq
        }
        fn try_bump(s: &mut CounterState) -> crate::error::Result<u32> {
            if s.seq >= 3 {
                return Err(Error::new(ErrorKind::WouldBlock));
            }
            s.seq = s.seq.saturating_add(1);
            Ok(s.seq)
        }

        let mut g = GuardedState::new(CounterState {
            seq: 1,
            flag: false,
        });
        assert!(g.verify().is_ok());
        assert_eq!(g.get().unwrap().seq, 1);
        let d0 = g.digest();

        assert_eq!(g.update(bump).unwrap(), 2);
        assert_ne!(g.digest(), d0);
        assert!(g.verify().is_ok());

        assert_eq!(g.try_update(try_bump).unwrap(), 3);
        assert_eq!(
            g.try_update(try_bump).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        assert!(g.verify().is_ok());

        // Simulate a single-bit upset in the stored digest (equivalent to a state bit-flip).
        let bad_digest = StateDigest::from_u32(g.digest().to_u32() ^ 1);
        let mut corrupted = GuardedState::from_parts(g.into_inner().unwrap(), bad_digest);
        assert_eq!(
            corrupted.verify().unwrap_err().kind(),
            ErrorKind::InternalError
        );
        assert_eq!(
            corrupted.get().unwrap_err().kind(),
            ErrorKind::InternalError
        );
        assert_eq!(
            corrupted.update(bump).unwrap_err().kind(),
            ErrorKind::InternalError
        );
        assert_eq!(
            corrupted.try_update(try_bump).unwrap_err().kind(),
            ErrorKind::InternalError
        );

        let corrupted_clone = corrupted.clone();
        assert_eq!(
            corrupted_clone.into_inner().unwrap_err().kind(),
            ErrorKind::InternalError
        );

        // Explicit recovery via resync restores validity.
        corrupted.resync();
        assert!(corrupted.verify().is_ok());
        assert_eq!(corrupted.get().unwrap().seq, 3);
    }
}
