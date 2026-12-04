//! SDLS Security Association database and `SecurityHook` engine (355.0-B-2 §4.2).

use core::ops::Range;

use ccsds_core::error::{Error, ErrorKind, Result};
use ccsds_core::field;
use ccsds_core::integrity::{StateDigest, StateHasher, StateIntegrity};
use ccsds_core::security::{FrameCtx, HookLayout, Protocol, SecuredFields, SecurityHook};

use crate::aad::{MAX_AAD_LEN, build_aad};
use crate::header::{HeaderFormat, SecurityHeaderView, decode_spi, encode_header};
use crate::provider::{AeadProvider, FreshNonce};
use crate::types::{
    AntiReplayWindow, KeyId, MacLen, SequenceNumber, ServiceType, Spi, VerificationStatus,
};

/// Validated static and initial dynamic parameters of one Security Association
/// (355.0-B-2 §4.2.2, Table 6-1; RS-020).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaConfig {
    spi: Spi,
    ctx: FrameCtx,
    service: ServiceType,
    key: KeyId,
    header: HeaderFormat,
    mac_len: MacLen,
    window: AntiReplayWindow,
    initial_sn: SequenceNumber,
}

/// Only Idle Data Virtual Channel ID on AOS and USLP (732.0 §4.1.2.3, 732.1 §4.1.2.4),
/// excluded from SDLS Security Associations (355.0-B-2 §4.2.2.2.3).
const OID_VCID: u8 = 63;

/// Whether `ctx` addresses the Only Idle Data virtual channel (VCID 63 on AOS or USLP).
const fn is_oid_channel(ctx: FrameCtx) -> bool {
    matches!(ctx.protocol(), Protocol::Aos | Protocol::Uslp) && ctx.vcid() == OID_VCID
}

/// Validates that `initial_sn` fits within the SA's counter field width (`counter_len` octets).
const fn check_initial_sn(counter_len: usize, initial_sn: SequenceNumber) -> Result<()> {
    let ok = if counter_len > 0 {
        initial_sn.fits_in(counter_len)
    } else {
        initial_sn.get() == 0
    };
    if !ok {
        return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::INITIAL_SN));
    }
    Ok(())
}

impl SaConfig {
    /// Constructs a validated Security Association configuration (355.0-B-2 §4.2.2.2–8, Table 6-1;
    /// API-070, API-071, API-082, RS-020).
    ///
    /// # Errors
    /// `InvalidConfig` if:
    /// - `ctx` addresses the Only Idle Data VCID 63 on AOS or USLP (`vc_id`; 355.0-B-2 §4.2.2.2.3);
    /// - `header.pl_len() > 0` (`pl_len`; block-cipher padding is not supported in this phase);
    /// - `header.sn_len() == 0` and `header.iv_len() > 16` (`iv_len`; counter-mode IV exceeds the
    ///   128-bit [`SequenceNumber`] width);
    /// - `service` is [`ServiceType::AuthenticatedEncryption`] and `mac_len == 0`
    ///   (`security_trailer_len`), `iv_len == 0` (`iv_len`), or `sn_len > 0` (`sn_len`; Annex E
    ///   AEAD uses the IV as the anti-replay counter);
    /// - `initial_sn` does not fit within the active counter width (`initial_sn`; `RS-020`).
    #[expect(
        clippy::too_many_arguments,
        reason = "complete SA parameter set (Table 6-1)"
    )]
    pub const fn new(
        spi: Spi,
        ctx: FrameCtx,
        service: ServiceType,
        key: KeyId,
        header: HeaderFormat,
        mac_len: MacLen,
        window: AntiReplayWindow,
        initial_sn: SequenceNumber,
    ) -> Result<Self> {
        if is_oid_channel(ctx) {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
        }
        if header.pl_len().get() > 0 {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::PL_LEN));
        }
        if header.sn_len().get() == 0 && header.iv_len().get() > SequenceNumber::MAX_OCTETS {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::IV_LEN));
        }
        if matches!(service, ServiceType::AuthenticatedEncryption) {
            if mac_len.get() == 0 {
                return Err(
                    Error::new(ErrorKind::InvalidConfig).with_field(field::SECURITY_TRAILER_LEN)
                );
            }
            if header.iv_len().get() == 0 {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::IV_LEN));
            }
            if header.sn_len().get() > 0 {
                return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::SN_LEN));
            }
        }
        let counter_len = if header.sn_len().get() > 0 {
            header.sn_len().get()
        } else {
            header.iv_len().get()
        };
        if let Err(e) = check_initial_sn(counter_len, initial_sn) {
            return Err(e);
        }
        Ok(Self {
            spi,
            ctx,
            service,
            key,
            header,
            mac_len,
            window,
            initial_sn,
        })
    }

    /// Baseline AES-GCM Authenticated Encryption SA (355.0-B-2 Annex E1/E3/E4; API-070, API-071,
    /// RS-020): 14-octet Security Header (2 SPI + 12 IV), 16-octet Security Trailer (128-bit MAC).
    ///
    /// # Errors
    /// `InvalidConfig` (`vc_id`) if `ctx` addresses OID VCID 63 on AOS or USLP (355.0-B-2 §4.2.2.2.3).
    pub const fn baseline_gcm(
        spi: Spi,
        ctx: FrameCtx,
        key: KeyId,
        window: AntiReplayWindow,
    ) -> Result<Self> {
        Self::new(
            spi,
            ctx,
            ServiceType::AuthenticatedEncryption,
            key,
            HeaderFormat::BASELINE_GCM,
            MacLen::BASELINE_GCM,
            window,
            SequenceNumber::ZERO,
        )
    }

    /// Clear Mode SA (355.0-B-2 §4.2.2.4; API-070, RS-020) with no cryptographic transformation.
    ///
    /// # Errors
    /// `InvalidConfig` if `ctx` addresses OID VCID 63 (`vc_id`), `header.pl_len() > 0` (`pl_len`),
    /// or `header.sn_len() == 0` and `header.iv_len() > 16` (`iv_len`).
    pub const fn clear_mode(
        spi: Spi,
        ctx: FrameCtx,
        header: HeaderFormat,
        mac_len: MacLen,
        window: AntiReplayWindow,
    ) -> Result<Self> {
        Self::new(
            spi,
            ctx,
            ServiceType::ClearMode,
            KeyId::new(0),
            header,
            mac_len,
            window,
            SequenceNumber::ZERO,
        )
    }

    /// Returns a copy of this SA configuration with `initial_sn` as the starting counter
    /// (355.0-B-2 §4.2.3.4, §4.2.4.4; RS-020, OI-85).
    ///
    /// # Errors
    /// `InvalidConfig` (`initial_sn`) if `initial_sn` does not fit within the SA's counter width.
    pub const fn with_initial_sn(mut self, initial_sn: SequenceNumber) -> Result<Self> {
        if let Err(e) = check_initial_sn(self.counter_len(), initial_sn) {
            return Err(e);
        }
        self.initial_sn = initial_sn;
        Ok(self)
    }

    /// Security Parameter Index (`1..=65534`, 355.0-B-2 §4.2.2.3; API-070).
    #[must_use]
    pub const fn spi(self) -> Spi {
        self.spi
    }

    /// Global Virtual Channel or MAP bound to this SA (355.0-B-2 §4.2.2.2; API-073).
    #[must_use]
    pub const fn ctx(self) -> FrameCtx {
        self.ctx
    }

    /// Cryptographic service type (355.0-B-2 §4.2.2.4; OI-85).
    #[must_use]
    pub const fn service(self) -> ServiceType {
        self.service
    }

    /// Opaque cryptographic key handle passed to the [`AeadProvider`] (355.0-B-2 §4.2.2.5; OI-84).
    #[must_use]
    pub const fn key(self) -> KeyId {
        self.key
    }

    /// Security Header field lengths (355.0-B-2 §4.1.1; API-071).
    #[must_use]
    pub const fn header(self) -> HeaderFormat {
        self.header
    }

    /// Security Trailer (MAC) length (355.0-B-2 §4.1.2; API-071).
    #[must_use]
    pub const fn mac_len(self) -> MacLen {
        self.mac_len
    }

    /// Anti-replay sequence number window width (`> 0`, 355.0-B-2 §4.2.4.4 i; OI-85).
    #[must_use]
    pub const fn window(self) -> AntiReplayWindow {
        self.window
    }

    /// Initial managed sequence number / IV counter (355.0-B-2 §4.2.3.4, §4.2.4.4; OI-85).
    #[must_use]
    pub const fn initial_sn(self) -> SequenceNumber {
        self.initial_sn
    }

    /// Length in octets of the anti-replay counter field (SN if present, else IV; §4.1.1.4 Note).
    const fn counter_len(&self) -> usize {
        if self.header.sn_len().get() > 0 {
            self.header.sn_len().get()
        } else {
            self.header.iv_len().get()
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SaSlot {
    config: SaConfig,
    sn: SequenceNumber,
}

/// Fixed-capacity SDLS engine implementing [`SecurityHook`] (355.0-B-2 §4.2.3, §4.2.4).
///
/// Holds up to `N` Security Associations with zero heap allocation (`GEN-010`).
#[derive(Debug)]
pub struct SdlsEngine<P, const N: usize> {
    provider: P,
    sas: [Option<SaSlot>; N],
    last_status: VerificationStatus,
}

impl<P, const N: usize> SdlsEngine<P, N> {
    /// Creates an empty SDLS engine backed by `provider` (355.0-B-2 §4.2.2; GEN-010, OI-84).
    #[must_use]
    pub const fn new(provider: P) -> Self {
        Self {
            provider,
            sas: [None; N],
            last_status: VerificationStatus::NoFailure,
        }
    }

    /// Inserts a Security Association into the engine's table (355.0-B-2 §4.2.2.1–3; GEN-011,
    /// API-082).
    ///
    /// # Errors
    /// `InvalidConfig` (`spi` or `vc_id`) if `config.spi()` is already registered or another SA is
    /// already active for `config.ctx()` (§4.2.2.2.2); `CapacityExceeded` if all `N` slots are full.
    pub fn add_sa(&mut self, config: SaConfig) -> Result<()> {
        add_sa_slot(&mut self.sas, config)
    }

    /// Returns the current managed sequence number of `spi` (355.0-B-2 §4.2.3.4, §4.2.4.4; OI-85).
    #[must_use]
    pub fn sequence_number(&self, spi: Spi) -> Option<SequenceNumber> {
        sequence_number_in(&self.sas, spi)
    }

    /// Returns the `VerificationStatus` from the most recent `verify` call (355.0-B-2 §3.3.3.2;
    /// OI-85).
    #[must_use]
    pub const fn last_status(&self) -> VerificationStatus {
        self.last_status
    }

    /// Shared reference to the underlying cryptographic provider (355.0-B-2 §4.2; OI-84).
    #[must_use]
    pub const fn provider(&self) -> &P {
        &self.provider
    }
}

impl<P: AeadProvider, const N: usize> SecurityHook for SdlsEngine<P, N> {
    fn layout(&self) -> HookLayout {
        HookLayout::Any
    }

    /// `ApplySecurity` (355.0-B-2 §4.2.3).
    fn protect(&mut self, ctx: &FrameCtx, frame: &mut [u8], fields: &SecuredFields) -> Result<()> {
        let mut aad_buf = [0_u8; MAX_AAD_LEN];
        let plan = prepare_protect(&mut self.sas, *ctx, frame, fields, &mut aad_buf)?;
        // Invariant: `prepare_protect` validated `fields.trailer().end <= frame.len()` and
        // `build_aad` guarantees `plan.aad_len <= MAX_AAD_LEN == aad_buf.len()`; `SecuredFields`
        // guarantees `fields.data().end == fields.trailer().start <= fields.trailer().end`.
        let aad = aad_buf.get(..plan.aad_len).unwrap_or_default();
        let (before_trailer, trailer_and_after) = frame
            .split_at_mut_checked(fields.trailer().start)
            .unwrap_or((&mut [], &mut []));
        let data = before_trailer.get_mut(fields.data()).unwrap_or_default();
        let tag_out = trailer_and_after
            .get_mut(..fields.trailer().len())
            .unwrap_or_default();
        if let Some(nonce) = plan.fresh_nonce {
            self.provider
                .seal_in_place(plan.key, nonce, aad, data, tag_out)
        } else {
            tag_out.fill(0);
            Ok(())
        }
    }

    /// `ProcessSecurity` (355.0-B-2 §4.2.4).
    fn verify(
        &mut self,
        ctx: &FrameCtx,
        frame: &mut [u8],
        fields: &SecuredFields,
    ) -> Result<Range<usize>> {
        let mut iv_buf = [0_u8; 32];
        let mut aad_buf = [0_u8; MAX_AAD_LEN];
        let plan = prepare_verify(
            &self.sas,
            &mut self.last_status,
            *ctx,
            frame,
            fields,
            &mut iv_buf,
            &mut aad_buf,
        )?;
        // Invariant: `prepare_verify` validated `fields.trailer().end <= frame.len()`;
        // `SecuredFields` guarantees `fields.data().end == fields.trailer().start <= trailer.end`.
        let (before_trailer, trailer_and_after) = frame
            .split_at_mut_checked(fields.trailer().start)
            .unwrap_or((&mut [], &mut []));
        let data = before_trailer.get_mut(fields.data()).unwrap_or_default();
        let tag = trailer_and_after
            .get(..fields.trailer().len())
            .unwrap_or_default();

        // §4.2.4.4 a–e: verify MAC / AEAD tag before checking or advancing anti-replay.
        let open_res = if matches!(plan.service, ServiceType::AuthenticatedEncryption) {
            // Invariant: `IvLen` is bounded by `iv_buf.len() == 32` and `build_aad` guarantees
            // `plan.aad_len <= MAX_AAD_LEN == aad_buf.len()`.
            let iv = iv_buf.get(..plan.iv_len).unwrap_or_default();
            let aad = aad_buf.get(..plan.aad_len).unwrap_or_default();
            self.provider.open_in_place(plan.key, iv, aad, data, tag)
        } else {
            Ok(())
        };

        finish_verify(
            &mut self.sas,
            &mut self.last_status,
            plan.spi,
            plan.managed_sn,
            plan.window,
            plan.received_sn,
            open_res,
            data,
        )?;
        Ok(fields.data())
    }
}

struct ProtectPlan {
    key: KeyId,
    fresh_nonce: Option<FreshNonce>,
    aad_len: usize,
}

struct VerifyPlan {
    spi: Spi,
    key: KeyId,
    service: ServiceType,
    iv_len: usize,
    aad_len: usize,
    managed_sn: SequenceNumber,
    window: AntiReplayWindow,
    received_sn: Option<SequenceNumber>,
}

fn add_sa_slot(sas: &mut [Option<SaSlot>], config: SaConfig) -> Result<()> {
    // bound: `sas.len() == N`.
    for entry in sas.iter().flatten() {
        if entry.config.spi == config.spi {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::SPI));
        }
        if entry.config.ctx == config.ctx {
            return Err(Error::new(ErrorKind::InvalidConfig).with_field(field::VC_ID));
        }
    }
    // bound: `sas.len() == N`.
    for slot in sas.iter_mut() {
        if slot.is_none() {
            *slot = Some(SaSlot {
                config,
                sn: config.initial_sn,
            });
            return Ok(());
        }
    }
    Err(Error::new(ErrorKind::CapacityExceeded))
}

fn sequence_number_in(sas: &[Option<SaSlot>], spi: Spi) -> Option<SequenceNumber> {
    // bound: `sas.len() == N`.
    for entry in sas.iter().flatten() {
        if entry.config.spi == spi {
            return Some(entry.sn);
        }
    }
    None
}

fn prepare_protect(
    sas: &mut [Option<SaSlot>],
    ctx: FrameCtx,
    frame: &mut [u8],
    fields: &SecuredFields,
    aad_buf: &mut [u8; MAX_AAD_LEN],
) -> Result<ProtectPlan> {
    let Some(sa) = sas
        .iter_mut()
        .flatten()
        .find(|entry| entry.config.ctx == ctx)
    else {
        return Err(Error::new(ErrorKind::Security));
    };
    let config = sa.config;
    if fields.header().len() != config.header.total_len()
        || fields.trailer().len() != config.mac_len.get()
    {
        return Err(Error::new(ErrorKind::InvalidField).with_field(field::SECURED_FIELDS));
    }

    let counter_len = config.counter_len();
    let next_sn = if counter_len > 0 {
        sa.sn.checked_next(counter_len)?
    } else {
        sa.sn
    };

    let fresh_nonce = {
        let Some(sh_dst) = frame.get_mut(fields.header()) else {
            return Err(Error::new(ErrorKind::InvalidField).with_field(field::SECURED_FIELDS));
        };
        match config.service {
            ServiceType::AuthenticatedEncryption => {
                // Mint a single-use FreshNonce from the incremented counter (355.0-B-2 Annex E).
                let nonce = FreshNonce::from_counter(next_sn, config.header.iv_len().as_u8())?;
                encode_header(
                    sh_dst,
                    config.header,
                    config.spi,
                    nonce.as_bytes(),
                    &[],
                    &[],
                )?;
                Some(nonce)
            }
            ServiceType::ClearMode => {
                let mut iv_buf = [0_u8; 32];
                let mut sn_buf = [0_u8; 8];
                let iv_len = config.header.iv_len().get();
                let sn_len = config.header.sn_len().get();
                // Invariant: `IvLen` <= 32 (`iv_buf.len()`) and `SnLen` <= 8 (`sn_buf.len()`).
                let iv_slice = iv_buf.get_mut(..iv_len).unwrap_or_default();
                let sn_slice = sn_buf.get_mut(..sn_len).unwrap_or_default();
                if sn_len > 0 {
                    next_sn.encode_be(sn_slice)?;
                } else if iv_len > 0 {
                    next_sn.encode_be(iv_slice)?;
                } else {
                    // ClearMode SA with neither IV nor SN.
                }
                encode_header(sh_dst, config.header, config.spi, iv_slice, sn_slice, &[])?;
                None
            }
        }
    };

    let aad_len = build_aad(&ctx, frame, fields, config.header.iv_range(), aad_buf)?;
    let trailer_range = fields.trailer();
    if trailer_range.start > frame.len() || trailer_range.end > frame.len() {
        return Err(Error::new(ErrorKind::InvalidField).with_field(field::SECURED_FIELDS));
    }

    // Commit the incremented sequence number BEFORE sealing so that even if the provider
    // returns an error, the minted FreshNonce counter value can never be reused.
    // bound: `sas.len() == N`.
    for entry in sas.iter_mut().flatten() {
        if entry.config.spi == config.spi {
            entry.sn = next_sn;
        }
    }

    Ok(ProtectPlan {
        key: config.key,
        fresh_nonce,
        aad_len,
    })
}

fn prepare_verify(
    sas: &[Option<SaSlot>],
    last_status: &mut VerificationStatus,
    ctx: FrameCtx,
    frame: &[u8],
    fields: &SecuredFields,
    iv_buf: &mut [u8; 32],
    aad_buf: &mut [u8; MAX_AAD_LEN],
) -> Result<VerifyPlan> {
    *last_status = VerificationStatus::NoFailure;

    let Some(sh_bytes) = frame.get(fields.header()) else {
        *last_status = VerificationStatus::InvalidSpi;
        return Err(Error::new(ErrorKind::Security));
    };
    let Ok(spi) = decode_spi(sh_bytes) else {
        *last_status = VerificationStatus::InvalidSpi;
        return Err(Error::new(ErrorKind::Security));
    };

    // §4.2.4.3: verify SPI maps to an SA bound to this GVCID/GMAP_ID.
    let Some(sa) = sas.iter().flatten().find(|entry| entry.config.spi == spi) else {
        *last_status = VerificationStatus::InvalidSpi;
        return Err(Error::new(ErrorKind::Security));
    };
    if sa.config.ctx != ctx {
        *last_status = VerificationStatus::InvalidSpi;
        return Err(Error::new(ErrorKind::Security));
    }
    let config = sa.config;
    let managed_sn = sa.sn;

    if fields.header().len() != config.header.total_len()
        || fields.trailer().len() != config.mac_len.get()
    {
        *last_status = VerificationStatus::InvalidSpi;
        return Err(Error::new(ErrorKind::InvalidField).with_field(field::SECURED_FIELDS));
    }

    let hdr = SecurityHeaderView::decode(sh_bytes, config.header)?;
    let iv_len = hdr.iv().len();
    // Invariant: `hdr.iv().len() == config.header.iv_len().get() <= 32 == iv_buf.len()`.
    let iv_slice = iv_buf.get_mut(..iv_len).unwrap_or_default();
    for (d, &s) in iv_slice.iter_mut().zip(hdr.iv().iter()) {
        *d = s;
    }

    let received_sn = if !hdr.sn().is_empty() {
        Some(SequenceNumber::decode_be(hdr.sn())?)
    } else if !hdr.iv().is_empty() {
        Some(SequenceNumber::decode_be(hdr.iv())?)
    } else {
        None
    };

    let aad_len = build_aad(&ctx, frame, fields, config.header.iv_range(), aad_buf)?;
    let trailer_range = fields.trailer();
    if trailer_range.start > frame.len() || trailer_range.end > frame.len() {
        return Err(Error::new(ErrorKind::InvalidField).with_field(field::SECURED_FIELDS));
    }

    Ok(VerifyPlan {
        spi,
        key: config.key,
        service: config.service,
        iv_len,
        aad_len,
        managed_sn,
        window: config.window,
        received_sn,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal post-AEAD verification step"
)]
fn finish_verify(
    sas: &mut [Option<SaSlot>],
    last_status: &mut VerificationStatus,
    spi: Spi,
    managed_sn: SequenceNumber,
    window: AntiReplayWindow,
    received_sn: Option<SequenceNumber>,
    open_res: Result<()>,
    data: &mut [u8],
) -> Result<()> {
    if open_res.is_err() {
        *last_status = VerificationStatus::MacFailure;
        return Err(Error::new(ErrorKind::Security));
    }
    // §4.2.4.4 f–i: anti-replay sequence number window check.
    if let Some(rx_sn) = received_sn {
        if !managed_sn.accepts(rx_sn, window) {
            // Scrub decrypted plaintext before rejecting the replayed frame.
            data.fill(0);
            *last_status = VerificationStatus::AntiReplayFailure;
            return Err(Error::new(ErrorKind::Security));
        }
        // §4.2.4.4 j: update managed sequence number only after both MAC and window pass.
        // bound: `sas.len() == N`.
        for entry in sas.iter_mut().flatten() {
            if entry.config.spi == spi {
                entry.sn = rx_sn;
            }
        }
    }
    Ok(())
}

impl<P, const N: usize> StateIntegrity for SdlsEngine<P, N> {
    #[expect(
        clippy::as_conversions,
        reason = "VerificationStatus is a fieldless enum hashed by discriminant"
    )]
    fn state_digest(&self) -> StateDigest {
        let mut h = StateHasher::new();
        h.update_u8(self.last_status as u8);
        for slot in &self.sas {
            match slot {
                Some(entry) => {
                    h.update_u8(1);
                    h.update_u16(entry.config.spi.get());
                    h.update_u32(entry.config.key.get());
                    h.update_usize(entry.config.mac_len.get());
                    h.update_u64(entry.config.window.get());
                    h.update_u128(entry.sn.get());
                }
                None => h.update_u8(0),
            }
        }
        h.finish()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use ccsds_core::error::ErrorKind;
    use ccsds_core::integrity::{GuardedState, StateDigest};
    use ccsds_core::security::FrameCtx;

    use super::{SaConfig, SdlsEngine};
    use crate::types::{AntiReplayWindow, KeyId, Spi};

    #[test]
    fn sdls_engine_state_integrity_tracks_sas_and_detects_upset() {
        // req: GEN-015
        let mut g = GuardedState::new(SdlsEngine::<(), 2>::new(()));
        let d0 = g.digest();
        let sa = SaConfig::baseline_gcm(
            Spi::new(1).unwrap(),
            FrameCtx::Tm {
                scid: ccsds_core::ids::SpacecraftId::from_const::<1>(),
                vcid: ccsds_core::ids::VcId::from_const::<0>(),
            },
            KeyId::new(1),
            AntiReplayWindow::new(8).unwrap(),
        )
        .unwrap();
        g.try_update(|e| e.add_sa(sa)).unwrap();
        assert_ne!(g.digest(), d0);
        assert!(g.verify().is_ok());

        let bad = StateDigest::from_u32(g.digest().to_u32() ^ 1);
        let corrupted = GuardedState::from_parts(g.into_inner().unwrap(), bad);
        assert_eq!(
            corrupted.verify().unwrap_err().kind(),
            ErrorKind::InternalError
        );
    }
}
