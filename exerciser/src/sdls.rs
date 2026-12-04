//! Calls every public `ccsds-sdls` API (VER-010) and runs every `test-vectors/sdls/` case.

use core::hint::black_box as bb;

use ccsds_core::ids::{MapId, SpacecraftId, VcId};
use ccsds_core::security::{FrameCtx, HookLayout, SecuredFields, SecurityHook};
use ccsds_sdls::header::decode_spi;
use ccsds_sdls::{
    AeadProvider, AntiReplayWindow, FreshNonce, HeaderFormat, IvLen, KeyId, MAX_AAD_LEN, MacLen,
    NoOpProvider, PlLen, SaConfig, SdlsEngine, SecurityHeaderView, SequenceNumber, ServiceType,
    SnLen, Spi, VerificationStatus, build_aad, encode_header,
};

use crate::exercise::Tally;
use crate::vectors::{Case, Fail, Out, Params as _, Run};

/// Wraps [`NoOpProvider`] so the exerciser also exercises [`FreshNonce::as_bytes`] under LTO.
struct NonceInspectProvider;

impl AeadProvider for NonceInspectProvider {
    fn seal_in_place(
        &self,
        key: KeyId,
        nonce: FreshNonce,
        aad: &[u8],
        data: &mut [u8],
        tag_out: &mut [u8],
    ) -> ccsds_core::error::Result<()> {
        if nonce.as_bytes().len() > 32 {
            return Err(ccsds_core::Error::new(ccsds_core::ErrorKind::InvalidField));
        }
        NoOpProvider.seal_in_place(key, nonce, aad, data, tag_out)
    }

    fn open_in_place(
        &self,
        key: KeyId,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> ccsds_core::error::Result<()> {
        NoOpProvider.open_in_place(key, nonce, aad, data, tag)
    }
}

/// Exercises typed values, `HeaderFormat`, header encode/decode, and `SequenceNumber` (VER-010).
fn exercise_types_and_header(
    t: &mut Tally,
) -> Option<(Spi, HeaderFormat, MacLen, AntiReplayWindow)> {
    let Ok(spi) = Spi::new(bb(1)) else {
        t.check(false);
        return None;
    };
    t.check(
        spi.get() == 1
            && spi.to_be_bytes() == [0, 1]
            && Spi::new(bb(0)).is_err()
            && Spi::new(bb(u16::MAX)).is_err(),
    );

    let Ok(iv_len) = IvLen::new(bb(12)) else {
        t.check(false);
        return None;
    };
    let Ok(sn_len) = SnLen::new(bb(0)) else {
        t.check(false);
        return None;
    };
    let Ok(pl_len) = PlLen::new(bb(0)) else {
        t.check(false);
        return None;
    };
    let Ok(mac_len) = MacLen::new(bb(16)) else {
        t.check(false);
        return None;
    };
    let Ok(win) = AntiReplayWindow::new(bb(8)) else {
        t.check(false);
        return None;
    };
    t.check(
        iv_len.get() == 12
            && sn_len.get() == 0
            && pl_len.get() == 0
            && mac_len.get() == 16
            && win.get() == 8,
    );
    t.check(AntiReplayWindow::new(bb(0)).is_err());
    t.check(IvLen::new(bb(33)).is_err() && SnLen::new(bb(1)).is_err());
    t.check(PlLen::new(bb(3)).is_err() && MacLen::new(bb(7)).is_err());

    let fmt = HeaderFormat::new(iv_len, sn_len, pl_len);
    t.check(
        fmt == HeaderFormat::BASELINE_GCM
            && fmt.iv_len() == iv_len
            && fmt.sn_len() == sn_len
            && fmt.pl_len() == pl_len
            && fmt.total_len() == 14
            && fmt.iv_range() == (2..14)
            && fmt.sn_range() == (14..14)
            && fmt.pl_range() == (14..14),
    );
    t.check(fmt.security_layout(mac_len).is_ok());

    let mut sh = bb([0_u8; 14]);
    let iv = bb([0_u8; 12]);
    t.check(encode_header(&mut sh, fmt, spi, &iv, &[], &[]).is_ok());
    t.check(decode_spi(bb(&sh)) == Ok(spi));
    t.check(SecurityHeaderView::decode(bb(&sh), fmt).is_ok_and(|v| {
        v.spi() == spi && v.iv().len() == 12 && v.sn().is_empty() && v.pad_len().is_empty()
    }));

    let sn = SequenceNumber::new(bb(5));
    let mut sn_buf = bb([0_u8; 8]);
    t.check(sn.get() == 5 && sn.encode_be(&mut sn_buf).is_ok());
    t.check(SequenceNumber::decode_be(bb(&sn_buf)) == Ok(sn));
    t.check(
        sn.checked_next(bb(8))
            .is_ok_and(|next| sn.accepts(next, win)),
    );
    Some((spi, fmt, mac_len, win))
}

/// Exercises `build_aad` across TM, TC (with/without Segment Header), AOS, and USLP (VER-010).
fn exercise_aad_all_protocols(t: &mut Tally, fmt: HeaderFormat) {
    let Some(sc10) = SpacecraftId::<10>::new(bb(0x155)) else {
        t.check(false);
        return;
    };
    let Some(sc16) = SpacecraftId::<16>::new(bb(0x1234)) else {
        t.check(false);
        return;
    };
    let (Some(vc3), Some(vc6), Some(map6), Some(map4)) = (
        VcId::<3>::new(bb(2)),
        VcId::<6>::new(bb(5)),
        MapId::<6>::new(bb(1)),
        MapId::<4>::new(bb(3)),
    ) else {
        t.check(false);
        return;
    };
    let frame = bb([0x5A_u8; 40]);
    let mut aad = [0_u8; MAX_AAD_LEN];
    let tm_ctx = FrameCtx::Tm {
        scid: sc10,
        vcid: vc3,
    };
    let tc_ctx = FrameCtx::Tc {
        scid: sc10,
        vcid: vc6,
        map_id: Some(map6),
    };
    let aos_ctx = FrameCtx::Aos {
        scid: sc10,
        vcid: vc6,
    };
    let uslp_ctx = FrameCtx::Uslp {
        scid: sc16,
        vcid: vc6,
        map_id: Some(map4),
    };
    t.check(
        build_aad(
            &tm_ctx,
            &frame,
            &SecuredFields::adjacent(6, 14, 4, 16),
            fmt.iv_range(),
            &mut aad,
        ) == Ok(20),
    );
    t.check(
        build_aad(
            &tc_ctx,
            &frame,
            &SecuredFields::adjacent(5, 14, 4, 16),
            fmt.iv_range(),
            &mut aad,
        ) == Ok(19),
    );
    t.check(
        build_aad(
            &tc_ctx,
            &frame,
            &SecuredFields::adjacent(6, 14, 4, 16),
            fmt.iv_range(),
            &mut aad,
        ) == Ok(20),
    );
    t.check(
        build_aad(
            &aos_ctx,
            &frame,
            &SecuredFields::adjacent(6, 14, 4, 16),
            fmt.iv_range(),
            &mut aad,
        ) == Ok(20),
    );
    t.check(
        build_aad(
            &uslp_ctx,
            &frame,
            &SecuredFields::adjacent(7, 14, 4, 16),
            fmt.iv_range(),
            &mut aad,
        ) == Ok(21),
    );
    t.check(
        build_aad(
            &uslp_ctx,
            &frame,
            &SecuredFields::adjacent(4, 6, 4, 16),
            2..6,
            &mut aad,
        ) == Ok(10),
    );
}

/// Runs the `ccsds-sdls` API exercise on bare metal (VER-010).
pub fn run(t: &mut Tally) {
    let Some((spi, fmt, mac_len, win)) = exercise_types_and_header(t) else {
        return;
    };
    exercise_aad_all_protocols(t, fmt);

    let (Some(scid), Some(vcid), Some(vcid2)) = (
        SpacecraftId::<10>::new(bb(0x155)),
        VcId::<3>::new(bb(2)),
        VcId::<3>::new(bb(3)),
    ) else {
        t.check(false);
        return;
    };
    let ctx_clear = FrameCtx::Tm { scid, vcid };
    let ctx_gcm = FrameCtx::Tm { scid, vcid: vcid2 };
    let key = KeyId::new(bb(1));
    t.check(key.get() == 1);

    let Ok(cfg_clear) = SaConfig::clear_mode(spi, ctx_clear, fmt, mac_len, win) else {
        t.check(false);
        return;
    };
    let Ok(spi_gcm) = Spi::new(bb(2)) else {
        t.check(false);
        return;
    };
    let Ok(gcm) = SaConfig::baseline_gcm(spi_gcm, ctx_gcm, key, win) else {
        t.check(false);
        return;
    };
    let Ok(gcm_init) = gcm.with_initial_sn(SequenceNumber::new(bb(10))) else {
        t.check(false);
        return;
    };
    let Ok(explicit) = SaConfig::new(
        spi_gcm,
        ctx_gcm,
        ServiceType::AuthenticatedEncryption,
        key,
        fmt,
        mac_len,
        win,
        SequenceNumber::new(bb(10)),
    ) else {
        t.check(false);
        return;
    };
    t.check(
        gcm_init == explicit
            && gcm.spi() == spi_gcm
            && gcm.ctx() == ctx_gcm
            && gcm.service() == ServiceType::AuthenticatedEncryption
            && gcm.key() == key
            && gcm.header() == fmt
            && gcm.mac_len() == mac_len
            && gcm.window() == win
            && gcm.initial_sn() == SequenceNumber::ZERO,
    );

    let mut tx: SdlsEngine<NonceInspectProvider, 2> = SdlsEngine::new(NonceInspectProvider);
    let mut rx: SdlsEngine<NonceInspectProvider, 2> = SdlsEngine::new(NonceInspectProvider);
    t.check(tx.layout() == HookLayout::Any);
    let _ = bb(tx.provider());
    t.check(tx.add_sa(cfg_clear).is_ok() && rx.add_sa(cfg_clear).is_ok());
    t.check(tx.add_sa(gcm_init).is_ok() && rx.add_sa(gcm_init).is_ok());

    let fields = SecuredFields::adjacent(6, 14, 4, 16);
    // ClearMode path
    let mut frame_clear = bb([0_u8; 40]);
    t.check(tx.protect(&ctx_clear, &mut frame_clear, &fields).is_ok());
    t.check(tx.sequence_number(spi) == Some(SequenceNumber::new(1)));
    t.check(rx.verify(&ctx_clear, &mut frame_clear, &fields) == Ok(20..24));
    t.check(rx.last_status() == VerificationStatus::NoFailure);

    // AuthenticatedEncryption path (exercises FreshNonce + NoOpProvider seal/open)
    let mut frame_gcm = bb([0_u8; 40]);
    t.check(tx.protect(&ctx_gcm, &mut frame_gcm, &fields).is_ok());
    t.check(tx.sequence_number(spi_gcm) == Some(SequenceNumber::new(11)));
    t.check(rx.verify(&ctx_gcm, &mut frame_gcm, &fields) == Ok(20..24));
    t.check(rx.last_status() == VerificationStatus::NoFailure);
    // Replay must be rejected.
    t.check(rx.verify(&ctx_gcm, &mut frame_gcm, &fields).is_err());
    t.check(rx.last_status() == VerificationStatus::AntiReplayFailure);
}

/// Runs one `test-vectors/sdls/` codec case.
pub fn vector(case: &Case, out: &mut Out) -> Run {
    if case.op != "decode_header" {
        return Err(Fail::NotRepresentable);
    }
    let iv_len = IvLen::new(case.config.num("iv_len")?)?;
    let sn_len = SnLen::new(case.config.num("sn_len")?)?;
    let pl_len = PlLen::new(case.config.num("pl_len")?)?;
    let fmt = HeaderFormat::new(iv_len, sn_len, pl_len);
    let view = SecurityHeaderView::decode(bb(case.input), fmt)?;
    out.num("spi", u64::from(view.spi().get()));
    out.bytes("iv_hex", view.iv());
    out.bytes("sn_hex", view.sn());
    out.bytes("pad_len_hex", view.pad_len());
    Ok(())
}
