//! Restricted-type range and wire round-trip tests for `aldis-sdls` (RS-020, VER-023, VER-054).
//!
//! Every public type of `aldis-sdls` with a checked constructor is named by a `// restricted:`
//! marker, swept over its full input domain where small, checked for exact `ErrorKind` and
//! `FieldId`, and round-tripped through its wire or layout representation.

use aldis_core::error::ErrorKind;
use aldis_core::field;
use aldis_core::ids::{SpacecraftId, VcId};
use aldis_core::security::FrameCtx;
use aldis_sdls::{
    AntiReplayWindow, HeaderFormat, IvLen, KeyId, MacLen, PlLen, SaConfig, SecurityHeaderView,
    SequenceNumber, ServiceType, SnLen, Spi, encode_header, header::decode_spi,
};
use aldis_testkit::strategies::proptest::prelude::*;

/// SPI accepts `1..=65534` and rejects `0` and `65535` with `ReservedValue` (`spi`,
/// 355.0-B-2 §4.1.1.2.3, Table 6-1). Full `u16` sweep.
#[test]
fn spi_accepts_non_reserved_u16() {
    // restricted: Spi
    // req: API-070, API-082, RS-020, VER-023
    assert_eq!((Spi::MIN, Spi::MAX), (1, 65_534));
    let fmt = HeaderFormat::new(IvLen::NONE, SnLen::NONE, PlLen::NONE);
    let mut wire = [0_u8; 2];
    for v in 0..=u16::MAX {
        match Spi::new(v) {
            Ok(spi) => {
                assert!((1..=65_534).contains(&v), "{v} accepted");
                assert_eq!(spi.get(), v);
                assert_eq!(spi.to_be_bytes(), v.to_be_bytes());
                encode_header(&mut wire, fmt, spi, &[], &[], &[]).unwrap();
                assert_eq!(decode_spi(&wire), Ok(spi));
                assert_eq!(SecurityHeaderView::decode(&wire, fmt).unwrap().spi(), spi);
            }
            Err(e) => {
                assert!(v == 0 || v == u16::MAX, "{v} rejected");
                assert_eq!(
                    (e.kind(), e.field()),
                    (ErrorKind::ReservedValue, Some(field::SPI))
                );
            }
        }
    }
}

/// IV length accepts `0..=32` (355.0-B-2 §4.1.1.3, Table 6-1). Full `u8` sweep.
#[test]
fn iv_len_accepts_0_to_32() {
    // restricted: IvLen
    // req: API-071, API-082, RS-020, VER-023
    assert_eq!(
        (IvLen::NONE.get(), IvLen::BASELINE_GCM.get(), IvLen::MAX),
        (0, 12, 32)
    );
    for v in 0..=u8::MAX {
        match IvLen::new(v) {
            Ok(len) => {
                assert!(v <= 32, "{v} accepted");
                assert_eq!(len.get(), usize::from(v));
                let fmt = HeaderFormat::new(len, SnLen::NONE, PlLen::NONE);
                assert_eq!(fmt.iv_len(), len);
                assert_eq!(fmt.total_len(), 2 + usize::from(v));
            }
            Err(e) => {
                assert!(v > 32, "{v} rejected");
                assert_eq!(
                    (e.kind(), e.field()),
                    (ErrorKind::InvalidConfig, Some(field::IV_LEN))
                );
            }
        }
    }
}

/// Sequence Number length accepts `0` or `2..=8` (355.0-B-2 §4.1.1.4, Table 6-1). Full `u8` sweep.
#[test]
fn sn_len_accepts_0_or_2_to_8() {
    // restricted: SnLen
    // req: API-071, API-082, RS-020, VER-023
    assert_eq!((SnLen::NONE.get(), SnLen::MAX), (0, 8));
    for v in 0..=u8::MAX {
        match SnLen::new(v) {
            Ok(len) => {
                assert!(v == 0 || (2..=8).contains(&v), "{v} accepted");
                assert_eq!(len.get(), usize::from(v));
                let fmt = HeaderFormat::new(IvLen::NONE, len, PlLen::NONE);
                assert_eq!(fmt.sn_len(), len);
                assert_eq!(fmt.total_len(), 2 + usize::from(v));
            }
            Err(e) => {
                assert!(v == 1 || v > 8, "{v} rejected");
                assert_eq!(
                    (e.kind(), e.field()),
                    (ErrorKind::InvalidConfig, Some(field::SN_LEN))
                );
            }
        }
    }
}

/// Pad Length field width accepts `0..=2` (355.0-B-2 §4.1.1.5, Table 6-1). Full `u8` sweep.
#[test]
fn pl_len_accepts_0_to_2() {
    // restricted: PlLen
    // req: API-071, API-082, RS-020, VER-023
    assert_eq!((PlLen::NONE.get(), PlLen::MAX), (0, 2));
    for v in 0..=u8::MAX {
        match PlLen::new(v) {
            Ok(len) => {
                assert!(v <= 2, "{v} accepted");
                assert_eq!(len.get(), usize::from(v));
                let fmt = HeaderFormat::new(IvLen::NONE, SnLen::NONE, len);
                assert_eq!(fmt.pl_len(), len);
                assert_eq!(fmt.total_len(), 2 + usize::from(v));
            }
            Err(e) => {
                assert!(v > 2, "{v} rejected");
                assert_eq!(
                    (e.kind(), e.field()),
                    (ErrorKind::InvalidConfig, Some(field::PL_LEN))
                );
            }
        }
    }
}

/// MAC (Security Trailer) length accepts `0` or `8..=64` (355.0-B-2 §4.1.2, Table 6-1). Full `u8`
/// sweep.
#[test]
fn mac_len_accepts_0_or_8_to_64() {
    // restricted: MacLen
    // req: API-071, API-082, RS-020, VER-023
    assert_eq!(
        (
            MacLen::NONE.get(),
            MacLen::BASELINE_GCM.get(),
            MacLen::MIN_NONZERO,
            MacLen::MAX
        ),
        (0, 16, 8, 64)
    );
    for v in 0..=u8::MAX {
        match MacLen::new(v) {
            Ok(len) => {
                assert!(v == 0 || (8..=64).contains(&v), "{v} accepted");
                assert_eq!(len.get(), usize::from(v));
                let layout = HeaderFormat::BASELINE_GCM.security_layout(len).unwrap();
                assert_eq!(layout.trailer_len(), usize::from(v));
            }
            Err(e) => {
                assert!((1..=7).contains(&v) || v > 64, "{v} rejected");
                assert_eq!(
                    (e.kind(), e.field()),
                    (ErrorKind::InvalidConfig, Some(field::SECURITY_TRAILER_LEN))
                );
            }
        }
    }
}

/// Anti-replay window rejects `0` (`anti_replay_window`) and accepts every positive `u64`
/// (355.0-B-2 §4.2.4.4, Table 6-1).
#[test]
fn anti_replay_window_accepts_positive_u64() {
    // restricted: AntiReplayWindow
    // req: API-082, RS-020, VER-023, VER-054
    let e = AntiReplayWindow::new(0).unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::ANTI_REPLAY_WINDOW))
    );
    assert_eq!(AntiReplayWindow::new(1).unwrap().get(), 1);
    assert_eq!(AntiReplayWindow::new(u64::MAX).unwrap().get(), u64::MAX);
    proptest!(|(w in 1_u64..=u64::MAX)| {
        let win = AntiReplayWindow::new(w).unwrap();
        prop_assert_eq!(win.get(), w);
    });
}

/// `SaConfig` enforces OID VCID exclusion (§4.2.2.2.3), AEAD header/MAC rules (Annex E), and
/// `initial_sn` counter-width bounds (RS-020).
#[test]
fn sa_config_enforces_cross_field_invariants() {
    // restricted: SaConfig
    // req: API-070, API-071, API-082, RS-020, VER-023
    let spi = Spi::new(1).unwrap();
    let key = KeyId::new(1);
    let win = AntiReplayWindow::new(8).unwrap();
    let aos_oid = FrameCtx::Aos {
        scid: SpacecraftId::<10>::new(1).unwrap(),
        vcid: VcId::<6>::new(63).unwrap(),
    };
    let uslp_oid = FrameCtx::Uslp {
        scid: SpacecraftId::<16>::new(1).unwrap(),
        vcid: VcId::<6>::new(63).unwrap(),
        map_id: None,
    };

    // OID VCID 63 rejected on AOS and USLP.
    for oid_ctx in [aos_oid, uslp_oid] {
        let e = SaConfig::baseline_gcm(spi, oid_ctx, key, win).unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidConfig, Some(field::VC_ID))
        );
        let e = SaConfig::clear_mode(spi, oid_ctx, HeaderFormat::BASELINE_GCM, MacLen::NONE, win)
            .unwrap_err();
        assert_eq!(
            (e.kind(), e.field()),
            (ErrorKind::InvalidConfig, Some(field::VC_ID))
        );
    }
}

/// `SaConfig::new` enforces AEAD and header field-length combinations (355.0-B-2 §4.2.2, Annex E).
#[test]
fn sa_config_enforces_header_and_aead_rules() {
    // req: API-070, API-071, API-082, RS-020, VER-023
    let spi = Spi::new(1).unwrap();
    let key = KeyId::new(1);
    let win = AntiReplayWindow::new(8).unwrap();
    let tm_ctx = FrameCtx::Tm {
        scid: SpacecraftId::<10>::new(1).unwrap(),
        vcid: VcId::<3>::new(1).unwrap(),
    };

    // Padding unsupported -> pl_len.
    let e = SaConfig::new(
        spi,
        tm_ctx,
        ServiceType::ClearMode,
        key,
        HeaderFormat::new(IvLen::NONE, SnLen::NONE, PlLen::new(1).unwrap()),
        MacLen::NONE,
        win,
        SequenceNumber::ZERO,
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::PL_LEN))
    );

    // Counter-mode IV > 16 octets without SN -> iv_len.
    let e = SaConfig::new(
        spi,
        tm_ctx,
        ServiceType::ClearMode,
        key,
        HeaderFormat::new(IvLen::new(17).unwrap(), SnLen::NONE, PlLen::NONE),
        MacLen::NONE,
        win,
        SequenceNumber::ZERO,
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::IV_LEN))
    );

    // AEAD without MAC -> security_trailer_len.
    let e = SaConfig::new(
        spi,
        tm_ctx,
        ServiceType::AuthenticatedEncryption,
        key,
        HeaderFormat::BASELINE_GCM,
        MacLen::NONE,
        win,
        SequenceNumber::ZERO,
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::SECURITY_TRAILER_LEN))
    );

    // AEAD without IV -> iv_len.
    let e = SaConfig::new(
        spi,
        tm_ctx,
        ServiceType::AuthenticatedEncryption,
        key,
        HeaderFormat::new(IvLen::NONE, SnLen::NONE, PlLen::NONE),
        MacLen::BASELINE_GCM,
        win,
        SequenceNumber::ZERO,
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::IV_LEN))
    );

    // AEAD with separate SN -> sn_len.
    let e = SaConfig::new(
        spi,
        tm_ctx,
        ServiceType::AuthenticatedEncryption,
        key,
        HeaderFormat::new(IvLen::BASELINE_GCM, SnLen::new(4).unwrap(), PlLen::NONE),
        MacLen::BASELINE_GCM,
        win,
        SequenceNumber::ZERO,
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::SN_LEN))
    );
}

/// `SaConfig::new` and `with_initial_sn` reject counter values that exceed the SA's counter width
/// (`initial_sn`, 355.0-B-2 §4.2.3.4, §4.2.4.4; RS-020).
#[test]
fn sa_config_enforces_initial_sn_width() {
    // req: API-082, RS-020, VER-023
    let spi = Spi::new(1).unwrap();
    let key = KeyId::new(1);
    let win = AntiReplayWindow::new(8).unwrap();
    let tm_ctx = FrameCtx::Tm {
        scid: SpacecraftId::<10>::new(1).unwrap(),
        vcid: VcId::<3>::new(1).unwrap(),
    };
    let sn2_fmt = HeaderFormat::new(IvLen::NONE, SnLen::new(2).unwrap(), PlLen::NONE);
    let e = SaConfig::new(
        spi,
        tm_ctx,
        ServiceType::ClearMode,
        key,
        sn2_fmt,
        MacLen::NONE,
        win,
        SequenceNumber::new(0x1_0000),
    )
    .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::INITIAL_SN))
    );

    let base_sn2 = SaConfig::clear_mode(spi, tm_ctx, sn2_fmt, MacLen::NONE, win).unwrap();
    let e = base_sn2
        .with_initial_sn(SequenceNumber::new(0x1_0000))
        .unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::INITIAL_SN))
    );
    assert_eq!(
        base_sn2
            .with_initial_sn(SequenceNumber::new(0xFFFF))
            .unwrap()
            .initial_sn(),
        SequenceNumber::new(0xFFFF)
    );

    // ClearMode with no IV and no SN rejects non-zero `initial_sn`.
    let no_ctr_fmt = HeaderFormat::new(IvLen::NONE, SnLen::NONE, PlLen::NONE);
    let no_ctr = SaConfig::clear_mode(spi, tm_ctx, no_ctr_fmt, MacLen::NONE, win).unwrap();
    let e = no_ctr.with_initial_sn(SequenceNumber::new(1)).unwrap_err();
    assert_eq!(
        (e.kind(), e.field()),
        (ErrorKind::InvalidConfig, Some(field::INITIAL_SN))
    );
    assert_eq!(
        no_ctr
            .with_initial_sn(SequenceNumber::ZERO)
            .unwrap()
            .initial_sn(),
        SequenceNumber::ZERO
    );
}
