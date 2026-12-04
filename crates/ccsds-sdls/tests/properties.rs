//! Property tests for `ccsds-sdls` (VER-023, VER-054, GEN-042).
#![expect(
    clippy::arithmetic_side_effects,
    reason = "proptest helper outside #[test]: small bounded buffers (RS-018)"
)]

use ccsds_core::error::{Error, ErrorKind, Result};
use ccsds_core::ids::{MapId, SpacecraftId, VcId};
use ccsds_core::security::{FrameCtx, SecuredFields, SecurityHook};
use ccsds_sdls::{
    AeadProvider, AntiReplayWindow, FreshNonce, HeaderFormat, IvLen, KeyId, MAX_AAD_LEN, PlLen,
    SaConfig, SdlsEngine, SecurityHeaderView, SequenceNumber, SnLen, Spi, build_aad, encode_header,
};
use ccsds_testkit::strategies::proptest;
use ccsds_testkit::strategies::proptest::prelude::*;

/// Deterministic invertible test AEAD provider (NOT cryptographic).
#[derive(Debug, Clone, Copy)]
struct TestAead(u8);

impl TestAead {
    fn tag(key_byte: u8, nonce: &[u8], aad: &[u8], ct: &[u8], out: &mut [u8]) {
        let mut acc = key_byte;
        for &b in nonce.iter().chain(aad.iter()).chain(ct.iter()) {
            acc = acc.wrapping_mul(31).wrapping_add(b).rotate_left(1);
        }
        for (i, slot) in out.iter_mut().enumerate() {
            let idx = u8::try_from(i & 0xFF).unwrap_or(0);
            *slot = acc ^ idx.wrapping_mul(0x5A);
        }
    }
}

impl AeadProvider for TestAead {
    fn seal_in_place(
        &self,
        _key: KeyId,
        nonce: FreshNonce,
        aad: &[u8],
        data: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<()> {
        let n = nonce.as_bytes();
        for (i, b) in data.iter_mut().enumerate() {
            let nb = n.get(i % n.len().max(1)).copied().unwrap_or(0);
            *b ^= self.0 ^ nb;
        }
        Self::tag(self.0, n, aad, data, tag_out);
        Ok(())
    }

    fn open_in_place(
        &self,
        _key: KeyId,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<()> {
        let mut expected = [0_u8; 64];
        let exp = expected
            .get_mut(..tag.len())
            .ok_or_else(|| Error::new(ErrorKind::Security))?;
        Self::tag(self.0, nonce, aad, data, exp);
        if exp != tag {
            return Err(Error::new(ErrorKind::Security));
        }
        for (i, b) in data.iter_mut().enumerate() {
            let nb = nonce.get(i % nonce.len().max(1)).copied().unwrap_or(0);
            *b ^= self.0 ^ nb;
        }
        Ok(())
    }
}

fn arb_sn_len() -> impl Strategy<Value = u8> {
    prop_oneof![Just(0_u8), 2_u8..=8_u8]
}

proptest! {
    #[test]
    fn header_encode_decode_round_trip(
        spi_raw in 1_u16..=65_534_u16,
        iv_len in 0_u8..=32_u8,
        sn_len in arb_sn_len(),
        pl_len in 0_u8..=2_u8,
        iv_seed in any::<u8>(),
        sn_seed in any::<u8>(),
        pl_seed in any::<u8>(),
    ) {
        // req: API-070, API-071, VER-023, VER-054
        let spi = Spi::new(spi_raw).unwrap();
        let fmt = HeaderFormat::new(
            IvLen::new(iv_len).unwrap(),
            SnLen::new(sn_len).unwrap(),
            PlLen::new(pl_len).unwrap(),
        );
        let iv: Vec<u8> = (0..iv_len).map(|i| iv_seed.wrapping_add(i)).collect();
        let sn: Vec<u8> = (0..sn_len).map(|i| sn_seed.wrapping_add(i)).collect();
        let pl: Vec<u8> = (0..pl_len).map(|i| pl_seed.wrapping_add(i)).collect();
        let mut buf = vec![0_u8; fmt.total_len()];
        encode_header(&mut buf, fmt, spi, &iv, &sn, &pl).unwrap();
        let view = SecurityHeaderView::decode(&buf, fmt).unwrap();
        prop_assert_eq!(view.spi(), spi);
        prop_assert_eq!(view.iv(), iv.as_slice());
        prop_assert_eq!(view.sn(), sn.as_slice());
        prop_assert_eq!(view.pad_len(), pl.as_slice());
    }

    #[test]
    fn sequence_number_encode_decode_and_window(
        width in 1_usize..=16_usize,
        raw in any::<u128>(),
        window_raw in 1_u64..=1024_u64,
        delta in 0_u64..=2048_u64,
    ) {
        // req: VER-023, VER-054
        let mask = if width == 16 { u128::MAX } else { (1_u128 << (width * 8)) - 1 };
        let val = raw & mask;
        let sn = SequenceNumber::new(val);
        let mut buf = [0_u8; 16];
        sn.encode_be(&mut buf[..width]).unwrap();
        prop_assert_eq!(SequenceNumber::decode_be(&buf[..width]).unwrap(), sn);

        let win = AntiReplayWindow::new(window_raw).unwrap();
        if let Some(rx_val) = val.checked_add(u128::from(delta)) {
            let expected = delta > 0 && delta <= window_raw;
            prop_assert_eq!(sn.accepts(SequenceNumber::new(rx_val), win), expected);
        }
    }

    #[test]
    fn build_aad_zeroes_iv_and_preserves_spi(
        proto in 0_u8..=3_u8,
        prefix in proptest::collection::vec(any::<u8>(), 24..=48),
    ) {
        // req: API-070, VER-023, VER-054
        let (ctx, hdr_start) = match proto {
            0 => (
                FrameCtx::Tm {
                    scid: SpacecraftId::<10>::new(1).unwrap(),
                    vcid: VcId::<3>::new(2).unwrap(),
                },
                6_usize,
            ),
            1 => (
                FrameCtx::Tc {
                    scid: SpacecraftId::<10>::new(1).unwrap(),
                    vcid: VcId::<6>::new(3).unwrap(),
                    map_id: Some(MapId::<6>::new(1).unwrap()),
                },
                6_usize,
            ),
            2 => (
                FrameCtx::Aos {
                    scid: SpacecraftId::<10>::new(1).unwrap(),
                    vcid: VcId::<6>::new(4).unwrap(),
                },
                6_usize,
            ),
            _ => (
                FrameCtx::Uslp {
                    scid: SpacecraftId::<16>::new(1).unwrap(),
                    vcid: VcId::<6>::new(5).unwrap(),
                    map_id: Some(MapId::<4>::new(2).unwrap()),
                },
                7_usize,
            ),
        };
        let fields = SecuredFields::adjacent(hdr_start, 14, 2, 0);
        let mut aad = [0xFF_u8; MAX_AAD_LEN];
        let n = build_aad(&ctx, &prefix, &fields, HeaderFormat::BASELINE_GCM.iv_range(), &mut aad)
            .unwrap();
        prop_assert_eq!(n, hdr_start + 14);
        // SPI octets are authenticated (0xFF mask); IV octets are masked to 0x00.
        prop_assert_eq!(&aad[hdr_start..hdr_start + 2], &prefix[hdr_start..hdr_start + 2]);
        prop_assert_eq!(&aad[hdr_start + 2..hdr_start + 14], &[0_u8; 12]);
    }

    #[test]
    fn engine_protect_verify_round_trip_and_state_preservation(
        spi_raw in 1_u16..=65_534_u16,
        key_byte in any::<u8>(),
        payload in proptest::collection::vec(any::<u8>(), 1..=64),
        flip_byte in 0_usize..=63_usize,
    ) {
        // req: API-073, API-074, GEN-042, VER-023, VER-054
        let spi = Spi::new(spi_raw).unwrap();
        let ctx = FrameCtx::Tm {
            scid: SpacecraftId::<10>::new(42).unwrap(),
            vcid: VcId::<3>::new(1).unwrap(),
        };
        let sa = SaConfig::baseline_gcm(
            spi,
            ctx,
            KeyId::new(1),
            AntiReplayWindow::new(8).unwrap(),
        )
        .unwrap();
        let mut tx = SdlsEngine::<_, 2>::new(TestAead(key_byte));
        let mut rx = SdlsEngine::<_, 2>::new(TestAead(key_byte));
        tx.add_sa(sa).unwrap();
        rx.add_sa(sa).unwrap();

        let fields = SecuredFields::adjacent(6, 14, payload.len(), 16);
        let mut frame = vec![0_u8; 6 + 14 + payload.len() + 16];
        frame[20..20 + payload.len()].copy_from_slice(&payload);
        tx.protect(&ctx, &mut frame, &fields).unwrap();

        // Tampered frame must be rejected and leave receiver SN unchanged (GEN-042).
        let mut tampered = frame.clone();
        let idx = 20 + (flip_byte % payload.len());
        tampered[idx] ^= 0x01;
        let before = rx.sequence_number(spi);
        prop_assert!(rx.verify(&ctx, &mut tampered, &fields).is_err());
        prop_assert_eq!(rx.sequence_number(spi), before);

        // Authentic frame decrypts to original payload and advances SN; replay is rejected.
        let range = rx.verify(&ctx, &mut frame, &fields).unwrap();
        prop_assert_eq!(&frame[range], payload.as_slice());
        prop_assert_eq!(rx.sequence_number(spi), Some(SequenceNumber::new(1)));
        prop_assert!(rx.verify(&ctx, &mut frame, &fields).is_err());
    }
}
