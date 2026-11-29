//! Arbitrary frame octets and SA sequences into `SdlsEngine` (VER-022, GEN-020, GEN-042,
//! API-073, API-074): never panics, authentic frames round-trip, and a rejected `verify` never
//! advances the SA's managed sequence number.
#![no_main]

// req: VER-022, GEN-020, GEN-042, API-073, API-074

use aldis_core::error::{Error, ErrorKind, Result};
use aldis_core::ids::{SpacecraftId, VcId};
use aldis_core::security::{FrameCtx, SecuredFields, SecurityHook};
use aldis_sdls::{
    AeadProvider, AntiReplayWindow, FreshNonce, KeyId, NoOpProvider, SaConfig, SdlsEngine, Spi,
};
use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

/// Simple invertible test provider for fuzzing AEAD verification and state preservation.
struct FuzzAead(u8);

impl FuzzAead {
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

impl AeadProvider for FuzzAead {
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

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(spi_raw) = u.int_in_range(1_u16..=65_534) else {
        return;
    };
    let Ok(key_byte) = u.arbitrary::<u8>() else {
        return;
    };
    let Ok(win_raw) = u.int_in_range(1_u64..=64) else {
        return;
    };
    let rest = u.take_rest();

    let spi = Spi::new(spi_raw).unwrap();
    let ctx = FrameCtx::Tm {
        scid: SpacecraftId::<10>::new(42).unwrap(),
        vcid: VcId::<3>::new(1).unwrap(),
    };
    let sa = SaConfig::baseline_gcm(
        spi,
        ctx,
        KeyId::new(1),
        AntiReplayWindow::new(win_raw).unwrap(),
    )
    .unwrap();

    // 1. Feed arbitrary untrusted octets into `verify`: never panics, and any rejection leaves
    //    `sequence_number(spi)` unchanged (GEN-042).
    let mut rx = SdlsEngine::<_, 2>::new(FuzzAead(key_byte));
    rx.add_sa(sa).unwrap();
    let mut raw = rest.to_vec();
    let fields = SecuredFields::adjacent(6, 14, raw.len().saturating_sub(36), 16);
    let before = rx.sequence_number(spi);
    if rx.verify(&ctx, &mut raw, &fields).is_err() {
        assert_eq!(rx.sequence_number(spi), before);
    }

    // 2. Round-trip arbitrary payload through `protect` + `verify` on both FuzzAead and NoOpProvider.
    let payload_len = rest.len().min(64);
    let payload = &rest[..payload_len];
    let rt_fields = SecuredFields::adjacent(6, 14, payload_len, 16);
    let mut frame = vec![0_u8; 6 + 14 + payload_len + 16];
    frame[20..20 + payload_len].copy_from_slice(payload);

    let mut tx = SdlsEngine::<_, 2>::new(FuzzAead(key_byte));
    let mut rx2 = SdlsEngine::<_, 2>::new(FuzzAead(key_byte));
    tx.add_sa(sa).unwrap();
    rx2.add_sa(sa).unwrap();
    tx.protect(&ctx, &mut frame, &rt_fields).unwrap();
    let range = rx2.verify(&ctx, &mut frame, &rt_fields).unwrap();
    assert_eq!(&frame[range], payload);

    let mut noop_tx = SdlsEngine::<_, 1>::new(NoOpProvider);
    let mut noop_rx = SdlsEngine::<_, 1>::new(NoOpProvider);
    noop_tx.add_sa(sa).unwrap();
    noop_rx.add_sa(sa).unwrap();
    noop_tx.protect(&ctx, &mut frame, &rt_fields).unwrap();
    assert_eq!(
        noop_rx.verify(&ctx, &mut frame, &rt_fields),
        Ok(20..20 + payload_len)
    );
});
