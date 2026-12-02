//! Non-generic state-machine kernel for [`super::ChannelMux`] (LNK-030…LNK-036, LNK-076,
//! LNK-082).
//!
//! Separating OCF/FSH/Insert-Zone slot updates, secondary/OCF/data-field writing, frame counting,
//! and status/digest updates from `<P: MuxProtocol, const V: usize, const F: usize>` compiles the
//! multiplexer mechanics once instead of once per protocol and capacity.

use aldis_core::integrity::{StateDigest, StateHasher};
use aldis_core::layout::OCF_LEN;
use aldis_core::oid::OidGenerator;
use aldis_core::writer::{Fixed, FrameWriter, Unsealed};
use aldis_core::{Error, ErrorKind, Result, field};

use super::{Fsh, MuxStatus, VcCounts};
use crate::policy::Selector;

/// Protocol- and capacity-independent state of a `ChannelMux`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MuxKernel {
    pub(super) mc_ocf: Option<[u8; OCF_LEN]>,
    pub(super) mc_fsh: Option<Fsh>,
    pub(super) insert_fresh: bool,
    pub(super) mc_count: u64,
    pub(super) selector: Selector,
    pub(super) oid: OidGenerator,
    pub(super) status: MuxStatus,
}

impl MuxKernel {
    /// A kernel initialized with the configured master-channel OCF and FSH slots.
    pub(super) const fn new(mc_ocf: Option<[u8; OCF_LEN]>, mc_fsh: Option<Fsh>) -> Self {
        Self {
            mc_ocf,
            mc_fsh,
            insert_fresh: false,
            mc_count: 0,
            selector: Selector::new(),
            oid: OidGenerator::new(),
            status: MuxStatus::ZERO,
        }
    }

    /// Updates offer counters based on the outcome of `try_offer`.
    pub(super) fn record_offer(&mut self, result: Result<()>) -> Result<()> {
        match result {
            Ok(()) => {
                self.status.offers.incr();
                Ok(())
            }
            Err(e) => {
                if e.kind() == ErrorKind::WouldBlock {
                    self.status.would_block.incr();
                } else {
                    self.status.refused.incr();
                }
                Err(e)
            }
        }
    }

    /// Resets selector and occupancy counters on `Reconfigure`.
    pub(super) const fn record_reconfigure(&mut self, discarded_octets: usize) {
        self.selector = Selector::new();
        self.status.discarded_octets.add(discarded_octets);
        self.status.slots.set(0);
    }

    /// `SetOcf` (LNK-033).
    pub(super) fn set_ocf(
        &mut self,
        vc_ocf: &mut [Option<[u8; OCF_LEN]>],
        pos: Option<usize>,
        ocf: [u8; OCF_LEN],
    ) -> Result<()> {
        let slot = match pos {
            None => Some(&mut self.mc_ocf),
            Some(pos) => vc_ocf.get_mut(pos),
        };
        match slot {
            Some(slot @ Some(_)) => {
                *slot = Some(ocf);
                Ok(())
            }
            _ => Err(Error::new(ErrorKind::InvalidField).with_field(field::OCF_FLAG)),
        }
    }

    /// `SetFsh` (LNK-033).
    pub(super) fn set_fsh(
        &mut self,
        vc_fsh: &mut [Option<Fsh>],
        pos: Option<usize>,
        data: &[u8],
    ) -> Result<()> {
        let slot = match pos {
            None => Some(&mut self.mc_fsh),
            Some(pos) => vc_fsh.get_mut(pos),
        };
        match slot {
            Some(Some(old)) if old.len() == data.len() => {
                old.overwrite(data);
                Ok(())
            }
            Some(Some(_)) => Err(Error::new(ErrorKind::LengthMismatch).with_field(field::FSH_LEN)),
            _ => Err(Error::new(ErrorKind::InvalidField).with_field(field::FSH_FLAG)),
        }
    }

    /// `SetInsert` (LNK-034).
    pub(super) fn set_insert(
        &mut self,
        insert_buf: &mut [u8],
        insert_zone_len: usize,
        data: &[u8],
    ) -> Result<()> {
        if insert_zone_len == 0 {
            return Err(Error::new(ErrorKind::InvalidField).with_field(field::INSERT_ZONE_LEN));
        }
        if data.len() != insert_zone_len {
            return Err(Error::new(ErrorKind::LengthMismatch).with_field(field::INSERT_ZONE_LEN));
        }
        for (d, s) in insert_buf.iter_mut().zip(data) {
            *d = *s;
        }
        self.insert_fresh = true;
        Ok(())
    }

    /// Writes the Secondary Header (or Insert Zone) and OCF into `writer` (LNK-033, LNK-034).
    pub(super) fn write_secondary_and_ocf(
        &self,
        writer: &mut FrameWriter<'_, Fixed, Unsealed>,
        vc_fsh: &[Option<Fsh>],
        vc_ocf: &[Option<[u8; OCF_LEN]>],
        insert_buf: &[u8],
        vc_pos: Option<usize>,
    ) -> Result<()> {
        let fsh = vc_pos
            .and_then(|p| vc_fsh.get(p).copied().flatten())
            .or(self.mc_fsh);
        let secondary = writer.secondary_mut();
        if let Some(fsh) = fsh {
            let (id, rest) = secondary
                .split_first_mut()
                .ok_or(Error::new(ErrorKind::InternalError))?;
            *id = fsh.id_octet();
            for (d, s) in rest.iter_mut().zip(fsh.octets()) {
                *d = s;
            }
        } else {
            for (d, s) in secondary.iter_mut().zip(insert_buf.iter()) {
                *d = *s;
            }
        }
        let ocf = vc_pos
            .and_then(|p| vc_ocf.get(p).copied().flatten())
            .or(self.mc_ocf);
        if let Some(ocf) = ocf {
            for (d, s) in writer.ocf_mut().iter_mut().zip(ocf) {
                *d = s;
            }
        }
        Ok(())
    }

    /// Copies the offered slot payload into `data`, returning `InternalError` if the slot is
    /// missing.
    pub(super) fn write_slot_data(data: &mut [u8], slot: Option<&[u8]>) -> Result<()> {
        let slot = slot.ok_or(Error::new(ErrorKind::InternalError))?;
        for (d, s) in data.iter_mut().zip(slot) {
            *d = *s;
        }
        Ok(())
    }

    /// Commits selector state, frame counts, occupancy, and Insert Zone freshness after a frame
    /// is written; returns whether `InsertSduRepeated` must be emitted (LNK-032, LNK-034).
    #[expect(
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools,
        reason = "non-generic commit step updating counts, status, and insert-zone freshness"
    )]
    pub(super) fn commit_opportunity(
        &mut self,
        counts: &mut [VcCounts],
        oid_counts: &mut VcCounts,
        selector: Selector,
        vc_pos: Option<usize>,
        given_count: bool,
        bypass: bool,
        mc_count_enabled: bool,
        oid: bool,
        remaining_octets: usize,
        insert_zone_len: usize,
    ) -> bool {
        self.selector = selector;
        if !given_count {
            let c = vc_pos.and_then(|p| counts.get_mut(p)).unwrap_or(oid_counts);
            c.bump(bypass);
        }
        if mc_count_enabled {
            // wrap: modular, 8-bit Master Channel Frame Count modulo 256 (132.0 §4.1.2.4; LNK-032)
            self.mc_count = self.mc_count.wrapping_add(1);
        }
        self.status.slots.set(remaining_octets);
        self.status.frames_out.incr();
        if oid {
            self.status.oid_frames.incr();
        }
        if insert_zone_len > 0 {
            let repeated = !self.insert_fresh;
            if repeated {
                self.status.insert_repeated.incr();
            }
            self.insert_fresh = false;
            repeated
        } else {
            false
        }
    }

    /// Computes the state digest prefix (everything before `held` slots) and finishes it after
    /// the caller hashes `held`.
    pub(super) fn hash_prefix(
        &self,
        vc_ocf: &[Option<[u8; OCF_LEN]>],
        vc_fsh: &[Option<Fsh>],
    ) -> StateHasher {
        let mut h = StateHasher::new();
        h.update_u64(self.mc_count);
        h.update_bool(self.insert_fresh);
        self.selector.hash_into(&mut h);
        h.update_bool(self.mc_ocf.is_some());
        h.update_bytes(&self.mc_ocf.unwrap_or([0; OCF_LEN]));
        h.update_bool(self.mc_fsh.is_some());
        for ocf in vc_ocf {
            h.update_bool(ocf.is_some());
            h.update_bytes(&ocf.unwrap_or([0; OCF_LEN]));
        }
        for fsh in vc_fsh {
            h.update_bool(fsh.is_some());
        }
        h
    }

    /// Finishes the state digest with counts and status counters.
    pub(super) fn finish_digest(
        &self,
        mut h: StateHasher,
        counts: &[VcCounts],
        oid_counts: VcCounts,
    ) -> StateDigest {
        h.update_u64(oid_counts.sequence_controlled);
        h.update_u64(oid_counts.expedited);
        for c in counts {
            h.update_u64(c.sequence_controlled);
            h.update_u64(c.expedited);
        }
        h.update_u64(self.status.frames_out.get());
        h.update_u64(self.status.oid_frames.get());
        h.update_u64(self.status.refused.get());
        h.update_u64(self.status.would_block.get());
        h.update_u64(self.status.discarded_octets.get());
        h.update_u64(self.status.insert_repeated.get());
        h.finish()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use aldis_core::ErrorKind;
    use aldis_core::layout::{FrameLayout, LayoutSpec};
    use aldis_core::security::SecurityLayout;
    use aldis_core::writer::{FrameWriter, Unsealed};

    use super::{Fsh, MuxKernel};

    #[test]
    fn write_secondary_and_slot_data_refuse_corrupt_invariants() {
        // req: GEN-020, LNK-033
        let fsh = Fsh::new(&[1, 2]).unwrap();
        let kernel = MuxKernel::new(None, Some(fsh));
        let layout = FrameLayout::compute(&LayoutSpec {
            frame_len: 16,
            primary_header_len: 6,
            secondary_len: 0,
            security: SecurityLayout::NONE,
            ocf: false,
            fecf: false,
        })
        .unwrap();
        let mut buf = [0_u8; 16];
        let mut writer = FrameWriter::reserve_fixed_buf(&mut buf[..], layout, Unsealed).unwrap();
        // FSH configured but secondary slice is empty -> InternalError.
        assert_eq!(
            kernel
                .write_secondary_and_ocf(&mut writer, &[], &[], &[], None)
                .unwrap_err()
                .kind(),
            ErrorKind::InternalError
        );
        // Missing slot slice -> InternalError.
        let mut data = [0_u8; 4];
        assert_eq!(
            MuxKernel::write_slot_data(&mut data, None)
                .unwrap_err()
                .kind(),
            ErrorKind::InternalError
        );
    }
}
