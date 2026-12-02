//! Non-generic state-machine kernel for [`super::AccessGenerator`] (LNK-020, LNK-002, LNK-003,
//! LNK-074, LNK-075).
//!
//! Separating the SDU queue and spanning cursor from `<P: AccessProtocol, const Q: usize>`
//! compiles the access-generation logic once instead of once per protocol and queue capacity.

use aldis_core::{Error, ErrorKind, Result, field};

use super::{AccessStatus, PREFIX};

/// Planned release of one field from [`AccessKernel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AccessReleasePlan {
    pub(super) len: usize,
    pub(super) take: usize,
    pub(super) done: bool,
    pub(super) continuation: bool,
    pub(super) end_offset: Option<usize>,
}

/// Protocol- and capacity-independent state of an `AccessGenerator`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AccessKernel {
    queue_len: usize,
    sent: usize,
    octets: usize,
    status: AccessStatus,
}

impl AccessKernel {
    /// An empty kernel with zeroed counters.
    pub(super) const fn new() -> Self {
        Self {
            queue_len: 0,
            sent: 0,
            octets: 0,
            status: AccessStatus::ZERO,
        }
    }

    /// The status snapshot.
    pub(super) const fn status(&self) -> &AccessStatus {
        &self.status
    }

    /// Resets the queue and cursor on `Reconfigure`; returns the number of user octets discarded.
    pub(super) const fn reconfigure(&mut self) -> usize {
        let octets = self.octets;
        self.queue_len = 0;
        self.sent = 0;
        self.octets = 0;
        self.status.discarded_octets.add(octets);
        self.status.queue.set(0);
        octets
    }

    /// `SubmitSdu` (LNK-020).
    pub(super) fn submit(
        &mut self,
        queue: &mut [u8],
        spanning: bool,
        field_len: usize,
        max_sdu_len: usize,
        sdu: &[u8],
    ) -> Result<()> {
        if let Err(e) = Self::check_sdu(spanning, field_len, max_sdu_len, sdu) {
            self.status.refused.incr();
            return Err(e);
        }
        let needed = sdu.len().saturating_add(PREFIX);
        if needed > queue.len().saturating_sub(self.queue_len) {
            self.status.would_block.incr();
            return Err(Error::new(ErrorKind::WouldBlock));
        }
        // The length fits 16 bits: `new` limits the zone and `with_max_sdu_len` the SDU to
        // `MAX_SDU`, and `check_sdu` has refused a longer one.
        let [.., a, b] = sdu.len().to_be_bytes();
        let queued = [a, b].into_iter().chain(sdu.iter().copied());
        for (d, s) in queue.iter_mut().skip(self.queue_len).zip(queued) {
            *d = s;
        }
        self.queue_len = self.queue_len.saturating_add(needed);
        self.octets = self.octets.saturating_add(sdu.len());
        self.status.sdus_in.incr();
        self.status.queue.set(self.octets);
        Ok(())
    }

    /// The checks of `SubmitSdu` that depend on the SDU only (LNK-020).
    const fn check_sdu(
        spanning: bool,
        field_len: usize,
        max_sdu_len: usize,
        sdu: &[u8],
    ) -> Result<()> {
        let mismatch = Error::new(ErrorKind::LengthMismatch).with_field(field::SDU_LEN);
        let wrong_len = if spanning {
            sdu.is_empty()
        } else {
            sdu.len() != field_len
        };
        if wrong_len {
            return Err(mismatch);
        }
        if sdu.len() > max_sdu_len {
            return Err(Error::out_of_range(
                field::MAX_SDU_LEN,
                crate::common::len_u64(max_sdu_len),
                crate::common::len_u64(sdu.len()),
            ));
        }
        Ok(())
    }

    /// Plans the next release without modifying state or touching the output area.
    pub(super) fn plan_release(
        &self,
        queue: &[u8],
        zone_len: usize,
    ) -> Result<Option<AccessReleasePlan>> {
        if self.queue_len == 0 {
            return Ok(None);
        }
        let prefix = queue
            .first_chunk::<PREFIX>()
            .ok_or(Error::new(ErrorKind::InternalError))?;
        let len = usize::from(u16::from_be_bytes(*prefix));
        let remaining = len.saturating_sub(self.sent);
        let done = remaining <= zone_len;
        let take = remaining.min(zone_len);
        Ok(Some(AccessReleasePlan {
            len,
            take,
            done,
            continuation: self.sent > 0,
            end_offset: done.then(|| remaining.saturating_sub(1)),
        }))
    }

    /// Writes the planned SDU slice (plus idle padding) into `zone` and advances the queue.
    pub(super) fn write_release(
        &mut self,
        queue: &mut [u8],
        plan: AccessReleasePlan,
        idle_pattern: u8,
        zone: &mut [u8],
    ) {
        let from = PREFIX.saturating_add(self.sent);
        let sdu = queue
            .iter()
            .skip(from)
            .take(plan.take)
            .copied()
            .chain(core::iter::repeat(idle_pattern));
        // bound: `zone` has `zone_len` octets, and `zip` stops at its end.
        for (d, s) in zone.iter_mut().zip(sdu) {
            *d = s;
        }
        if plan.done {
            let gone = plan.len.saturating_add(PREFIX);
            self.queue_len = crate::common::remove_range(queue, self.queue_len, 0, gone);
            self.sent = 0;
        } else {
            self.sent = self.sent.saturating_add(plan.take);
        }
        self.octets = self.octets.saturating_sub(plan.take);
        self.status.fields_out.incr();
        self.status.queue.set(self.octets);
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use aldis_core::ErrorKind;

    use super::AccessKernel;

    #[test]
    fn plan_release_refuses_truncated_prefix() {
        // req: GEN-020, LNK-020
        let mut kernel = AccessKernel::new();
        kernel.queue_len = 1;
        assert_eq!(
            kernel.plan_release(&[0], 8).unwrap_err().kind(),
            ErrorKind::InternalError
        );
    }
}
