//! Classification of an input into its event and context (232.1 §5.3.2; COP-012, COP-014,
//! COP-015, API-053, API-057).
//!
//! The first phase of [`Fop1::decide`]: an [`Fop1Input`] becomes the [`Fop1Event`] of Table 5-1
//! and the [`Context`] its cell reads. Nothing here changes the state.

use aldis_core::time::Instant;
use aldis_core::{Error, ErrorKind, Result, field};
use aldis_tc::{Clcw, CopInEffect};

use super::{Context, Fop1, Fop1Format, Fop1Head, Fop1Input};
use crate::fop1_table::{Fop1Event, FrameKind, SuspendState};
use crate::notify::{Directive, TimeoutType};

impl<const Q: usize, const F: usize, const N: usize, P: Fop1Format> Fop1<Q, F, N, P> {
    /// The event of a CLCW (232.1 §5.3.2.1, Table 5-1; COP-012).
    ///
    /// # Errors
    /// `UnknownChannel` (`vc_id`) for a CLCW of another Virtual Channel (cop1.md §2.2).
    pub(super) fn clcw_event(&self, clcw: &Clcw) -> Result<Fop1Event> {
        if clcw.vc_id.get() != self.head.target.clcw_vc_id {
            return Err(Error::new(ErrorKind::UnknownChannel).with_field(field::VC_ID));
        }
        let class = super::kernel::classify_clcw(
            clcw.cop_in_effect == CopInEffect::COP_1,
            clcw.lockout,
            clcw.wait,
            clcw.retransmit,
            clcw.report_value.get(),
            self.head.core.v_s.get(),
            self.head.core.nn_r.get(),
            self.head.core.transmission_count,
            self.head.core.transmission_limit.get(),
        );
        let event = match class {
            super::kernel::ClcwClass::E1 => Fop1Event::E1,
            super::kernel::ClcwClass::E2 => Fop1Event::E2,
            super::kernel::ClcwClass::E3 => Fop1Event::E3,
            super::kernel::ClcwClass::E4 => Fop1Event::E4,
            super::kernel::ClcwClass::E5 => Fop1Event::E5,
            super::kernel::ClcwClass::E6 => Fop1Event::E6,
            super::kernel::ClcwClass::E7 => Fop1Event::E7,
            super::kernel::ClcwClass::E8 => Fop1Event::E8,
            super::kernel::ClcwClass::E9 => Fop1Event::E9,
            super::kernel::ClcwClass::E10 => Fop1Event::E10,
            super::kernel::ClcwClass::E11 => Fop1Event::E11,
            super::kernel::ClcwClass::E12 => Fop1Event::E12,
            super::kernel::ClcwClass::E13 => Fop1Event::E13,
            super::kernel::ClcwClass::E14 => Fop1Event::E14,
            super::kernel::ClcwClass::E15 => Fop1Event::E15,
            super::kernel::ClcwClass::E101 => Fop1Event::E101,
            super::kernel::ClcwClass::E102 => Fop1Event::E102,
            super::kernel::ClcwClass::E103 => Fop1Event::E103,
        };
        Ok(event)
    }

    /// The event of a directive (232.1 Table 4-1, Table 5-1; COP-014, COP-015).
    const fn directive_event(&self, directive: Directive) -> Fop1Event {
        match directive {
            Directive::InitiateAdWithoutClcwCheck => Fop1Event::E23,
            Directive::InitiateAdWithClcwCheck => Fop1Event::E24,
            Directive::InitiateAdWithUnlock => {
                if self.head.core.bc_out_ready {
                    Fop1Event::E25
                } else {
                    Fop1Event::E26
                }
            }
            Directive::InitiateAdWithSetVr { .. } => {
                if self.head.core.bc_out_ready {
                    Fop1Event::E27
                } else {
                    Fop1Event::E28
                }
            }
            Directive::TerminateAd => Fop1Event::E29,
            Directive::ResumeAd => match self.head.core.suspend_state {
                SuspendState::NotSuspended => Fop1Event::E30,
                SuspendState::Active => Fop1Event::E31,
                SuspendState::RetransmitWithoutWait => Fop1Event::E32,
                SuspendState::RetransmitWithWait => Fop1Event::E33,
                SuspendState::InitializingWithoutBcFrame => Fop1Event::E34,
            },
            Directive::SetVs { .. } => Fop1Event::E35,
            Directive::SetSlidingWindowWidth { width } => {
                if Fop1Head::<Q, F, N, P>::k_fits(width) {
                    Fop1Event::E36
                } else {
                    Fop1Event::E40
                }
            }
            Directive::SetT1Initial { duration } => {
                if duration.as_micros() == 0 {
                    Fop1Event::E40
                } else {
                    Fop1Event::E37
                }
            }
            Directive::SetTransmissionLimit { .. } => Fop1Event::E38,
            Directive::SetTimeoutType { .. } => Fop1Event::E39,
        }
    }

    /// The event of `input` and the context its cell reads; `None` for a Timeout before the
    /// deadline, which changes nothing (API-053).
    pub(super) fn classify<'a>(
        &self,
        input: Fop1Input<'a, P::Fdu<'a>>,
        now: Instant,
    ) -> Result<Option<(Fop1Event, Context<'a, P::FduMeta>)>> {
        let mut ctx = Context {
            event: Fop1Event::E1,
            now,
            handle: None,
            fdu: &[],
            meta: None,
            directive: None,
            n_r: self.head.core.nn_r,
        };
        let event = match input {
            Fop1Input::Clcw(clcw) => {
                ctx.n_r = clcw.report_value;
                self.clcw_event(&clcw)?
            }
            Fop1Input::InvalidClcw => Fop1Event::E15,
            Fop1Input::Timeout => {
                let Some(deadline) = self.head.core.deadline else {
                    return Ok(None);
                };
                if now < deadline {
                    return Ok(None);
                }
                let below =
                    self.head.core.transmission_count < self.head.core.transmission_limit.get();
                match (below, self.head.core.timeout_type) {
                    (true, TimeoutType::Tt0) => Fop1Event::E16,
                    (true, TimeoutType::Tt1) => Fop1Event::E104,
                    (false, TimeoutType::Tt0) => Fop1Event::E17,
                    (false, TimeoutType::Tt1) => Fop1Event::E18,
                }
            }
            Fop1Input::RequestAd { handle, fdu } => {
                let (meta, data) = P::split_fdu(fdu);
                self.check_fdu(meta, data)?;
                ctx.handle = Some(handle);
                ctx.fdu = data;
                ctx.meta = Some(meta);
                if self.head.core.wait.is_none() {
                    Fop1Event::E19
                } else {
                    Fop1Event::E20
                }
            }
            Fop1Input::RequestBd { handle, fdu } => {
                let (meta, data) = P::split_fdu(fdu);
                self.check_fdu(meta, data)?;
                ctx.handle = Some(handle);
                ctx.fdu = data;
                ctx.meta = Some(meta);
                if self.head.core.bd_out.is_none() {
                    Fop1Event::E21
                } else {
                    Fop1Event::E22
                }
            }
            Fop1Input::Directive { handle, directive } => {
                ctx.handle = Some(handle);
                ctx.directive = Some(directive);
                self.directive_event(directive)
            }
            Fop1Input::InvalidDirective { handle } => {
                ctx.handle = Some(handle);
                Fop1Event::E40
            }
            Fop1Input::TransmitDone { kind, accepted } => match (kind, accepted) {
                (FrameKind::Ad, true) => Fop1Event::E41,
                (FrameKind::Ad, false) => Fop1Event::E42,
                (FrameKind::Bc, true) => Fop1Event::E43,
                (FrameKind::Bc, false) => Fop1Event::E44,
                (FrameKind::Bd, true) => {
                    ctx.handle = self.head.core.bd_out;
                    Fop1Event::E45
                }
                (FrameKind::Bd, false) => Fop1Event::E46,
            },
        };
        ctx.event = event;
        Ok(Some((event, ctx)))
    }

    /// `InvalidField` (`frame_data_field`) for an FDU shorter than [`Fop1Target::min_fdu_len`],
    /// `OutOfRange` (`frame_len`) for one longer than [`Fop1Target::max_fdu_len`], and the
    /// protocol-specific checks of [`Fop1Format::check_fdu`] (232.0 §4.1.3; CMN-041, TC-007,
    /// LNK-043).
    pub(super) fn check_fdu(&self, meta: P::FduMeta, data: &[u8]) -> Result<()> {
        if data.len() < self.head.target.min_fdu_len {
            return Err(Error::new(ErrorKind::InvalidField).with_field(field::FRAME_DATA_FIELD));
        }
        if data.len() > self.head.target.max_fdu_len {
            return Err(Error::new(ErrorKind::OutOfRange).with_field(field::FRAME_LEN));
        }
        P::check_fdu(&self.head.target.channel, meta, data)
    }
}
