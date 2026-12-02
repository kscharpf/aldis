//! The commit phase: applying a decision to the engine in place (API-058, RS-022).
//!
//! [`Fop1Decision::commit`], the one method of the decision that writes the engine, its head and
//! its store.

use super::{FduSource, Fop1Actions, Fop1Decision, Fop1Format, Origin, Payload, Waiting};

impl<const Q: usize, const F: usize, const N: usize, P: Fop1Format>
    Fop1Decision<'_, '_, Q, F, N, P>
{
    /// Applies the decision to the engine it borrows, in place, and returns its actions (232.1
    /// §5.3.1; COP-011, API-058, RS-022).
    ///
    /// It cannot fail: [`Fop1::decide`](super::Fop1::decide) did every check, and the borrow the
    /// decision holds keeps the engine as `decide` left it. It takes no engine and no store: the
    /// decision commits to the engine that made it, and to that engine's own store (RS-021).
    pub fn commit(mut self) -> Fop1Actions<N> {
        self.apply_in_place();
        self.draft.actions
    }

    /// Applies the draft to the engine in place without moving `self` or returning the action
    /// list by value (API-058, VER-011).
    pub(super) fn apply_in_place(&mut self) {
        // The draft is bound whole and its fields are read and written through that binding,
        // not destructured into separate locals (VER-011).
        let Fop1Decision { engine, draft } = self;
        let fdu = draft.fdu;
        let store = &mut engine.store;
        // The queue keeps its order, so an entry never moves to a later position, and the
        // positions in ascending order read each master copy before its position is written.
        for (p, sent) in draft.core.sent.iter().enumerate() {
            let (_, rest) = store.frames.split_at_mut(p);
            let Some((slot, later)) = rest.split_first_mut() else {
                continue;
            };
            let Some(sent) = sent else {
                slot.fill(0);
                continue;
            };
            let octets = match sent.origin {
                Origin::Base(i) => {
                    let moved = i.checked_sub(p).and_then(|d| d.checked_sub(1));
                    if let Some(source) = moved.and_then(|d| later.get(d)) {
                        *slot = *source;
                    }
                    continue;
                }
                Origin::FreshAd(FduSource::Input, _) => Some(fdu),
                Origin::FreshAd(FduSource::Wait(len), _) => store.wait_fdu.get(..len),
                Origin::FreshBc(_) => None,
            };
            slot.fill(0);
            let payload = match (sent.origin, octets) {
                (Origin::FreshBc(command), _) => Payload::Bc(command),
                (Origin::FreshAd(_, meta), Some(octets)) => Payload::Ad(meta, octets),
                _ => continue,
            };
            // Invariant: `Fop1::new` checked `F >= target.max_frame_len()` (so `slot` fits any
            // frame of `target`), and `Fop1::decide` already encoded this same `(sequence_number,
            // payload)` into the output area, so re-encoding into `slot` cannot fail (API-058).
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Fop1::new proved slot fits target.max_frame_len() and Fop1::decide already encoded this frame"
            )]
            let _ = engine
                .head
                .target
                .encode(sent.sequence_number, payload, slot);
        }
        match draft.core.wait {
            None => store.wait_fdu.fill(0),
            Some(Waiting { fresh: true, .. }) => {
                store.wait_fdu.fill(0);
                for (d, s) in store.wait_fdu.iter_mut().zip(fdu) {
                    *d = *s;
                }
            }
            Some(Waiting { fresh: false, .. }) => {}
        }
        // At rest, an entry's octets are at its own position and the `Wait_Queue` octets are in
        // place.
        for (p, sent) in draft.core.sent.iter_mut().enumerate() {
            if let Some(sent) = sent {
                sent.origin = Origin::Base(p);
            }
        }
        if let Some(waiting) = &mut draft.core.wait {
            waiting.fresh = false;
        }
        core::mem::swap(&mut engine.head.core, &mut draft.core);
    }
}
