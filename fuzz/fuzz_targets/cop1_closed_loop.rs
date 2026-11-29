//! FOP-1 and FARM-1 across a link that loses, duplicates, reorders, and corrupts what it carries,
//! every choice taken from the input (COP-040, COP-041): the FOP-1 submits Sequence-Controlled
//! FDUs, the forward link carries its Type-AD frames to a FARM-1 behind `check_frame`, and the
//! return link carries the CLCWs the FARM-1 reports. At every instant the FDUs the FARM-1
//! delivered are a gap-free, duplicate-free, in-order prefix of the stream submitted, with their
//! octets intact, and the FDUs the FOP-1 confirmed are an in-order part of what was delivered
//! (232.1 §1). The link reorders and duplicates Type-AD frames only: no Type-BC frame arrives
//! after a Type-AD frame sent after it (ASM-18), and, stricter than ASM-18, none arrives twice, so
//! an Unlock that the harness sends after an Alert is valid. Neither engine refuses an input the
//! harness may make, and none panics (GEN-020).
#![no_main]

// req: COP-040, COP-041, COP-010, COP-030, COP-035, GEN-020, VER-022

use aldis_cop1::{
    Directive, DirectiveNotification, DirectiveNotify, Farm1, Farm1Config, Farm1Input, Farm1Output,
    Farm1Window, FduKind, Fop1, Fop1Config, Fop1Input, Fop1Output, Fop1State, Fop1Target,
    FrameKind, TimeoutType, TransferNotification, fop1_max_actions,
};
use aldis_core::ids::FrameSeqNum;
use aldis_core::security::{NoSecurity, SecurityLayout};
use aldis_core::time::{Duration, Instant};
use aldis_core::{DecodeMode, SecuritySlices};
use aldis_tc::{
    Clcw, ClcwStatus, PhysicalChannelConfig, SegmentHeaderUse, TcSpacecraftId, TcVcId, VcConfig,
    VcTable, check_frame,
};
use core::num::NonZeroU8;
use libfuzzer_sys::arbitrary::{Error, Result, Unstructured};
use libfuzzer_sys::fuzz_target;

const Q: usize = 8;
const F: usize = 32;
const N: usize = fop1_max_actions(Q);
const SCID: u16 = 0x155;
const VCID: u8 = 3;
/// The octets of an FDU: its index, then a pattern derived from it.
const FDU_LEN: usize = 4;

const fn fdu(index: u8) -> [u8; FDU_LEN] {
    [index, !index, index ^ 0x5A, index.wrapping_mul(31)]
}

/// Feeds `input` to the FOP-1, then the Transmit Responses its frames cause (the lower layer
/// accepts every frame); the frames go to `forward`, the confirmations and the Suspend to the caller.
fn ground(
    f: &mut Fop1<Q, F, N>,
    input: Fop1Input<'_>,
    now: u64,
    forward: &mut Vec<(bool, Vec<u8>)>,
    confirmed: &mut Vec<u32>,
    suspended: &mut bool,
) -> Vec<DirectiveNotify<u32>> {
    let mut notified = Vec::new();
    let mut pending = vec![input];
    // bound: each Transmit Response transmits at most one frame, so the chain ends within K + 2
    // responses; the loop ends at 100 passes in any case
    for _ in 0..100 {
        let Some(input) = pending.pop() else {
            return notified;
        };
        let mut area = [0_u8; F];
        let decision = f
            .decide(input, Instant::from_micros(now), &mut area)
            .unwrap();
        for a in decision.commit().iter() {
            match a {
                Fop1Output::Transmit { kind, frame, .. } => {
                    forward.push((*kind == FrameKind::Bc, frame.slice(&area).unwrap().to_vec()));
                    pending.push(Fop1Input::TransmitDone {
                        kind: *kind,
                        accepted: true,
                    });
                }
                Fop1Output::Transfer(n) if n.status == TransferNotification::PositiveConfirm => {
                    confirmed.push(n.handle);
                }
                Fop1Output::Directive(d) => notified.push(*d),
                Fop1Output::Suspend => *suspended = true,
                _ => {}
            }
        }
    }
    notified
}

#[expect(
    clippy::too_many_lines,
    reason = "one loop over the operations of the harness, each a short arm"
)]
fn run(u: &mut Unstructured<'_>) -> Result<()> {
    let scid = TcSpacecraftId::new(SCID).unwrap();
    let vc = TcVcId::new(VCID).unwrap();
    let mut g = Fop1::<Q, F, N>::new(Fop1Config {
        target: Fop1Target::tc(
            scid,
            vc,
            aldis_tc::PhysicalChannelConfig::new(F, true).unwrap(),
        )
        .unwrap(),
        t1_initial: Duration::from_micros(u.int_in_range(1..=2_000)?),
        transmission_limit: NonZeroU8::new(u.int_in_range(1..=5)?).unwrap(),
        timeout_type: if u.arbitrary()? {
            TimeoutType::Tt1
        } else {
            TimeoutType::Tt0
        },
        sliding_window_k: NonZeroU8::new(u.int_in_range(1..=4)?).ok_or(Error::IncorrectFormat)?,
        ad_repetitions: NonZeroU8::MIN,
        bc_repetitions: NonZeroU8::MIN,
    })
    .unwrap();
    let mut flight = Farm1::new(
        Farm1Config {
            vc_id: vc,
            status: ClcwStatus::new(0).unwrap(),
            window: Farm1Window::retransmission_allowed(2 * u.int_in_range(1..=16)?).unwrap(),
        },
        FrameSeqNum::new(0),
    );
    let channels = VcTable::<1, 0>::new(
        PhysicalChannelConfig::new(F, true).unwrap(),
        &[VcConfig::new(scid, vc, F, SegmentHeaderUse::Absent(SecurityLayout::NONE)).unwrap()],
        &[],
    )
    .unwrap();
    let mut forward: Vec<(bool, Vec<u8>)> = Vec::new();
    let mut ret: Vec<[u8; 4]> = Vec::new();
    let mut delivered: Vec<u8> = Vec::new();
    let mut confirmed: Vec<u32> = Vec::new();
    let (mut now, mut next, mut handle, mut suspended) = (0_u64, 0_u8, 1_000_u32, false);
    let mut buffer_free = true;
    let mut reinitiated = false;
    ground(
        &mut g,
        Fop1Input::Directive {
            handle: 0,
            directive: Directive::InitiateAdWithoutClcwCheck,
        },
        now,
        &mut forward,
        &mut confirmed,
        &mut suspended,
    );
    // bound: each pass consumes at least one octet of the input, and `u` is finite
    while !u.is_empty() {
        now += u.int_in_range(0..=1_500)?;
        match u.int_in_range(0..=7)? {
            // Submit the next FDU.
            0 if g.state() < Fop1State::InitializingWithoutBcFrame && !g.wait_queue_occupied() => {
                let data = fdu(next);
                ground(
                    &mut g,
                    Fop1Input::RequestAd {
                        handle: u32::from(next),
                        fdu: &data,
                    },
                    now,
                    &mut forward,
                    &mut confirmed,
                    &mut suspended,
                );
                next = next.wrapping_add(1);
                if next == 0 {
                    // The index is one octet: stop before it repeats.
                    return Ok(());
                }
            }
            // A frame of the forward link arrives, is lost, duplicated, or corrupted. The link
            // reorders and duplicates Type-AD frames only: no Type-BC frame arrives after a
            // Type-AD frame sent after it, and none arrives twice (stricter than ASM-18), so the Type-AD
            // frames wait for the Type-BC frame sent before them, which may still be lost.
            1 | 2 if !forward.is_empty() => {
                let first_bc = forward.iter().position(|(bc, _)| *bc);
                let i = u.int_in_range(0..=first_bc.unwrap_or(forward.len() - 1))?;
                let mut bytes = if !forward[i].0 && u.ratio(1, 4)? {
                    forward[i].1.clone()
                } else {
                    forward.remove(i).1
                };
                if u.ratio(1, 8)? {
                    continue;
                }
                if u.ratio(1, 8)? {
                    let bit = u.int_in_range(0..=bytes.len() * 8 - 1)?;
                    bytes[bit / 8] ^= 1 << (bit % 8);
                }
                let input = match check_frame(&bytes, &channels, DecodeMode::Strict) {
                    Ok(valid) => {
                        let plain = valid.into_view().into_plain(NoSecurity).unwrap();
                        Farm1Input::from_tc(&plain, buffer_free)
                    }
                    Err(_) => Farm1Input::InvalidFrame,
                };
                let mut area = [0_u8; F];
                let (next_flight, actions) = flight
                    .step(input, Instant::from_micros(now), &mut area)
                    .unwrap();
                flight = next_flight;
                for a in actions.iter() {
                    if let Farm1Output::Deliver {
                        kind: FduKind::Ad,
                        data,
                        ..
                    } = a
                    {
                        let octets = data.slice(&area).unwrap();
                        let index = *octets.first().unwrap();
                        assert_eq!(octets, fdu(index));
                        delivered.push(index);
                        if u.ratio(1, 6)? {
                            buffer_free = false;
                        }
                    }
                }
            }
            // The receiving application releases its buffer.
            3 if !buffer_free => {
                buffer_free = true;
                let mut area = [0_u8; F];
                flight = flight
                    .step(
                        Farm1Input::BufferReleased,
                        Instant::from_micros(now),
                        &mut area,
                    )
                    .unwrap()
                    .0;
            }
            // The FARM-1 samples its CLCW.
            4 => ret.push(flight.clcw().to_octets()),
            // A CLCW of the return link arrives, or is lost, or is duplicated.
            5 | 6 if !ret.is_empty() => {
                let i = u.int_in_range(0..=ret.len() - 1)?;
                let word = if u.ratio(1, 4)? {
                    ret[i]
                } else {
                    ret.remove(i)
                };
                if u.ratio(1, 8)? {
                    continue;
                }
                let input = match Clcw::decode(word) {
                    Ok(clcw) => Fop1Input::Clcw(clcw),
                    Err(_) => Fop1Input::InvalidClcw,
                };
                ground(
                    &mut g,
                    input,
                    now,
                    &mut forward,
                    &mut confirmed,
                    &mut suspended,
                );
            }
            // The clock passes the deadline of the timer, and a Suspend is answered by Resume.
            _ => {
                if g.next_deadline().is_some_and(|d| d.as_micros() <= now) {
                    ground(
                        &mut g,
                        Fop1Input::Timeout,
                        now,
                        &mut forward,
                        &mut confirmed,
                        &mut suspended,
                    );
                }
                if g.state() == Fop1State::Initial && !suspended {
                    // After an Alert: initiate again, with an Unlock when the FARM-1 is in
                    // Lockout, and resubmit from the first FDU not delivered. V(S) is first set to
                    // the V(R) of the FARM-1 by the Set V(S) directive (E35, no frame on the
                    // link), so that Initiate AD with Set V(R) is not needed.
                    handle += 1;
                    reinitiated = true;
                    // What the links still carry belongs to the stream before the Alert.
                    forward.clear();
                    ret.clear();
                    let notified = ground(
                        &mut g,
                        Fop1Input::Directive {
                            handle,
                            directive: Directive::SetVs { v_s: flight.v_r() },
                        },
                        now,
                        &mut forward,
                        &mut confirmed,
                        &mut suspended,
                    );
                    assert!(notified.contains(&DirectiveNotify {
                        handle,
                        status: DirectiveNotification::PositiveConfirm,
                    }));
                    assert_eq!(g.v_s(), flight.v_r());
                    handle += 1;
                    let directive = if flight.lockout_flag() {
                        Directive::InitiateAdWithUnlock
                    } else {
                        Directive::InitiateAdWithoutClcwCheck
                    };
                    next = u8::try_from(delivered.len()).unwrap();
                    ground(
                        &mut g,
                        Fop1Input::Directive { handle, directive },
                        now,
                        &mut forward,
                        &mut confirmed,
                        &mut suspended,
                    );
                }
                if suspended && g.state() == Fop1State::Initial {
                    suspended = false;
                    handle += 1;
                    ground(
                        &mut g,
                        Fop1Input::Directive {
                            handle,
                            directive: Directive::ResumeAd,
                        },
                        now,
                        &mut forward,
                        &mut confirmed,
                        &mut suspended,
                    );
                }
            }
        }
        // The service guarantee at every instant (232.1 §1).
        assert!(
            delivered
                .iter()
                .enumerate()
                .all(|(i, d)| usize::from(*d) == i)
        );
        // The FDUs confirmed are in order, and each was delivered (an Alert purges the FDUs it
        // leaves unconfirmed, so a delivered FDU may never be confirmed).
        if reinitiated {
            assert!(confirmed.windows(2).all(|w| w[0] < w[1]));
        } else {
            // Until the first Alert, exactly the FDUs 0, 1, 2, ... are confirmed.
            assert!(
                confirmed
                    .iter()
                    .enumerate()
                    .all(|(i, h)| usize::try_from(*h) == Ok(i))
            );
        }
        assert!(
            confirmed
                .last()
                .is_none_or(|h| usize::try_from(*h).is_ok_and(|h| h < delivered.len()))
        );
        assert!(delivered.len() <= usize::from(next));
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let _ = run(&mut u);
});
