//! Receive-side call quality: packet loss and interarrival jitter measured
//! from the RTP headers the RX loop already parses (RFC 3550 A.1, A.3, A.8),
//! and an estimated MOS from the simplified ITU-T G.107 E-model.
//!
//! Everything here is measured on this phone, from the packets the far end
//! sent us. What the far end measured of our packets (RTCP receiver reports)
//! and the round-trip time are not known: the mobile media path sends and
//! reads no RTCP.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::types::{AudioCodec, CallQuality};

/// A jump forward of more than this many sequence numbers, or back by more
/// than [`MAX_MISORDER`], is a restarted stream rather than loss (RFC 3550 A.1).
const MAX_DROPOUT: i32 = 3000;
const MAX_MISORDER: i32 = 100;

/// A gap this long between packets (a hold, a network move) starts the
/// jitter estimate afresh instead of reading the gap as jitter.
const JITTER_RESET_GAP: Duration = Duration::from_secs(2);

/// How far back "recent" loss looks.
const RECENT_WINDOW: Duration = Duration::from_secs(10);

/// Below this many expected packets (one second of 20 ms audio) there is too
/// little to judge the call by.
const MIN_PACKETS_FOR_MOS: u64 = 50;

/// No audio at all this long into a live, unheld call is reported as poor.
const SILENCE_IS_POOR: Duration = Duration::from_secs(3);

/// The packet interval this media path uses (20 ms frames, every codec).
const FRAME_MS: u64 = 20;

/// The receive-side tracker of one media session, fed by its RX thread.
#[derive(Debug)]
pub struct RxQuality {
    started: Instant,
    /// The current stream segment: reset on a new SSRC, a sequence jump and
    /// after a hold, with its totals carried into `carried_*`.
    segment: Option<Segment>,
    carried_expected: u64,
    carried_received: u64,
    carried_lost: u64,
    resync: bool,
    /// RFC 3550 interarrival jitter, in RTP timestamp units.
    jitter: f64,
    prev_transit: Option<i64>,
    clock_rate: u32,
    last_arrival: Option<Instant>,
    /// (when, expected, lost) once a second, for the recent loss.
    checkpoints: VecDeque<(Instant, u64, u64)>,
}

#[derive(Debug)]
struct Segment {
    ssrc: u32,
    base: i64,
    max: i64,
    received: u64,
}

impl Segment {
    fn expected(&self) -> u64 {
        u64::try_from(self.max - self.base + 1).unwrap_or(0)
    }
    fn lost(&self) -> u64 {
        self.expected().saturating_sub(self.received)
    }
}

/// What [`RxQuality::snapshot`] reports.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RxSnapshot {
    pub packets_expected: u64,
    pub packets_lost: u64,
    pub recent_expected: u64,
    pub recent_lost: u64,
    pub jitter_ms: f64,
    pub ms_since_last_packet: Option<u64>,
    pub ms_since_start: u64,
}

impl RxSnapshot {
    pub fn loss_percent(&self) -> f64 {
        percent(self.packets_lost, self.packets_expected)
    }
    pub fn recent_loss_percent(&self) -> f64 {
        percent(self.recent_lost, self.recent_expected)
    }
}

fn percent(lost: u64, expected: u64) -> f64 {
    if expected == 0 {
        0.0
    } else {
        lost as f64 * 100.0 / expected as f64
    }
}

impl RxQuality {
    pub fn new(clock_rate: u32, now: Instant) -> Self {
        Self {
            started: now,
            segment: None,
            carried_expected: 0,
            carried_received: 0,
            carried_lost: 0,
            resync: false,
            jitter: 0.0,
            prev_transit: None,
            clock_rate: clock_rate.max(1),
            last_arrival: None,
            checkpoints: VecDeque::new(),
        }
    }

    /// The call is on hold (called for each packet skipped): the RX loop
    /// stops reading packets, so the sequence numbers it skips are not loss.
    /// The next packet read starts a new segment, and the recent-loss window
    /// starts afresh.
    pub fn pause(&mut self, now: Instant) {
        self.resync = true;
        self.last_arrival = Some(now);
        self.checkpoints.clear();
        self.prev_transit = None;
    }

    /// One packet that authenticated and parsed. `audio` is false for a
    /// telephone-event packet: it counts for loss (same sequence space) but
    /// not for jitter, since its timestamp stays put for the whole digit.
    pub fn on_packet(&mut self, ssrc: u32, seq: u16, timestamp: u32, audio: bool, now: Instant) {
        let since_last = self
            .last_arrival
            .map(|last| now.saturating_duration_since(last));
        let gap = since_last.is_some_and(|d| d > JITTER_RESET_GAP);
        self.last_arrival = Some(now);
        // The most packets that can have gone missing since the last one
        // arrived: twice what the elapsed time allows, plus some slack for
        // a delayed burst. A bigger forward jump is the far end restarting
        // or switching source under the same SSRC (a relay re-bridging, a
        // stray packet), not loss.
        let plausible_gap =
            since_last.map_or(0, |d| d.as_millis() as u64 * 2 / FRAME_MS + 10) as i32;

        let restart = match &self.segment {
            None => true,
            Some(s) if self.resync || s.ssrc != ssrc => true,
            Some(s) => {
                let delta = i32::from(seq.wrapping_sub(s.max as u16) as i16);
                !(-MAX_MISORDER..=MAX_DROPOUT).contains(&delta) || delta - 1 > plausible_gap
            }
        };
        if restart {
            self.carry();
            self.segment = Some(Segment {
                ssrc,
                base: i64::from(seq),
                max: i64::from(seq),
                received: 1,
            });
            self.resync = false;
            self.prev_transit = None;
        } else if let Some(s) = self.segment.as_mut() {
            let delta = i64::from(seq.wrapping_sub(s.max as u16) as i16);
            let ext = s.max + delta;
            if ext > s.max {
                s.max = ext;
            } else if ext < s.base {
                s.base = ext;
            }
            s.received += 1;
        }

        if gap {
            self.prev_transit = None;
        }
        if audio {
            self.update_jitter(timestamp, now);
        }
        self.checkpoint(now);
    }

    fn carry(&mut self) {
        if let Some(s) = self.segment.take() {
            self.carried_expected += s.expected();
            self.carried_received += s.received;
            self.carried_lost += s.lost();
        }
    }

    fn update_jitter(&mut self, timestamp: u32, now: Instant) {
        let arrival =
            now.saturating_duration_since(self.started).as_secs_f64() * f64::from(self.clock_rate);
        // Arrival in timestamp units minus the RTP timestamp, kept to 32 bits
        // as RFC 3550 A.8 does, so a timestamp wrap is not a jump.
        let transit = i64::from((arrival as u64 as u32).wrapping_sub(timestamp) as i32);
        if let Some(prev) = self.prev_transit {
            let d = i64::from((transit - prev) as i32).unsigned_abs() as f64;
            self.jitter += (d - self.jitter) / 16.0;
        }
        self.prev_transit = Some(transit);
    }

    fn totals(&self) -> (u64, u64) {
        let (e, l) = self
            .segment
            .as_ref()
            .map_or((0, 0), |s| (s.expected(), s.lost()));
        (self.carried_expected + e, self.carried_lost + l)
    }

    fn checkpoint(&mut self, now: Instant) {
        let due = self
            .checkpoints
            .back()
            .is_none_or(|(at, _, _)| now.saturating_duration_since(*at) >= Duration::from_secs(1));
        if due {
            let (e, l) = self.totals();
            self.checkpoints.push_back((now, e, l));
            while self.checkpoints.len() > 1
                && self
                    .checkpoints
                    .get(1)
                    .is_some_and(|(at, _, _)| now.saturating_duration_since(*at) >= RECENT_WINDOW)
            {
                self.checkpoints.pop_front();
            }
        }
    }

    pub fn snapshot(&self, now: Instant) -> RxSnapshot {
        let (expected, lost) = self.totals();
        let (recent_expected, recent_lost) = match self.checkpoints.front() {
            Some((at, e, l)) if now.saturating_duration_since(*at) <= RECENT_WINDOW * 2 => {
                (expected.saturating_sub(*e), lost.saturating_sub(*l))
            }
            _ => (0, 0),
        };
        RxSnapshot {
            packets_expected: expected,
            packets_lost: lost,
            recent_expected,
            recent_lost,
            jitter_ms: self.jitter * 1000.0 / f64::from(self.clock_rate),
            ms_since_last_packet: self
                .last_arrival
                .map(|t| now.saturating_duration_since(t).as_millis() as u64),
            ms_since_start: now.saturating_duration_since(self.started).as_millis() as u64,
        }
    }
}

// ── Estimated MOS ──────────────────────────────────────────────────────────

/// Equipment impairment `Ie` and packet-loss robustness `Bpl` of a codec
/// (ITU-T G.113 Appendix I where it has an entry).
///
/// Every codec gets G.113's "random loss, no PLC" robustness (`Bpl` 4.3),
/// because this media path never tells a decoder a frame is missing: the gap
/// is simply not played, whatever concealment the codec could have done.
/// G.729's `Ie` is G.113's 11. This estimate uses G.711's impairment
/// value for both Opus and G.722.
fn codec_impairment(codec: AudioCodec) -> (f64, f64) {
    const NO_PLC_BPL: f64 = 4.3;
    match codec {
        AudioCodec::Pcmu | AudioCodec::Pcma | AudioCodec::Opus | AudioCodec::G722 => {
            (0.0, NO_PLC_BPL)
        }
        AudioCodec::G729 => (11.0, NO_PLC_BPL),
    }
}

/// Estimated MOS (1.0 to 4.5) from a simplified ITU-T G.107 E-model:
/// `R = 93.2 - Id - Ie_eff` (93.2 is G.107's default R with no impairments),
/// `Id` from the one-way delay by Cole and Rosenbluth's fit, and
/// `Ie_eff = Ie + (95 - Ie) * loss / (loss + Bpl)` (random loss). The one-way
/// delay is taken as `rtt/2 + 20 ms` of packetization plus `2 * jitter`, a
/// common rule of thumb (not from G.107) for what absorbing jitter costs.
///
/// With `rtt_ms` unknown, network delay counts as zero, so the estimate is
/// optimistic on a long path.
pub fn estimate_mos(
    codec: AudioCodec,
    loss_percent: f64,
    jitter_ms: f64,
    rtt_ms: Option<f64>,
) -> f64 {
    let loss = loss_percent.clamp(0.0, 100.0);
    let delay = rtt_ms.unwrap_or(0.0).max(0.0) / 2.0 + 2.0 * jitter_ms.max(0.0) + 20.0;
    let id = 0.024 * delay
        + if delay > 177.3 {
            0.11 * (delay - 177.3)
        } else {
            0.0
        };
    let (ie, bpl) = codec_impairment(codec);
    let ie_eff = ie + (95.0 - ie) * loss / (loss + bpl);
    mos_from_r(93.2 - id - ie_eff)
}

/// G.107 Annex B: R factor to MOS.
fn mos_from_r(r: f64) -> f64 {
    if r <= 0.0 {
        1.0
    } else if r >= 100.0 {
        4.5
    } else {
        1.0 + 0.035 * r + 7.0e-6 * r * (r - 60.0) * (100.0 - r)
    }
}

/// The good/fair/poor rating shown on the call screen.
pub fn rate(mos: f64) -> CallQuality {
    if mos >= 4.0 {
        CallQuality::Good
    } else if mos >= 3.6 {
        CallQuality::Fair
    } else {
        CallQuality::Poor
    }
}

/// The MOS and rating of a call from its receive snapshot. No MOS while held,
/// before a second of audio, or while the far end has paused sending
/// (its hold, silence suppression, DTX): unknown, not poor, since that is not
/// a bad network. Poor when no audio at all has arrived 3 s into the call.
pub fn assess(
    codec: AudioCodec,
    rx: &RxSnapshot,
    rtt_ms: Option<f64>,
    on_hold: bool,
) -> (Option<f64>, CallQuality) {
    if on_hold {
        return (None, CallQuality::Unknown);
    }
    let silence = SILENCE_IS_POOR.as_millis() as u64;
    match rx.ms_since_last_packet {
        None if rx.ms_since_start >= silence => return (None, CallQuality::Poor),
        Some(ms) if ms >= silence => return (None, CallQuality::Unknown),
        _ => {}
    }
    // Rate on the last few seconds once there are enough of them, so a bad
    // patch early on does not color the rest of the call.
    let loss = if rx.recent_expected >= MIN_PACKETS_FOR_MOS {
        rx.recent_loss_percent()
    } else if rx.packets_expected >= MIN_PACKETS_FOR_MOS {
        rx.loss_percent()
    } else {
        return (None, CallQuality::Unknown);
    };
    let mos = estimate_mos(codec, loss, rx.jitter_ms, rtt_ms);
    (Some(mos), rate(mos))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS20: Duration = Duration::from_millis(20);

    /// `n` packets 20 ms apart from `seq`, PCMU timing, skipping `drop`.
    fn feed(q: &mut RxQuality, t0: Instant, seq: u16, n: u16, drop: &[u16]) -> Instant {
        let mut t = t0;
        for i in 0..n {
            let s = seq.wrapping_add(i);
            if !drop.contains(&i) {
                q.on_packet(7, s, u32::from(s) * 160, true, t);
            }
            t += MS20;
        }
        t
    }

    #[test]
    fn no_loss_no_jitter_on_a_steady_stream() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        let t = feed(&mut q, t0, 100, 500, &[]);
        let s = q.snapshot(t);
        assert_eq!(s.packets_expected, 500);
        assert_eq!(s.packets_lost, 0);
        assert!(s.jitter_ms < 0.5, "{}", s.jitter_ms);
    }

    #[test]
    fn gaps_in_the_sequence_are_loss() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        let t = feed(&mut q, t0, 0, 200, &[10, 11, 50, 199 - 1]);
        let s = q.snapshot(t);
        assert_eq!(s.packets_expected, 200);
        assert_eq!(s.packets_lost, 4);
        assert!((s.loss_percent() - 2.0).abs() < 1e-9);
    }

    #[test]
    fn loss_is_counted_across_the_sequence_wrap() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        let t = feed(&mut q, t0, 65_500, 100, &[40]);
        let s = q.snapshot(t);
        assert_eq!(s.packets_expected, 100);
        assert_eq!(s.packets_lost, 1);
    }

    #[test]
    fn a_reordered_packet_is_not_loss() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        for (i, seq) in [1u16, 2, 4, 3, 5].into_iter().enumerate() {
            q.on_packet(7, seq, u32::from(seq) * 160, true, t0 + MS20 * i as u32);
        }
        let s = q.snapshot(t0 + MS20 * 5);
        assert_eq!((s.packets_expected, s.packets_lost), (5, 0));
    }

    #[test]
    fn a_new_ssrc_starts_a_new_segment_instead_of_a_huge_gap() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        let t = feed(&mut q, t0, 10, 100, &[5]);
        // The far end's media moved: new SSRC, unrelated sequence numbers.
        let mut t2 = t;
        for i in 0..100u16 {
            q.on_packet(9, 40_000 + i, u32::from(i) * 160, true, t2);
            t2 += MS20;
        }
        let s = q.snapshot(t2);
        assert_eq!(s.packets_expected, 200);
        assert_eq!(s.packets_lost, 1);
    }

    #[test]
    fn packets_skipped_on_hold_are_not_loss() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        let t = feed(&mut q, t0, 0, 100, &[]);
        q.pause(t);
        // 500 packets went by unread while held.
        let t = feed(&mut q, t + Duration::from_secs(10), 600, 100, &[]);
        let s = q.snapshot(t);
        assert_eq!((s.packets_expected, s.packets_lost), (200, 0));
    }

    #[test]
    fn a_stray_packet_far_ahead_is_not_loss() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        let t = feed(&mut q, t0, 100, 50, &[]);
        // One packet 2000 ahead, 20 ms after the last, then the stream goes on.
        q.on_packet(7, 2150, 2150 * 160, true, t);
        let t = feed(&mut q, t + MS20, 150, 50, &[]);
        let s = q.snapshot(t);
        assert_eq!(s.packets_lost, 0, "{s:?}");
    }

    #[test]
    fn a_source_switch_under_the_same_ssrc_is_not_loss() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        let t = feed(&mut q, t0, 0, 100, &[]);
        // A relay re-bridges: same SSRC, sequence jumps by 1500 at once.
        let t = feed(&mut q, t, 1600, 100, &[]);
        let s = q.snapshot(t);
        assert_eq!((s.packets_expected, s.packets_lost), (200, 0));
    }

    #[test]
    fn a_long_outage_is_still_counted_as_loss() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        // 1000 packets in a row lost: 20 s of nothing, then the stream resumes.
        let drop: Vec<u16> = (100..1100).collect();
        let t = feed(&mut q, t0, 0, 1200, &drop);
        let s = q.snapshot(t);
        assert_eq!((s.packets_expected, s.packets_lost), (1200, 1000));
    }

    #[test]
    fn resuming_from_hold_starts_the_recent_window_afresh() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        let bad: Vec<u16> = (0..500).filter(|i| i % 5 == 1).collect();
        let t = feed(&mut q, t0, 0, 500, &bad);
        let t = t + Duration::from_secs(30);
        q.pause(t);
        let s = q.snapshot(t);
        assert_eq!(s.ms_since_last_packet, Some(0));
        assert_eq!((s.recent_expected, s.recent_lost), (0, 0));
    }

    #[test]
    fn uneven_arrival_is_jitter() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        // Every other packet arrives 10 ms late.
        for i in 0..400u16 {
            let late = if i % 2 == 1 {
                Duration::from_millis(10)
            } else {
                Duration::ZERO
            };
            q.on_packet(
                7,
                i,
                u32::from(i) * 160,
                true,
                t0 + MS20 * u32::from(i) + late,
            );
        }
        let s = q.snapshot(t0 + Duration::from_secs(9));
        // |D| is 10 ms on every packet, so J converges on 10 ms.
        assert!((s.jitter_ms - 10.0).abs() < 0.5, "{}", s.jitter_ms);
    }

    #[test]
    fn jitter_uses_the_codec_clock() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(48_000, t0);
        for i in 0..400u16 {
            let late = if i % 2 == 1 {
                Duration::from_millis(10)
            } else {
                Duration::ZERO
            };
            q.on_packet(
                7,
                i,
                u32::from(i) * 960,
                true,
                t0 + MS20 * u32::from(i) + late,
            );
        }
        let s = q.snapshot(t0 + Duration::from_secs(9));
        assert!((s.jitter_ms - 10.0).abs() < 0.5, "{}", s.jitter_ms);
    }

    #[test]
    fn telephone_events_count_for_loss_but_not_jitter() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        let t = feed(&mut q, t0, 0, 50, &[]);
        // A digit: five packets with one timestamp.
        for i in 0..5u16 {
            q.on_packet(7, 50 + i, 50 * 160, false, t + MS20 * u32::from(i));
        }
        let t = feed(&mut q, t + MS20 * 5, 55, 50, &[]);
        let s = q.snapshot(t);
        assert_eq!((s.packets_expected, s.packets_lost), (105, 0));
        assert!(s.jitter_ms < 0.5, "{}", s.jitter_ms);
    }

    #[test]
    fn recent_loss_forgets_an_old_bad_patch() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        // 10 s with 10% loss, then 20 s clean.
        let bad: Vec<u16> = (0..500).filter(|i| i % 10 == 5).collect();
        let t = feed(&mut q, t0, 0, 500, &bad);
        let t = feed(&mut q, t, 500, 1000, &[]);
        let s = q.snapshot(t);
        assert_eq!(s.packets_lost, 50);
        assert!(s.loss_percent() > 3.0);
        assert!(s.recent_expected >= 450, "{}", s.recent_expected);
        assert_eq!(s.recent_lost, 0);
    }

    #[test]
    fn recent_loss_sees_a_bad_patch_now() {
        let t0 = Instant::now();
        let mut q = RxQuality::new(8000, t0);
        let t = feed(&mut q, t0, 0, 1000, &[]);
        let bad: Vec<u16> = (0..500).filter(|i| i % 20 == 0).collect();
        let t = feed(&mut q, t, 1000, 500, &bad);
        let s = q.snapshot(t);
        assert!(
            (s.recent_loss_percent() - 5.0).abs() < 1.0,
            "{}",
            s.recent_loss_percent()
        );
        assert!(s.loss_percent() < 2.0);
    }

    #[test]
    fn mos_of_a_clean_g711_call_is_near_the_narrowband_ceiling() {
        let mos = estimate_mos(AudioCodec::Pcmu, 0.0, 0.0, None);
        assert!((4.35..=4.45).contains(&mos), "{mos}");
        assert_eq!(rate(mos), CallQuality::Good);
    }

    #[test]
    fn g729_starts_lower_than_g711() {
        let g711 = estimate_mos(AudioCodec::Pcma, 0.0, 5.0, Some(40.0));
        let g729 = estimate_mos(AudioCodec::G729, 0.0, 5.0, Some(40.0));
        assert!(g729 < g711);
        assert!((3.9..4.2).contains(&g729), "{g729}");
    }

    #[test]
    fn mos_falls_with_loss_jitter_and_delay() {
        let base = estimate_mos(AudioCodec::Pcmu, 0.0, 0.0, Some(20.0));
        assert!(estimate_mos(AudioCodec::Pcmu, 1.0, 0.0, Some(20.0)) < base);
        assert!(estimate_mos(AudioCodec::Pcmu, 0.0, 40.0, Some(20.0)) < base);
        assert!(estimate_mos(AudioCodec::Pcmu, 0.0, 0.0, Some(600.0)) < base);
        // A few percent of loss with no concealment is a poor call.
        let lossy = estimate_mos(AudioCodec::Pcmu, 3.0, 10.0, Some(80.0));
        assert_eq!(rate(lossy), CallQuality::Poor, "{lossy}");
    }

    #[test]
    fn mos_stays_in_range() {
        assert_eq!(
            estimate_mos(AudioCodec::Pcmu, 100.0, 500.0, Some(5000.0)),
            1.0
        );
        let m = estimate_mos(AudioCodec::Opus, -5.0, -1.0, Some(-3.0));
        assert!((1.0..=4.5).contains(&m));
    }

    #[test]
    fn known_r_to_mos_points() {
        // G.107 Annex B reference points.
        assert!((mos_from_r(93.2) - 4.41).abs() < 0.01);
        assert!((mos_from_r(70.0) - 3.60).abs() < 0.01);
        assert!((mos_from_r(50.0) - 2.58).abs() < 0.01);
    }

    #[test]
    fn assess_is_unknown_on_hold_and_before_enough_audio() {
        let rx = RxSnapshot {
            packets_expected: 10,
            ms_since_last_packet: Some(20),
            ms_since_start: 200,
            ..Default::default()
        };
        assert_eq!(
            assess(AudioCodec::Pcmu, &rx, None, false),
            (None, CallQuality::Unknown)
        );
        assert_eq!(
            assess(AudioCodec::Pcmu, &rx, None, true),
            (None, CallQuality::Unknown)
        );
    }

    #[test]
    fn assess_is_poor_only_when_no_audio_ever_arrived() {
        let rx = RxSnapshot {
            packets_expected: 500,
            ms_since_last_packet: Some(4000),
            ms_since_start: 20_000,
            ..Default::default()
        };
        // Audio flowed, then stopped: the far end paused (its hold, VAD),
        // which says nothing about the network.
        assert_eq!(
            assess(AudioCodec::Pcmu, &rx, None, false),
            (None, CallQuality::Unknown)
        );
        let never = RxSnapshot {
            ms_since_start: 5000,
            ..Default::default()
        };
        assert_eq!(
            assess(AudioCodec::Pcmu, &never, None, false).1,
            CallQuality::Poor
        );
    }

    #[test]
    fn assess_rates_on_recent_loss() {
        let rx = RxSnapshot {
            packets_expected: 5000,
            packets_lost: 500,
            recent_expected: 500,
            recent_lost: 0,
            jitter_ms: 2.0,
            ms_since_last_packet: Some(20),
            ms_since_start: 100_000,
        };
        let (mos, q) = assess(AudioCodec::Pcmu, &rx, None, false);
        assert!(mos.unwrap() > 4.3);
        assert_eq!(q, CallQuality::Good);
    }
}
