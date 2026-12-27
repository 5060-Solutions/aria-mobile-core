//! Mobile media session — RTP send/receive with codec processing.
//!
//! On mobile, the platform (iOS/Android) manages the audio hardware.
//! This module handles:
//! - SDP offer/answer generation and parsing
//! - RTP socket management with receive/send loops
//! - Codec encode/decode via rtp-engine
//! - DTMF generation (RFC 2833)
//! - Platform audio I/O via the PlatformAudioBridge callback

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;

use crate::types::*;

// ── Platform Audio Bridge ──────────────────────────────────────────────────

mod opus_rx;

/// Callback trait for platform audio I/O.
/// Implemented by the Android (Oboe/AudioTrack) or iOS (AudioUnit) layer.
pub trait PlatformAudioBridge: Send + Sync + 'static {
    /// Called when decoded PCM audio is ready for playback (speaker).
    /// Samples are mono i16 at 8 kHz, 16 kHz (G.722) or 48 kHz (Opus).
    fn on_playback_audio(&self, samples: Vec<i16>, sample_rate: u32);

    /// Called periodically to request microphone audio for sending.
    /// Return 20 ms of mono i16 PCM at the requested sample rate.
    /// Return empty vec if no audio available.
    fn on_capture_audio(&self, sample_rate: u32, frame_size: u32) -> Vec<i16>;
}

/// A bridge with no audio: the microphone is always silent and playback is
/// dropped. Used when a call starts before the app has set a real bridge, so
/// RTP (silence) still goes out from the moment the call is answered.
pub(crate) struct SilentBridge;

impl PlatformAudioBridge for SilentBridge {
    fn on_playback_audio(&self, _samples: Vec<i16>, _sample_rate: u32) {}

    fn on_capture_audio(&self, _sample_rate: u32, _frame_size: u32) -> Vec<i16> {
        Vec::new()
    }
}

// ── Media Session ──────────────────────────────────────────────────────────

/// Where decoded call audio is handed to the on-device AI, if it is running.
///
/// Both legs are tapped inside Rust, at the point where the PCM already exists,
/// so audio never crosses the FFI boundary. The tap is a ring-buffer write; the
/// expensive work (resampling, VAD, inference) happens on the AI core's own
/// drain thread, never on an RTP thread.
#[cfg(feature = "ai")]
pub type AiTap = std::sync::Arc<aria_ai_core::session::CallSession>;

/// A media session for mobile — processes RTP with platform audio bridge.
pub struct MobileMediaSession {
    pub(crate) video: crate::video::VideoSlot,
    pub(crate) filters: Arc<crate::AudioFilterTarget>,
    /// The RTP socket. Replaced by [`Rebinder::rebind`] after a network
    /// change; both RTP threads read it per packet, so they move with it.
    rtp_socket: SocketSlot,
    /// Shared remote address — updated by update_remote() and symmetric RTP
    remote_addr: Arc<Mutex<SocketAddr>>,
    local_port: Arc<AtomicU16>,
    /// What the call is on. Set at offer time from the first preference,
    /// then from the answer: the far end may pick another codec of the offer.
    codec: Arc<Mutex<AudioCodec>>,
    /// Populated for a local offer, including provisional answers.
    offered_codecs: Vec<AudioCodec>,
    // One RX loop survives provisional and final responses. TX only starts
    // when the final response has won the race with a hangup.
    rx_started: AtomicBool,
    tx_started: Arc<AtomicBool>,
    rx_paused: Arc<AtomicBool>,
    rx_generation: Arc<AtomicU64>,
    muted: Arc<AtomicBool>,
    on_hold: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    ssrc: u32,
    /// The outbound sequence number and timestamp of the audio stream, shared
    /// with the TX thread so a digit continues the stream (a jump inside one
    /// SSRC corrupts the SRTP rollover estimate and the far end's replay window).
    tx_seq: Arc<AtomicU16>,
    tx_ts: Arc<AtomicU32>,
    /// The telephone-event payload types (type, clock rate) the peer's SDP
    /// named (RFC 4733). `[(101, 8000)]` until one names them. Digits go out
    /// on [`pick_event`]'s choice; the RX loop skips every one of them.
    dtmf_events: Arc<Mutex<Vec<(u8, u32)>>>,
    /// Digits waiting to be sent, one at a time by one thread that lives as
    /// long as the session (so quick presses never overlap).
    dtmf_tx: Mutex<Option<std::sync::mpsc::Sender<String>>>,
    // Stats
    packets_sent: Arc<AtomicU64>,
    /// Ticks where the microphone had no frame ready, even after the bounded
    /// retry, so silence was sent instead (see `capture_frame`).
    capture_fallbacks: Arc<AtomicU64>,
    packets_received: Arc<AtomicU64>,
    /// When the far end's media was last accepted, and when the call was
    /// last resumed; see [`Self::silent_for`].
    liveness: Arc<Liveness>,
    bytes_sent: Arc<AtomicU64>,
    bytes_received: Arc<AtomicU64>,
    /// Receive-side loss and jitter, fed by the RX thread.
    rx_quality: Arc<Mutex<crate::quality::RxQuality>>,
    /// (when, sent, received) samples for the per-second rates.
    rate_samples: Mutex<std::collections::VecDeque<(std::time::Instant, [u64; 3])>>,
    /// (when, process CPU microseconds) samples, only from reads that
    /// succeeded: a failed read is skipped, never stored as zero.
    cpu_samples: Mutex<std::collections::VecDeque<(std::time::Instant, [u64; 1])>>,
    /// Send slots the TX thread woke for `LATE_SEND` or more after they
    /// were due.
    late_sends: Arc<AtomicU64>,
    // Audio levels (RMS * 1000, stored as u64 for atomic access)
    rx_level: Arc<AtomicU64>,
    tx_level: Arc<AtomicU64>,
    /// Optional on-device AI capture for this call. `None` until a host asks
    /// for it, so a call with no AI running costs one uncontended lock per
    /// frame and nothing else.
    #[cfg(feature = "ai")]
    ai_tap: Arc<Mutex<Option<AiTap>>>,
    /// SDES-SRTP contexts, once a crypto line has been agreed.
    ///
    /// Separate inbound and outbound contexts because each carries its own
    /// rollover counter and replay state; sharing one would corrupt both.
    /// `None` means the peer offered no crypto and media is plain RTP — the
    /// only configuration this crate supported before.
    srtp_out: Arc<Mutex<Option<rtp_engine::srtp::SrtpContext>>>,
    srtp_in: Arc<Mutex<Option<rtp_engine::srtp::SrtpContext>>>,
    /// The key material we advertised, held until the answer arrives.
    offered_srtp_key: Arc<Mutex<Option<String>>>,
    /// Our SRTP key once SRTP is on, offered again in a re-offer.
    local_srtp_key: Arc<Mutex<Option<String>>>,
    /// The peer's SRTP key in use, to tell a re-keying answer from one that
    /// repeats the key (whose context, rollover counter and all, is kept).
    remote_srtp_key: Arc<Mutex<Option<String>>>,
    /// The local conference this call is mixed into, and its leg there.
    /// `None` outside a conference. Read per frame by both RTP threads.
    conference: ConferenceSlot,
    /// The WAV recorder for this call, if it is being recorded. Fed by both
    /// RTP threads; see [`CallRecorder`].
    recorder: RecorderSlot,
    /// The recording consent tone, while one is on. Mixed into every frame
    /// the TX loop sends, so the far end hears it and the recording holds
    /// it; see [`ConsentTone`].
    consent_tone: ConsentToneSlot,
    /// Whether audio has stopped arriving, and the local cue that plays on
    /// the speaker meanwhile; see [`Recovery`].
    recovery: Recovery,
    /// Orders this call's network-change passes; see [`RebindPasses`].
    rebind_passes: RebindPasses,
    /// The platform bridge, once started: the handoff chirp plays on it.
    bridge: Mutex<Option<Arc<dyn PlatformAudioBridge>>>,
}

type ConsentToneSlot = Arc<Mutex<Option<ConsentTone>>>;

type RecorderSlot = Arc<Mutex<Option<Arc<CallRecorder>>>>;

/// The current RTP socket of a session.
type SocketSlot = Arc<std::sync::RwLock<Arc<UdpSocket>>>;

fn current_socket(slot: &SocketSlot) -> Arc<UdpSocket> {
    slot.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Moves a running session to a new local socket after a network change
/// (Wi-Fi to cellular, a new IP): see [`MobileMediaSession::rebinder`].
/// Holds only shared handles, so it is used without the call map locked.
#[derive(Clone)]
pub struct Rebinder {
    filters: Arc<crate::AudioFilterTarget>,
    video: crate::video::VideoSlot,
    socket: SocketSlot,
    local_port: Arc<AtomicU16>,
    remote_addr: Arc<Mutex<SocketAddr>>,
    codec: AudioCodec,
    srtp: SrtpSlots,
    recovery: Recovery,
    passes: RebindPasses,
}

/// Shared handles on a session's SRTP state, for [`Rebinder`].
#[derive(Clone)]
struct SrtpSlots {
    out: Arc<Mutex<Option<rtp_engine::srtp::SrtpContext>>>,
    inbound: Arc<Mutex<Option<rtp_engine::srtp::SrtpContext>>>,
    local_key: Arc<Mutex<Option<String>>>,
    remote_key: Arc<Mutex<Option<String>>>,
}

fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl SrtpSlots {
    fn active(&self) -> bool {
        locked(&self.out).is_some()
    }

    /// Install `local_key` (protects what we send) and `remote_key` (opens
    /// what we receive). A key that is already in use keeps its context, so
    /// its rollover counter and replay window carry on.
    fn install(&self, local_key: &str, remote_key: &str) -> Result<(), MobileError> {
        let same_local = locked(&self.local_key).as_deref() == Some(local_key) && self.active();
        let same_remote = locked(&self.remote_key).as_deref() == Some(remote_key)
            && locked(&self.inbound).is_some();
        let out = if same_local {
            None
        } else {
            Some(
                rtp_engine::srtp::SrtpContext::from_base64(local_key).map_err(|e| {
                    log::error!("SRTP: our own key material was rejected: {e}");
                    MobileError::MediaError
                })?,
            )
        };
        let inbound = if same_remote {
            None
        } else {
            Some(
                rtp_engine::srtp::SrtpContext::from_base64(remote_key).map_err(|e| {
                    log::error!("SRTP: peer key material was rejected: {e}");
                    MobileError::MediaError
                })?,
            )
        };
        if let Some(out) = out {
            *locked(&self.out) = Some(out);
        }
        if let Some(inbound) = inbound {
            *locked(&self.inbound) = Some(inbound);
        }
        *locked(&self.local_key) = Some(local_key.to_string());
        *locked(&self.remote_key) = Some(remote_key.to_string());
        Ok(())
    }

    /// Turn SRTP off: media is plain RTP from the next packet. Our key is
    /// kept, so a later re-offer asks for SRTP again.
    fn disable(&self) {
        *locked(&self.out) = None;
        *locked(&self.inbound) = None;
        *locked(&self.remote_key) = None;
    }
}

impl Rebinder {
    /// Bind a new RTP socket on whatever interface now routes and swap it
    /// in at once: the RTP threads send their next frame from it and listen
    /// on it from then on. Returns the new port and the interface address
    /// (towards the media peer) to advertise in the first re-offer.
    ///
    /// No STUN here: it used to run first, for up to 1.5 s, while the call
    /// was silent both ways. The caller finds the public address in
    /// parallel, on a socket of its own (a STUN answer on the RTP socket
    /// would be read by the RX thread), and re-offers again only if it
    /// differs from the interface address.
    ///
    /// # Errors
    /// [`MobileError::MediaError`] if no socket can be bound.
    pub async fn rebind(&self) -> Result<(u16, String), MobileError> {
        let socket = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|_| MobileError::MediaError)?;
        let port = socket
            .local_addr()
            .map_err(|_| MobileError::MediaError)?
            .port();
        let peer = *locked(&self.remote_addr);
        let ip = local_interface_ip_towards(Some(peer)).await;
        let old = std::mem::replace(
            &mut *self
                .socket
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            Arc::new(socket),
        );
        self.filters.reset();
        self.local_port.store(port, Ordering::Relaxed);
        *locked(&self.passes.route) = Some(local_interface_ip_towards(None).await);
        log::info!(
            "RTP rebound from port {} to {port} (advertising {ip} first)",
            old.local_addr().map(|a| a.port()).unwrap_or(0)
        );
        Ok((port, ip))
    }

    /// Whether a network change left this call's path as it was: the
    /// default route's address is the one the media last bound on, and
    /// authenticated audio arrived within [`PATH_ALIVE`]. Such a call is not
    /// moved (no new socket, no re-offer, no cue): an app's repeated network
    /// callbacks or a return to the foreground cost nothing.
    pub async fn path_unchanged(&self) -> bool {
        if !self.recovery.heard_within(PATH_ALIVE) {
            return false;
        }
        let now = local_interface_ip_towards(None).await;
        locked(&self.passes.route).as_deref() == Some(now.as_str())
    }

    /// Start a network-change pass of this call. A pass started later
    /// supersedes it (see [`RebindPass::superseded`]).
    pub fn begin_pass(&self) -> RebindPass {
        self.passes.begin()
    }

    /// Wait until no other pass of this call is running. Passes run one at
    /// a time, so two sockets are never swapped in out of order.
    pub async fn turn(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.passes.turn).lock_owned().await
    }

    /// Audio is expected to stop until the new path carries it: report the
    /// call as recovering and play the reconnecting beep (see [`Recovery`]).
    pub fn begin_recovering(&self) {
        self.recovery.begin_moving();
    }

    /// An SDP offer for the session's current socket: its codec only (the
    /// call has one), and, on a call that has ever agreed SRTP, RTP/SAVP with
    /// the same key again, so a network change never quietly asks for plain
    /// RTP. A call that was plain from the start is re-offered plain: asking
    /// a peer that declined SRTP for it again could get the move refused.
    pub fn reoffer_sdp(&self, ip: &str, port: u16) -> String {
        let key = locked(&self.srtp.local_key).clone();
        self.video
            .reoffer(build_sdp_offer(port, ip, &[self.codec], key.as_deref()))
    }

    /// Apply the answer to a re-offer: send to the address it gives, and
    /// follow its crypto line. Returns whether media is encrypted afterwards.
    ///
    /// - The same key: SRTP carries on unchanged.
    /// - A new key: the inbound context is replaced (the peer re-keyed).
    /// - No crypto line to an offer that had one: the peer has stopped
    ///   encrypting, so we do too (sending SRTP it cannot read would leave
    ///   the call silent). Logged as a warning; the caller re-reports the
    ///   call with `encrypted = false`.
    /// - A crypto line on a plain call is ignored: we offered none.
    pub fn apply_answer(&self, sdp: &str) -> bool {
        self.video.retarget(sdp);
        if let Some((addr, _)) = parse_sdp_remote(sdp) {
            if !addr.ip().is_unspecified() && addr.port() != 0 {
                *locked(&self.remote_addr) = addr;
            }
        }
        self.filters.reset();
        let local = locked(&self.srtp.local_key).clone();
        let Some(local) = local else {
            return false;
        };
        match audio_crypto(sdp) {
            Some(remote) => {
                if let Err(e) = self.srtp.install(&local, &remote) {
                    log::warn!(
                        "SRTP: unusable key in the re-offer answer ({e}); media is NOT encrypted"
                    );
                    self.srtp.disable();
                }
            }
            None => {
                if self.srtp.active() {
                    log::warn!("SRTP: the answer to the media re-offer has no crypto line; media is NOT encrypted from now on");
                }
                self.srtp.disable();
            }
        }
        self.srtp.active()
    }
}

/// How far back the per-second rates look, and the least span they need.
const RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);
const RATE_MIN_SPAN: std::time::Duration = std::time::Duration::from_secs(1);

/// Record `values` (cumulative counters) at `now` and return each one's
/// rate per second against the oldest sample in the window: `None` until
/// the window spans at least a second.
fn rate_from_samples<const N: usize>(
    samples: &mut std::collections::VecDeque<(std::time::Instant, [u64; N])>,
    now: std::time::Instant,
    values: [u64; N],
) -> Option<[f64; N]> {
    while samples
        .front()
        .is_some_and(|(at, _)| now.saturating_duration_since(*at) > RATE_WINDOW)
    {
        samples.pop_front();
    }
    let rates = samples.front().and_then(|(at, old)| {
        let span = now.saturating_duration_since(*at);
        (span >= RATE_MIN_SPAN).then(|| {
            let secs = span.as_secs_f64();
            std::array::from_fn(|i| values[i].saturating_sub(old[i]) as f64 / secs)
        })
    });
    // Keep at most one sample per 250 ms, so many readers do not grow it.
    let fresh = samples.back().is_none_or(|(at, _)| {
        now.saturating_duration_since(*at) >= std::time::Duration::from_millis(250)
    });
    if fresh {
        samples.push_back((now, values));
    }
    rates
}

/// CPU time this process has used, user and system, in microseconds.
fn process_cpu_us() -> Option<u64> {
    // SAFETY: getrusage only writes the struct we pass it.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return None;
    }
    let us = |t: libc::timeval| {
        u64::try_from(t.tv_sec).unwrap_or(0) * 1_000_000 + u64::try_from(t.tv_usec).unwrap_or(0)
    };
    Some(us(usage.ru_utime) + us(usage.ru_stime))
}

/// A send slot missed by this much means the phone could not run the send
/// thread on time: the device is busy (or throttled), not the network.
const LATE_SEND: std::time::Duration = std::time::Duration::from_millis(10);

/// Late send slots per second, over the rate window, from which the device
/// counts as too busy for clean audio (one frame in fifty).
const HEAVY_LOAD_LATE_PER_SECOND: f64 = 1.0;

/// A session's place in a local conference: the mixer and the leg index.
type ConferenceSlot = Arc<Mutex<Option<(Arc<Conference>, usize)>>>;

impl Drop for MobileMediaSession {
    fn drop(&mut self) {
        self.stop();
    }
}

impl MobileMediaSession {
    /// Create a new media session bound to a local UDP port.
    pub async fn new(remote_addr: SocketAddr, codec: AudioCodec) -> Result<Self, MobileError> {
        let socket = UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|_| MobileError::MediaError)?;

        let local_port = socket
            .local_addr()
            .map_err(|_| MobileError::MediaError)?
            .port();

        let ssrc: u32 = ::rand::random();
        let running = Arc::new(AtomicBool::new(true));

        Ok(Self {
            video: crate::video::VideoSlot::default(),
            filters: Arc::default(),
            rtp_socket: Arc::new(std::sync::RwLock::new(Arc::new(socket))),
            remote_addr: Arc::new(Mutex::new(remote_addr)),
            local_port: Arc::new(AtomicU16::new(local_port)),
            codec: Arc::new(Mutex::new(codec)),
            offered_codecs: Vec::new(),
            rx_started: AtomicBool::new(false),
            tx_started: Arc::new(AtomicBool::new(false)),
            rx_paused: Arc::new(AtomicBool::new(false)),
            rx_generation: Arc::new(AtomicU64::new(0)),
            muted: Arc::new(AtomicBool::new(false)),
            on_hold: Arc::new(AtomicBool::new(false)),
            running: Arc::clone(&running),
            ssrc,
            tx_seq: Arc::new(AtomicU16::new(::rand::random())),
            tx_ts: Arc::new(AtomicU32::new(::rand::random())),
            dtmf_events: Arc::new(Mutex::new(vec![(101, 8000)])),
            dtmf_tx: Mutex::new(None),
            packets_sent: Arc::new(AtomicU64::new(0)),
            capture_fallbacks: Arc::new(AtomicU64::new(0)),
            packets_received: Arc::new(AtomicU64::new(0)),
            liveness: Arc::default(),
            bytes_sent: Arc::new(AtomicU64::new(0)),
            bytes_received: Arc::new(AtomicU64::new(0)),
            rx_quality: Arc::new(Mutex::new(crate::quality::RxQuality::new(
                codec.clock_rate(),
                std::time::Instant::now(),
            ))),
            rate_samples: Mutex::new(std::collections::VecDeque::new()),
            cpu_samples: Mutex::new(std::collections::VecDeque::new()),
            late_sends: Arc::new(AtomicU64::new(0)),
            rx_level: Arc::new(AtomicU64::new(0)),
            tx_level: Arc::new(AtomicU64::new(0)),
            #[cfg(feature = "ai")]
            ai_tap: Arc::new(Mutex::new(None)),
            srtp_out: Arc::new(Mutex::new(None)),
            srtp_in: Arc::new(Mutex::new(None)),
            offered_srtp_key: Arc::new(Mutex::new(None)),
            local_srtp_key: Arc::new(Mutex::new(None)),
            remote_srtp_key: Arc::new(Mutex::new(None)),
            conference: Arc::new(Mutex::new(None)),
            recorder: Arc::new(Mutex::new(None)),
            consent_tone: Arc::new(Mutex::new(None)),
            recovery: Recovery::new(Arc::clone(&running)),
            rebind_passes: RebindPasses {
                route: Arc::new(Mutex::new(Some(local_interface_ip_towards(None).await))),
                ..RebindPasses::default()
            },
            bridge: Mutex::new(None),
        })
    }

    /// Attach (or with `None`, detach) the on-device AI capture for this call.
    ///
    /// Safe to call at any point in the call: the RTP threads read the tap per
    /// frame, so audio starts flowing to the AI from the next packet and stops
    /// the moment it is cleared. Detaching does not end the AI session — the
    /// caller still owns it and decides when to transcribe.
    #[cfg(feature = "ai")]
    pub fn set_ai_tap(&self, tap: Option<AiTap>) {
        *self
            .ai_tap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tap;
    }

    /// Local RTP port for SDP.
    pub fn local_port(&self) -> u16 {
        self.local_port.load(Ordering::Relaxed)
    }

    /// The current RTP socket (for STUN discovery).
    pub fn rtp_socket(&self) -> Arc<UdpSocket> {
        current_socket(&self.rtp_socket)
    }

    /// A handle that moves this session to a new socket (see [`Rebinder`]).
    pub fn rebinder(&self) -> Rebinder {
        Rebinder {
            video: self.video.clone(),
            filters: self.filters.clone(),
            socket: Arc::clone(&self.rtp_socket),
            local_port: Arc::clone(&self.local_port),
            remote_addr: Arc::clone(&self.remote_addr),
            codec: self.codec(),
            srtp: self.srtp_slots(),
            recovery: self.recovery.clone(),
            passes: self.rebind_passes.clone(),
        }
    }

    fn srtp_slots(&self) -> SrtpSlots {
        SrtpSlots {
            out: Arc::clone(&self.srtp_out),
            inbound: Arc::clone(&self.srtp_in),
            local_key: Arc::clone(&self.local_srtp_key),
            remote_key: Arc::clone(&self.remote_srtp_key),
        }
    }

    /// The codec this call is on.
    pub fn codec(&self) -> AudioCodec {
        *locked(&self.codec)
    }

    /// Choose the answered codec before sending. During early media the
    /// receive loop can move to another codec on a forked final answer.
    ///
    /// The offer lists every codec we accept but the session starts on the
    /// first; a PBX that bridges to a carrier on G.711 answers with that, and
    /// an Opus encoder sending payload type 111 into it is noise to both ends.
    pub fn set_codec(&self, codec: AudioCodec) {
        *locked(&self.codec) = codec;
    }

    /// The negotiated codec, by its SDP name (`PCMU`, `PCMA`, `opus`, `G729`).
    pub fn codec_name(&self) -> String {
        self.codec().name().to_string()
    }

    /// Update the remote RTP address (e.g., after receiving SDP answer).
    pub fn update_remote(&self, addr: SocketAddr) {
        *self
            .remote_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = addr;
        log::info!("Remote RTP address updated to {}", addr);
    }

    /// Start the RTP receive and send loops with a platform audio bridge.
    pub fn start_with_bridge(&self, bridge: Arc<dyn PlatformAudioBridge>) {
        self.start_audio(bridge, false);
    }

    pub(crate) fn start_early(&self, bridge: Arc<dyn PlatformAudioBridge>) {
        self.start_audio(bridge, true);
    }

    pub(crate) fn pause_early(&self) {
        self.rx_paused.store(true, Ordering::Release);
    }

    fn start_audio(&self, bridge: Arc<dyn PlatformAudioBridge>, receive_only: bool) {
        if !self.running.load(Ordering::Acquire) {
            return;
        }
        let codec = self.codec();
        let codec_type = codec.to_rtp_codec();
        let sample_rate = codec.pcm_rate();
        self.rx_paused.store(false, Ordering::Release);
        let frame_samples = sample_rate / 50;
        let timestamp_step = codec.clock_rate() / 50;

        // ── RX thread: receive RTP → decode → platform playback ──
        if !self.rx_started.swap(true, Ordering::AcqRel) {
            *locked(&self.rx_quality) =
                crate::quality::RxQuality::new(codec.clock_rate(), std::time::Instant::now());
            let confirmed = Arc::clone(&self.tx_started);
            let rx_paused = Arc::clone(&self.rx_paused);
            let rx_generation = Arc::clone(&self.rx_generation);
            let mut generation = rx_generation.load(Ordering::Acquire);
            let rx_codec = Arc::clone(&self.codec);
            let socket = self.rtp_socket.clone();
            let running = self.running.clone();
            let filters = self.filters.clone();
            let on_hold = self.on_hold.clone();
            let remote_addr = self.remote_addr.clone();
            let pkts_rx = self.packets_received.clone();
            let liveness = Arc::clone(&self.liveness);
            let bytes_rx = self.bytes_received.clone();
            let rx_level = self.rx_level.clone();
            let rx_quality = self.rx_quality.clone();
            let bridge_rx = bridge.clone();
            #[cfg(feature = "ai")]
            let ai_tap_rx = self.ai_tap.clone();
            let srtp_in = self.srtp_in.clone();
            let conference_rx = self.conference.clone();
            let recorder_rx = self.recorder.clone();
            let dtmf_events_rx = self.dtmf_events.clone();
            let mut silence = SilenceWatch::new(self.recovery.clone());
            let recovery_rx = self.recovery.clone();

            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();

                rt.block_on(async move {
                    let mut opus_rx = opus_rx::OpusRx::default();
                    let mut payload_type = codec.payload_type();
                    let mut sample_rate = sample_rate;
                    let mut frame_samples = frame_samples;
                    let mut decoder = match rtp_engine::codec::create_decoder(codec_type) {
                        Ok(d) => d,
                        Err(e) => {
                            log::error!("Failed to create decoder: {}", e);
                            return;
                        }
                    };

                    let mut buf = vec![0u8; 2048];
                    log::info!("RTP RX thread started");

                    while running.load(Ordering::Relaxed) {
                        // Nothing heard for a while on a live call: recovering.
                        if confirmed.load(Ordering::Acquire) {
                            silence
                                .tick(on_hold.load(Ordering::Relaxed), std::time::Instant::now());
                        } else {
                            // A silent provisional leg is not a broken connected call.
                            silence.heard(std::time::Instant::now());
                        }

                        // The socket may have been replaced by a rebind; a
                        // receive on the old one ends within 100 ms.
                        let sock = current_socket(&socket);
                        let recv = tokio::time::timeout(
                            std::time::Duration::from_millis(100),
                            sock.recv_from(&mut buf),
                        )
                        .await;

                        let (len, src) = match recv {
                            Ok(Ok((len, src))) => (len, src),
                            Ok(Err(_)) => continue,
                            Err(_) => continue, // timeout
                        };

                        if len < 12
                            || rx_paused.load(Ordering::Acquire)
                            || !running.load(Ordering::Acquire)
                        {
                            continue;
                        }
                        let current = rx_generation.load(Ordering::Acquire);
                        if current != generation {
                            let selected = *locked(&rx_codec);
                            let Ok(next) =
                                rtp_engine::codec::create_decoder(selected.to_rtp_codec())
                            else {
                                continue;
                            };
                            decoder = next;
                            opus_rx = Default::default();
                            payload_type = selected.payload_type();
                            sample_rate = selected.pcm_rate();
                            frame_samples = sample_rate / 50;
                            generation = current;
                            *locked(&rx_quality) = crate::quality::RxQuality::new(
                                selected.clock_rate(),
                                std::time::Instant::now(),
                            );
                        }

                        let playback = filters.playback();
                        // Symmetric RTP: learn the remote address from the
                        // FIRST packet, then hold it.
                        //
                        // Despite the old comment this used to re-point on
                        // every packet from a new source, for the life of the
                        // call — and `remote_addr` is shared with the TX
                        // thread, which is where the microphone goes. One
                        // 12-byte datagram to this port redirected the user's
                        // audio to the sender and silenced the real peer. The
                        // port is published in our SDP and the NAT pinhole is
                        // already open, so no privileged position was needed.
                        //
                        // rtp-engine's own session latches correctly; this loop
                        // was reimplemented by hand and dropped it.
                        {
                            let mut addr = remote_addr
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if addr.port() == 0 {
                                log::info!("Learned remote RTP address: {src}");
                                *addr = src;
                            } else if *addr != src {
                                // Not our peer. Drop it rather than adopting it.
                                continue;
                            }
                        }

                        pkts_rx.fetch_add(1, Ordering::Relaxed);
                        bytes_rx.fetch_add(len as u64, Ordering::Relaxed);

                        // Decrypt before parsing, when SRTP was negotiated.
                        //
                        // A packet that fails to authenticate is dropped, not
                        // played: on an encrypted call, anything that does not
                        // carry a valid tag did not come from the peer.
                        let payload_bytes: &[u8] = {
                            let mut ctx = srtp_in
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            match ctx.as_mut() {
                                Some(ctx) => match ctx.unprotect_rtp_in_place(&mut buf[..len]) {
                                    Ok(p) => p,
                                    Err(e) => {
                                        log::debug!("SRTP: dropping unauthenticated packet: {e}");
                                        continue;
                                    }
                                },
                                None => &buf[..len],
                            }
                        };
                        // Parse RTP header
                        let header = rtp_engine::rtp::RtpView::parse(payload_bytes);
                        // The far end is there, held or not: a held call
                        // still says whether the call is alive.
                        if header.is_some() {
                            liveness.heard();
                        }

                        if on_hold.load(Ordering::Relaxed) {
                            // What goes unread while held is not loss.
                            locked(&rx_quality).pause(std::time::Instant::now());
                            opus_rx = Default::default();
                            continue;
                        }
                        // Authenticated audio from the peer: not recovering.
                        silence.heard(std::time::Instant::now());

                        let Some(header) = header else {
                            continue;
                        };

                        // Skip telephone-event packets: the types the SDP
                        // negotiated, not a fixed 101. They share the audio
                        // stream's sequence numbers, so they count for loss.
                        let is_event = locked(&dtmf_events_rx)
                            .iter()
                            .any(|(pt, _)| *pt == header.payload_type);
                        locked(&rx_quality).on_packet(
                            header.ssrc,
                            header.sequence,
                            header.timestamp,
                            !is_event,
                            std::time::Instant::now(),
                        );
                        if is_event || header.payload_type != payload_type {
                            opus_rx = Default::default();
                            continue;
                        }

                        // RtpView excludes both extensions and RTP padding.
                        let payload = header.payload;
                        if payload.is_empty() {
                            opus_rx = Default::default();
                            continue;
                        }

                        let frames = if decoder.codec_type() == rtp_engine::CodecType::Opus {
                            opus_rx.decode(&mut *decoder, &header)
                        } else {
                            let mut pcm = Vec::with_capacity(frame_samples as usize);
                            decoder.decode(payload, &mut pcm);
                            [None, Some(pcm)]
                        };

                        for mut pcm in frames.into_iter().flatten() {
                            if pcm.is_empty()
                                || rx_paused.load(Ordering::Acquire)
                                || rx_generation.load(Ordering::Acquire) != generation
                                || !running.load(Ordering::Acquire)
                                || on_hold.load(Ordering::Acquire)
                            {
                                continue;
                            }
                            let conference = locked(&conference_rx).clone();
                            if conference.is_none() && confirmed.load(Ordering::Acquire) {
                                playback.process(&mut pcm, sample_rate);
                            }
                            if on_hold.load(Ordering::Acquire)
                                || !running.load(Ordering::Acquire)
                                || rx_paused.load(Ordering::Acquire)
                                || rx_generation.load(Ordering::Acquire) != generation
                            {
                                continue;
                            }
                            // Calculate RMS audio level
                            let sum: f64 = pcm.iter().map(|&s| (s as f64) * (s as f64)).sum();
                            let rms = (sum / pcm.len() as f64).sqrt();
                            rx_level.store((rms * 1000.0) as u64, Ordering::Relaxed);

                            // Tap the far end for the AI before the buffer is
                            // handed to the platform. This is a ring-buffer
                            // write; nothing expensive runs on the RTP thread.
                            #[cfg(feature = "ai")]
                            {
                                if let Some(tap) = ai_tap_rx
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .as_ref()
                                {
                                    if let Err(e) = tap.push_remote(&pcm, sample_rate) {
                                        // Never let an AI problem disturb the
                                        // call: log once per frame at debug and
                                        // keep the audio flowing.
                                        log::debug!("AI tap (remote) dropped a frame: {e}");
                                    }
                                }
                            }

                            if let Some(recorder) = recorder_rx
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .as_ref()
                            {
                                recorder.push_rx(&pcm);
                            }

                            // In a conference the mixer owns the speaker: it
                            // plays the sum of both far ends, once per frame.
                            match conference {
                                Some((conference, leg)) => conference.push_rx(leg, &pcm),
                                None => {
                                    // A local cue rides on the far end's
                                    // frame (after the recording and the AI
                                    // tap took it), so the speaker still gets
                                    // one frame per frame: no interleaving,
                                    // no added delay.
                                    let mut pcm = pcm;
                                    if let Some(cue) = recovery_rx.cue_frame(pcm.len(), sample_rate)
                                    {
                                        mix_into(&mut pcm, &cue);
                                    }
                                    recovery_rx.mark_played();
                                    bridge_rx.on_playback_audio(pcm, sample_rate);
                                }
                            }
                        }
                    }

                    log::info!("RTP RX thread stopped");
                });
            });
        }

        if receive_only || self.tx_started.swap(true, Ordering::AcqRel) {
            return;
        }
        *locked(&self.bridge) = Some(Arc::clone(&bridge));

        // ── TX thread: platform capture → encode → send RTP ──
        {
            let socket = self.rtp_socket.clone();
            let running = self.running.clone();
            let filters = self.filters.clone();
            let muted = self.muted.clone();
            let on_hold = self.on_hold.clone();
            let remote_addr = self.remote_addr.clone(); // shared with RX for symmetric RTP
            let ssrc = self.ssrc;
            let tx_seq = self.tx_seq.clone();
            let tx_ts = self.tx_ts.clone();
            let pt = codec.payload_type();
            let pkts_tx = self.packets_sent.clone();
            let fallbacks_tx = self.capture_fallbacks.clone();
            let late_sends_tx = Arc::clone(&self.late_sends);
            let bytes_tx = self.bytes_sent.clone();
            let tx_level = self.tx_level.clone();
            #[cfg(feature = "ai")]
            let ai_tap_tx = self.ai_tap.clone();
            let srtp_out = self.srtp_out.clone();
            let conference_tx = self.conference.clone();
            let recorder_tx = self.recorder.clone();
            let consent_tone_tx = self.consent_tone.clone();
            let recovery_tx = self.recovery.clone();

            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();

                rt.block_on(async move {
                    let mut encoder = match rtp_engine::codec::create_encoder(codec_type) {
                        Ok(e) => e,
                        Err(e) => {
                            log::error!("Failed to create encoder: {}", e);
                            return;
                        }
                    };

                    // Keep speech encoding within the phone CPU budget without
                    // changing the packet duration, bandwidth or FEC policy.
                    if codec_type == rtp_engine::CodecType::Opus {
                        if let Err(e) = encoder.set_opus_complexity(5) {
                            log::warn!("Keeping default Opus complexity: {e}");
                        }
                    }
                    let mut silence = vec![0i16; frame_samples as usize];
                    let mut pacer = FramePacer::new(std::time::Duration::from_millis(20));
                    let late_sends = Arc::clone(&late_sends_tx);

                    log::info!("RTP TX thread started, ssrc={}, pt={}", ssrc, pt);

                    // Reuse the wire buffer across 20 ms audio frames.
                    let mut packet = Vec::with_capacity(1500);
                    while running.load(Ordering::Relaxed) {
                        // Wait for this frame's slot on a fixed 20 ms grid, not
                        // 20 ms after the last frame was finished (see FramePacer).
                        if pacer.wait().await >= LATE_SEND {
                            late_sends.fetch_add(1, Ordering::Relaxed);
                        }

                        let capture = filters.capture();
                        let remote = *remote_addr
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if remote.port() == 0 {
                            continue; // no remote yet
                        }

                        let conference = conference_tx
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        // Get mic audio from platform
                        let mut owned;
                        let mut mixed_audio;
                        let pcm: &mut [i16] = if on_hold.load(Ordering::Relaxed) {
                            silence.fill(0);
                            &mut silence
                        } else if let Some((conference, leg @ 1..)) = &conference {
                            // A conference's second leg sends what the mixer
                            // made for it: the microphone and the first far
                            // end. Only the first leg reads the microphone.
                            owned = conference.pop_tx(*leg, frame_samples as usize);
                            &mut owned
                        } else {
                            let mic = if muted.load(Ordering::Relaxed) {
                                silence.fill(0);
                                &mut silence
                            } else {
                                let mut captured = capture_frame(
                                    &*bridge,
                                    sample_rate,
                                    frame_samples,
                                    pacer.next_deadline(),
                                    &fallbacks_tx,
                                )
                                .await;
                                // Capture can wait on the platform for a frame. Recheck
                                // the call before handing it to any processor.
                                if captured.is_empty()
                                    || muted.load(Ordering::Acquire)
                                    || on_hold.load(Ordering::Acquire)
                                    || !running.load(Ordering::Acquire)
                                {
                                    filters.reset_mic();
                                    silence.fill(0);
                                    &mut silence
                                } else {
                                    if conference.is_none() {
                                        capture.process(&mut captured, sample_rate);
                                    }
                                    if muted.load(Ordering::Acquire)
                                        || on_hold.load(Ordering::Acquire)
                                        || !running.load(Ordering::Acquire)
                                    {
                                        captured.fill(0);
                                    }
                                    // Calculate TX audio level
                                    let sum: f64 =
                                        captured.iter().map(|&s| (s as f64) * (s as f64)).sum();
                                    let rms = (sum / captured.len() as f64).sqrt();
                                    tx_level.store((rms * 1000.0) as u64, Ordering::Relaxed);

                                    // Tap the near end. Taken after the mute/hold
                                    // check above, so held or muted audio is
                                    // silence to the AI exactly as it is to the far
                                    // end — the transcript cannot contain words the
                                    // other party never heard.
                                    #[cfg(feature = "ai")]
                                    {
                                        if let Some(tap) = ai_tap_tx
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                                            .as_ref()
                                        {
                                            if let Err(e) = tap.push_local(&captured, sample_rate) {
                                                log::debug!("AI tap (local) dropped a frame: {e}");
                                            }
                                        }
                                    }

                                    owned = captured;
                                    &mut owned
                                }
                            };
                            match &conference {
                                // The first leg drives the conference: one
                                // microphone frame, mixed with both far ends.
                                Some((conference, _)) => {
                                    let mixed = conference.mix_frame(mic);
                                    bridge.on_playback_audio(mixed.speaker, sample_rate);
                                    mixed_audio = mixed.to_first;
                                    &mut mixed_audio
                                }
                                None => mic,
                            }
                        };

                        // The consent tone goes on top of whatever is sent
                        // (silence when muted or held), before the recording
                        // takes the frame, so the recording holds it too.
                        {
                            let mut slot = consent_tone_tx
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(tone) = slot.as_mut() {
                                if tone.mix(pcm, sample_rate) {
                                    *slot = None;
                                }
                            }
                        }

                        // The TX loop is the recording's clock: each frame
                        // sent is written, mixed with what the far end said.
                        if let Some(recorder) = recorder_tx
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .as_ref()
                        {
                            recorder.write_frame(pcm);
                        }

                        // A local cue (the reconnecting beep, the connecting
                        // tick) goes to the speaker only, never into what is
                        // sent or recorded; not while held or conferenced,
                        // when this call does not own the speaker. While the
                        // far end's audio is playing, the RX loop mixes the
                        // cue into it instead.
                        if conference.is_none()
                            && !on_hold.load(Ordering::Relaxed)
                            && !recovery_tx.far_end_playing()
                        {
                            if let Some(cue) =
                                recovery_tx.cue_frame(frame_samples as usize, sample_rate)
                            {
                                bridge.on_playback_audio(cue, sample_rate);
                            }
                        }

                        // Encode
                        let timestamp = tx_ts.load(Ordering::Relaxed);
                        tx_ts.store(timestamp.wrapping_add(timestamp_step), Ordering::Relaxed);
                        let header = rtp_engine::rtp::RtpHeader::new(pt, 0, timestamp, ssrc);
                        packet.resize(12, 0);
                        if header.write_packet(&[], &mut packet).is_none() {
                            continue;
                        }
                        encoder.encode(pcm, &mut packet);
                        if packet.len() == 12 {
                            continue;
                        }

                        // Encrypt, when SRTP was negotiated. A protect failure
                        // drops the frame rather than sending it in the clear —
                        // a silent downgrade mid-call is exactly what an
                        // attacker wants and the user cannot see.
                        //
                        // The sequence number is taken inside the SRTP lock,
                        // as a digit's is: the packets are protected in the
                        // order their numbers were taken, which the SRTP
                        // rollover counter depends on.
                        {
                            let mut ctx = srtp_out
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let seq = tx_seq.fetch_add(1, Ordering::Relaxed);
                            packet[2..4].copy_from_slice(&seq.to_be_bytes());
                            if let Some(ctx) = ctx.as_mut() {
                                if let Err(e) = ctx.protect_rtp_in_place(&mut packet) {
                                    log::warn!("SRTP: dropping frame we could not protect: {e}");
                                    continue;
                                }
                            }
                        }

                        if !running.load(Ordering::Acquire) {
                            break;
                        }
                        // Capture can span a re-offer. Never send that frame
                        // to an address that no longer owns the call.
                        if capture.changed() && *locked(&remote_addr) != remote {
                            continue;
                        }
                        // Send, from the current socket (a rebind takes
                        // effect from the next frame).
                        if let Err(e) = current_socket(&socket).send_to(&packet, remote).await {
                            log::warn!("RTP send error: {}", e);
                        } else {
                            pkts_tx.fetch_add(1, Ordering::Relaxed);
                            bytes_tx.fetch_add(packet.len() as u64, Ordering::Relaxed);
                        }
                    }

                    log::info!("RTP TX thread stopped");
                });
            });
        }
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
        self.filters.stop();
        self.video.stop();
    }

    /// Mix `first` and `second` into one local conference: each far end
    /// hears the microphone plus the other far end, and the speaker plays
    /// both far ends. `first` drives the mixer (it reads the microphone and
    /// plays the speaker once per 20 ms frame) at its own codec rate;
    /// `second`'s audio is resampled to and from that rate.
    ///
    /// Both sessions must be off hold for audio to flow; a held leg is
    /// silence both ways, as outside a conference.
    pub fn join_conference(first: &MobileMediaSession, second: &MobileMediaSession) {
        first.filters.reset();
        second.filters.reset();
        first.video.conference(true);
        second.video.conference(true);
        let conference = Arc::new(Conference::new(
            first.codec().pcm_rate(),
            second.codec().pcm_rate(),
        ));
        *second
            .conference
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((Arc::clone(&conference), 1));
        *first
            .conference
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((conference, 0));
    }

    /// The codec's sample rate: what the RTP loops decode to and encode from.
    pub fn sample_rate(&self) -> u32 {
        self.codec().pcm_rate()
    }

    /// Attach (or with `None`, detach) a call recorder. Audio reaches it from
    /// the next frame.
    pub fn set_recorder(&self, recorder: Option<Arc<CallRecorder>>) {
        *self
            .recorder
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = recorder;
    }

    /// Start the recording consent tone from the next frame, or with `None`
    /// stop it. `Some(0)` plays it once; `Some(n)` plays it now and again
    /// every `n` seconds until it is stopped.
    pub fn set_consent_tone(&self, repeat_secs: Option<u32>) {
        *self
            .consent_tone
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = repeat_secs.map(ConsentTone::new);
    }

    /// Leave the local conference, if in one. From the next frame this
    /// session plays and captures on its own again.
    pub fn leave_conference(&self) {
        self.filters.reset();
        self.video.conference(false);
        *self
            .conference
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    pub fn set_mute(&self, muted: bool) {
        if self.muted.swap(muted, Ordering::AcqRel) != muted {
            self.filters.reset_mic();
        }
    }

    /// Hold or resume the call. While held, the RTP loops keep running (the
    /// stream stays up and the far end hears silence), but received audio is
    /// dropped before it is decoded, so it reaches neither the speaker nor
    /// the AI tap, and the TX loop does not ask the bridge for microphone
    /// audio. Call waiting relies on this: the bridge is shared, and only the
    /// active call may use it.
    pub fn set_hold(&self, on_hold: bool) {
        self.video.hold(on_hold);
        if self.on_hold.swap(on_hold, Ordering::AcqRel) != on_hold {
            self.filters.reset();
            if !on_hold {
                self.liveness.resumed();
            }
        }
        if on_hold {
            // A held call does not own the speaker, and nothing counts as
            // missing audio while held.
            self.recovery.clear();
        }
    }

    /// How long the far end has sent nothing that was accepted (RTP that
    /// parsed, and authenticated when the call is encrypted), counted from
    /// the last resume if that is later: a far end that was quiet through a
    /// hold gets the full time again. `None` when nothing has ever arrived.
    pub fn silent_for(&self) -> Option<std::time::Duration> {
        self.liveness.silent_for()
    }

    /// Tell `listener` when this call starts (`true`) and stops (`false`)
    /// recovering its audio; see [`Recovery`].
    pub fn set_recovery_listener(&self, listener: Option<RecoveryListener>) {
        *locked(&self.recovery.listener) = listener;
    }

    /// Whether this call's audio is being recovered.
    #[cfg(test)]
    pub fn is_recovering(&self) -> bool {
        self.recovery.is_recovering()
    }

    /// Play the handoff chirp once when the first authenticated packet
    /// arrives (a call moved to this device), with no cue before it.
    pub fn arm_landing_cue(&self) {
        self.recovery.arm_landing();
    }

    /// Play the connecting tick on the local speaker until the first
    /// authenticated packet arrives (a pulled call).
    pub fn start_connecting_cue(&self) {
        self.recovery.connecting();
    }

    /// Play the handoff chirp on the local speaker, in real time (about
    /// 300 ms; this blocks), with the call put on hold first so neither the
    /// far end nor the microphone is heard over it. Does nothing if media
    /// never started. The caller stops the session afterwards.
    pub fn play_handoff_chirp(&self) {
        let Some(bridge) = locked(&self.bridge).clone() else {
            return;
        };
        self.set_hold(true);
        let rate = self.sample_rate();
        let frame = (rate / 50) as usize;
        for chunk in handoff_chirp(rate).chunks(frame.max(1)) {
            bridge.on_playback_audio(chunk.to_vec(), rate);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Where media is sent now.
    #[cfg(test)]
    pub(crate) fn remote(&self) -> SocketAddr {
        *locked(&self.remote_addr)
    }

    /// Queue an RFC 4733 digit. One thread per session sends the queue, a
    /// digit at a time, so quick presses are sent in order and never overlap.
    pub fn send_dtmf(&self, digit: &str) {
        if dtmf_event_code(digit).is_none() {
            log::warn!("Unknown DTMF digit: {}", digit);
            return;
        }
        let mut slot = locked(&self.dtmf_tx);
        if slot.is_none() {
            let (tx, rx) = std::sync::mpsc::channel::<String>();
            let sender = self.dtmf_sender();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    while let Ok(digit) = rx.recv() {
                        sender.send_digit(&digit, true).await;
                    }
                });
            });
            *slot = Some(tx);
        }
        if let Some(tx) = slot.as_ref() {
            let _ = tx.send(digit.to_string());
        }
    }

    fn dtmf_sender(&self) -> DtmfSender {
        DtmfSender {
            socket: Arc::clone(&self.rtp_socket),
            remote_addr: Arc::clone(&self.remote_addr),
            ssrc: self.ssrc,
            tx_seq: Arc::clone(&self.tx_seq),
            tx_ts: Arc::clone(&self.tx_ts),
            srtp_out: Arc::clone(&self.srtp_out),
            events: Arc::clone(&self.dtmf_events),
            audio_rate: self.codec().clock_rate(),
        }
    }

    /// The wire packets of one digit, protected when SRTP is on, all at once.
    /// For tests; [`Self::send_dtmf`] takes each packet's sequence number and
    /// protects it as it is sent.
    #[cfg(test)]
    fn dtmf_packets(&self, digit: &str) -> Option<Vec<Vec<u8>>> {
        let sender = self.dtmf_sender();
        let plan = sender.plan(digit)?;
        Some(plan.packets.iter().map(|p| sender.seal(&plan, p)).collect())
    }

    /// Send digits on the telephone-event types `sdp` names (the peer's offer
    /// or answer), read from its audio section. Without one the types stay
    /// what they were and a warning says the peer may not hear digits.
    pub fn set_dtmf_pt_from_sdp(&self, sdp: &str) {
        let events = parse_telephone_events(sdp);
        if events.is_empty() {
            log::warn!("No telephone-event negotiated: DTMF may not be heard by the peer");
            return;
        }
        *locked(&self.dtmf_events) = events;
    }

    /// How many 20 ms ticks sent silence because the microphone had no frame
    /// ready. Zero on a healthy call.
    pub fn capture_fallbacks(&self) -> u64 {
        self.capture_fallbacks.load(Ordering::Relaxed)
    }

    pub fn stats(&self) -> MediaStats {
        let rx = self.rx_snapshot();
        MediaStats {
            packets_sent: self.packets_sent.load(Ordering::Relaxed),
            packets_received: self.packets_received.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            jitter_ms: rx.jitter_ms,
            packet_loss: u32::try_from(rx.packets_lost).unwrap_or(u32::MAX),
            ..Default::default()
        }
    }

    /// Receive-side loss and jitter as of now.
    pub fn rx_snapshot(&self) -> crate::quality::RxSnapshot {
        locked(&self.rx_quality).snapshot(std::time::Instant::now())
    }

    /// The live quality figures of this call. `call_id` and `encrypted`
    /// come from the caller, which knows them.
    pub fn call_stats(&self, call_id: String) -> CallStats {
        let now = std::time::Instant::now();
        let sent = self.packets_sent.load(Ordering::Relaxed);
        let received = self.packets_received.load(Ordering::Relaxed);
        let late_sends = self.late_sends.load(Ordering::Relaxed);
        let rates = rate_from_samples(
            &mut locked(&self.rate_samples),
            now,
            [sent, received, late_sends],
        );
        let sent_per_second = rates.map(|r| r[0]);
        let received_per_second = rates.map(|r| r[1]);
        let heavy_load = rates.is_some_and(|r| r[2] >= HEAVY_LOAD_LATE_PER_SECOND);
        // CPU microseconds per second, as a percentage of one core. A failed
        // read adds no sample, so it cannot make the next rate look huge.
        let cpu_percent = process_cpu_us().and_then(|cpu_us| {
            rate_from_samples(&mut locked(&self.cpu_samples), now, [cpu_us])
                .map(|[per_second]| per_second / 10_000.0)
        });
        let rx = locked(&self.rx_quality).snapshot(now);
        let codec = self.codec();
        let on_hold = self.on_hold.load(Ordering::Relaxed);
        let rtt_ms = None; // no RTCP on the mobile media path
        let (mos, quality) = crate::quality::assess(codec, &rx, rtt_ms, on_hold);
        CallStats {
            call_id,
            codec: codec.name().to_string(),
            clock_rate: codec.clock_rate(),
            encrypted: self.srtp_active(),
            on_hold,
            packets_sent: sent,
            packets_received: received,
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            packets_expected: rx.packets_expected,
            packets_lost: rx.packets_lost,
            loss_percent: rx.loss_percent(),
            recent_loss_percent: rx.recent_loss_percent(),
            jitter_ms: rx.jitter_ms,
            sent_per_second,
            received_per_second,
            mic_gaps: self.capture_fallbacks(),
            ms_since_last_packet: rx.ms_since_last_packet,
            rtt_ms,
            remote_address: locked(&self.remote_addr).to_string(),
            local_port: self.local_port(),
            mos,
            quality,
            late_sends,
            cpu_percent,
            heavy_load,
        }
    }

    /// Get current RX audio level (RMS * 1000).
    pub fn rx_audio_level(&self) -> f32 {
        self.rx_level.load(Ordering::Relaxed) as f32 / 1000.0
    }

    /// Get current TX audio level (RMS * 1000).
    pub fn tx_audio_level(&self) -> f32 {
        self.tx_level.load(Ordering::Relaxed) as f32 / 1000.0
    }

    /// Remember the key we offered, so the answer can be paired with it.
    pub fn set_offered_srtp_key(&self, key: Option<String>) {
        *self
            .offered_srtp_key
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = key;
    }

    /// Apply a peer's SDP answer: enable SRTP if it accepted our crypto line.
    ///
    /// # Errors
    /// [`MobileError::MediaError`] if the peer's key material is unusable.
    pub fn apply_remote_sdp(&self, remote_sdp: &str) -> Result<(), MobileError> {
        self.set_dtmf_pt_from_sdp(remote_sdp);
        let Some(remote_key) = audio_crypto(remote_sdp) else {
            if matches!(audio_profile(remote_sdp), Some("RTP/SAVP" | "RTP/SAVPF")) {
                return Err(MobileError::MediaError);
            }
            self.srtp_slots().disable();
            return Ok(());
        };
        let local_key = locked(&self.offered_srtp_key)
            .clone()
            .ok_or(MobileError::MediaError)?;
        self.set_srtp_keys(&local_key, &remote_key)
    }

    /// Select an early or final media peer on the original socket. A matching
    /// answer keeps its decoder and SRTP replay window. A fork that selects a
    /// different peer, key or codec invalidates the old decoder before playout.
    pub(crate) fn select_peer(&self, sdp: &str) -> Result<(), MobileError> {
        let (addr, codec) = parse_sdp_remote(sdp).ok_or(MobileError::MediaError)?;
        if (!self.offered_codecs.is_empty() && !self.offered_codecs.contains(&codec))
            || addr.port() == 0
            || addr.ip().is_unspecified()
            || addr.ip().is_multicast()
            || !matches!(
                audio_profile(sdp),
                Some("RTP/AVP" | "RTP/SAVP" | "RTP/AVPF" | "RTP/SAVPF")
            )
        {
            return Err(MobileError::MediaError);
        }
        let changed = *locked(&self.remote_addr) != addr
            || self.codec() != codec
            || *locked(&self.srtp_slots().remote_key) != audio_crypto(sdp);
        if changed {
            self.rx_paused.store(true, Ordering::Release);
        }
        self.apply_remote_sdp(sdp)?;
        if changed {
            self.filters.reset();
            self.update_remote(addr);
            self.set_codec(codec);
            self.rx_generation.fetch_add(1, Ordering::Release);
        }
        self.rx_paused.store(false, Ordering::Release);
        Ok(())
    }

    /// Install SDES-SRTP key material agreed in SDP.
    ///
    /// `local_key` is what we offered and protects what we send; `remote_key`
    /// came from the peer and opens what we receive. Both are the base64
    /// `inline:` values from the crypto lines.
    ///
    /// # Errors
    /// [`MobileError::MediaError`] if either key is not valid AES_CM_128 key
    /// material — SRTP is refused rather than silently downgraded to plain RTP,
    /// which would be the one outcome the user cannot detect.
    pub fn set_srtp_keys(&self, local_key: &str, remote_key: &str) -> Result<(), MobileError> {
        self.srtp_slots().install(local_key, remote_key)?;
        log::info!("SRTP enabled for this call");
        Ok(())
    }

    /// Whether media on this call is encrypted.
    ///
    /// Reports what was actually negotiated, not what was configured — a UI
    /// that shows a padlock from configuration lies whenever the peer declines
    /// the crypto line.
    #[must_use]
    pub fn srtp_active(&self) -> bool {
        self.srtp_out
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }
}

// ── Local conference ────────────────────────────────────────────────────────

/// How much decoded audio a conference leg may queue for the mixer, in
/// 20 ms frames. The two legs' RTP threads run on separate clocks; a bound
/// keeps a leg that runs ahead from building up delay (the oldest audio is
/// dropped) instead of growing the queue without limit.
const CONFERENCE_MAX_QUEUED_FRAMES: usize = 4;

/// Add two samples without wrapping: clamp to the i16 range.
pub(crate) fn mix_add(a: i16, b: i16) -> i16 {
    (i32::from(a) + i32::from(b)).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
}

/// One mixed conference frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MixedFrame {
    /// Both far ends, for the speaker.
    pub speaker: Vec<i16>,
    /// The microphone and the second far end, sent to the first.
    pub to_first: Vec<i16>,
    /// The microphone and the first far end, sent to the second.
    pub to_second: Vec<i16>,
}

/// Mix one frame of a three-way call. All three inputs are at the same rate;
/// the frame is `mic.len()` samples, and a far end that delivered fewer
/// (a late or lost packet) counts as silence for the rest. No far end ever
/// hears itself, and every sum is clamped rather than wrapped.
pub(crate) fn mix_three_way(mic: &[i16], first: &[i16], second: &[i16]) -> MixedFrame {
    let n = mic.len();
    let at = |v: &[i16], i: usize| v.get(i).copied().unwrap_or(0);
    let mut frame = MixedFrame {
        speaker: Vec::with_capacity(n),
        to_first: Vec::with_capacity(n),
        to_second: Vec::with_capacity(n),
    };
    for (i, &m) in mic.iter().enumerate() {
        let (a, b) = (at(first, i), at(second, i));
        frame.speaker.push(mix_add(a, b));
        frame.to_first.push(mix_add(m, b));
        frame.to_second.push(mix_add(m, a));
    }
    frame
}

/// Linear-interpolation resampling between codec rates (8 kHz and 48 kHz in
/// practice). Good enough for speech crossing between two calls; the same
/// rate is passed through untouched.
pub(crate) fn resample(input: &[i16], from: u32, to: u32) -> Vec<i16> {
    if from == to || input.is_empty() || from == 0 || to == 0 {
        return input.to_vec();
    }
    let out_len = (input.len() as u64 * u64::from(to) / u64::from(from)) as usize;
    let step = f64::from(from) / f64::from(to);
    (0..out_len)
        .map(|i| {
            let pos = i as f64 * step;
            let idx = pos as usize;
            let frac = pos - idx as f64;
            let a = f64::from(input[idx.min(input.len() - 1)]);
            let b = f64::from(input[(idx + 1).min(input.len() - 1)]);
            (a + (b - a) * frac).round() as i16
        })
        .collect()
}

/// Append to a bounded sample queue, dropping the oldest samples past `cap`.
fn push_bounded(queue: &mut std::collections::VecDeque<i16>, samples: &[i16], cap: usize) {
    queue.extend(samples.iter().copied());
    let excess = queue.len().saturating_sub(cap);
    queue.drain(..excess);
}

/// Take `n` samples from a queue, padding with silence when it runs short.
fn pop_samples(queue: &mut std::collections::VecDeque<i16>, n: usize) -> Vec<i16> {
    let take = n.min(queue.len());
    let mut out: Vec<i16> = queue.drain(..take).collect();
    out.resize(n, 0);
    out
}

/// One call's audio in a conference.
struct ConferenceLeg {
    /// The leg's codec rate.
    rate: u32,
    /// Decoded far-end audio waiting for the mixer, at the mixer's rate.
    rx: Mutex<std::collections::VecDeque<i16>>,
    /// Mixed audio waiting to be sent on this leg, at the leg's rate. Only
    /// the second leg uses it; the first sends what the mixer returns.
    tx: Mutex<std::collections::VecDeque<i16>>,
}

/// The local mixer of a two-call conference. Leg 0 drives it.
pub(crate) struct Conference {
    /// The mixer's rate: leg 0's codec rate.
    rate: u32,
    legs: [ConferenceLeg; 2],
}

impl Conference {
    pub(crate) fn new(first_rate: u32, second_rate: u32) -> Self {
        let leg = |rate| ConferenceLeg {
            rate,
            rx: Mutex::new(std::collections::VecDeque::new()),
            tx: Mutex::new(std::collections::VecDeque::new()),
        };
        Self {
            rate: first_rate,
            legs: [leg(first_rate), leg(second_rate)],
        }
    }

    fn frame_len(rate: u32) -> usize {
        (rate / 50) as usize
    }

    /// Queue a leg's decoded far-end audio (at the leg's rate) for mixing.
    pub(crate) fn push_rx(&self, leg: usize, pcm: &[i16]) {
        let Some(l) = self.legs.get(leg) else { return };
        let pcm = resample(pcm, l.rate, self.rate);
        let cap = Self::frame_len(self.rate) * CONFERENCE_MAX_QUEUED_FRAMES;
        push_bounded(
            &mut l
                .rx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            &pcm,
            cap,
        );
    }

    /// Mix one frame around `mic` (at the mixer's rate): take a frame of
    /// each far end, queue the second leg's share for its TX thread, and
    /// return the frame (the first leg's share and the speaker's).
    pub(crate) fn mix_frame(&self, mic: &[i16]) -> MixedFrame {
        let n = mic.len();
        let take = |l: &ConferenceLeg| {
            pop_samples(
                &mut l
                    .rx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                n,
            )
        };
        let (first, second) = (take(&self.legs[0]), take(&self.legs[1]));
        let frame = mix_three_way(mic, &first, &second);
        let out = &self.legs[1];
        let to_second = resample(&frame.to_second, self.rate, out.rate);
        let cap = Self::frame_len(out.rate) * CONFERENCE_MAX_QUEUED_FRAMES;
        push_bounded(
            &mut out
                .tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            &to_second,
            cap,
        );
        frame
    }

    /// The next `n` samples to send on `leg` (silence if the mixer has not
    /// produced them yet).
    pub(crate) fn pop_tx(&self, leg: usize, n: usize) -> Vec<i16> {
        match self.legs.get(leg) {
            Some(l) => pop_samples(
                &mut l
                    .tx
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                n,
            ),
            None => vec![0; n],
        }
    }
}

// ── Call recording ──────────────────────────────────────────────────────────

/// How much far-end audio the recorder may hold for the next frame, in
/// 20 ms frames, so the RX and TX threads' clocks cannot drift into delay.
const RECORDER_MAX_QUEUED_FRAMES: usize = 4;

/// The 44-byte header of a 16-bit PCM mono WAV file with `data_bytes` of
/// samples.
pub(crate) fn wav_header(sample_rate: u32, data_bytes: u32) -> [u8; 44] {
    let mut h = [0_u8; 44];
    h[0..4].copy_from_slice(b"RIFF");
    h[4..8].copy_from_slice(&data_bytes.saturating_add(36).to_le_bytes());
    h[8..12].copy_from_slice(b"WAVE");
    h[12..16].copy_from_slice(b"fmt ");
    h[16..20].copy_from_slice(&16_u32.to_le_bytes());
    h[20..22].copy_from_slice(&1_u16.to_le_bytes()); // PCM
    h[22..24].copy_from_slice(&1_u16.to_le_bytes()); // mono
    h[24..28].copy_from_slice(&sample_rate.to_le_bytes());
    h[28..32].copy_from_slice(&(sample_rate * 2).to_le_bytes()); // byte rate
    h[32..34].copy_from_slice(&2_u16.to_le_bytes()); // block align
    h[34..36].copy_from_slice(&16_u16.to_le_bytes()); // bits per sample
    h[36..40].copy_from_slice(b"data");
    h[40..44].copy_from_slice(&data_bytes.to_le_bytes());
    h
}

struct RecorderState {
    /// `None` once finished.
    file: Option<std::io::BufWriter<std::fs::File>>,
    data_bytes: u32,
    /// Far-end audio waiting for the next frame.
    rx: std::collections::VecDeque<i16>,
    failed: bool,
}

/// The recording consent tone: a short beep that tells the far end the call
/// is being recorded. Same sound as the desktop's (aria #124): 1400 Hz,
/// 200 ms, about -15 dBFS, with a 10 ms fade at each end so it does not click.
///
/// Generated per frame by the TX loop at whatever rate the call runs at. It
/// is mixed into the audio that is sent and recorded, not played locally.
#[derive(Debug, Clone, PartialEq)]
pub struct ConsentTone {
    /// Seconds between beeps; 0 plays one.
    repeat_secs: u32,
    /// Samples since the first beep began.
    position: u64,
}

/// Tone frequency, duration and level.
pub const CONSENT_TONE_HZ: f64 = 1400.0;
pub const CONSENT_TONE_MS: u64 = 200;
const CONSENT_TONE_FADE_MS: u64 = 10;
/// -15 dBFS of full scale.
const CONSENT_TONE_PEAK: f64 = 5827.0;
/// The shortest repeat accepted, so a bad value cannot make a buzz.
pub const CONSENT_TONE_MIN_REPEAT_SECS: u32 = 5;

impl ConsentTone {
    /// A tone that starts at the next frame. `repeat_secs` of 0 plays once;
    /// anything else is repeated that often, but not faster than
    /// [`CONSENT_TONE_MIN_REPEAT_SECS`].
    pub fn new(repeat_secs: u32) -> Self {
        Self {
            repeat_secs: if repeat_secs == 0 {
                0
            } else {
                repeat_secs.max(CONSENT_TONE_MIN_REPEAT_SECS)
            },
            position: 0,
        }
    }

    /// Add the tone to `frame` (mono PCM at `sample_rate`) and move on.
    /// Returns true once a single tone has finished and the state can go.
    pub fn mix(&mut self, frame: &mut [i16], sample_rate: u32) -> bool {
        let rate = u64::from(sample_rate.max(1));
        let burst = rate * CONSENT_TONE_MS / 1000;
        let fade = (rate * CONSENT_TONE_FADE_MS / 1000).max(1);
        let period = (self.repeat_secs != 0).then(|| u64::from(self.repeat_secs) * rate);
        for sample in frame.iter_mut() {
            let at = period.map_or(self.position, |p| self.position % p);
            if at < burst {
                let tone = tone_sample(at, burst, fade, CONSENT_TONE_HZ, CONSENT_TONE_PEAK, rate);
                *sample = (i32::from(*sample) + tone)
                    .clamp(i32::from(i16::MIN), i32::from(i16::MAX))
                    as i16;
            }
            self.position += 1;
        }
        period.is_none() && self.position >= burst
    }
}

/// Sample `at` of a sine burst `burst` samples long at `hz`, `peak` high,
/// faded in and out over `fade` samples so it does not click.
fn tone_sample(at: u64, burst: u64, fade: u64, hz: f64, peak: f64, rate: u64) -> i32 {
    let fade_in = (at as f64 / fade as f64).min(1.0);
    let fade_out = (burst.saturating_sub(at) as f64 / fade as f64).min(1.0);
    let angle = 2.0 * std::f64::consts::PI * hz * at as f64 / rate as f64;
    (angle.sin() * peak * fade_in.min(fade_out)) as i32
}

/// A soft repeating cue that the core plays on the local speaker only: it
/// is never mixed into what is sent or recorded. Made with the same tone
/// generator as [`ConsentTone`].
#[derive(Debug, Clone, PartialEq)]
pub struct LocalCue {
    hz: f64,
    burst_ms: u64,
    period_ms: u64,
    peak: f64,
    /// Samples since the cue started.
    position: u64,
}

/// The reconnecting beep: 440 Hz, 120 ms, once a second, about -24 dBFS.
pub const RECONNECTING_CUE_HZ: f64 = 440.0;
pub const RECONNECTING_CUE_MS: u64 = 120;
pub const RECONNECTING_CUE_PERIOD_MS: u64 = 1000;
/// The connecting tick of a pulled call: 660 Hz, 40 ms, every 600 ms.
pub const CONNECTING_CUE_HZ: f64 = 660.0;
pub const CONNECTING_CUE_MS: u64 = 40;
pub const CONNECTING_CUE_PERIOD_MS: u64 = 600;
/// -24 dBFS of full scale: soft, under speech.
const LOCAL_CUE_PEAK: f64 = 2068.0;
const LOCAL_CUE_FADE_MS: u64 = 10;

impl LocalCue {
    /// The beep played while a call's audio is being recovered.
    pub fn reconnecting() -> Self {
        Self {
            hz: RECONNECTING_CUE_HZ,
            burst_ms: RECONNECTING_CUE_MS,
            period_ms: RECONNECTING_CUE_PERIOD_MS,
            peak: LOCAL_CUE_PEAK,
            position: 0,
        }
    }

    /// The tick played while a pulled call waits for its first audio.
    pub fn connecting() -> Self {
        Self {
            hz: CONNECTING_CUE_HZ,
            burst_ms: CONNECTING_CUE_MS,
            period_ms: CONNECTING_CUE_PERIOD_MS,
            peak: LOCAL_CUE_PEAK,
            position: 0,
        }
    }

    /// The next `samples` of the cue at `sample_rate`: silence between
    /// bursts.
    pub fn frame(&mut self, samples: usize, sample_rate: u32) -> Vec<i16> {
        let rate = u64::from(sample_rate.max(1));
        let burst = rate * self.burst_ms / 1000;
        let period = (rate * self.period_ms / 1000).max(1);
        let fade = (rate * LOCAL_CUE_FADE_MS / 1000).max(1);
        let mut out = vec![0i16; samples];
        for sample in &mut out {
            let at = self.position % period;
            if at < burst {
                *sample = tone_sample(at, burst, fade, self.hz, self.peak, rate) as i16;
            }
            self.position += 1;
        }
        out
    }
}

/// The handoff chirp: two short rising tones, 300 ms in all, played on the
/// local speaker when the call has moved to another device.
pub const HANDOFF_CHIRP_MS: u64 = 300;
/// (start ms, length ms, Hz) of each tone of the chirp.
const HANDOFF_CHIRP_TONES: [(u64, u64, f64); 2] = [(0, 120, 660.0), (160, 140, 990.0)];
/// -20 dBFS of full scale.
const HANDOFF_CHIRP_PEAK: f64 = 3277.0;

/// The handoff chirp at `sample_rate`, mono.
pub fn handoff_chirp(sample_rate: u32) -> Vec<i16> {
    let rate = u64::from(sample_rate.max(1));
    let fade = (rate * LOCAL_CUE_FADE_MS / 1000).max(1);
    let mut out = vec![0i16; (rate * HANDOFF_CHIRP_MS / 1000) as usize];
    for (start_ms, len_ms, hz) in HANDOFF_CHIRP_TONES {
        let start = (rate * start_ms / 1000) as usize;
        let burst = rate * len_ms / 1000;
        for at in 0..burst {
            if let Some(sample) = out.get_mut(start + at as usize) {
                *sample = tone_sample(at, burst, fade, hz, HANDOFF_CHIRP_PEAK, rate) as i16;
            }
        }
    }
    out
}

/// A cue in the [`Recovery`] slot: a repeating one, or the handoff chirp
/// played once (generated at the first frame's rate).
#[derive(Debug, Clone, PartialEq)]
enum SlotCue {
    Repeating(LocalCue),
    Landed {
        pcm: Option<(u32, Vec<i16>)>,
        at: usize,
    },
}

impl SlotCue {
    fn landed() -> Self {
        Self::Landed { pcm: None, at: 0 }
    }

    /// The next `samples`, or `None` once a one-shot cue has played.
    fn frame(&mut self, samples: usize, sample_rate: u32) -> Option<Vec<i16>> {
        match self {
            Self::Repeating(cue) => Some(cue.frame(samples, sample_rate)),
            Self::Landed { pcm, at } => {
                if pcm.as_ref().is_none_or(|(rate, _)| *rate != sample_rate) {
                    // A codec rate change mid-chirp restarts it at the new rate.
                    *pcm = Some((sample_rate, handoff_chirp(sample_rate)));
                    *at = 0;
                }
                let (_, chirp) = pcm.as_ref()?;
                if *at >= chirp.len() {
                    return None;
                }
                let end = (*at + samples).min(chirp.len());
                let mut out = chirp[*at..end].to_vec();
                out.resize(samples, 0);
                *at = end;
                Some(out)
            }
        }
    }
}

/// How recently audio must have arrived for a network change to leave a
/// call's media where it is ([`Rebinder::path_unchanged`]).
pub(crate) const PATH_ALIVE: std::time::Duration = std::time::Duration::from_millis(300);

/// How recently a far-end frame must have played for the RX loop, not the
/// TX loop, to carry the local cue: two frames.
const FAR_END_PLAYING_MS: u64 = 40;

/// Milliseconds on a monotonic clock that starts at its first use.
fn cue_clock_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

/// Add `cue` to `pcm`, clamped to the 16-bit range.
fn mix_into(pcm: &mut [i16], cue: &[i16]) {
    for (s, c) in pcm.iter_mut().zip(cue) {
        *s = s.saturating_add(*c);
    }
}

/// When a call's far end was last heard, in ms of [`cue_clock_ms`] (0 for
/// never).
#[derive(Default)]
struct Liveness {
    heard_at: AtomicU64,
    resumed_at: AtomicU64,
}

impl Liveness {
    fn heard(&self) {
        self.heard_at
            .store(cue_clock_ms().max(1), Ordering::Relaxed);
    }

    fn resumed(&self) {
        self.resumed_at.store(cue_clock_ms(), Ordering::Relaxed);
    }

    fn silent_for(&self) -> Option<std::time::Duration> {
        let heard = self.heard_at.load(Ordering::Relaxed);
        (heard != 0).then(|| {
            let since = heard.max(self.resumed_at.load(Ordering::Relaxed));
            std::time::Duration::from_millis(cue_clock_ms().saturating_sub(since))
        })
    }
}

/// Told when a call starts or stops recovering (`true`, then `false`).
pub type RecoveryListener = Arc<dyn Fn(bool) + Send + Sync>;

/// A call whose audio has stopped arriving, being recovered: after a
/// network change ([`Rebinder::begin_recovering`]) or when the RX loop has
/// heard nothing for [`SILENCE_BEFORE_RECOVERING`] on a live, unheld call.
/// While it lasts the reconnecting beep plays on the local speaker, and the
/// listener hears `true`; the first authenticated packet ends it (`false`).
///
/// The same slot carries the connecting tick of a pulled call, which ends
/// the same way but is not reported.
///
/// When the audio that ends a pulled call's tick or a network change's
/// recovery arrives, the handoff chirp plays once in the same slot: the
/// handover has landed. A recovery that only silence started (no move)
/// ends without it.
#[derive(Clone)]
pub(crate) struct Recovery {
    recovering: Arc<AtomicBool>,
    /// A cue is playing (or recovering): the per-packet check is one load.
    active: Arc<AtomicBool>,
    /// The first audio should play the landed chirp (a pull or a move).
    landing: Arc<AtomicBool>,
    /// When the RX loop last played a far-end frame, in ms of
    /// [`cue_clock_ms`]; 0 for never.
    far_end_played: Arc<std::sync::atomic::AtomicU64>,
    /// When authenticated audio last arrived, in ms of [`cue_clock_ms`];
    /// 0 for never.
    heard_at: Arc<std::sync::atomic::AtomicU64>,
    cue: Arc<Mutex<Option<SlotCue>>>,
    listener: Arc<Mutex<Option<RecoveryListener>>>,
    /// The session's: nothing is reported once it has stopped.
    running: Arc<AtomicBool>,
}

/// How long a live, unheld call may hear nothing before it is recovering.
///
/// Longer than the gateway status poll (2 s) plus a round trip, so a call
/// the far end or a move has ended is reported `Ended`, not reconnecting.
pub(crate) const SILENCE_BEFORE_RECOVERING: std::time::Duration = std::time::Duration::from_secs(3);

impl Recovery {
    fn new(running: Arc<AtomicBool>) -> Self {
        Self {
            recovering: Arc::default(),
            active: Arc::default(),
            landing: Arc::default(),
            far_end_played: Arc::default(),
            heard_at: Arc::default(),
            cue: Arc::default(),
            listener: Arc::default(),
            running,
        }
    }

    fn report(&self, recovering: bool) {
        if !self.running.load(Ordering::Relaxed) {
            return;
        }
        let listener = locked(&self.listener).clone();
        if let Some(listener) = listener {
            listener(recovering);
        }
    }

    /// Start recovering, unless already: the beep, and `true` reported once.
    pub(crate) fn begin(&self) {
        if self.recovering.swap(true, Ordering::AcqRel) {
            return;
        }
        *locked(&self.cue) = Some(SlotCue::Repeating(LocalCue::reconnecting()));
        self.active.store(true, Ordering::Release);
        log::info!("Call audio is being recovered");
        self.report(true);
    }

    /// Start recovering after the call's media moved (a network change):
    /// as [`Self::begin`], and the first audio plays the landed chirp.
    pub(crate) fn begin_moving(&self) {
        self.landing.store(true, Ordering::Release);
        self.begin();
    }

    /// Play nothing until the first packet, then the landed chirp.
    fn arm_landing(&self) {
        self.landing.store(true, Ordering::Release);
        self.active.store(true, Ordering::Release);
    }

    /// Play the connecting tick until the first packet, then the landed
    /// chirp.
    fn connecting(&self) {
        let mut cue = locked(&self.cue);
        if cue.is_none() {
            *cue = Some(SlotCue::Repeating(LocalCue::connecting()));
        }
        self.landing.store(true, Ordering::Release);
        self.active.store(true, Ordering::Release);
    }

    /// The call went on hold: stop any cue, the landed chirp included, and
    /// report `false` if it was recovering.
    pub(crate) fn clear(&self) {
        self.landing.store(false, Ordering::Release);
        if !self.active.swap(false, Ordering::AcqRel) {
            return;
        }
        *locked(&self.cue) = None;
        self.recovered();
    }

    /// An authenticated packet arrived: stop the tick or beep, report
    /// `false` if it was recovering, and play the landed chirp if a pull or
    /// a move is what it waited for. A chirp already playing is left to end.
    pub(crate) fn heard(&self) {
        self.heard_at
            .store(cue_clock_ms().max(1), Ordering::Relaxed);
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let mut cue = locked(&self.cue);
        if matches!(*cue, Some(SlotCue::Landed { .. })) {
            return;
        }
        if self.landing.swap(false, Ordering::AcqRel) {
            *cue = Some(SlotCue::landed());
        } else {
            *cue = None;
            self.active.store(false, Ordering::Release);
        }
        drop(cue);
        self.recovered();
    }

    fn recovered(&self) {
        if self.recovering.swap(false, Ordering::AcqRel) {
            log::info!("Call audio recovered");
            self.report(false);
        }
    }

    #[cfg(test)]
    pub(crate) fn is_recovering(&self) -> bool {
        self.recovering.load(Ordering::Acquire)
    }

    /// Whether authenticated audio arrived within `window`.
    fn heard_within(&self, window: std::time::Duration) -> bool {
        let at = self.heard_at.load(Ordering::Relaxed);
        at != 0 && cue_clock_ms().saturating_sub(at) <= window.as_millis() as u64
    }

    /// The RX loop played a far-end frame.
    fn mark_played(&self) {
        self.far_end_played
            .store(cue_clock_ms().max(1), Ordering::Relaxed);
    }

    /// Whether far-end audio is playing (a frame within the last
    /// [`FAR_END_PLAYING_MS`]): the RX loop then carries the cue.
    fn far_end_playing(&self) -> bool {
        let at = self.far_end_played.load(Ordering::Relaxed);
        at != 0 && cue_clock_ms().saturating_sub(at) <= FAR_END_PLAYING_MS
    }

    /// The next frame of the cue, if one is playing.
    fn cue_frame(&self, samples: usize, sample_rate: u32) -> Option<Vec<i16>> {
        if !self.active.load(Ordering::Acquire) {
            return None;
        }
        let mut slot = locked(&self.cue);
        let frame = slot
            .as_mut()
            .and_then(|cue| cue.frame(samples, sample_rate));
        if frame.is_none() && slot.take().is_some() {
            // The landed chirp has played.
            self.active.store(false, Ordering::Release);
        }
        frame
    }
}

/// The RX loop's view of incoming audio, for [`Recovery`]: how long since
/// the last authenticated packet. Nothing counts before the first one (a
/// call that has not started is not recovering), nor while held, and a
/// call resumed from hold starts counting afresh.
struct SilenceWatch {
    recovery: Recovery,
    last: Option<std::time::Instant>,
    held: bool,
}

impl SilenceWatch {
    fn new(recovery: Recovery) -> Self {
        Self {
            recovery,
            last: None,
            held: false,
        }
    }

    /// Once per RX loop turn.
    fn tick(&mut self, held: bool, now: std::time::Instant) {
        if held {
            self.held = true;
            return;
        }
        if std::mem::take(&mut self.held) {
            if self.last.is_some() {
                self.last = Some(now);
            }
            return;
        }
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) > SILENCE_BEFORE_RECOVERING)
        {
            self.recovery.begin();
        }
    }

    /// An authenticated packet arrived.
    fn heard(&mut self, now: std::time::Instant) {
        self.last = Some(now);
        self.recovery.heard();
    }
}

/// A call's network-change passes: each new one supersedes the ones before
/// it, and they run one at a time.
#[derive(Clone, Default)]
pub struct RebindPasses {
    latest: Arc<tokio::sync::watch::Sender<u64>>,
    turn: Arc<tokio::sync::Mutex<()>>,
    /// The device's address on its default route when the media last
    /// (re)bound; `None` before the first look.
    route: Arc<Mutex<Option<String>>>,
}

impl RebindPasses {
    fn begin(&self) -> RebindPass {
        self.latest.send_modify(|n| *n += 1);
        let changed = self.latest.subscribe();
        let id = *changed.borrow();
        RebindPass { id, changed }
    }
}

/// One network-change pass of a call; see [`RebindPasses`].
pub struct RebindPass {
    id: u64,
    changed: tokio::sync::watch::Receiver<u64>,
}

impl RebindPass {
    /// A later pass has started.
    pub fn superseded(&self) -> bool {
        *self.changed.borrow() != self.id
    }

    /// Run `work` unless, or until, a later pass starts: `None` then, with
    /// `work` dropped (an HTTP request in it is abandoned).
    pub async fn unless_superseded<F: std::future::Future>(
        &mut self,
        work: F,
    ) -> Option<F::Output> {
        if self.superseded() {
            return None;
        }
        tokio::select! {
            biased;
            _ = self.changed.changed() => None,
            out = work => Some(out),
        }
    }
}

/// Records one call to a WAV file: 16-bit PCM mono at the codec's rate.
///
/// The RX thread queues decoded far-end audio with [`CallRecorder::push_rx`];
/// the TX thread, once per 20 ms frame, mixes it with the frame it sends and
/// writes the result ([`CallRecorder::write_frame`]). What is sent already
/// carries the microphone and, in a conference, the other far end, so the
/// recording holds everyone the user hears or is heard by. Held or muted
/// time is silence, as it is on the wire.
pub struct CallRecorder {
    path: String,
    sample_rate: u32,
    state: Mutex<RecorderState>,
}

impl CallRecorder {
    /// Create (or replace) the file at `path` and write a header.
    pub fn create(path: &str, sample_rate: u32) -> std::io::Result<Self> {
        use std::io::Write;
        let mut file = std::io::BufWriter::new(std::fs::File::create(path)?);
        file.write_all(&wav_header(sample_rate, 0))?;
        Ok(Self {
            path: path.to_string(),
            sample_rate,
            state: Mutex::new(RecorderState {
                file: Some(file),
                data_bytes: 0,
                rx: std::collections::VecDeque::new(),
                failed: false,
            }),
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RecorderState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queue decoded far-end audio for the next frame.
    pub fn push_rx(&self, pcm: &[i16]) {
        let cap = (self.sample_rate / 50) as usize * RECORDER_MAX_QUEUED_FRAMES;
        let mut state = self.lock();
        if state.file.is_some() {
            push_bounded(&mut state.rx, pcm, cap);
        }
    }

    /// Mix one sent frame with the queued far-end audio and append it.
    /// A write error stops the recording (logged once); the call goes on.
    pub fn write_frame(&self, tx: &[i16]) {
        use std::io::Write;
        let mut state = self.lock();
        if state.file.is_none() || state.failed {
            return;
        }
        let rx = pop_samples(&mut state.rx, tx.len());
        let bytes: Vec<u8> = tx
            .iter()
            .zip(&rx)
            .flat_map(|(&t, &r)| mix_add(t, r).to_le_bytes())
            .collect();
        // A RIFF size is 32 bits: about 12 hours at 48 kHz. Past that the
        // file is complete as it stands.
        let Some(total) = u32::try_from(bytes.len())
            .ok()
            .and_then(|n| state.data_bytes.checked_add(n))
            .filter(|t| t.checked_add(36).is_some())
        else {
            return;
        };
        let result = state
            .file
            .as_mut()
            .expect("checked above")
            .write_all(&bytes);
        match result {
            Ok(()) => state.data_bytes = total,
            Err(e) => {
                log::warn!("Call recording stopped: write failed: {e}");
                state.failed = true;
            }
        }
    }

    /// Finish the file: flush it and write the final sizes into the header.
    /// Later frames are ignored. Idempotent; errors only the first time.
    pub fn finish(&self) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        let mut state = self.lock();
        let Some(writer) = state.file.take() else {
            return Ok(());
        };
        state.rx.clear();
        let mut file = writer.into_inner().map_err(|e| e.into_error())?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&wav_header(self.sample_rate, state.data_bytes))?;
        file.sync_all()?;
        if state.failed {
            return Err(std::io::Error::other("a write failed during the recording"));
        }
        Ok(())
    }
}

impl Drop for CallRecorder {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

// ── SDP Helpers ─────────────────────────────────────────────────────────────

/// Build an offer, optionally advertising SDES-SRTP.
///
/// `srtp_key` is the base64 key material we are offering. When present the
/// media line becomes RTP/SAVP and carries a crypto attribute; when absent the
/// offer is plain RTP, which is what this crate did unconditionally before —
/// mobile call media was never encrypted, while the Android network security
/// config claimed confidentiality came from "TLS transport + SRTP".
fn build_sdp_offer(
    local_port: u16,
    local_ip: &str,
    codecs: &[AudioCodec],
    srtp_key: Option<&str>,
) -> String {
    let profile = if srtp_key.is_some() {
        "RTP/SAVP"
    } else {
        "RTP/AVP"
    };
    let mut sdp = format!(
        "v=0\r\n\
         o=aria 0 0 IN IP4 {local_ip}\r\n\
         s=Aria Mobile\r\n\
         c=IN IP4 {local_ip}\r\n\
         t=0 0\r\n\
         m=audio {local_port} {profile}"
    );

    for codec in codecs {
        sdp.push_str(&format!(" {}", codec.payload_type()));
    }
    sdp.push_str(" 101\r\n");

    for codec in codecs {
        let pt = codec.payload_type();
        let name = codec.name();
        let rate = codec.clock_rate();
        if *codec == AudioCodec::Opus {
            sdp.push_str(&format!("a=rtpmap:{pt} {name}/{rate}/2\r\n"));
            sdp.push_str(&format!("a=fmtp:{pt} useinbandfec=1\r\n"));
        } else {
            sdp.push_str(&format!("a=rtpmap:{pt} {name}/{rate}\r\n"));
        }
    }

    sdp.push_str("a=rtpmap:101 telephone-event/8000\r\n");
    sdp.push_str("a=fmtp:101 0-16\r\n");
    if let Some(key) = srtp_key {
        // The line ends in CRLF already; another would leave an empty line,
        // which is not valid SDP.
        sdp.push_str(&rtp_engine::srtp::build_sdp_crypto_line(key));
    }
    sdp.push_str("a=sendrecv\r\n");

    sdp
}

/// Build an answer. With `crypto` (the offer's tag and our key) the media
/// line is RTP/SAVP with one crypto line, the suite we support, under the
/// tag of the offer's line we accepted (RFC 4568 6.1); without, RTP/AVP.
fn build_sdp_answer(
    local_port: u16,
    local_ip: &str,
    chosen_codec: AudioCodec,
    crypto: Option<(&str, &str)>,
    event: Option<(u8, u32)>,
) -> String {
    let profile = if crypto.is_some() {
        "RTP/SAVP"
    } else {
        "RTP/AVP"
    };
    let pt = chosen_codec.payload_type();
    let name = chosen_codec.name();
    let rate = chosen_codec.clock_rate();

    let mut sdp = format!(
        "v=0\r\n\
         o=aria 0 0 IN IP4 {local_ip}\r\n\
         s=Aria Mobile\r\n\
         c=IN IP4 {local_ip}\r\n\
         t=0 0\r\n\
         m=audio {local_port} {profile} {pt}"
    );
    if let Some((event_pt, _)) = event {
        sdp.push_str(&format!(" {event_pt}"));
    }
    sdp.push_str("\r\n");

    if chosen_codec == AudioCodec::Opus {
        sdp.push_str(&format!("a=rtpmap:{pt} {name}/{rate}/2\r\n"));
        sdp.push_str(&format!("a=fmtp:{pt} useinbandfec=1\r\n"));
    } else {
        sdp.push_str(&format!("a=rtpmap:{pt} {name}/{rate}\r\n"));
    }

    // The offerer's telephone-event type, echoed (RFC 3264: the answer uses
    // the offer's payload types); none when the offer had none.
    if let Some((event_pt, event_rate)) = event {
        sdp.push_str(&format!(
            "a=rtpmap:{event_pt} telephone-event/{event_rate}\r\n"
        ));
        sdp.push_str(&format!("a=fmtp:{event_pt} 0-16\r\n"));
    }
    if let Some((tag, key)) = crypto {
        sdp.push_str(&format!("a=crypto:{tag} {SRTP_SUITE} inline:{key}\r\n"));
    }
    sdp.push_str("a=sendrecv\r\n");

    sdp
}

/// The one SDES suite rtp-engine implements.
const SRTP_SUITE: &str = "AES_CM_128_HMAC_SHA1_80";

/// The transport profile of the first audio media line (`RTP/AVP`,
/// `RTP/SAVP`, ...), if there is one.
pub(crate) fn audio_profile(sdp: &str) -> Option<&str> {
    sdp.lines()
        .map(str::trim)
        .find(|l| l.starts_with("m=audio "))
        .and_then(|l| l.split_whitespace().nth(2))
}

/// A crypto line of an offer that we can accept: its tag and the peer's
/// base64 key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OfferedCrypto {
    pub tag: String,
    pub key: String,
}

/// The first crypto line of an `RTP/SAVP` offer that we support:
/// `AES_CM_128_HMAC_SHA1_80` with one inline key, an optional lifetime and
/// no MKI, and no session parameters (none of which rtp-engine
/// implements). `None` for a plain offer, or one with no usable line.
pub(crate) fn offered_crypto(sdp: &str) -> Option<OfferedCrypto> {
    if audio_profile(sdp) != Some("RTP/SAVP") {
        return None;
    }
    audio_lines(sdp).find_map(|line| {
        let rest = line.strip_prefix("a=crypto:")?;
        let mut parts = rest.split_whitespace();
        let tag = parts.next()?;
        let suite = parts.next()?;
        let key_params = parts.next()?;
        if parts.next().is_some()
            || suite != SRTP_SUITE
            || !tag.chars().all(|c| c.is_ascii_digit())
            || key_params.contains(';')
        {
            return None;
        }
        let mut key_parts = key_params.strip_prefix("inline:")?.split('|');
        let key = key_parts.next()?;
        // A lifetime (`2^31` or a number) is fine; an MKI (`1:4`) is not.
        if key.is_empty() || key_parts.any(|p| p.contains(':')) {
            return None;
        }
        Some(OfferedCrypto {
            tag: tag.to_string(),
            key: key.to_string(),
        })
    })
}

/// The plain-RTP form of our SRTP offer: the media line's profile set back
/// to `RTP/AVP` and the crypto line removed, everything else unchanged.
/// `None` if `sdp` is not an `RTP/SAVP` offer.
pub fn plain_rtp_offer(sdp: &str) -> Option<String> {
    if audio_profile(sdp) != Some("RTP/SAVP") {
        return None;
    }
    let mut out = String::with_capacity(sdp.len());
    for line in sdp.split_inclusive('\n') {
        let trimmed = line.trim_end();
        if trimmed.starts_with("a=crypto:") {
            continue;
        }
        if trimmed.starts_with("m=audio ") {
            out.push_str(&line.replacen(" RTP/SAVP ", " RTP/AVP ", 1));
        } else {
            out.push_str(line);
        }
    }
    Some(out)
}

/// Isolate the selected audio section. In particular a video c=, crypto or
/// telephone-event payload number cannot change the destination of the mic.
fn audio_lines(sdp: &str) -> impl Iterator<Item = &str> {
    let mut started = false;
    sdp.lines()
        .map(str::trim)
        .skip_while(|line| !line.starts_with("m=audio "))
        .take_while(move |line| {
            let keep = !started || !line.starts_with("m=");
            started = true;
            keep
        })
}

pub(crate) fn audio_crypto(sdp: &str) -> Option<String> {
    audio_lines(sdp).find_map(rtp_engine::srtp::parse_sdp_crypto)
}

// PT 9 has a static mapping. An explicit rtpmap must agree with it.
fn valid_g722_mapping(sdp: &str) -> bool {
    audio_lines(sdp)
        .filter_map(|line| line.strip_prefix("a=rtpmap:9 "))
        .all(|mapping| {
            let mapping = mapping.trim();
            mapping.eq_ignore_ascii_case("G722/8000") || mapping.eq_ignore_ascii_case("G722/8000/1")
        })
}

pub(crate) fn parse_sdp_remote(sdp: &str) -> Option<(SocketAddr, AudioCodec)> {
    let address = |line: &str| {
        line.strip_prefix("c=IN IP4 ")?
            .trim()
            .parse::<std::net::Ipv4Addr>()
            .ok()
    };
    let mut lines = audio_lines(sdp);
    let mut media = lines.next()?.split_whitespace();
    let port = media.nth(1)?.parse().ok()?;
    let codec = media.skip(1).find_map(|pt| match pt {
        "0" => Some(AudioCodec::Pcmu),
        "8" => Some(AudioCodec::Pcma),
        "9" if valid_g722_mapping(sdp) => Some(AudioCodec::G722),
        "18" => Some(AudioCodec::G729),
        "111" => Some(AudioCodec::Opus),
        _ => None,
    })?;
    let ip = address(lines.find(|line| line.starts_with("c=")).or_else(|| {
        sdp.lines()
            .map(str::trim)
            .take_while(|line| !line.starts_with("m="))
            .find(|line| line.starts_with("c="))
    })?)?;
    Some((SocketAddr::from((ip, port)), codec))
}

/// The `telephone-event` payload types (type, clock rate) of an SDP's first
/// audio section (RFC 4733), in the order listed. Types above 127 are not
/// payload types and are ignored.
fn parse_telephone_events(sdp: &str) -> Vec<(u8, u32)> {
    let mut in_audio = false;
    let mut seen_audio = false;
    let mut out = Vec::new();
    for line in sdp.lines().map(str::trim) {
        if line.starts_with("m=") {
            if in_audio {
                break;
            }
            in_audio = line.starts_with("m=audio ") && !seen_audio;
            seen_audio |= in_audio;
            continue;
        }
        if !in_audio {
            continue;
        }
        let Some(rest) = line.strip_prefix("a=rtpmap:") else {
            continue;
        };
        let Some((pt, enc)) = rest.split_once(' ') else {
            continue;
        };
        let mut parts = enc.trim().split('/');
        if !parts
            .next()
            .is_some_and(|n| n.eq_ignore_ascii_case("telephone-event"))
        {
            continue;
        }
        let rate = parts
            .next()
            .and_then(|r| r.parse::<u32>().ok())
            .unwrap_or(8000);
        if let Ok(pt) = pt.parse::<u8>() {
            if pt <= 127 && rate > 0 {
                out.push((pt, rate));
            }
        }
    }
    out
}

/// The event type digits go out on: the one at the audio codec's own clock
/// when there is one, else the first.
fn pick_event(events: &[(u8, u32)], audio_rate: u32) -> Option<(u8, u32)> {
    events
        .iter()
        .find(|(_, r)| *r == audio_rate)
        .or_else(|| events.first())
        .copied()
}

fn dtmf_event_code(digit: &str) -> Option<u8> {
    match digit {
        d if d.len() == 1 && d.as_bytes()[0].is_ascii_digit() => Some(d.as_bytes()[0] - b'0'),
        "*" => Some(10),
        "#" => Some(11),
        _ => None,
    }
}

/// One digit as it goes out: the event, its type, and the packets' payloads.
struct DtmfPlan {
    pt: u8,
    /// RTP timestamp of every packet of the event: when the tone began, on
    /// the audio stream's clock (the stream's SSRC has one clock; the event
    /// clock only measures the durations).
    ts: u32,
    packets: Vec<DtmfPacket>,
}

struct DtmfPacket {
    marker: bool,
    payload: [u8; 4],
}

/// What a digit needs to go out on a session's stream.
struct DtmfSender {
    socket: SocketSlot,
    remote_addr: Arc<Mutex<SocketAddr>>,
    ssrc: u32,
    tx_seq: Arc<AtomicU16>,
    tx_ts: Arc<AtomicU32>,
    srtp_out: Arc<Mutex<Option<rtp_engine::srtp::SrtpContext>>>,
    events: Arc<Mutex<Vec<(u8, u32)>>>,
    audio_rate: u32,
}

impl DtmfSender {
    /// Three packets of growing duration (20, 40, 60 ms in the event's
    /// clock), the third the end, repeated twice more as RFC 4733 asks.
    fn plan(&self, digit: &str) -> Option<DtmfPlan> {
        let event = dtmf_event_code(digit)?;
        let (pt, rate) = pick_event(&locked(&self.events), self.audio_rate)?;
        let mut packets = Vec::new();
        for (i, ms) in [20u32, 40, 60].into_iter().enumerate() {
            let end = i == 2;
            let duration = u16::try_from(rate * ms / 1000).unwrap_or(u16::MAX);
            let mut payload = [event, if end { 0x80 } else { 0 } | 10, 0, 0];
            payload[2..4].copy_from_slice(&duration.to_be_bytes());
            for _ in 0..if end { 3 } else { 1 } {
                packets.push(DtmfPacket {
                    marker: i == 0,
                    payload,
                });
            }
        }
        Some(DtmfPlan {
            pt,
            ts: self.tx_ts.load(Ordering::Relaxed),
            packets,
        })
    }

    /// Build and protect one packet. Its sequence number is taken inside the
    /// SRTP lock, as the audio loop takes its own, so packets are protected in
    /// the order they were numbered (the rollover counter depends on it).
    fn seal(&self, plan: &DtmfPlan, p: &DtmfPacket) -> Vec<u8> {
        let mut ctx = locked(&self.srtp_out);
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        let mut header = rtp_engine::rtp::RtpHeader::new(plan.pt, seq, plan.ts, self.ssrc);
        header.marker = p.marker;
        let mut packet = header.to_bytes();
        packet.extend_from_slice(&p.payload);
        match ctx.as_mut() {
            Some(ctx) => ctx.protect_rtp(&packet).unwrap_or_else(|e| {
                // Never in the clear on an encrypted call.
                log::warn!("SRTP: dropping a digit packet we could not protect: {e}");
                Vec::new()
            }),
            None => packet,
        }
    }

    async fn send_digit(&self, digit: &str, pace: bool) {
        let Some(plan) = self.plan(digit) else {
            return;
        };
        for p in &plan.packets {
            let remote = *locked(&self.remote_addr);
            if remote.port() == 0 {
                log::warn!("Cannot send DTMF: no remote address");
                return;
            }
            let packet = self.seal(&plan, p);
            if !packet.is_empty() {
                let _ = current_socket(&self.socket).send_to(&packet, remote).await;
            }
            if pace {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
        log::info!("DTMF sent: {}", digit);
    }
}

/// Negotiate codec — pick the first from our preferences that appears in the offer.
fn negotiate_codec(offer_sdp: &str, our_prefs: &[AudioCodec]) -> Option<AudioCodec> {
    let media = audio_lines(offer_sdp).next()?;
    let offered = media
        .split_whitespace()
        .skip(3)
        .filter_map(|pt| pt.parse::<u8>().ok());
    let prefs = if our_prefs.is_empty() {
        &[AudioCodec::Opus, AudioCodec::Pcmu, AudioCodec::Pcma][..]
    } else {
        our_prefs
    };
    prefs.iter().copied().find(|codec| {
        offered.clone().any(|pt| pt == codec.payload_type())
            && (*codec != AudioCodec::G722 || valid_g722_mapping(offer_sdp))
    })
}

/// Create a media session as the answerer (incoming call), advertising
/// `advertise` (a public address found beforehand), or else the interface
/// address towards the caller's media.
///
/// It never waits for STUN: the PBX relay latches onto the first
/// authenticated packet whatever the SDP says, so a call answered with the
/// interface address has audio as soon as one with the public address, and
/// the answer goes out at once instead of up to 4 s later.
pub async fn create_answer_session(
    offer_sdp: &str,
    preferred_codecs: &[AudioCodec],
    advertise: Option<String>,
) -> Result<(MobileMediaSession, String), MobileError> {
    let (remote_addr, _offer_codec) = parse_sdp_remote(offer_sdp).ok_or(MobileError::MediaError)?;

    let chosen = negotiate_codec(offer_sdp, preferred_codecs).ok_or(MobileError::MediaError)?;

    let session = MobileMediaSession::new(remote_addr, chosen).await?;
    session.set_dtmf_pt_from_sdp(offer_sdp);

    let local_ip = match advertise {
        Some(ip) => ip,
        None => local_interface_ip_towards(Some(remote_addr)).await,
    };
    let key = answer_srtp(&session, offer_sdp);
    let answer_sdp = build_sdp_answer(
        session.local_port(),
        &local_ip,
        chosen,
        key.as_ref().map(|(tag, key)| (tag.as_str(), key.as_str())),
        pick_event(&parse_telephone_events(offer_sdp), chosen.clock_rate()),
    );

    Ok((session, answer_sdp))
}

/// Agree SRTP for an incoming call, if the offer asks for it in a way we
/// support: our own key is generated and both contexts are installed now,
/// before the RTP threads start, so no frame of an encrypted call is ever
/// sent or played in the clear. Returns the tag and our key for the answer.
///
/// `None` (answer RTP/AVP, media unencrypted, `srtp_active()` false) when
/// the offer is plain RTP, offers only suites or parameters we do not
/// support, or carries a key we cannot use.
fn answer_srtp(session: &MobileMediaSession, offer_sdp: &str) -> Option<(String, String)> {
    let Some(offered) = offered_crypto(offer_sdp) else {
        if audio_profile(offer_sdp) == Some("RTP/SAVP") {
            log::warn!(
                "SRTP: the offer asks for RTP/SAVP with no crypto line we support; \
                 answering plain RTP, media is NOT encrypted"
            );
        } else {
            log::warn!("SRTP: the offer is plain RTP; media is NOT encrypted");
        }
        return None;
    };
    let (_ctx, local) = match rtp_engine::srtp::SrtpContext::generate() {
        Ok(generated) => generated,
        Err(e) => {
            log::error!("SRTP: could not generate key material ({e}); media is NOT encrypted");
            return None;
        }
    };
    if session.set_srtp_keys(&local, &offered.key).is_err() {
        log::warn!(
            "SRTP: the offer's key is unusable; answering plain RTP, media is NOT encrypted"
        );
        return None;
    }
    Some((offered.tag, local))
}

/// Create a media session as the offerer (outgoing call).
pub async fn create_offer_session(
    preferred_codecs: &[AudioCodec],
) -> Result<(MobileMediaSession, String), MobileError> {
    create_offer_session_at(preferred_codecs, None).await
}

/// [`create_offer_session`], advertising `advertise` when given instead of
/// asking STUN on the RTP socket (up to [`STUN_BUDGET`]) first.
pub async fn create_offer_session_at(
    preferred_codecs: &[AudioCodec],
    advertise: Option<String>,
) -> Result<(MobileMediaSession, String), MobileError> {
    let placeholder: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let codec = preferred_codecs
        .first()
        .copied()
        .unwrap_or(AudioCodec::Pcmu);

    let mut session = MobileMediaSession::new(placeholder, codec).await?;

    // Discover public IP using the ACTUAL RTP socket so the NAT mapping matches.
    // If we use a different socket, the NAT mapping won't match and RTP won't flow.
    let local_ip = match advertise {
        Some(ip) => ip,
        None => advertised_ip(stun_on(&session.rtp_socket(), "offer"), STUN_BUDGET, None).await,
    };

    let codecs = if preferred_codecs.is_empty() {
        vec![AudioCodec::Pcmu, AudioCodec::Pcma, AudioCodec::Opus]
    } else {
        preferred_codecs.to_vec()
    };

    session.offered_codecs.clone_from(&codecs);

    // Offer SDES-SRTP. The key is generated per call and kept on the session
    // so the answer's crypto line can be paired with it once it arrives.
    //
    // Offered, not required: a PBX that answers without a crypto line still
    // gets a working plain-RTP call, which is what every deployment has today.
    // Refusing outright would break every existing installation on upgrade;
    // what matters is that the encrypted path now exists and that
    // `srtp_active()` reports the truth either way.
    let (offer_key, offer_sdp) = match rtp_engine::srtp::SrtpContext::generate() {
        Ok((_ctx, key)) => {
            let sdp = build_sdp_offer(session.local_port(), &local_ip, &codecs, Some(&key));
            (Some(key), sdp)
        }
        Err(e) => {
            log::warn!("SRTP: could not generate key material, offering plain RTP: {e}");
            (
                None,
                build_sdp_offer(session.local_port(), &local_ip, &codecs, None),
            )
        }
    };
    session.set_offered_srtp_key(offer_key);

    Ok((session, offer_sdp))
}

/// How long STUN discovery may take in all, for one SDP offer or answer.
///
/// rtp-engine's STUN resolves the server with no timeout and, on failure, a
/// second discovery runs; unbounded, that could hold up a call for 30 s or
/// more. Past this budget the SDP carries the local interface address.
pub(crate) const STUN_BUDGET: std::time::Duration = std::time::Duration::from_secs(4);

/// The public address of `socket` by STUN, so the NAT mapping matches the
/// RTP socket, then by a plain STUN query if that fails. `None` if neither
/// answers.
async fn stun_on(socket: &UdpSocket, label: &'static str) -> Option<String> {
    match rtp_engine::discover_public_address(socket).await {
        Ok(result) => {
            log::info!(
                "STUN on RTP socket ({label}): public {}:{}",
                result.public_ip,
                result.public_port
            );
            Some(result.public_ip.to_string())
        }
        Err(_) => rtp_engine::stun_discover(0)
            .await
            .ok()
            .map(|result| result.public_ip.to_string()),
    }
}

/// This device's public IP by STUN, from a socket of its own (not the RTP
/// socket, whose RX thread would read the answer). Only the IP is used: a
/// NAT maps a device's sockets to one public IP. `None` if no server
/// answers.
pub async fn stun_public_ip() -> Option<String> {
    rtp_engine::stun_discover(0)
        .await
        .ok()
        .map(|result| result.public_ip.to_string())
}

/// The address to advertise in SDP: what `discovery` finds within `budget`,
/// otherwise the local interface address.
pub(crate) async fn advertised_ip(
    discovery: impl std::future::Future<Output = Option<String>>,
    budget: std::time::Duration,
    towards: Option<SocketAddr>,
) -> String {
    match tokio::time::timeout(budget, discovery).await {
        Ok(Some(ip)) => ip,
        Ok(None) => {
            log::warn!("STUN failed; advertising the local interface address");
            local_interface_ip_towards(towards).await
        }
        Err(_) => {
            log::warn!("STUN took over {budget:?}; advertising the local interface address");
            local_interface_ip_towards(towards).await
        }
    }
}

/// The address of the interface that routes to `towards` (the media peer,
/// when known), else to the internet at large. Connecting a UDP socket only
/// consults the routing table; nothing is sent.
pub(crate) async fn local_interface_ip_towards(towards: Option<SocketAddr>) -> String {
    let target = towards
        .filter(|a| !a.ip().is_unspecified() && a.port() != 0)
        .unwrap_or_else(|| SocketAddr::from(([8, 8, 8, 8], 80)));
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
        if sock.connect(target).await.is_ok() {
            if let Ok(addr) = sock.local_addr() {
                return addr.ip().to_string();
            }
        }
    }
    "0.0.0.0".to_string()
}

/// End-to-end proof that call audio reaches the on-device AI without crossing
/// the FFI boundary.
///
/// These drive the real path rather than calling the tap directly: a
/// `MobileMediaSession` is started, genuine RTP is sent at its socket, and the
/// AI session is checked for accumulated audio. A tap wired to the wrong leg,
/// dropped after mute, or left attached after detach would fail here.
/// The send clock: frame `n` is due at `start + n * period`, however long the
/// frames before it took to capture, encode and send.
///
/// The loop used to `sleep(20 ms)` at the top of every iteration, so a cycle
/// lasted 20 ms plus its own work (the platform capture callback, the encode,
/// SRTP, the send). The RTP timestamp still advanced a full 960 samples per
/// packet, so a phone with about 4-5 ms of work per cycle made 40-42 packets
/// a second and 80-84% of real time in audio, and the far end's jitter buffer
/// underran constantly. Sleeping to an absolute deadline makes the work
/// overlap the wait instead of adding to it.
struct FramePacer {
    period: std::time::Duration,
    next: tokio::time::Instant,
}

impl FramePacer {
    /// A stall longer than this many periods is not caught up with a burst
    /// of packets; the grid restarts from now.
    const MAX_LAG_PERIODS: u32 = 5;

    fn new(period: std::time::Duration) -> Self {
        Self {
            period,
            next: tokio::time::Instant::now() + period,
        }
    }

    /// When the frame after the one just released is due; retries inside a
    /// tick must not run past it.
    fn next_deadline(&self) -> tokio::time::Instant {
        self.next
    }

    /// Sleep until the next frame is due, then schedule the one after it.
    ///
    /// Returns how late the wake-up was: only the scheduler's overshoot
    /// past a slot this call actually slept for. When the loop arrives
    /// already at or past its slot, it is zero: that lateness was set by
    /// the previous frame's work, above all an Android `AudioRecord.read`
    /// that blocks at the microphone's pace (40 ms HAL chunks, or a mic
    /// clock a little slower than ours), which says nothing about how busy
    /// the phone is.
    async fn wait(&mut self) -> std::time::Duration {
        let due = self.next;
        let entered = tokio::time::Instant::now();
        tokio::time::sleep_until(due).await;
        let late = if entered >= due {
            std::time::Duration::ZERO
        } else {
            tokio::time::Instant::now().saturating_duration_since(due)
        };
        self.next += self.period;
        let now = tokio::time::Instant::now();
        if now > self.next + self.period * Self::MAX_LAG_PERIODS {
            self.next = now + self.period;
        }
        late
    }
}

/// How long one tick waits for a microphone frame that is nearly ready.
const CAPTURE_RETRY_WINDOW: std::time::Duration = std::time::Duration::from_millis(5);
const CAPTURE_RETRY_STEP: std::time::Duration = std::time::Duration::from_millis(1);

/// Ask the platform for one microphone frame. A bridge that does not block
/// (iOS) returns empty when a tick lands a little before the frame is
/// complete; retry in 1 ms steps for up to 5 ms, never past `deadline`, before
/// giving up and letting the caller send silence. A frame that is ready, or a
/// bridge that blocks until it is (Android), returns on the first call.
async fn capture_frame(
    bridge: &dyn PlatformAudioBridge,
    sample_rate: u32,
    frame_samples: u32,
    deadline: tokio::time::Instant,
    fallbacks: &AtomicU64,
) -> Vec<i16> {
    let mut captured = bridge.on_capture_audio(sample_rate, frame_samples);
    if captured.is_empty() {
        let give_up = (tokio::time::Instant::now() + CAPTURE_RETRY_WINDOW).min(deadline);
        while captured.is_empty() && tokio::time::Instant::now() + CAPTURE_RETRY_STEP <= give_up {
            tokio::time::sleep(CAPTURE_RETRY_STEP).await;
            captured = bridge.on_capture_audio(sample_rate, frame_samples);
        }
    }
    if captured.is_empty() {
        let n = fallbacks.fetch_add(1, Ordering::Relaxed) + 1;
        // Never per frame: a dead microphone would log 50 lines a second.
        if n == 1 || n.is_multiple_of(250) {
            log::warn!("microphone had no frame ready; sent silence ({n} so far)");
        }
    }
    captured
}

#[cfg(test)]
mod pacing_tests {
    use super::*;
    use std::time::Duration;

    /// A wake-up that the system runs after its slot reports how late it
    /// was, so the stats can tell a busy phone from a bad network.
    #[tokio::test(start_paused = true)]
    async fn a_late_wake_up_reports_its_lateness() {
        let mut pacer = FramePacer::new(Duration::from_millis(20));
        assert_eq!(pacer.wait().await, Duration::ZERO);
        // The pacer sleeps for the 40 ms slot, but the busy phone does not
        // run the thread until 55 ms: at 39 ms the clock jumps 16 ms.
        let stall = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(19)).await;
            tokio::time::advance(Duration::from_millis(16)).await;
        });
        let late = pacer.wait().await;
        stall.await.unwrap();
        assert_eq!(late, Duration::from_millis(15));
        assert!(late >= LATE_SEND);
        // Back on the grid.
        assert_eq!(pacer.wait().await, Duration::ZERO);
    }

    /// The loop reaching its slot late because the previous frame's work
    /// ran past it is not a late wake-up.
    #[tokio::test(start_paused = true)]
    async fn arriving_after_the_slot_is_not_a_late_wake_up() {
        let mut pacer = FramePacer::new(Duration::from_millis(20));
        assert_eq!(pacer.wait().await, Duration::ZERO);
        tokio::time::sleep(Duration::from_millis(35)).await; // the work
        assert_eq!(pacer.wait().await, Duration::ZERO);
    }

    /// An Android microphone: `AudioRecord.read` blocks until the HAL has a
    /// frame. A read returns `ready` after the call (a slow mic clock), or
    /// the HAL hands over `chunk`-long buffers, so one read blocks for the
    /// whole chunk and the next returns at once. The block is modeled as a
    /// sleep, since a paused clock only moves when a task waits.
    struct BlockingMic {
        next_ready: tokio::time::Instant,
        read_takes: Duration,
        chunk: Duration,
        buffered: Duration,
    }
    impl BlockingMic {
        async fn read(&mut self) {
            if self.chunk > Duration::ZERO {
                if self.buffered < Duration::from_millis(20) {
                    self.next_ready += self.chunk;
                    tokio::time::sleep_until(self.next_ready).await;
                    self.buffered += self.chunk;
                }
                self.buffered -= Duration::from_millis(20);
            } else {
                tokio::time::sleep(self.read_takes).await;
            }
        }
    }

    /// A blocking microphone that returns 25-40 ms after each read, or in
    /// 40 ms chunks, sets the loop's pace; on an idle phone that must not
    /// count a single late send.
    #[tokio::test(start_paused = true)]
    async fn a_blocking_microphone_is_not_counted_as_late_sends() {
        let mics = [
            (Duration::from_millis(25), Duration::ZERO),
            (Duration::from_millis(32), Duration::ZERO),
            (Duration::from_millis(40), Duration::ZERO),
            (Duration::ZERO, Duration::from_millis(40)),
        ];
        for (read_takes, chunk) in mics {
            let start = tokio::time::Instant::now();
            let mut mic = BlockingMic {
                next_ready: start,
                read_takes,
                chunk,
                buffered: Duration::ZERO,
            };
            let mut pacer = FramePacer::new(Duration::from_millis(20));
            let (mut frames, mut late_sends) = (0u32, 0u32);
            while tokio::time::Instant::now() - start < Duration::from_secs(10) {
                if pacer.wait().await >= LATE_SEND {
                    late_sends += 1;
                }
                mic.read().await;
                frames += 1;
            }
            assert!(frames > 200, "{read_takes:?}/{chunk:?}: {frames} frames");
            assert_eq!(late_sends, 0, "{read_takes:?}/{chunk:?}: {frames} frames");
        }
    }

    /// Capture, encode and send take time (5 ms: encode and send; 20 ms: an
    /// Android `AudioRecord.read` that blocks for a whole frame). Ten virtual
    /// seconds must still make 500 frames, so a timestamp step of 960 per
    /// frame is real time.
    #[tokio::test(start_paused = true)]
    async fn frames_are_sent_at_real_time_cadence_despite_work() {
        for work_ms in [5u64, 19, 20] {
            let start = tokio::time::Instant::now();
            let mut pacer = FramePacer::new(Duration::from_millis(20));
            let mut sent = 0u32;
            while tokio::time::Instant::now() - start < Duration::from_secs(10) {
                pacer.wait().await;
                tokio::time::sleep(Duration::from_millis(work_ms)).await; // the work
                sent += 1;
            }
            assert!(
                (499..=501).contains(&sent),
                "{work_ms} ms of work: sent {sent} frames in 10 s"
            );
        }
    }

    /// A non-blocking microphone: a frame is ready `ready_after` after the
    /// previous frame was due, as on iOS where the tap fills a buffer.
    struct FakeMic {
        ready_at: Mutex<tokio::time::Instant>,
        calls: AtomicU64,
    }
    impl PlatformAudioBridge for FakeMic {
        fn on_playback_audio(&self, _s: Vec<i16>, _r: u32) {}
        fn on_capture_audio(&self, _r: u32, frame: u32) -> Vec<i16> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let mut at = self.ready_at.lock().unwrap();
            if tokio::time::Instant::now() >= *at {
                *at += Duration::from_millis(20);
                vec![1; frame as usize]
            } else {
                Vec::new()
            }
        }
    }

    /// Run the TX loop's pacing and capture for ten virtual seconds.
    async fn run_ten_seconds(mic: &FakeMic) -> (u32, u32, u64) {
        let start = tokio::time::Instant::now();
        let fallbacks = AtomicU64::new(0);
        let mut pacer = FramePacer::new(Duration::from_millis(20));
        let (mut sent, mut silent) = (0u32, 0u32);
        while tokio::time::Instant::now() - start < Duration::from_secs(10) {
            pacer.wait().await;
            let f = capture_frame(mic, 48000, 960, pacer.next_deadline(), &fallbacks).await;
            sent += 1;
            if f.is_empty() {
                silent += 1;
            }
        }
        (sent, silent, fallbacks.load(Ordering::Relaxed))
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_ready_3_ms_late_is_waited_for_not_replaced_by_silence() {
        let mic = FakeMic {
            ready_at: Mutex::new(tokio::time::Instant::now() + Duration::from_millis(23)),
            calls: AtomicU64::new(0),
        };
        let (sent, silent, fallbacks) = run_ten_seconds(&mic).await;
        assert!((499..=501).contains(&sent), "sent {sent}");
        assert_eq!((silent, fallbacks), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_microphone_sends_silence_at_50_per_second_with_bounded_polling() {
        let mic = FakeMic {
            ready_at: Mutex::new(tokio::time::Instant::now() + Duration::from_secs(3600)),
            calls: AtomicU64::new(0),
        };
        let (sent, silent, fallbacks) = run_ten_seconds(&mic).await;
        assert!((499..=501).contains(&sent), "sent {sent}");
        assert_eq!(u64::from(silent), fallbacks);
        assert_eq!(silent, sent);
        // 1 call plus at most 5 retries per tick.
        assert!(
            mic.calls.load(Ordering::Relaxed) <= u64::from(sent) * 6,
            "busy loop: {} calls",
            mic.calls.load(Ordering::Relaxed)
        );
    }

    /// A long stall is skipped, not repaid in a burst of back-to-back packets.
    #[tokio::test(start_paused = true)]
    async fn a_long_stall_does_not_burst() {
        let mut pacer = FramePacer::new(Duration::from_millis(20));
        pacer.wait().await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        pacer.wait().await;
        let resumed = tokio::time::Instant::now();
        pacer.wait().await;
        assert!(
            tokio::time::Instant::now() - resumed >= Duration::from_millis(20),
            "frames after a stall must be spaced again"
        );
    }
}

#[cfg(all(test, feature = "ai"))]
mod ai_tap_tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Duration;

    use aria_ai_core::session::{CallSession, SessionConfig};

    /// Records what the platform layer was handed, so we can prove the tap does not
    /// steal or corrupt the audio the user actually hears.
    #[derive(Default)]
    struct RecordingBridge {
        played: Mutex<Vec<i16>>,
        /// Mic audio this bridge will hand to the TX thread each time it is asked.
        capture: Mutex<Vec<i16>>,
    }

    impl PlatformAudioBridge for RecordingBridge {
        fn on_playback_audio(&self, samples: Vec<i16>, _sample_rate: u32) {
            self.played
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(&samples);
        }

        fn on_capture_audio(&self, _sample_rate: u32, frame_size: u32) -> Vec<i16> {
            let src = self
                .capture
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if src.is_empty() {
                return vec![0_i16; frame_size as usize];
            }
            // Repeat the canned tone for as long as the session asks.
            src.iter()
                .cycle()
                .take(frame_size as usize)
                .copied()
                .collect()
        }
    }

    /// One 20 ms G.711 µ-law RTP packet of 440 Hz tone.
    fn ulaw_rtp_packet(seq: u16, timestamp: u32, ssrc: u32, phase: u32) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(12 + 160);
        pkt.push(0x80); // V=2
        pkt.push(0); // PT=0 (PCMU)
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&timestamp.to_be_bytes());
        pkt.extend_from_slice(&ssrc.to_be_bytes());
        for i in 0..160_u32 {
            let t = f64::from(phase + i) / 8000.0;
            let sample = (f64::sin(2.0 * std::f64::consts::PI * 440.0 * t) * 12000.0) as i16;
            pkt.push(linear_to_ulaw(sample));
        }
        pkt
    }

    /// G.711 µ-law encoder, so the test feeds a decoder real audio rather than noise.
    fn linear_to_ulaw(sample: i16) -> u8 {
        const BIAS: i16 = 0x84;
        const CLIP: i16 = 32635;
        let (sign, mut mag) = if sample < 0 {
            (0x80_u8, -sample.max(-CLIP))
        } else {
            (0, sample.min(CLIP))
        };
        mag = mag.saturating_add(BIAS);
        let exponent = match mag {
            m if m <= 0x00FF => 0,
            m if m <= 0x01FF => 1,
            m if m <= 0x03FF => 2,
            m if m <= 0x07FF => 3,
            m if m <= 0x0FFF => 4,
            m if m <= 0x1FFF => 5,
            m if m <= 0x3FFF => 6,
            _ => 7,
        };
        let mantissa = (mag >> (exponent + 3)) & 0x0F;
        !(sign | ((exponent as u8) << 4) | mantissa as u8)
    }

    struct Fixture {
        session: MobileMediaSession,
        ai: Arc<CallSession>,
        bridge: Arc<RecordingBridge>,
        port: u16,
        /// The far end: the session's remote address, so the RX loop's
        /// source latch accepts what it sends, and where TX goes.
        peer: tokio::net::UdpSocket,
    }

    async fn fixture(call_id: &str) -> Fixture {
        // The tone must come from the session's remote address: RX drops
        // packets from any other source. TX goes back to the same socket,
        // which nothing reads.
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let remote = peer.local_addr().expect("peer addr");
        let session = MobileMediaSession::new(remote, AudioCodec::Pcmu)
            .await
            .expect("media session");
        let port = session.local_port();

        let ai = CallSession::start(SessionConfig::new(call_id)).expect("ai session");
        session.set_ai_tap(Some(ai.clone()));

        let bridge = Arc::new(RecordingBridge::default());
        session.start_with_bridge(bridge.clone());

        Fixture {
            session,
            ai,
            bridge,
            port,
            peer,
        }
    }

    /// Send `n` packets of tone from `tx` at the session's RTP port.
    async fn send_tone(tx: &tokio::net::UdpSocket, port: u16, n: u16) {
        let target: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
        let ssrc = 0x1234_5678;
        for i in 0..n {
            let pkt = ulaw_rtp_packet(i, u32::from(i) * 160, ssrc, u32::from(i) * 160);
            let _ = tx.send_to(&pkt, target).await;
            // Real pacing: the RX path is a live socket loop, not a batch API.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Let the last packets drain through decode and into the tap.
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn far_end_rtp_reaches_the_ai_and_still_reaches_the_speaker() {
        let f = fixture("call-tap-1").await;
        send_tone(&f.peer, f.port, 50).await;

        // push_* only fills the ring buffer; captured_ms counts what pump()
        // has drained and resampled. In production this is the AI core's own
        // drain thread; here it is explicit so the test is deterministic.
        f.ai.pump().expect("pump");
        let (_local, remote) = f.ai.tap().stats();
        assert!(
            remote.captured_ms > 0,
            "the AI received no far-end audio (captured_ms = 0)"
        );
        assert_eq!(
            remote.source_rate_hz, 8000,
            "far-end leg should report the RTP clock rate"
        );

        // The tap must not consume the audio the user is supposed to hear.
        let played = f
            .bridge
            .played
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        assert!(played > 0, "platform bridge got no playback audio");

        f.session.stop();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn detaching_the_tap_stops_the_flow_without_ending_the_call() {
        let f = fixture("call-tap-2").await;
        send_tone(&f.peer, f.port, 25).await;
        f.ai.pump().expect("pump");
        let before = f.ai.tap().stats().1.captured_ms;
        assert!(before > 0, "expected audio before detaching");

        f.session.set_ai_tap(None);
        send_tone(&f.peer, f.port, 25).await;
        f.ai.pump().expect("pump");
        let after = f.ai.tap().stats().1.captured_ms;
        assert_eq!(after, before, "audio kept flowing to the AI after detach");

        // Audio to the user must be unaffected by detaching the AI.
        let played = f
            .bridge
            .played
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        assert!(played > 0, "detaching the tap broke playback");

        f.session.stop();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn microphone_audio_reaches_the_ai_as_the_near_end() {
        // The positive control for the mute test below. Without this, "muted is
        // silent" would also hold if the near-end tap were never wired at all.
        let f = fixture("call-tap-4").await;
        *f.bridge
            .capture
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = vec![8000_i16; 160];

        tokio::time::sleep(Duration::from_millis(400)).await;
        f.ai.pump().expect("pump");

        let local = f.ai.tap().stats().0;
        assert!(
            local.captured_ms > 0,
            "near-end microphone audio never reached the AI"
        );
        f.session.stop();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_held_call_reaches_neither_the_ai_nor_the_speaker() {
        // With call waiting the held call's far end must not be transcribed
        // into the active call's insight, nor played over it.
        let f = fixture("call-tap-held").await;
        *f.bridge
            .capture
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = vec![8000_i16; 160];
        f.session.set_hold(true);
        send_tone(&f.peer, f.port, 50).await;

        f.ai.pump().expect("pump");
        let (local, remote) = f.ai.tap().stats();
        assert_eq!(remote.captured_ms, 0, "held far-end audio reached the AI");
        assert_eq!(local.captured_ms, 0, "held microphone audio reached the AI");
        let played = f
            .bridge
            .played
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        assert_eq!(played, 0, "held call audio reached the speaker");
        f.session.stop();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_muted_microphone_is_silence_to_the_ai_as_well() {
        // The transcript must not contain words the far end never heard.
        let f = fixture("call-tap-3").await;
        *f.bridge
            .capture
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = vec![8000_i16; 160];

        f.session.set_mute(true);
        // TX only runs once a remote address is known; the fixture already has one.
        tokio::time::sleep(Duration::from_millis(400)).await;

        // Pump first, or this test passes simply because nothing was drained —
        // it has to be capable of failing.
        f.ai.pump().expect("pump");
        let local = f.ai.tap().stats().0;
        assert_eq!(
            local.captured_ms, 0,
            "muted microphone audio reached the AI"
        );

        f.session.stop();
    }
}

/// `call_stats` reads real counters off a running session.
#[cfg(test)]
mod call_stats_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A microphone that never has a frame ready.
    struct DeadMic;

    impl PlatformAudioBridge for DeadMic {
        fn on_playback_audio(&self, _: Vec<i16>, _: u32) {}
        fn on_capture_audio(&self, _: u32, _: u32) -> Vec<i16> {
            Vec::new()
        }
    }

    fn pcmu(seq: u16) -> Vec<u8> {
        let mut pkt =
            rtp_engine::rtp::RtpHeader::new(0, seq, u32::from(seq) * 160, 0x99).to_bytes();
        pkt.extend(std::iter::repeat_n(0_u8, 160));
        pkt
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn call_stats_reports_measured_loss_rates_and_mic_gaps() {
        let placeholder: SocketAddr = "0.0.0.0:0".parse().expect("addr");
        let session = MobileMediaSession::new(placeholder, AudioCodec::Pcmu)
            .await
            .expect("media session");
        let target: SocketAddr = format!("127.0.0.1:{}", session.local_port())
            .parse()
            .expect("addr");
        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        session.start_with_bridge(Arc::new(DeadMic));

        let first = session.call_stats("c1".into());
        assert_eq!(first.call_id, "c1");
        assert_eq!(first.codec, "PCMU");
        assert_eq!(first.clock_rate, 8000);
        assert!(!first.encrypted);
        assert_eq!(first.sent_per_second, None, "no rate from one read");
        assert_eq!(first.rtt_ms, None);

        // 100 packets, every tenth missing.
        for seq in 0..100u16 {
            if seq % 10 != 5 {
                let _ = peer.send_to(&pcmu(seq), target).await;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;

        let s = session.call_stats("c1".into());
        session.stop();
        assert_eq!(s.packets_expected, 100);
        assert_eq!(s.packets_lost, 10);
        assert!((s.loss_percent - 10.0).abs() < 1e-9, "{}", s.loss_percent);
        assert!(s.packets_received >= 90);
        assert!(s.ms_since_last_packet.is_some());
        let sent = s.sent_per_second.expect("a rate after a second");
        assert!(sent > 10.0 && sent < 60.0, "{sent}");
        assert!(s.received_per_second.expect("rx rate") > 10.0);
        // Every frame sent so far was silence for want of a mic frame.
        assert!(s.mic_gaps > 10, "{}", s.mic_gaps);
        assert!(s.cpu_percent.is_some(), "no CPU figure after a second");
        assert!(
            s.mic_gaps <= s.packets_sent + 1,
            "{} > {}",
            s.mic_gaps,
            s.packets_sent
        );
        assert!(
            s.remote_address.starts_with("127.0.0.1:"),
            "{}",
            s.remote_address
        );
        // 10 % loss with no concealment is a poor call.
        assert_eq!(s.quality, CallQuality::Poor);
        assert!(s.mos.expect("mos") < 3.0);
        assert_eq!(session.stats().packet_loss, 10);
    }

    #[test]
    fn rates_need_a_second_and_forget_old_samples() {
        let mut samples = std::collections::VecDeque::new();
        let t0 = Instant::now();
        assert_eq!(rate_from_samples(&mut samples, t0, [0, 0]), None);
        let half = t0 + Duration::from_millis(500);
        assert_eq!(rate_from_samples(&mut samples, half, [25, 25]), None);
        let [tx, rx] =
            rate_from_samples(&mut samples, t0 + Duration::from_secs(2), [82, 100]).unwrap();
        assert!((tx - 41.0).abs() < 1e-9);
        assert!((rx - 50.0).abs() < 1e-9);
        // Ten seconds on, only the last five count.
        for i in 3..=12u64 {
            rate_from_samples(
                &mut samples,
                t0 + Duration::from_secs(i),
                [82 + (i - 2) * 50, 0],
            );
        }
        assert!(samples.len() <= 6, "{}", samples.len());
        let [tx, _] = rate_from_samples(
            &mut samples,
            t0 + Duration::from_secs(13),
            [82 + 11 * 50, 0],
        )
        .unwrap();
        assert!((tx - 50.0).abs() < 1e-9);
    }

    #[test]
    fn many_readers_do_not_grow_the_samples() {
        let mut samples = std::collections::VecDeque::new();
        let t0 = Instant::now();
        for i in 0..1000u32 {
            rate_from_samples(&mut samples, t0 + Duration::from_millis(u64::from(i)), [0]);
        }
        assert!(samples.len() <= 5, "{}", samples.len());
    }

    #[test]
    fn process_cpu_time_is_read_and_grows() {
        let before = process_cpu_us().expect("getrusage");
        let mut x = 0u64;
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(50) {
            x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
        }
        assert!(process_cpu_us().expect("getrusage") > before);
    }
}

/// A held call keeps its RTP stream running but neither plays the far end
/// nor reads the microphone: with call waiting, the other call owns both.
#[cfg(test)]
mod hold_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    /// Counts what the session hands the platform and asks it for.
    #[derive(Default)]
    struct CountingBridge {
        played: AtomicUsize,
        captures: AtomicUsize,
    }

    impl PlatformAudioBridge for CountingBridge {
        fn on_playback_audio(&self, samples: Vec<i16>, _sample_rate: u32) {
            self.played.fetch_add(samples.len(), Ordering::Relaxed);
        }

        fn on_capture_audio(&self, _sample_rate: u32, frame_size: u32) -> Vec<i16> {
            self.captures.fetch_add(1, Ordering::Relaxed);
            vec![1000_i16; frame_size as usize]
        }
    }

    /// One 20 ms PCMU packet (µ-law 0x00 is a loud sample, so it decodes to
    /// non-empty PCM).
    fn rtp_packet(seq: u16) -> Vec<u8> {
        let mut pkt = vec![0x80, 0];
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&(u32::from(seq) * 160).to_be_bytes());
        pkt.extend_from_slice(&0x1234_5678_u32.to_be_bytes());
        pkt.extend(std::iter::repeat_n(0_u8, 160));
        pkt
    }

    /// Send `n` packets from `peer` to the session on `port`, then let them
    /// drain through the RX loop.
    async fn send(peer: &UdpSocket, port: u16, from_seq: u16, n: u16) {
        let target: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
        for seq in from_seq..from_seq + n {
            let _ = peer.send_to(&rtp_packet(seq), target).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_call_neither_plays_nor_reads_the_microphone() {
        // No remote yet: it is learned from the first packet, as on an
        // outgoing call, so TX goes back to the test's socket.
        let placeholder: SocketAddr = "0.0.0.0:0".parse().expect("addr");
        let session = MobileMediaSession::new(placeholder, AudioCodec::Pcmu)
            .await
            .expect("media session");
        let port = session.local_port();
        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("bind");

        session.set_hold(true);
        let bridge = Arc::new(CountingBridge::default());
        session.start_with_bridge(bridge.clone());
        send(&peer, port, 0, 30).await;

        assert_eq!(
            bridge.played.load(Ordering::Relaxed),
            0,
            "held call audio reached the speaker"
        );
        assert_eq!(
            bridge.captures.load(Ordering::Relaxed),
            0,
            "a held call read the microphone"
        );
        let stats = session.stats();
        assert!(stats.packets_received > 0, "RX stopped while held");
        assert!(stats.packets_sent > 0, "RTP stopped while held");

        // The positive control: resumed, the same path plays and captures.
        session.set_hold(false);
        send(&peer, port, 30, 30).await;
        assert!(
            bridge.played.load(Ordering::Relaxed) > 0,
            "no playback once resumed"
        );
        assert!(
            bridge.captures.load(Ordering::Relaxed) > 0,
            "no capture once resumed"
        );
        session.stop();
    }
}

#[cfg(test)]
mod srtp_negotiation_tests {
    use super::{
        audio_profile, build_sdp_answer, build_sdp_offer, offered_crypto, plain_rtp_offer,
        AudioCodec, MobileMediaSession, OfferedCrypto,
    };

    const KEY: &str = "WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz";

    fn offer(profile: &str, crypto: &str) -> String {
        format!(
            "v=0\r\no=pbx 1 1 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\n\
             t=0 0\r\nm=audio 20000 {profile} 0 101\r\na=rtpmap:0 PCMU/8000\r\n{crypto}"
        )
    }

    #[test]
    fn a_savp_offer_with_our_suite_is_accepted_under_its_tag() {
        let sdp = offer(
            "RTP/SAVP",
            &format!(
                "a=crypto:1 AES_CM_128_HMAC_SHA1_32 inline:{KEY}\r\n\
                 a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:{KEY}|2^31\r\n"
            ),
        );
        assert_eq!(
            offered_crypto(&sdp),
            Some(OfferedCrypto {
                tag: "2".into(),
                key: KEY.into()
            })
        );
    }

    #[test]
    fn offers_we_cannot_encrypt_are_not_accepted() {
        let line = format!("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{KEY}\r\n");
        // Plain RTP, even with a crypto line.
        assert_eq!(offered_crypto(&offer("RTP/AVP", &line)), None);
        // SAVP with no crypto line, or only suites we lack.
        assert_eq!(offered_crypto(&offer("RTP/SAVP", "")), None);
        let other = format!("a=crypto:1 AES_256_CM_HMAC_SHA1_80 inline:{KEY}\r\n");
        assert_eq!(offered_crypto(&offer("RTP/SAVP", &other)), None);
        // An MKI, or session parameters, which rtp-engine does not implement.
        let mki = format!("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{KEY}|2^20|1:4\r\n");
        assert_eq!(offered_crypto(&offer("RTP/SAVP", &mki)), None);
        let params =
            format!("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{KEY} UNENCRYPTED_SRTP\r\n");
        assert_eq!(offered_crypto(&offer("RTP/SAVP", &params)), None);
    }

    #[test]
    fn an_answer_with_crypto_is_savp_with_the_offers_tag() {
        let sdp = build_sdp_answer(
            10000,
            "203.0.113.5",
            AudioCodec::Pcmu,
            Some(("7", KEY)),
            Some((101, 8000)),
        );
        assert_eq!(audio_profile(&sdp), Some("RTP/SAVP"));
        assert!(
            sdp.contains(&format!(
                "a=crypto:7 AES_CM_128_HMAC_SHA1_80 inline:{KEY}\r\n"
            )),
            "{sdp}"
        );
        assert!(!sdp.contains("\r\n\r\n"), "{sdp}");
        let crypto = sdp.find("a=crypto:").unwrap();
        assert!(crypto > sdp.find("m=audio").unwrap());
    }

    #[test]
    fn an_answer_without_crypto_is_plain_rtp() {
        let sdp = build_sdp_answer(
            10000,
            "203.0.113.5",
            AudioCodec::Pcmu,
            None,
            Some((101, 8000)),
        );
        assert_eq!(audio_profile(&sdp), Some("RTP/AVP"));
        assert!(!sdp.contains("a=crypto"), "{sdp}");
    }

    /// The offer's crypto line used to be followed by an empty line, which
    /// is not valid SDP and which strict parsers refuse.
    #[test]
    fn the_srtp_offer_has_no_empty_line() {
        let sdp = build_sdp_offer(10000, "203.0.113.5", &[AudioCodec::Pcmu], Some(KEY));
        assert!(!sdp.contains("\r\n\r\n"), "{sdp}");
        assert!(sdp.ends_with("a=sendrecv\r\n"), "{sdp}");
    }

    #[test]
    fn the_plain_form_of_an_srtp_offer_only_drops_srtp() {
        let savp = build_sdp_offer(
            10000,
            "203.0.113.5",
            &[AudioCodec::Opus, AudioCodec::Pcmu],
            Some(KEY),
        );
        let plain = plain_rtp_offer(&savp).unwrap();
        assert_eq!(
            plain,
            build_sdp_offer(
                10000,
                "203.0.113.5",
                &[AudioCodec::Opus, AudioCodec::Pcmu],
                None
            )
        );
        assert_eq!(plain_rtp_offer(&plain), None, "already plain");
    }

    fn rtp(seq: u16) -> Vec<u8> {
        let mut p = vec![0x80, 0x00];
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 160, 0, 0, 0, 9]);
        p.extend_from_slice(&[0x55; 160]);
        p
    }

    fn session() -> MobileMediaSession {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(MobileMediaSession::new(
            "127.0.0.1:9".parse().unwrap(),
            AudioCodec::Pcmu,
        ))
        .unwrap()
    }

    fn opens(session: &MobileMediaSession, sealed: &[u8]) -> bool {
        session
            .srtp_in
            .lock()
            .unwrap()
            .as_mut()
            .is_some_and(|c| c.unprotect_rtp(sealed).is_ok())
    }

    /// An incoming SRTP offer: SRTP is installed by `answer_srtp`, before
    /// any RTP thread runs; the far end's packets open with its key and
    /// ours seal with the key we answered with.
    #[test]
    fn answering_an_srtp_offer_installs_both_keys_at_once() {
        let (mut far_tx, far_key) = rtp_engine::srtp::SrtpContext::generate().unwrap();
        let s = session();
        let offer_sdp = offer(
            "RTP/SAVP",
            &format!("a=crypto:3 AES_CM_128_HMAC_SHA1_80 inline:{far_key}\r\n"),
        );

        let (tag, ours) = super::answer_srtp(&s, &offer_sdp).expect("SRTP agreed");

        assert_eq!(tag, "3");
        assert!(s.srtp_active());
        assert!(opens(&s, &far_tx.protect_rtp(&rtp(1)).unwrap()));
        let sealed = s
            .srtp_out
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .protect_rtp(&rtp(1))
            .unwrap();
        let mut far_rx = rtp_engine::srtp::SrtpContext::from_base64(&ours).unwrap();
        assert_eq!(far_rx.unprotect_rtp(&sealed).unwrap(), rtp(1));
    }

    #[test]
    fn a_plain_offer_installs_no_srtp() {
        let s = session();
        assert!(super::answer_srtp(&s, &offer("RTP/AVP", "")).is_none());
        assert!(!s.srtp_active());
    }

    #[test]
    fn an_unusable_offered_key_falls_back_to_plain() {
        let s = session();
        let sdp = offer(
            "RTP/SAVP",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:c2hvcnQ=\r\n",
        );
        assert!(super::answer_srtp(&s, &sdp).is_none());
        assert!(!s.srtp_active());
    }

    /// Re-offers: the same key keeps the contexts (and their counters), a
    /// new peer key replaces the inbound one, and an answer without crypto
    /// turns SRTP off while the next re-offer still asks for it.
    #[test]
    fn reoffer_answers_follow_the_peers_crypto() {
        let (mut far_tx, far_key) = rtp_engine::srtp::SrtpContext::generate().unwrap();
        let s = session();
        let (_, ours) = super::answer_srtp(
            &s,
            &offer(
                "RTP/SAVP",
                &format!("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{far_key}\r\n"),
            ),
        )
        .unwrap();
        let rebinder = s.rebinder();
        let reoffer = rebinder.reoffer_sdp("203.0.113.9", 4000);
        assert_eq!(audio_profile(&reoffer), Some("RTP/SAVP"));
        assert_eq!(
            rtp_engine::srtp::parse_sdp_crypto(&reoffer).as_deref(),
            Some(ours.as_str())
        );

        // Same key: the inbound context carries on, so a replay of packet 1
        // is still refused.
        let first = far_tx.protect_rtp(&rtp(1)).unwrap();
        assert!(opens(&s, &first));
        let same = offer(
            "RTP/SAVP",
            &format!("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{far_key}\r\n"),
        );
        assert!(rebinder.apply_answer(&same));
        assert!(!opens(&s, &first), "context kept, replay refused");

        // New key: the new one opens, the old one no longer does.
        let (mut new_tx, new_key) = rtp_engine::srtp::SrtpContext::generate().unwrap();
        let rekeyed = offer(
            "RTP/SAVP",
            &format!("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{new_key}\r\n"),
        );
        assert!(rebinder.apply_answer(&rekeyed));
        assert!(opens(&s, &new_tx.protect_rtp(&rtp(2)).unwrap()));
        assert!(!opens(&s, &far_tx.protect_rtp(&rtp(3)).unwrap()));

        // No crypto: plain from now on, and reported so.
        assert!(!rebinder.apply_answer(&offer("RTP/AVP", "")));
        assert!(!s.srtp_active());
        let again = rebinder.reoffer_sdp("203.0.113.9", 4002);
        assert_eq!(audio_profile(&again), Some("RTP/SAVP"), "asks again");

        // And it comes back if the next answer has crypto.
        assert!(rebinder.apply_answer(&same));
        assert!(s.srtp_active());
    }

    /// A call that was plain from the start is re-offered plain.
    #[test]
    fn a_plain_call_is_reoffered_plain() {
        let s = session();
        let rebinder = s.rebinder();
        assert_eq!(
            audio_profile(&rebinder.reoffer_sdp("203.0.113.9", 4000)),
            Some("RTP/AVP")
        );
        let crypto = offer(
            "RTP/SAVP",
            &format!("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{KEY}\r\n"),
        );
        assert!(!rebinder.apply_answer(&crypto), "crypto we never offered");
    }

    /// Mobile media was never encrypted: the offer was always RTP/AVP with no
    /// crypto attribute, while the Android network security config claimed
    /// confidentiality came from "TLS transport + SRTP".
    #[test]
    fn an_offer_with_a_key_advertises_savp_and_crypto() {
        let sdp = build_sdp_offer(
            10000,
            "203.0.113.5",
            &[AudioCodec::Pcmu],
            Some("dGVzdGtleQ=="),
        );
        assert!(sdp.contains("RTP/SAVP"), "{sdp}");
        assert!(sdp.contains("a=crypto:"), "{sdp}");
    }

    /// Plain RTP must still be offerable: refusing outright would break every
    /// deployment that does not answer with a crypto line.
    #[test]
    fn an_offer_without_a_key_stays_plain_rtp() {
        let sdp = build_sdp_offer(10000, "203.0.113.5", &[AudioCodec::Pcmu], None);
        assert!(sdp.contains("RTP/AVP"), "{sdp}");
        assert!(!sdp.contains("RTP/SAVP"), "{sdp}");
        assert!(!sdp.contains("a=crypto:"), "{sdp}");
    }

    /// The crypto attribute must sit inside the media section, after the
    /// rtpmap lines — a crypto line above m= is not part of the stream.
    #[test]
    fn the_crypto_line_is_inside_the_media_section() {
        let sdp = build_sdp_offer(
            10000,
            "203.0.113.5",
            &[AudioCodec::Pcmu],
            Some("dGVzdGtleQ=="),
        );
        let m = sdp.find("m=audio").expect("media line");
        let crypto = sdp.find("a=crypto:").expect("crypto line");
        assert!(crypto > m, "crypto must follow the m= line:\n{sdp}");
    }
}

#[cfg(test)]
mod conference_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn mix_add_clamps_instead_of_wrapping() {
        assert_eq!(mix_add(1000, 2000), 3000);
        assert_eq!(mix_add(30000, 30000), i16::MAX);
        assert_eq!(mix_add(-30000, -30000), i16::MIN);
        assert_eq!(mix_add(i16::MIN, i16::MAX), -1);
        assert_eq!(mix_add(-5, 5), 0);
    }

    #[test]
    fn nobody_hears_themselves_and_everyone_hears_the_rest() {
        let mic = [100_i16; 4];
        let first = [10_i16; 4];
        let second = [1_i16; 4];
        let f = mix_three_way(&mic, &first, &second);
        assert_eq!(f.speaker, [11; 4], "speaker: both far ends, not the mic");
        assert_eq!(f.to_first, [101; 4], "first: mic + second");
        assert_eq!(f.to_second, [110; 4], "second: mic + first");
    }

    #[test]
    fn a_short_far_end_frame_counts_as_silence_and_loud_sums_clip() {
        let mic = [20000_i16, 20000, -20000, 0];
        let first = [20000_i16, -20000];
        let second: [i16; 0] = [];
        let f = mix_three_way(&mic, &first, &second);
        assert_eq!(f.speaker, [20000, -20000, 0, 0]);
        assert_eq!(f.to_first, [20000, 20000, -20000, 0]);
        assert_eq!(f.to_second, [i16::MAX, 0, -20000, 0]);
        assert_eq!(f.to_second.len(), mic.len());
    }

    #[test]
    fn resampling_keeps_duration_and_level() {
        let narrow = vec![1000_i16; 160];
        let wide = resample(&narrow, 8000, 48000);
        assert_eq!(wide.len(), 960);
        assert!(wide.iter().all(|&s| s == 1000));
        let back = resample(&wide, 48000, 8000);
        assert_eq!(back.len(), 160);
        assert!(back.iter().all(|&s| s == 1000));
        assert_eq!(resample(&narrow, 8000, 8000), narrow);
        // A ramp stays monotonic through upsampling.
        let ramp: Vec<i16> = (0..160).map(|i| i * 10).collect();
        let up = resample(&ramp, 8000, 48000);
        assert!(up.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn the_mixer_routes_each_legs_audio_and_bounds_its_queues() {
        let conf = Conference::new(8000, 48000);
        conf.push_rx(0, &[300; 160]);
        conf.push_rx(1, &[20; 960]); // 48 kHz leg, resampled to 8 kHz
        let f = conf.mix_frame(&[1000; 160]);
        assert_eq!(f.speaker, vec![320; 160]);
        assert_eq!(f.to_first, vec![1020; 160]);
        // The second leg's share is queued at its own rate.
        assert_eq!(conf.pop_tx(1, 960), vec![1300; 960]);
        // Nothing queued: silence, not stale audio.
        assert_eq!(conf.pop_tx(1, 960), vec![0; 960]);
        let f = conf.mix_frame(&[0; 160]);
        assert_eq!(f.speaker, vec![0; 160]);

        // A leg that runs ahead is capped, oldest audio dropped.
        for i in 0..20 {
            conf.push_rx(0, &[i; 160]);
        }
        let queued = conf.legs[0].rx.lock().unwrap().len();
        assert_eq!(queued, 160 * CONFERENCE_MAX_QUEUED_FRAMES);
        assert_eq!(conf.legs[0].rx.lock().unwrap()[0], 16);
    }

    /// Mic at a fixed level; records what reaches the speaker.
    #[derive(Default)]
    struct MicBridge {
        played: Mutex<Vec<i16>>,
        captures: std::sync::atomic::AtomicUsize,
    }

    impl PlatformAudioBridge for MicBridge {
        fn on_playback_audio(&self, samples: Vec<i16>, _sample_rate: u32) {
            self.played.lock().unwrap().extend(samples);
        }

        fn on_capture_audio(&self, _sample_rate: u32, frame_size: u32) -> Vec<i16> {
            self.captures.fetch_add(1, Ordering::Relaxed);
            vec![2000; frame_size as usize]
        }
    }

    fn pcmu_packet(seq: u16, level: i16) -> Vec<u8> {
        let mut pkt =
            rtp_engine::rtp::RtpHeader::new(0, seq, u32::from(seq) * 160, 0x55).to_bytes();
        let mut enc = rtp_engine::codec::create_encoder(rtp_engine::CodecType::Pcmu).unwrap();
        enc.encode(&[level; 160], &mut pkt);
        pkt
    }

    /// Decode every PCMU packet a far end received, as average levels.
    async fn received_levels(peer: &UdpSocket) -> Vec<i32> {
        let mut dec = rtp_engine::codec::create_decoder(rtp_engine::CodecType::Pcmu).unwrap();
        let mut levels = Vec::new();
        let mut buf = [0_u8; 2048];
        while let Ok(Ok((len, _))) =
            tokio::time::timeout(Duration::from_millis(50), peer.recv_from(&mut buf)).await
        {
            let mut pcm = Vec::new();
            dec.decode(&buf[12..len], &mut pcm);
            if !pcm.is_empty() {
                levels.push(pcm.iter().map(|&s| i32::from(s)).sum::<i32>() / pcm.len() as i32);
            }
        }
        levels
    }

    fn near(level: i32, want: i32) -> bool {
        (level - want).abs() <= want / 20 + 40
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_live_sessions_are_mixed_both_ways_and_to_the_speaker() {
        let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = MobileMediaSession::new(peer_a.local_addr().unwrap(), AudioCodec::Pcmu)
            .await
            .unwrap();
        let b = MobileMediaSession::new(peer_b.local_addr().unwrap(), AudioCodec::Pcmu)
            .await
            .unwrap();
        MobileMediaSession::join_conference(&a, &b);
        let bridge = Arc::new(MicBridge::default());
        a.start_with_bridge(bridge.clone());
        b.start_with_bridge(bridge.clone());

        let to_a: SocketAddr = format!("127.0.0.1:{}", a.local_port()).parse().unwrap();
        let to_b: SocketAddr = format!("127.0.0.1:{}", b.local_port()).parse().unwrap();
        for seq in 0..40 {
            peer_a.send_to(&pcmu_packet(seq, 1000), to_a).await.unwrap();
            peer_b.send_to(&pcmu_packet(seq, 4000), to_b).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        a.stop();
        b.stop();
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Each far end hears the mic (2000) plus the other far end.
        let at_a = received_levels(&peer_a).await;
        let at_b = received_levels(&peer_b).await;
        assert!(at_a.iter().any(|&l| near(l, 6000)), "A heard {at_a:?}");
        assert!(at_b.iter().any(|&l| near(l, 3000)), "B heard {at_b:?}");
        // Never itself on top: A never hears 2000 + 1000 + ...
        assert!(!at_a.iter().any(|&l| l > 6500), "A heard itself: {at_a:?}");
        assert!(!at_b.iter().any(|&l| l > 3500), "B heard itself: {at_b:?}");

        // The speaker plays both far ends (1000 + 4000), and never the mic
        // or a far end on its own after the mixer filled.
        let played = bridge.played.lock().unwrap().clone();
        let frames: Vec<i32> = played
            .chunks(160)
            .map(|c| c.iter().map(|&s| i32::from(s)).sum::<i32>() / c.len() as i32)
            .collect();
        assert!(frames.iter().any(|&l| near(l, 5000)), "speaker {frames:?}");
        // One microphone reader: the second leg never asks the platform. The
        // first leg reads once per frame it sends; a second reader would
        // double that. (Counted against frames sent, not wall time: the 20 ms
        // grid sends as many frames as the clock allows, so a loaded machine
        // that stretches the test's own sleeps makes more of them.)
        let captures = bridge.captures.load(Ordering::Relaxed) as u64;
        let (sent_a, sent_b) = (a.stats().packets_sent, b.stats().packets_sent);
        assert!(sent_b > 1, "the second leg sent {sent_b} frames");
        assert!(
            captures > 0 && captures <= sent_a + 1,
            "{captures} captures for {sent_a} + {sent_b} frames sent"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn after_leaving_a_session_plays_and_captures_on_its_own() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = MobileMediaSession::new(peer.local_addr().unwrap(), AudioCodec::Pcmu)
            .await
            .unwrap();
        let other = MobileMediaSession::new(peer.local_addr().unwrap(), AudioCodec::Pcmu)
            .await
            .unwrap();
        MobileMediaSession::join_conference(&other, &a);
        a.leave_conference();
        let bridge = Arc::new(MicBridge::default());
        a.start_with_bridge(bridge.clone());
        let to_a: SocketAddr = format!("127.0.0.1:{}", a.local_port()).parse().unwrap();
        for seq in 0..10 {
            peer.send_to(&pcmu_packet(seq, 1000), to_a).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        a.stop();
        assert!(bridge.captures.load(Ordering::Relaxed) > 0);
        let played = bridge.played.lock().unwrap().clone();
        assert!(!played.is_empty());
        let level = played.iter().map(|&s| i32::from(s)).sum::<i32>() / played.len() as i32;
        assert!(near(level, 1000), "{level}");
    }
}

#[cfg(test)]
pub(crate) mod recording_tests {
    use super::*;
    use std::time::Duration;

    pub(crate) fn temp_wav(name: &str) -> String {
        std::env::temp_dir()
            .join(format!("aria-rec-{name}-{}.wav", uuid::Uuid::new_v4()))
            .to_string_lossy()
            .into_owned()
    }

    /// Check a WAV file's header against its length and return
    /// (sample rate, samples).
    pub(crate) fn read_wav(path: &str) -> (u32, Vec<i16>) {
        let bytes = std::fs::read(path).expect("read wav");
        assert!(bytes.len() >= 44, "shorter than a header");
        let u32_at = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
        let u16_at = |i: usize| u16::from_le_bytes(bytes[i..i + 2].try_into().unwrap());
        assert_eq!(&bytes[0..4], b"RIFF");
        assert_eq!(u32_at(4) as usize, bytes.len() - 8, "RIFF size");
        assert_eq!(&bytes[8..16], b"WAVEfmt ");
        assert_eq!(u32_at(16), 16);
        assert_eq!(u16_at(20), 1, "PCM");
        assert_eq!(u16_at(22), 1, "mono");
        let rate = u32_at(24);
        assert_eq!(u32_at(28), rate * 2, "byte rate");
        assert_eq!(u16_at(32), 2, "block align");
        assert_eq!(u16_at(34), 16, "bits");
        assert_eq!(&bytes[36..40], b"data");
        assert_eq!(u32_at(40) as usize, bytes.len() - 44, "data size");
        let samples = bytes[44..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| i16::from_le_bytes(*c))
            .collect();
        (rate, samples)
    }

    #[test]
    fn the_header_describes_16_bit_mono_pcm() {
        let h = wav_header(48000, 1000);
        assert_eq!(&h[0..4], b"RIFF");
        assert_eq!(u32::from_le_bytes(h[4..8].try_into().unwrap()), 1036);
        assert_eq!(u32::from_le_bytes(h[24..28].try_into().unwrap()), 48000);
        assert_eq!(u32::from_le_bytes(h[28..32].try_into().unwrap()), 96000);
        assert_eq!(u32::from_le_bytes(h[40..44].try_into().unwrap()), 1000);
    }

    #[test]
    fn frames_mix_the_far_end_with_what_is_sent() {
        let path = temp_wav("mix");
        let rec = CallRecorder::create(&path, 8000).unwrap();
        rec.push_rx(&[100; 160]);
        rec.write_frame(&[1000; 160]);
        // No far-end audio for this frame: what was sent alone.
        rec.write_frame(&[-30000; 160]);
        rec.push_rx(&[-30000; 160]);
        rec.write_frame(&[-30000; 160]); // clamps
        rec.finish().unwrap();
        // Finished: further audio is ignored and finishing again is fine.
        rec.write_frame(&[5; 160]);
        rec.finish().unwrap();

        let (rate, samples) = read_wav(&path);
        assert_eq!(rate, 8000);
        assert_eq!(samples.len(), 480);
        assert!(samples[..160].iter().all(|&s| s == 1100));
        assert!(samples[160..320].iter().all(|&s| s == -30000));
        assert!(samples[320..].iter().all(|&s| s == i16::MIN));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn an_empty_recording_is_still_a_valid_file() {
        let path = temp_wav("empty");
        CallRecorder::create(&path, 8000).unwrap().finish().unwrap();
        let (_, samples) = read_wav(&path);
        assert!(samples.is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_recorder_dropped_unfinished_still_leaves_a_valid_file() {
        let path = temp_wav("drop");
        {
            let rec = CallRecorder::create(&path, 48000).unwrap();
            rec.write_frame(&[7; 960]);
        }
        let (rate, samples) = read_wav(&path);
        assert_eq!((rate, samples.len()), (48000, 960));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_path_that_cannot_be_created_is_an_error() {
        assert!(CallRecorder::create("/nonexistent-dir/x/y.wav", 8000).is_err());
    }

    struct Mic;
    impl PlatformAudioBridge for Mic {
        fn on_playback_audio(&self, _: Vec<i16>, _: u32) {}
        fn on_capture_audio(&self, _: u32, frame_size: u32) -> Vec<i16> {
            vec![2000; frame_size as usize]
        }
    }

    fn pcmu_packet(seq: u16, level: i16) -> Vec<u8> {
        let mut pkt =
            rtp_engine::rtp::RtpHeader::new(0, seq, u32::from(seq) * 160, 0x77).to_bytes();
        let mut enc = rtp_engine::codec::create_encoder(rtp_engine::CodecType::Pcmu).unwrap();
        enc.encode(&[level; 160], &mut pkt);
        pkt
    }

    fn frame_levels(samples: &[i16], n: usize) -> Vec<i32> {
        samples
            .chunks(n)
            .map(|c| c.iter().map(|&s| i32::from(s)).sum::<i32>() / c.len() as i32)
            .collect()
    }

    fn near(level: i32, want: i32) -> bool {
        (level - want).abs() <= want / 20 + 40
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_live_session_records_both_ends_mixed() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let session = MobileMediaSession::new(peer.local_addr().unwrap(), AudioCodec::Pcmu)
            .await
            .unwrap();
        let path = temp_wav("live");
        let rec = Arc::new(CallRecorder::create(&path, session.sample_rate()).unwrap());
        session.set_recorder(Some(Arc::clone(&rec)));
        session.start_with_bridge(Arc::new(Mic));
        let to: SocketAddr = format!("127.0.0.1:{}", session.local_port())
            .parse()
            .unwrap();
        for seq in 0..25 {
            peer.send_to(&pcmu_packet(seq, 1000), to).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        session.set_recorder(None);
        session.stop();
        rec.finish().unwrap();

        let (rate, samples) = read_wav(&path);
        assert_eq!(rate, 8000);
        assert!(samples.len() >= 160 * 10, "{} samples", samples.len());
        let levels = frame_levels(&samples, 160);
        assert!(levels.iter().any(|&l| near(l, 3000)), "{levels:?}");
        let _ = std::fs::remove_file(path);
    }

    fn tone_energy(frame: &[i16]) -> f64 {
        frame
            .iter()
            .map(|&s| f64::from(s) * f64::from(s))
            .sum::<f64>()
            / frame.len().max(1) as f64
    }

    #[test]
    fn a_single_consent_tone_is_one_burst_of_the_right_length_and_level() {
        let mut tone = ConsentTone::new(0);
        let mut frames = Vec::new();
        let mut finished_at = None;
        for n in 0..50 {
            let mut frame = vec![0i16; 160];
            if tone.mix(&mut frame, 8000) && finished_at.is_none() {
                finished_at = Some(n);
            }
            frames.push(frame);
        }
        // 200 ms at 8 kHz is 1600 samples: ten 20 ms frames, then silence.
        assert_eq!(finished_at, Some(9));
        let loud: Vec<usize> = frames
            .iter()
            .enumerate()
            .filter(|(_, f)| f.iter().any(|&s| s != 0))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(loud, (0..10).collect::<Vec<_>>());
        let peak = frames
            .iter()
            .flatten()
            .map(|&s| i32::from(s).abs())
            .max()
            .unwrap();
        assert!((5000..=5900).contains(&peak), "peak {peak}");
        // It fades in and out: the first and last samples are near zero.
        assert!(frames[0][0].abs() < 100);
        assert!(frames[9][159].abs() < 400);
    }

    #[test]
    fn a_repeating_consent_tone_comes_back_every_period_and_never_finishes() {
        let mut tone = ConsentTone::new(5);
        let mut loud_seconds = Vec::new();
        for n in 0..(50 * 16) {
            let mut frame = vec![0i16; 160];
            assert!(!tone.mix(&mut frame, 8000), "a repeating tone finished");
            if tone_energy(&frame) > 0.0 {
                loud_seconds.push((n * 20) / 1000);
            }
        }
        loud_seconds.dedup();
        assert_eq!(loud_seconds, [0, 5, 10, 15]);
    }

    #[test]
    fn a_repeat_faster_than_the_floor_is_raised_to_it() {
        assert_eq!(
            ConsentTone::new(1),
            ConsentTone::new(CONSENT_TONE_MIN_REPEAT_SECS)
        );
        assert_eq!(
            ConsentTone::new(0),
            ConsentTone {
                repeat_secs: 0,
                position: 0
            }
        );
    }

    #[test]
    fn the_consent_tone_adds_to_audio_and_clamps() {
        let mut tone = ConsentTone::new(0);
        let mut loud = vec![i16::MAX; 160];
        tone.mix(&mut loud, 8000);
        assert!(loud.iter().all(|&s| s > 20_000), "the sum wrapped");
        let mut quiet = vec![1000i16; 160];
        ConsentTone::new(0).mix(&mut quiet, 8000);
        assert!(quiet.iter().any(|&s| s > 1500) && quiet.iter().any(|&s| s < 500));
    }

    #[test]
    fn the_consent_tone_follows_the_codec_rate() {
        // 48 kHz (Opus): the same 200 ms, so 9600 samples.
        let mut tone = ConsentTone::new(0);
        let mut done_after = 0;
        for n in 0..20 {
            let mut frame = vec![0i16; 960];
            if tone.mix(&mut frame, 48000) {
                done_after = n + 1;
                break;
            }
        }
        assert_eq!(done_after, 10);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_live_session_sends_and_records_the_consent_tone_even_when_muted() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let session = MobileMediaSession::new(peer.local_addr().unwrap(), AudioCodec::Pcmu)
            .await
            .unwrap();
        let path = temp_wav("tone");
        let rec = Arc::new(CallRecorder::create(&path, session.sample_rate()).unwrap());
        session.set_recorder(Some(Arc::clone(&rec)));
        session.set_mute(true);
        session.set_consent_tone(Some(0));
        session.start_with_bridge(Arc::new(Mic));
        let to: SocketAddr = format!("127.0.0.1:{}", session.local_port())
            .parse()
            .unwrap();
        // Keep the far end sending so the TX loop has a remote, and read what
        // the session sends back.
        let mut sent = Vec::new();
        let mut buf = [0u8; 2048];
        for seq in 0..40u16 {
            peer.send_to(&pcmu_packet(seq, 0), to).await.unwrap();
            while let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(5), peer.recv_from(&mut buf)).await
            {
                if n > 12 {
                    let mut dec =
                        rtp_engine::codec::create_decoder(rtp_engine::CodecType::Pcmu).unwrap();
                    let mut out = vec![0i16; 160];
                    dec.decode(&buf[12..n], &mut out);
                    sent.push(out);
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        session.set_recorder(None);
        session.stop();
        rec.finish().unwrap();

        // Muted, so the microphone is silence: whatever is loud is the tone.
        assert!(
            sent.iter().filter(|f| tone_energy(f) > 1.0e6).count() >= 3,
            "the far end heard no tone"
        );
        assert!(
            sent.iter().rev().take(5).all(|f| tone_energy(f) < 1.0e4),
            "the single tone did not stop"
        );
        let (_, samples) = read_wav(&path);
        assert!(
            samples.iter().any(|&s| s.abs() > 3000),
            "the recording has no tone"
        );
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recording_a_conferenced_call_includes_the_other_far_end() {
        let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = MobileMediaSession::new(peer_a.local_addr().unwrap(), AudioCodec::Pcmu)
            .await
            .unwrap();
        let b = MobileMediaSession::new(peer_b.local_addr().unwrap(), AudioCodec::Pcmu)
            .await
            .unwrap();
        MobileMediaSession::join_conference(&a, &b);
        // Record each leg: both must hold mic + A + B.
        let (path_a, path_b) = (temp_wav("conf-a"), temp_wav("conf-b"));
        let rec_a = Arc::new(CallRecorder::create(&path_a, 8000).unwrap());
        let rec_b = Arc::new(CallRecorder::create(&path_b, 8000).unwrap());
        a.set_recorder(Some(Arc::clone(&rec_a)));
        b.set_recorder(Some(Arc::clone(&rec_b)));
        let mic = Arc::new(Mic);
        a.start_with_bridge(mic.clone());
        b.start_with_bridge(mic);
        let to_a: SocketAddr = format!("127.0.0.1:{}", a.local_port()).parse().unwrap();
        let to_b: SocketAddr = format!("127.0.0.1:{}", b.local_port()).parse().unwrap();
        for seq in 0..40 {
            peer_a.send_to(&pcmu_packet(seq, 1000), to_a).await.unwrap();
            peer_b.send_to(&pcmu_packet(seq, 4000), to_b).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        a.stop();
        b.stop();
        rec_a.finish().unwrap();
        rec_b.finish().unwrap();
        for path in [path_a, path_b] {
            let (_, samples) = read_wav(&path);
            let levels = frame_levels(&samples, 160);
            assert!(levels.iter().any(|&l| near(l, 7000)), "{path}: {levels:?}");
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Opus goes through the same `rtp_engine::codec` factory the media pipeline
/// uses, exercising the Rust Opus backend on each target that runs this test.
#[cfg(test)]
mod opus_codec_tests {
    use rtp_engine::codec::{create_decoder, create_encoder};
    use rtp_engine::CodecType;

    /// One 20 ms frame of a 1 kHz tone at 48 kHz.
    fn tone_frame(frame: usize) -> Vec<i16> {
        (0..960)
            .map(|i| {
                let t = (frame * 960 + i) as f64 / 48_000.0;
                (8000.0 * (2.0 * std::f64::consts::PI * 1000.0 * t).sin()) as i16
            })
            .collect()
    }

    fn rms(pcm: &[i16]) -> f64 {
        (pcm.iter().map(|&s| f64::from(s).powi(2)).sum::<f64>() / pcm.len() as f64).sqrt()
    }

    #[test]
    fn opus_round_trips_a_tone_through_the_engine_codecs() {
        let mut enc = create_encoder(CodecType::Opus).expect("Opus encoder");
        let mut dec = create_decoder(CodecType::Opus).expect("Opus decoder");
        let input_rms = rms(&tone_frame(0));
        for frame in 0..10 {
            let mut packet = Vec::new();
            enc.encode(&tone_frame(frame), &mut packet);
            assert!(
                !packet.is_empty() && packet.len() < 400,
                "frame {frame}: unexpected Opus packet of {} bytes",
                packet.len()
            );
            let mut pcm = Vec::new();
            dec.decode(&packet, &mut pcm);
            assert_eq!(pcm.len(), 960, "frame {frame}: one 20 ms frame decoded");
            // Past the codec's start-up, the tone comes back at a similar level.
            if frame >= 5 {
                let ratio = rms(&pcm) / input_rms;
                assert!(
                    (0.5..1.5).contains(&ratio),
                    "frame {frame}: decoded level {ratio:.2}x the input"
                );
            }
        }
    }
}

/// Regression: an outgoing call to the PBX, which answers SDES, played noise
/// (carrier calls from the Android app, 2026-11-26). The receive loop
/// authenticated and decrypted each packet, then handed the decoder the bytes
/// of the original datagram: ciphertext, with the 10-byte tag on the end.
/// Incoming calls were unaffected because their answer carried no crypto.
#[cfg(test)]
mod srtp_receive_tests {
    use super::*;
    use std::time::Duration;

    #[derive(Default)]
    struct Collect(Mutex<Vec<Vec<i16>>>);

    impl PlatformAudioBridge for Collect {
        fn on_playback_audio(&self, samples: Vec<i16>, _sample_rate: u32) {
            self.0.lock().unwrap().push(samples);
        }

        fn on_capture_audio(&self, _sample_rate: u32, frame_size: u32) -> Vec<i16> {
            vec![0; frame_size as usize]
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_srtp_call_plays_the_decrypted_audio() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let session = MobileMediaSession::new(peer.local_addr().expect("addr"), AudioCodec::Pcmu)
            .await
            .expect("media session");
        let port = session.local_port();

        let (_ctx, ours) = rtp_engine::srtp::SrtpContext::generate().expect("key");
        let (mut theirs_ctx, theirs) = rtp_engine::srtp::SrtpContext::generate().expect("key");
        session.set_srtp_keys(&ours, &theirs).expect("keys");
        let bridge = Arc::new(Collect::default());
        session.start_with_bridge(bridge.clone());

        // A recognisable payload: 160 distinct µ-law bytes.
        let payload: Vec<u8> = (0..160_u32).map(|i| (i * 7 % 251) as u8).collect();
        let mut expected = Vec::new();
        rtp_engine::codec::create_decoder(rtp_engine::CodecType::Pcmu)
            .expect("decoder")
            .decode(&payload, &mut expected);

        let target: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
        for seq in 0..10_u16 {
            let mut pkt = vec![0x80, 0];
            pkt.extend_from_slice(&seq.to_be_bytes());
            pkt.extend_from_slice(&(u32::from(seq) * 160).to_be_bytes());
            pkt.extend_from_slice(&0x1234_5678_u32.to_be_bytes());
            pkt.extend_from_slice(&payload);
            let sealed = theirs_ctx.protect_rtp(&pkt).expect("protect");
            peer.send_to(&sealed, target).await.expect("send");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        session.stop();

        let played = bridge.0.lock().unwrap();
        assert!(!played.is_empty(), "nothing reached the speaker");
        assert!(
            played.iter().all(|frame| *frame == expected),
            "playback is not the peer's audio"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn encrypted_opus_recovers_one_gap_and_does_not_replay_a_late_frame() {
        use rtp_engine::codec::{AudioDecoder, AudioEncoder, OpusDecoder, OpusEncoder};
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let session = MobileMediaSession::new(peer.local_addr().unwrap(), AudioCodec::Opus)
            .await
            .unwrap();
        let target = ("127.0.0.1", session.local_port());
        let (_, ours) = rtp_engine::srtp::SrtpContext::generate().unwrap();
        let (mut sender, theirs) = rtp_engine::srtp::SrtpContext::generate().unwrap();
        session.set_srtp_keys(&ours, &theirs).unwrap();
        let mut enc = OpusEncoder::new().unwrap();
        let mut dec = OpusDecoder::new().unwrap();
        let mut packets = Vec::new();
        let mut expected = Vec::new();
        for seq in 0..12u16 {
            let mut payload = vec![];
            let input: Vec<_> = (0..960)
                .map(|i| (10000. * ((i + usize::from(seq) * 960) as f64 * 0.023).sin()) as i16)
                .collect();
            assert_eq!(enc.encode(&input, &mut payload), 960);
            let mut pkt = vec![0x80, AudioCodec::Opus.payload_type()];
            pkt.extend(seq.to_be_bytes());
            pkt.extend((u32::from(seq) * 960).to_be_bytes());
            pkt.extend(42u32.to_be_bytes());
            pkt.extend(&payload);
            packets.push(sender.protect_rtp(&pkt).unwrap());
            if seq == 7 {
                continue;
            }
            if seq == 8 {
                let mut recovered = vec![];
                dec.conceal_loss(960, Some(&payload), &mut recovered);
                expected.push(recovered);
            }
            let mut primary = vec![];
            dec.decode(&payload, &mut primary);
            expected.push(primary);
        }
        let bridge = Arc::new(Collect::default());
        session.start_with_bridge(bridge.clone());
        packets.swap(7, 8);
        for pkt in packets {
            peer.send_to(&pkt, target).await.unwrap();
        }
        for _ in 0..100 {
            if bridge.0.lock().unwrap().len() >= expected.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        session.stop();
        let played = bridge.0.lock().unwrap();
        assert_eq!(played.len(), expected.len());
        for (i, (audio, reference)) in played.iter().zip(expected).enumerate() {
            assert!(audio == &reference, "incorrect audio at frame {i}");
        }
    }

    #[tokio::test]
    async fn the_answers_codec_replaces_the_first_preference() {
        let placeholder: SocketAddr = "0.0.0.0:0".parse().expect("addr");
        let session = MobileMediaSession::new(placeholder, AudioCodec::Opus)
            .await
            .expect("media session");
        let answer = "v=0\r\nc=IN IP4 198.51.100.1\r\nm=audio 20000 RTP/SAVP 0 101\r\n\
                      a=rtpmap:0 PCMU/8000\r\n";
        let (_, answered) = parse_sdp_remote(answer).expect("answer");
        session.set_codec(answered);
        assert_eq!(session.codec_name(), "PCMU");
        assert_eq!(session.sample_rate(), 8000);
    }
}

#[cfg(test)]
mod dtmf_tests {
    use super::*;

    const TX_KEY: &str = "WVNfX19zZWNyZXRfa2V5XzEyMzQ1Njc4OTAxMjM0NQ==";
    const RX_KEY: &str = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNA==";

    async fn session(codec: AudioCodec) -> MobileMediaSession {
        let placeholder: SocketAddr = "198.51.100.1:20000".parse().expect("addr");
        MobileMediaSession::new(placeholder, codec)
            .await
            .expect("media session")
    }

    /// The far end's view: it opens what we send with our (local) key.
    fn far_end() -> rtp_engine::srtp::SrtpContext {
        rtp_engine::srtp::SrtpContext::from_base64(TX_KEY).expect("key")
    }

    fn seq(p: &[u8]) -> u16 {
        u16::from_be_bytes([p[2], p[3]])
    }

    /// On an SRTP call a digit is protected like the audio (distinct send and
    /// receive keys): it opens with the send key, which a clear 16-byte packet
    /// cannot (the relay logged "SRTP packet too short" and dropped each).
    #[tokio::test]
    async fn a_digit_on_an_srtp_call_is_encrypted() {
        let s = session(AudioCodec::Pcmu).await;
        s.set_srtp_keys(TX_KEY, RX_KEY).expect("srtp");
        let packets = s.dtmf_packets("5").expect("a digit");
        let mut far = far_end();
        for p in &packets {
            let clear = far.unprotect_rtp(p).expect("opens with the send key");
            assert_eq!(clear[1] & 0x7F, 101);
            assert_eq!(clear[12], 5);
        }
    }

    /// Marker on the first packet only, durations 20/40/60 ms in the event
    /// clock, the end bit on the last three (the end sent three times).
    #[tokio::test]
    async fn a_digit_has_marker_durations_and_three_end_packets() {
        let s = session(AudioCodec::Pcmu).await;
        let packets = s.dtmf_packets("#").expect("a digit");
        assert_eq!(packets.len(), 5);
        let marks: Vec<bool> = packets.iter().map(|p| p[1] & 0x80 != 0).collect();
        assert_eq!(marks, [true, false, false, false, false]);
        let durations: Vec<u16> = packets
            .iter()
            .map(|p| u16::from_be_bytes([p[14], p[15]]))
            .collect();
        assert_eq!(durations, [160, 320, 480, 480, 480]);
        let ends: Vec<bool> = packets.iter().map(|p| p[13] & 0x80 != 0).collect();
        assert_eq!(ends, [false, false, true, true, true]);
        assert!(packets.iter().all(|p| p[12] == 11));
    }

    /// The digit continues the audio stream: its SSRC, the next sequence
    /// numbers, one timestamp for the whole event.
    #[tokio::test]
    async fn a_digit_continues_the_audio_stream() {
        let s = session(AudioCodec::Pcmu).await;
        s.tx_seq.store(1000, Ordering::Relaxed);
        s.tx_ts.store(48_000, Ordering::Relaxed);
        let packets = s.dtmf_packets("1").expect("a digit");
        let seqs: Vec<u16> = packets.iter().map(|p| seq(p)).collect();
        assert_eq!(seqs, [1000, 1001, 1002, 1003, 1004]);
        assert_eq!(s.tx_seq.load(Ordering::Relaxed), 1005);
        for p in &packets {
            assert_eq!(u32::from_be_bytes([p[8], p[9], p[10], p[11]]), s.ssrc);
            assert_eq!(u32::from_be_bytes([p[4], p[5], p[6], p[7]]), 48_000);
        }
    }

    /// Opus: the event's timestamp is on the audio clock (48 kHz, unscaled:
    /// scaling it down put it behind the audio of the same SSRC), and the
    /// durations in the negotiated event clock.
    #[tokio::test]
    async fn an_opus_digit_keeps_the_audio_clock_and_counts_in_the_event_clock() {
        let s = session(AudioCodec::Opus).await;
        s.set_dtmf_pt_from_sdp(
            "v=0\r\nm=audio 20000 RTP/AVP 111 96 97\r\na=rtpmap:111 opus/48000/2\r\n\
             a=rtpmap:96 telephone-event/8000\r\na=rtpmap:97 telephone-event/48000\r\n",
        );
        s.tx_ts.store(480_000, Ordering::Relaxed);
        let packets = s.dtmf_packets("7").expect("a digit");
        assert!(packets.iter().all(|p| p[1] & 0x7F == 97), "the 48 kHz type");
        assert!(packets
            .iter()
            .all(|p| u32::from_be_bytes([p[4], p[5], p[6], p[7]]) == 480_000));
        assert_eq!(u16::from_be_bytes([packets[0][14], packets[0][15]]), 960);
        assert_eq!(u16::from_be_bytes([packets[2][14], packets[2][15]]), 2880);

        // With only the 8 kHz type negotiated: same timestamp, 8 kHz durations.
        let s = session(AudioCodec::Opus).await;
        s.set_dtmf_pt_from_sdp(
            "m=audio 20000 RTP/AVP 111 96\r\na=rtpmap:96 telephone-event/8000\r\n",
        );
        s.tx_ts.store(480_000, Ordering::Relaxed);
        let packets = s.dtmf_packets("7").expect("a digit");
        assert_eq!(
            u32::from_be_bytes([packets[0][4], packets[0][5], packets[0][6], packets[0][7]]),
            480_000
        );
        assert_eq!(u16::from_be_bytes([packets[0][14], packets[0][15]]), 160);
    }

    /// Packets are protected in the order their sequence numbers were taken,
    /// across the 16-bit rollover, and the far end opens every one in order.
    #[tokio::test]
    async fn a_digit_across_the_sequence_rollover_opens_in_order() {
        let s = session(AudioCodec::Pcmu).await;
        s.set_srtp_keys(TX_KEY, RX_KEY).expect("srtp");
        s.tx_seq.store(65_533, Ordering::Relaxed);
        let packets = s.dtmf_packets("3").expect("a digit");
        let mut far = far_end();
        let seqs: Vec<u16> = packets
            .iter()
            .map(|p| {
                far.unprotect_rtp(p).expect("opens");
                seq(p)
            })
            .collect();
        assert_eq!(seqs, [65_533, 65_534, 65_535, 0, 1]);
    }

    /// The digit goes out on the telephone-event type the peer's SDP named.
    #[tokio::test]
    async fn a_digit_uses_the_negotiated_payload_type() {
        let s = session(AudioCodec::Pcmu).await;
        s.set_dtmf_pt_from_sdp(
            "v=0\r\nm=audio 20000 RTP/AVP 0 96\r\na=rtpmap:0 PCMU/8000\r\n\
             a=rtpmap:96 telephone-event/8000\r\n",
        );
        let packets = s.dtmf_packets("#").expect("a digit");
        assert!(packets.iter().all(|p| p[1] & 0x7F == 96));
    }

    #[test]
    fn the_telephone_event_types_are_read_from_the_audio_section_only() {
        assert_eq!(
            parse_telephone_events(
                "m=audio 1 RTP/AVP 127\r\na=rtpmap:127 telephone-event/8000\r\n"
            ),
            [(127, 8000)]
        );
        assert_eq!(
            parse_telephone_events(
                "m=audio 1 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n\
                 m=video 2 RTP/AVP 100\r\na=rtpmap:100 telephone-event/8000\r\n"
            ),
            []
        );
        assert_eq!(
            parse_telephone_events("m=audio 1 RTP/AVP 0\r\na=rtpmap:300 telephone-event/8000\r\n"),
            []
        );
        assert_eq!(
            parse_telephone_events(
                "m=audio 1 RTP/AVP 0\r\na=rtpmap:96 telephone-event/8000\r\na=rtpmap:97 TELEPHONE-EVENT/48000/1\r\n"
            ),
            [(96, 8000), (97, 48000)]
        );
    }

    /// The answer echoes the offered type and the RX loop's skip follows it.
    #[test]
    fn the_answer_echoes_the_offered_event_type() {
        let sdp = build_sdp_answer(
            10000,
            "203.0.113.5",
            AudioCodec::Pcmu,
            None,
            Some((96, 8000)),
        );
        assert!(sdp.contains("m=audio 10000 RTP/AVP 0 96\r\n"), "{sdp}");
        assert!(sdp.contains("a=rtpmap:96 telephone-event/8000"), "{sdp}");
        assert!(!sdp.contains("101"), "{sdp}");
        let none = build_sdp_answer(10000, "203.0.113.5", AudioCodec::Pcmu, None, None);
        assert!(!none.contains("telephone-event"), "{none}");
    }

    /// A digit queued twice goes out whole and in order: the second one's
    /// sequence numbers follow the first's.
    #[tokio::test]
    async fn digits_are_numbered_in_press_order() {
        let s = session(AudioCodec::Pcmu).await;
        s.tx_seq.store(10, Ordering::Relaxed);
        let first = s.dtmf_packets("1").expect("1");
        let second = s.dtmf_packets("2").expect("2");
        assert_eq!(seq(&first[4]) + 1, seq(&second[0]));
    }
}

/// Handover cues and the network-change rebind: the reconnecting beep, the
/// connecting tick and the handoff chirp; `Recovery` and the RX loop's
/// silence watch; rebind passes.
#[cfg(test)]
mod handover_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// (start, end) sample ranges where `pcm` is not silent.
    fn bursts(pcm: &[i16]) -> Vec<(usize, usize)> {
        let mut out: Vec<(usize, usize)> = Vec::new();
        for (i, s) in pcm.iter().enumerate() {
            if *s != 0 {
                match out.last_mut() {
                    // A sine crosses zero; gaps of a few samples are one burst.
                    Some((_, end)) if i <= *end + 8 => *end = i + 1,
                    _ => out.push((i, i + 1)),
                }
            }
        }
        out
    }

    fn peak(pcm: &[i16]) -> i32 {
        pcm.iter().map(|s| i32::from(*s).abs()).max().unwrap_or(0)
    }

    /// Frequency from zero crossings.
    fn hz(pcm: &[i16], rate: u32) -> f64 {
        let crossings = pcm.windows(2).filter(|w| (w[0] < 0) != (w[1] < 0)).count();
        crossings as f64 / 2.0 / (pcm.len() as f64 / f64::from(rate))
    }

    fn near(got: f64, want: f64, tolerance: f64) -> bool {
        (got - want).abs() <= tolerance
    }

    #[test]
    fn the_reconnecting_beep_is_soft_440_hz_120_ms_once_a_second() {
        let mut cue = LocalCue::reconnecting();
        // Two seconds, in 20 ms frames, at 8 kHz.
        let pcm: Vec<i16> = (0..100).flat_map(|_| cue.frame(160, 8000)).collect();
        let b = bursts(&pcm);
        assert_eq!(b.len(), 2, "{b:?}");
        for (start, end) in &b {
            assert!(near((end - start) as f64, 960.0, 16.0), "{b:?}");
        }
        assert!(near(b[1].0 as f64 - b[0].0 as f64, 8000.0, 16.0), "{b:?}");
        let p = peak(&pcm);
        // About -24 dBFS: 2068 of 32767.
        assert!((1900..=2068).contains(&p), "{p}");
        assert!(near(hz(&pcm[b[0].0..b[0].1], 8000), 440.0, 25.0));
    }

    #[test]
    fn the_cue_follows_the_codec_rate() {
        let mut cue = LocalCue::reconnecting();
        let pcm: Vec<i16> = (0..50).flat_map(|_| cue.frame(960, 48000)).collect();
        let b = bursts(&pcm);
        assert_eq!(b.len(), 1);
        assert!(near((b[0].1 - b[0].0) as f64, 5760.0, 60.0), "{b:?}");
        assert!(near(hz(&pcm[b[0].0..b[0].1], 48000), 440.0, 15.0));
    }

    #[test]
    fn the_connecting_tick_is_short_and_frequent() {
        let mut cue = LocalCue::connecting();
        let pcm: Vec<i16> = (0..60).flat_map(|_| cue.frame(160, 8000)).collect();
        let b = bursts(&pcm);
        assert_eq!(b.len(), 2, "{b:?}");
        assert!(near((b[0].1 - b[0].0) as f64, 320.0, 16.0), "{b:?}");
        assert!(near(b[1].0 as f64 - b[0].0 as f64, 4800.0, 16.0), "{b:?}");
        assert!(peak(&pcm) <= 2068);
    }

    #[test]
    fn the_handoff_chirp_is_two_rising_tones_in_300_ms() {
        let pcm = handoff_chirp(8000);
        assert_eq!(pcm.len(), 2400);
        let b = bursts(&pcm);
        assert_eq!(b.len(), 2, "{b:?}");
        let first = hz(&pcm[b[0].0..b[0].1], 8000);
        let second = hz(&pcm[b[1].0..b[1].1], 8000);
        assert!(near(first, 660.0, 30.0), "{first}");
        assert!(near(second, 990.0, 40.0), "{second}");
        assert!(b[1].0 > b[0].1, "a gap between the tones");
        let p = peak(&pcm);
        assert!((3000..=3277).contains(&p), "{p}");
        // Faded in, so the first sample does not click.
        assert_eq!(pcm[0], 0);
        assert_eq!(handoff_chirp(48000).len(), 14400);
    }

    fn recovery() -> (Recovery, Arc<Mutex<Vec<bool>>>) {
        let recovery = Recovery::new(Arc::new(AtomicBool::new(true)));
        let heard = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&heard);
        *locked(&recovery.listener) = Some(Arc::new(move |on| sink.lock().unwrap().push(on)));
        (recovery, heard)
    }

    #[test]
    fn recovering_is_reported_once_each_way_and_beeps_meanwhile() {
        let (r, heard) = recovery();
        assert!(r.cue_frame(160, 8000).is_none());
        r.begin();
        r.begin();
        assert!(r.is_recovering());
        let frame = r.cue_frame(160, 8000).expect("beeping");
        assert!(peak(&frame) > 1000);
        r.clear();
        r.clear();
        assert!(!r.is_recovering());
        assert!(r.cue_frame(160, 8000).is_none());
        assert_eq!(*heard.lock().unwrap(), [true, false]);
    }

    #[test]
    fn the_connecting_tick_is_not_reported_and_ends_at_the_first_packet() {
        let (r, heard) = recovery();
        r.connecting();
        assert!(!r.is_recovering());
        assert!(r.cue_frame(160, 8000).is_some());
        r.clear();
        assert!(r.cue_frame(160, 8000).is_none());
        assert!(heard.lock().unwrap().is_empty());
    }

    /// Everything the slot plays from now on, 20 ms frames at 8 kHz, up to
    /// two seconds.
    fn drain(r: &Recovery) -> Vec<i16> {
        let mut out = Vec::new();
        for _ in 0..100 {
            match r.cue_frame(160, 8000) {
                Some(frame) => out.extend(frame),
                None => break,
            }
        }
        out
    }

    #[test]
    fn a_pulled_call_chirps_once_when_its_audio_arrives() {
        let (r, heard) = recovery();
        r.connecting();
        assert!(r.cue_frame(160, 8000).is_some());
        r.heard();
        // More packets while the chirp plays do not cut it short.
        r.heard();
        let pcm = drain(&r);
        assert_eq!(pcm.len(), 2400, "300 ms, then nothing");
        assert_eq!(bursts(&pcm).len(), 2);
        assert!(r.cue_frame(160, 8000).is_none());
        r.heard();
        assert!(r.cue_frame(160, 8000).is_none(), "only once");
        assert!(heard.lock().unwrap().is_empty());
    }

    #[test]
    fn a_network_move_chirps_when_its_audio_returns_and_silence_alone_does_not() {
        let (r, heard) = recovery();
        r.begin_moving();
        r.heard();
        assert!(!r.is_recovering());
        assert_eq!(drain(&r).len(), 2400);
        assert_eq!(*heard.lock().unwrap(), [true, false]);

        // Recovering from silence (no move): the beep stops, no chirp.
        r.begin();
        r.heard();
        assert!(r.cue_frame(160, 8000).is_none());
    }

    #[test]
    fn a_call_moved_here_is_silent_until_its_audio_then_chirps() {
        let (r, heard) = recovery();
        r.arm_landing();
        assert!(r.cue_frame(160, 8000).is_none(), "nothing before the audio");
        r.heard();
        assert_eq!(drain(&r).len(), 2400);
        assert!(heard.lock().unwrap().is_empty());
    }

    #[test]
    fn hold_cuts_the_landed_chirp_and_the_landing() {
        let (r, _) = recovery();
        r.connecting();
        r.heard();
        assert!(r.cue_frame(160, 8000).is_some());
        r.clear();
        assert!(r.cue_frame(160, 8000).is_none());

        r.connecting();
        r.clear();
        r.heard();
        assert!(
            r.cue_frame(160, 8000).is_none(),
            "landing forgotten on hold"
        );
    }

    #[test]
    fn a_stopped_session_reports_nothing() {
        let running = Arc::new(AtomicBool::new(false));
        let r = Recovery::new(running);
        let heard = Arc::new(Mutex::new(0));
        let sink = Arc::clone(&heard);
        *locked(&r.listener) = Some(Arc::new(move |_| *sink.lock().unwrap() += 1));
        r.begin();
        r.clear();
        assert_eq!(*heard.lock().unwrap(), 0);
    }

    #[test]
    fn silence_counts_only_after_audio_and_never_while_held() {
        let (r, heard) = recovery();
        let mut watch = SilenceWatch::new(r.clone());
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        // Nothing heard yet: a call that has not started is not recovering.
        watch.tick(false, at(5000));
        assert!(!r.is_recovering());

        watch.heard(at(5000));
        watch.tick(false, at(7900));
        assert!(!r.is_recovering(), "under three seconds");
        watch.tick(false, at(8100));
        assert!(r.is_recovering(), "over three seconds");
        watch.heard(at(8200));
        assert!(!r.is_recovering());

        // Held for a long time, then resumed: counting starts again.
        watch.tick(true, at(9000));
        watch.tick(true, at(20_000));
        assert!(!r.is_recovering());
        watch.tick(false, at(20_000));
        watch.tick(false, at(22_900));
        assert!(!r.is_recovering());
        watch.tick(false, at(23_100));
        assert!(r.is_recovering());
        assert_eq!(*heard.lock().unwrap(), [true, false, true]);
    }

    #[tokio::test]
    async fn a_later_pass_supersedes_an_earlier_one() {
        let passes = RebindPasses::default();
        let mut first = passes.begin();
        assert!(!first.superseded());
        let pending = std::future::pending::<()>();
        let waiting = tokio::spawn(async move {
            let out = first.unless_superseded(pending).await;
            (out, first.superseded())
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut second = passes.begin();
        let (out, superseded) = waiting.await.unwrap();
        assert!(out.is_none(), "the earlier pass gives up its work");
        assert!(superseded);
        assert_eq!(second.unless_superseded(async { 7 }).await, Some(7));
    }

    fn ulaw_silent(levels: &[i16]) -> bool {
        levels.iter().all(|s| s.unsigned_abs() < 64)
    }

    /// Speaker frames and mic: the mic is silent, the speaker is recorded.
    #[derive(Default)]
    struct Ears {
        played: Mutex<Vec<Vec<i16>>>,
    }

    impl PlatformAudioBridge for Ears {
        fn on_playback_audio(&self, samples: Vec<i16>, _: u32) {
            self.played.lock().unwrap().push(samples);
        }
        fn on_capture_audio(&self, _: u32, frame_size: u32) -> Vec<i16> {
            vec![0; frame_size as usize]
        }
    }

    impl Ears {
        fn loud_frames(&self) -> usize {
            self.played
                .lock()
                .unwrap()
                .iter()
                .filter(|f| peak(f) > 1000)
                .count()
        }
    }

    fn pcmu(seq: u16) -> Vec<u8> {
        let mut pkt =
            rtp_engine::rtp::RtpHeader::new(0, seq, u32::from(seq) * 160, 0x77).to_bytes();
        pkt.extend(std::iter::repeat_n(0xFF_u8, 160));
        pkt
    }

    /// The beep plays on the speaker while recovering, and is in neither
    /// the RTP sent nor the recording; the first packet ends it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_beep_is_local_only_and_the_first_packet_ends_it() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let session = MobileMediaSession::new(peer.local_addr().unwrap(), AudioCodec::Pcmu)
            .await
            .unwrap();
        let path = recording_tests::temp_wav("cue");
        let recorder = Arc::new(CallRecorder::create(&path, 8000).unwrap());
        session.set_recorder(Some(Arc::clone(&recorder)));
        let ears = Arc::new(Ears::default());
        session.start_with_bridge(ears.clone());
        let reported = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&reported);
        session.set_recovery_listener(Some(Arc::new(move |on| sink.lock().unwrap().push(on))));

        session.rebinder().begin_recovering();
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert!(session.is_recovering());
        // Two beeps of 120 ms in 1.3 s: about 12 loud 20 ms frames.
        let loud = ears.loud_frames();
        assert!((8..=16).contains(&loud), "{loud}");

        // What was sent meanwhile: silence, every frame.
        let mut dec = rtp_engine::codec::create_decoder(rtp_engine::CodecType::Pcmu).unwrap();
        let mut buf = [0_u8; 2048];
        let mut sent = 0;
        // The sender stays live at 20 ms. A 30 ms gap may never arrive.
        // Sample at most the 65 frames due during the 1.3 s above.
        while sent < 65 {
            let Ok(Ok((len, _))) =
                tokio::time::timeout(Duration::from_millis(30), peer.recv_from(&mut buf)).await
            else {
                break;
            };
            let mut pcm = Vec::new();
            dec.decode(&buf[12..len], &mut pcm);
            assert!(ulaw_silent(&pcm), "the beep went out on the wire");
            sent += 1;
        }
        assert!(sent > 40, "{sent}");

        // Audio from the peer (a packet every 20 ms, as a call sends) ends
        // it, and the landed chirp (300 ms) plays once: the media moved, and
        // its audio is back. The chirp rides on the far end's frames, so
        // the speaker gets one frame per packet, never extra ones.
        let target = SocketAddr::from(([127, 0, 0, 1], session.local_port()));
        let before = ears.loud_frames();
        let sent_packets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sender = {
            let counter = Arc::clone(&sent_packets);
            tokio::spawn(async move {
                // Far longer than the test runs; it is aborted.
                for seq in 1..u16::MAX {
                    peer.send_to(&pcmu(seq), target).await.unwrap();
                    counter.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!session.is_recovering());
        let frames_at = ears.played.lock().unwrap().len();
        let packets_at = sent_packets.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let frames = ears.played.lock().unwrap().len() - frames_at;
        let packets = sent_packets.load(Ordering::SeqCst) - packets_at;
        assert!(
            frames <= packets + 3,
            "{frames} frames played for {packets} packets: the cue was interleaved"
        );
        let after = ears.loud_frames();
        assert!(
            after >= before + 8,
            "the landed chirp played: {before} -> {after}"
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        sender.abort();
        session.stop();
        assert_eq!(ears.loud_frames(), after, "no beep once audio is back");
        assert_eq!(*reported.lock().unwrap(), [true, false]);

        session.set_recorder(None);
        recorder.finish().unwrap();
        let (_, samples) = recording_tests::read_wav(&path);
        assert!(!samples.is_empty());
        assert!(ulaw_silent(&samples), "the beep is not in the recording");
        let _ = std::fs::remove_file(&path);
    }

    /// The RX loop notices audio stopping on a live call, and its return.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn audio_that_stops_for_three_seconds_is_recovering_until_it_returns() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let session = MobileMediaSession::new(peer.local_addr().unwrap(), AudioCodec::Pcmu)
            .await
            .unwrap();
        let ears = Arc::new(Ears::default());
        session.start_with_bridge(ears.clone());
        let target = SocketAddr::from(([127, 0, 0, 1], session.local_port()));
        for seq in 0..10 {
            peer.send_to(&pcmu(seq), target).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!session.is_recovering());
        tokio::time::sleep(Duration::from_millis(3400)).await;
        assert!(session.is_recovering());
        assert!(ears.loud_frames() > 0, "beeping");
        peer.send_to(&pcmu(10), target).await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!session.is_recovering());

        // On hold, nothing arriving is not recovering.
        session.set_hold(true);
        tokio::time::sleep(Duration::from_millis(3400)).await;
        assert!(!session.is_recovering());
        session.stop();
    }

    /// The rebind swaps the socket at once and offers the interface
    /// address: no STUN on the way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rebind_swaps_at_once_and_offers_the_interface_address() {
        let remote = SocketAddr::from(([127, 0, 0, 1], 4000));
        let session = MobileMediaSession::new(remote, AudioCodec::Pcmu)
            .await
            .unwrap();
        let before = session.local_port();
        let started = Instant::now();
        let (port, ip) = session.rebinder().rebind().await.unwrap();
        assert!(started.elapsed() < Duration::from_millis(200));
        assert_ne!(port, before);
        assert_eq!(session.local_port(), port);
        assert_eq!(ip, "127.0.0.1");
    }
}

#[cfg(test)]
mod g722_tests;
