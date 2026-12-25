//! Aria Mobile Core — shared Rust engine for iOS and Android softphone apps.
//!
//! Provides:
//! - Push gateway HTTP client (device registration, call signaling)
//! - SDP generation/parsing for RTP media
//! - RTP media session management (codec encode/decode, SRTP)
//! - UniFFI bindings for Swift (iOS) and Kotlin (Android)

mod audio_filter;
#[cfg(test)]
mod audit_tests;
mod auth;
pub mod dns;
mod events;
mod gateway_client;
mod media;
#[cfg(test)]
mod net_tests;
mod originate;
mod provision;
mod quality;
mod registration;
mod tls;
mod types;
mod video;
pub use video::{offered_video_codecs, VideoCodec, VideoFrame, VideoInfo, VideoSession};

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

pub mod ai;

pub use audio_filter::{AudioFilterHandle, AudioFilterTarget, PcmFilter};
use events::{CallEvents, Dispatcher};
use gateway_client::{OfferError, Route};
pub use media::PlatformAudioBridge;
pub use provision::{
    provision_preview, provision_redeem, ProvisionError, ProvisionPreview, ProvisionedAccount,
};
/// The API's public types (`CallInfo`, `MobileError`, `SipCredentials`, ...),
/// re-exported so Rust crates can use the engine directly, not only through
/// the generated bindings.
pub use types::*;

// The UniFFI-generated scaffolding leaves a blank line after a doc comment,
// which clippy flags. That file is regenerated on every build, so the lint is
// silenced for the generated module only rather than patched by hand.
#[allow(clippy::empty_line_after_doc_comments)]
mod uniffi_scaffolding {
    use super::*;
    uniffi::include_scaffolding!("aria_mobile");
}
pub use uniffi_scaffolding::*;

// ── Global Runtime ──────────────────────────────────────────────────────────

static RUNTIME: once_cell::sync::OnceCell<tokio::runtime::Runtime> =
    once_cell::sync::OnceCell::new();

/// Initialize the tokio async runtime. Call once at app startup.
fn init_runtime() {
    #[cfg(target_os = "android")]
    android_logger::init_once(
        android_logger::Config::default()
            // Debug logs (SIP and gateway detail) only in debug builds.
            .with_max_level(if cfg!(debug_assertions) {
                log::LevelFilter::Debug
            } else {
                log::LevelFilter::Info
            })
            .with_tag("aria_mobile"),
    );

    RUNTIME.get_or_init(new_runtime);
    log::info!("Aria mobile core initialized");
}

/// Shut down the runtime.
fn shutdown_runtime() {
    log::info!("Aria mobile core shutting down");
    // OnceCell doesn't support take, runtime will drop on process exit
}

/// The shared runtime, started on first use if the host did not call
/// `init_runtime()` (an exported method must never panic across the FFI
/// boundary for that).
fn runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(new_runtime)
}

fn new_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("Failed to create tokio runtime")
}

// ── Event Handler ───────────────────────────────────────────────────────────

/// Callback interface implemented by the platform (Swift/Kotlin).
pub trait MobileEventHandler: Send + Sync + 'static {
    fn on_registration_changed(&self, device_id: String, status: String, error: Option<String>);
    fn on_incoming_call(&self, offer: CallOffer);
    fn on_call_state_changed(&self, info: CallInfo);
    fn on_media_stats(&self, call_id: String, stats: MediaStats);
    fn on_error(&self, context: String, message: String);
    fn on_auth_required(&self);
    /// A live call's audio stopped arriving (`true`) or came back (`false`);
    /// see the UDL. A no-op by default, so Rust hosts need not implement it.
    fn on_media_recovering(&self, _call_id: String, _recovering: bool) {}
}

/// Active calls keyed by call_id, shared with the status-poll threads.
type CallMap = Arc<Mutex<HashMap<String, ActiveCallState>>>;

/// The `CallFailed` message of `handle_push_notification` when the call's
/// offer was already gone because the call ended (answered on another
/// device, or the caller gave up) before this device fetched it. `Ended`
/// for `incoming-<call_token>` has then been reported, with the reason: the
/// app ends its ring from that event, never as a plain missed call.
pub const ENDED_BEFORE_OFFER: &str = "the call ended before its offer was fetched";

/// How many calls can be live at once: connected (held or not), outgoing and
/// ringing, or incoming and being accepted. One call plus one waiting call.
///
/// Offered incoming calls are not counted. They have not been answered, so
/// they cost no media, and the app must still be able to show (and decline)
/// a call that arrives while two are up; only accepting it is refused.
const MAX_LIVE_CALLS: usize = 2;

/// How many remotely ended call IDs `check_remote_hangup` keeps for apps that
/// still poll it. An event-driven app never drains the queue, so it is capped.
const REMOTE_ENDED_BACKLOG: usize = 16;

/// How long an unanswered incoming call is watched for a caller cancel before
/// the watch gives up. Well past any ring timeout a PBX would apply.
const PENDING_INCOMING_MAX_WATCH: Duration = Duration::from_secs(10 * 60);

/// How often `transfer_call` polls for the outcome of an accepted transfer.
const TRANSFER_POLL_INTERVAL: Duration = Duration::from_millis(300);

/// How long `transfer_call` waits for that outcome before giving up.
///
/// Longer than the gateway's own 30 s NOTIFY watchdog, which reports a
/// transfer with no outcome as failed with 408, so the gateway's verdict
/// normally arrives first; this only covers a gateway that stops answering.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(35);

/// Once one call of an attended transfer is reported transferred, how long
/// the other has to be reported ended too before it is ended here.
const TRANSFER_SETTLE: Duration = Duration::from_secs(5);

/// One call of a transfer whose outcome is awaited.
struct TransferLeg<'a> {
    call_id: &'a str,
    call_token: &'a str,
    route: &'a Route,
}

/// How often a call's status is polled at the gateway.
const CALL_STATUS_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// STUN budget when a live call's media moves to a new socket after a
/// network change. It runs in parallel with the first re-offer, which
/// carries the interface address, so audio does not wait for it.
const REBIND_STUN_BUDGET: Duration = Duration::from_secs(3);

/// How long answering a call (or pulling one) waits for STUN, when no
/// public address is known from the push: barely, since the relay latches
/// onto the first authenticated packet whatever the SDP says.
const QUICK_STUN_GRACE: Duration = Duration::from_millis(300);

/// How long a public address found by STUN is used for, on one network.
const STUN_HINT_MAX_AGE: Duration = Duration::from_secs(120);

/// How long an offer fetched by `handle_push_notification` is reused by
/// `accept_incoming_call`, and how many are kept.
const FETCHED_OFFER_MAX_AGE: Duration = Duration::from_secs(60);
const FETCHED_OFFERS_KEPT: usize = 8;

/// What a pull dials: the PBX's call-pull feature code, which with
/// `X-Aria-Pull` pulls that call to the calling device.
const PULL_TARGET: &str = "*11";

/// Finds this device's public IP by STUN; a field so tests can stand in.
type StunProbe = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>
        + Send
        + Sync,
>;

/// An offer fetched for a push: (offer, route, malformed originate, when).
type FetchedOffer = (CallOffer, Route, bool, Instant);

/// A live call whose gateway instance cannot be reached is ended (once,
/// `Failed`) after this long if another instance answers meanwhile (the
/// instance is gone, not this phone's network)...
const INSTANCE_LOST_AFTER: Duration = Duration::from_secs(15);
/// ...or after this long whatever else answers.
const INSTANCE_LOST_ALONE_AFTER: Duration = Duration::from_secs(60);

/// A live call that the gateway can no longer speak for (its instance is
/// lost, or it answers `unknown`) is still up while the far end's media
/// arrives, and ends once none has for this long: a hangup the gateway cannot
/// report shows only as the media stopping. The PBX relay only forwards what
/// a party sends, so this has to outlast a gap in a live call: a network
/// change, or a far end that suppresses silence.
const MEDIA_SILENCE_LIMIT: Duration = Duration::from_secs(15);
/// The same for a call held here, whose user is not listening for it: as
/// long as the PBX relay waits before it gives a session up.
const HELD_MEDIA_SILENCE_LIMIT: Duration = Duration::from_secs(120);

/// The status a poll makes up for a call whose instance is lost; the gateway
/// never sends it.
const INSTANCE_LOST: &str = "instance_lost";

/// What the status poll of a connected call reports when its instance is
/// taken to be lost.
fn instance_lost() -> CallStatusResponse {
    CallStatusResponse {
        status: INSTANCE_LOST.into(),
        reason: Some("gateway_lost".into()),
        transfer: None,
        transfer_code: None,
        originate_refer: None,
        cancel_reason: None,
    }
}

/// Whether the far end of `call_id` has been heard recently enough for the
/// call to be up whatever the gateway says, with `limits` for a call that is
/// not held and one that is. A call that never received media has not.
fn media_alive(calls: &CallMap, call_id: &str, limits: (Duration, Duration)) -> bool {
    let calls = calls
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    calls.get(call_id).is_some_and(|call| {
        let limit = if call.info.on_hold {
            limits.1
        } else {
            limits.0
        };
        call.media
            .as_ref()
            .and_then(media::MobileMediaSession::silent_for)
            .is_some_and(|silent| silent < limit)
    })
}

/// Tell the app that background work had the gateway token of `generation`
/// rejected, unless it has already been told about this token.
fn report_auth_rejected(auth: &auth::GatewayAuth, events: &Dispatcher, generation: u64) {
    if auth.report_rejection(generation) {
        log::warn!("Gateway rejected the token; asking the app for a new one");
        events.auth_required();
    }
}

/// Remove a call from the map and stop its status poll and media.
///
/// Removal is the single point that decides who ends a call: whichever of
/// local hangup, transfer, or the remote-hangup poll removes the entry first
/// owns the `Ended` event, so it fires exactly once per call.
fn take_call(calls: &CallMap, call_id: &str, events: &Dispatcher) -> Option<ActiveCallState> {
    let mut call = remove_call(
        &mut calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        call_id,
        events,
    )?;
    stop_call(&mut call);
    Some(call)
}

/// Remove a call from the map, under the call-map lock. If it was in a
/// conference, the conference ends with it: the other call leaves the mixer,
/// keeps its hold state (`Connected` unless the conference was on hold), and
/// is reported with `in_conference` false, just ahead of the removed call's
/// `Ended`.
fn remove_call(
    calls: &mut HashMap<String, ActiveCallState>,
    call_id: &str,
    events: &Dispatcher,
) -> Option<ActiveCallState> {
    let call = calls.remove(call_id)?;
    if call.info.in_conference {
        if let Some(media) = &call.media {
            media.leave_conference();
        }
        for (other_id, other) in calls.iter_mut().filter(|(_, c)| c.info.in_conference) {
            log::info!("Conference ended: {call_id} left; {other_id} stays up");
            if let Some(media) = &other.media {
                media.leave_conference();
            }
            other.info.in_conference = false;
            other.events.emit(events, other.info.clone());
        }
    }
    Some(call)
}

/// The ids of the calls in the conference that `call_id` is in, `call_id`
/// first; empty when it is in none.
fn conference_members(calls: &HashMap<String, ActiveCallState>, call_id: &str) -> Vec<String> {
    if !calls.get(call_id).is_some_and(|c| c.info.in_conference) {
        return Vec::new();
    }
    let mut ids = vec![call_id.to_string()];
    ids.extend(
        calls
            .iter()
            .filter(|(id, c)| id.as_str() != call_id && c.info.in_conference)
            .map(|(id, _)| id.clone()),
    );
    ids
}

/// Emergency numbers, the same list as the desktop softphone's
/// `sip::emergency`: North America, the EU and much of the world, the UK and
/// others, and Australia.
const EMERGENCY_NUMBERS: &[&str] = &["911", "112", "999", "000"];

/// Whether `dial` is an emergency number: one of [`EMERGENCY_NUMBERS`] after
/// trimming, stripping a `sip:`/`sips:`/`tel:` prefix and anything from `@`
/// or `;` on, and removing spaces and dashes. `"9-1-1"`, `"sip:911@pbx"` and
/// `"tel:112"` are; `"+1911"`, `"9111"` and `"1911"` are not. Apps must never
/// place these through the gateway: hand them to the native dialer.
pub fn is_emergency_number(dial: String) -> bool {
    let t = dial.trim();
    let t = ["sips:", "sip:", "tel:"]
        .iter()
        .find_map(|p| t.strip_prefix(p))
        .unwrap_or(t);
    let user: String = t
        .split(['@', ';'])
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .collect();
    EMERGENCY_NUMBERS.contains(&user.as_str())
}

/// Stop a call's status poll and media once it is out of the map.
fn stop_call(call: &mut ActiveCallState) {
    call.poll_stop.store(true, Ordering::Relaxed);
    if let Some(media) = call.media.take() {
        media.set_recorder(None);
        media.stop();
    }
    // A recording stops with its call, finished before `Ended` is queued.
    if let Some(recorder) = call.recorder.take() {
        if let Err(e) = recorder.finish() {
            log::warn!("Recording of {} ended badly: {e}", call.info.call_id);
        }
        call.info.recording = false;
    }
}

/// What hanging a call up at the gateway needs, in a task of its own that
/// may outlive the engine: it holds neither the dispatcher nor the engine.
struct HangUp {
    gateway: Arc<gateway_client::GatewayClient>,
    auth: Arc<auth::GatewayAuth>,
    events: std::sync::Weak<Dispatcher>,
    /// Sent on by a new gateway token and by a network change; closed once
    /// the engine is dropped.
    wake: tokio::sync::watch::Receiver<()>,
}

/// How a [`HangUp`]'s wait ended.
enum Pause {
    Over,
    Woken,
    EngineGone,
}

/// What is left of `give_up`, by whichever clock says more has passed: the
/// one that stands still while the phone sleeps (`awake`) or the wall clock,
/// which may have been set back.
fn time_left(
    give_up: Duration,
    awake: Duration,
    wall: Result<Duration, std::time::SystemTimeError>,
) -> Duration {
    give_up.saturating_sub(awake.max(wall.unwrap_or_default()))
}

/// Which call to hang up, and whether to tell the app when it cannot be done.
struct HangUpCall {
    route: Route,
    call_id: String,
    call_token: String,
    /// False for a call the core ended by itself: the app asked for nothing.
    report: bool,
}

impl HangUp {
    /// Run `call`'s hangup in the background.
    fn start(self, call: HangUpCall) {
        runtime().spawn(self.run(call));
    }

    fn engine_gone(&self) -> bool {
        self.wake.has_changed().is_err()
    }

    /// Wait up to `limit` for a wake.
    async fn pause(&mut self, limit: Duration) -> Pause {
        tokio::select! {
            woken = self.wake.changed() => match woken {
                Ok(()) => Pause::Woken,
                Err(_) => Pause::EngineGone,
            },
            () = tokio::time::sleep(limit) => Pause::Over,
        }
    }

    /// Wait out `limit` whatever wakes arrive. False, at once, if the engine
    /// is dropped.
    async fn hold(&mut self, limit: Duration) -> bool {
        tokio::time::timeout(limit, async { while self.wake.changed().await.is_ok() {} })
            .await
            .is_err()
    }

    /// Hang a call up at the gateway, after it has already ended locally.
    ///
    /// A failure is retried once at once on the call's own gateway instance:
    /// a 404 there means the gateway does not know the call (it lost it, or
    /// the app is talking to it with the wrong token), and the far end may
    /// still be connected. If that fails too, the app is told through
    /// `on_error`, since nothing else would notice. Unless the gateway said
    /// it does not know the call, the hangup is then tried again with backoff
    /// (see [`gateway_client::HangupRetry`]), sooner after a network change
    /// or a new token, so that a gateway that comes back ends the call at the
    /// PBX. Whatever wait reaches the give-up time, one last try follows it.
    ///
    /// A rejected token is reported through `on_auth_required`, and the next
    /// try waits for another one. It is sent as soon as that arrives the
    /// first time; while new tokens keep being rejected, the report and the
    /// try wait out the backoff first, so that a gateway refusing every token
    /// is not asked, nor the app for one, in a loop.
    async fn run(mut self, call: HangUpCall) {
        let HangUpCall {
            route,
            call_id,
            call_token,
            report,
        } = call;
        let retry = self.gateway.hangup_retry();
        let started = (Instant::now(), std::time::SystemTime::now());
        let left = || time_left(retry.give_up, started.0.elapsed(), started.1.elapsed());
        let mut delay = retry.first;
        let mut failures = 0u32;
        // Rejected tokens in a row.
        let mut rejected = 0u32;
        loop {
            let last = left().is_zero();
            let (token, generation) = self.auth.snapshot();
            match self.gateway.hangup_call(&route, &token, &call_token).await {
                Ok(()) => {
                    log::info!("Call {call_id} hung up at the gateway");
                    return;
                }
                Err(MobileError::AuthenticationError) => {
                    rejected += 1;
                    if self.engine_gone() {
                        return;
                    }
                    if rejected > 1 && !last {
                        if !self.hold(delay.min(left())).await {
                            return;
                        }
                        delay = (delay * 2).min(retry.max);
                    }
                    if let Some(events) = self.events.upgrade() {
                        report_auth_rejected(&self.auth, &events, generation);
                    }
                    while !last && self.auth.snapshot().1 == generation && !left().is_zero() {
                        if matches!(self.pause(left()).await, Pause::EngineGone) {
                            return;
                        }
                    }
                }
                Err(e) => {
                    rejected = 0;
                    failures += 1;
                    log::warn!("Hangup of {call_id} failed (attempt {failures}): {e}");
                    let unknown = matches!(e, MobileError::InvalidState);
                    if report && (failures == 2 || (last && failures < 2)) {
                        let why = if unknown {
                            "the gateway does not know the call".to_string()
                        } else {
                            e.to_string()
                        };
                        if let Some(events) = self.events.upgrade() {
                            events.error(
                                "hangup".into(),
                                format!(
                                    "Call {call_id} ended here, but the gateway did not confirm \
                                     the hangup ({why}). The other party may still be connected."
                                ),
                            );
                        }
                    }
                    if failures >= 2 {
                        if unknown {
                            return;
                        }
                        if !last {
                            let wait = delay.min(left());
                            let until = tokio::time::Instant::now() + wait;
                            match self.pause(wait).await {
                                Pause::Woken => delay = retry.first,
                                Pause::Over => delay = (delay * 2).min(retry.max),
                                // Nothing wakes this any more.
                                Pause::EngineGone => {
                                    tokio::time::sleep_until(until).await;
                                    delay = (delay * 2).min(retry.max);
                                }
                            }
                        }
                    }
                }
            }
            if last {
                log::warn!("Gave up hanging up {call_id} at the gateway");
                return;
            }
            if self.auth.current().is_none() {
                log::warn!("No gateway token; {call_id} is not hung up at the gateway");
                return;
            }
        }
    }
}

/// Delays between cancel attempts that get 404 while `POST /v1/calls` is
/// still in flight: the gateway may not have registered the call's
/// `client_ref` yet.
const CANCEL_RETRY_DELAYS: [Duration; 4] = [
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(400),
    Duration::from_millis(800),
];

/// What `cancel_at_gateway` needs to know about a ringing call.
struct CancelTarget<'a> {
    call_id: &'a str,
    client_ref: &'a str,
    /// The instance `POST /v1/calls` was sent to, once it has been.
    route: &'a Mutex<Option<Route>>,
    request_done: tokio::sync::watch::Receiver<bool>,
}

/// Cancel a ringing outgoing call at the gateway. Returns whether the
/// gateway accepted the cancel (202).
async fn cancel_at_gateway(
    gateway: &gateway_client::GatewayClient,
    auth: &auth::GatewayAuth,
    events: &Dispatcher,
    pending: CancelTarget<'_>,
) -> bool {
    let mut request_done = pending.request_done.clone();
    let mut delays = CANCEL_RETRY_DELAYS.iter();
    loop {
        // Read each time: a connect failure may have moved the request on.
        let route = pending
            .route
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| gateway.primary_route());
        let (token, generation) = auth.snapshot();
        match gateway
            .cancel_call(&route, &token, pending.client_ref)
            .await
        {
            Ok(true) => {
                log::info!("Outgoing call {} cancelled at the gateway", pending.call_id);
                return true;
            }
            Ok(false) => {
                // Unknown ref: either not registered yet, or the call has
                // been answered (or the gateway predates the route). Retry
                // only while `POST /v1/calls` is still in flight.
                let Some(delay) = delays.next() else {
                    log::info!("Gateway never knew the call to cancel; hanging up on answer");
                    return false;
                };
                if *request_done.borrow() {
                    log::info!("Call already answered or failed; nothing to cancel");
                    return false;
                }
                tokio::select! {
                    _ = tokio::time::sleep(*delay) => {}
                    _ = request_done.wait_for(|done| *done) => return false,
                }
            }
            Err(MobileError::AuthenticationError) => {
                report_auth_rejected(auth, events, generation);
                return false;
            }
            Err(e) => {
                log::warn!("Cancel failed ({e}); hanging up on answer");
                return false;
            }
        }
    }
}

/// Report a call that has been taken out of the map as ended.
fn emit_ended(events: &Dispatcher, call: &ActiveCallState, reason: EndReason) {
    call.events.emit_ended(events, &call.info, reason);
}

/// Tear a call down locally and emit `Ended`, unless it was already gone.
/// Returns whether this call did the teardown.
fn end_call_locally(
    calls: &CallMap,
    events: &Dispatcher,
    call_id: &str,
    reason: EndReason,
) -> bool {
    match take_call(calls, call_id, events) {
        Some(call) => {
            emit_ended(events, &call, reason);
            true
        }
        None => false,
    }
}

/// End a call that moved to another device (`EndReason::Moved`): taken out
/// of the map at once, like any end, but its media is stopped, and `Ended`
/// queued, only after the handoff chirp has played on the speaker (about
/// 300 ms, on a thread of its own), so the app does not tear its audio down
/// under the chirp. A held or conferenced call ends without the chirp. Returns whether this call did the teardown.
fn end_moved_call(calls: &CallMap, events: &Arc<Dispatcher>, call_id: &str) -> bool {
    let Some(mut call) = remove_call(
        &mut calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        call_id,
        events,
    ) else {
        return false;
    };
    let media = call.media.take();
    if let Some(media) = &media {
        media.set_recorder(None);
    }
    // An ended call reports no more recovering (its `Ended` closes it).
    if let Some(media) = &media {
        media.set_recovery_listener(None);
    }
    // The poll and the recording stop now; the media is not in the call.
    // A held or conferenced call does not own the speaker: no chirp over
    // the call that does.
    let chirp = !call.info.on_hold && !call.info.in_conference;
    stop_call(&mut call);
    let events = Arc::clone(events);
    std::thread::spawn(move || {
        if let Some(media) = media {
            if chirp {
                media.play_handoff_chirp();
            }
            media.stop();
        }
        emit_ended(&events, &call, EndReason::Moved);
    });
    true
}

/// Put a connected call on or off hold here (no re-INVITE): its media and its
/// reported state. Returns whether its hold state changed; the caller queues
/// the event.
fn apply_hold(call: &mut ActiveCallState, on_hold: bool) -> bool {
    if let Some(media) = &call.media {
        media.set_hold(on_hold);
    }
    let changed = call.info.on_hold != on_hold;
    call.info.on_hold = on_hold;
    call.info.state = if on_hold {
        CallState::OnHold
    } else {
        CallState::Connected
    };
    changed
}

/// Hold every connected call except `keep` that is not held already, and
/// report each one that changed.
///
/// Called under the call-map lock just before `keep` becomes the un-held
/// call, which keeps the invariant that at most one connected call is off
/// hold: only that call plays to the speaker and reads the microphone.
fn hold_others(calls: &mut HashMap<String, ActiveCallState>, keep: &str, events: &Dispatcher) {
    for (call_id, call) in calls.iter_mut() {
        if call_id != keep && apply_hold(call, true) {
            log::info!("Holding {call_id}: {keep} is now the active call");
            call.events.emit(events, call.info.clone());
        }
    }
}

/// How many calls count against [`MAX_LIVE_CALLS`].
fn live_call_count(
    calls: &HashMap<String, ActiveCallState>,
    outgoing: &OutgoingCalls,
    accepting: &HashSet<String>,
) -> usize {
    calls.len() + outgoing.ringing.len() + accepting.len()
}

/// The gateway route of the oldest live call whose route is known: a
/// connected call, or a ringing outgoing call once it has been sent.
fn live_call_route(
    calls: &HashMap<String, ActiveCallState>,
    outgoing: &OutgoingCalls,
) -> Option<Route> {
    let connected = calls.values().map(|c| (c.seq, Some(c.route.clone())));
    let ringing = outgoing.ringing.values().map(|p| {
        let route = p
            .route
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        (p.seq, route)
    });
    connected
        .chain(ringing)
        .filter_map(|(seq, route)| Some((seq, route?)))
        .min_by_key(|(seq, _)| *seq)
        .map(|(_, route)| route)
}

/// Every live call with its creation order: connected calls and ringing
/// outgoing ones.
fn live_calls(
    calls: &HashMap<String, ActiveCallState>,
    outgoing: &OutgoingCalls,
) -> Vec<(u64, CallInfo)> {
    let mut live: Vec<(u64, CallInfo)> = calls
        .values()
        .map(|c| (c.seq, c.info.clone()))
        .chain(outgoing.ringing.values().map(|p| (p.seq, p.info.clone())))
        .collect();
    live.sort_by_key(|(seq, _)| *seq);
    live
}

/// How many consecutive `unknown` statuses count as the gateway having lost
/// a call. A single one can be a transient answer (a gateway instance
/// restarting, or briefly between states) and must not drop a live call.
const UNKNOWN_STATUSES_BEFORE_ENDED: u32 = 3;

/// How many accepted originate calls are remembered for `fetch_originate_refer`.
const ORIGINATE_CALLS_KEPT: usize = 8;

/// Tracks status answers for one call and says when they mean it is gone:
/// at once for `ended`, and after [`UNKNOWN_STATUSES_BEFORE_ENDED`]
/// consecutive `unknown`s.
#[derive(Default)]
struct GoneDetector {
    unknown_streak: u32,
}

impl GoneDetector {
    fn is_gone(&mut self, status: &str) -> bool {
        match status {
            "ended" => true,
            "unknown" => {
                self.unknown_streak += 1;
                self.unknown_streak >= UNKNOWN_STATUSES_BEFORE_ENDED
            }
            _ => {
                self.unknown_streak = 0;
                false
            }
        }
    }
}

/// Check a blind-transfer target before it is sent to the gateway.
///
/// The gateway places the target in a SIP Refer-To header. CR/LF would let a
/// caller inject headers, and angle brackets would break out of the
/// `<...>` that wraps the URI, so both are refused here.
fn validate_transfer_target(target: &str) -> Result<(), MobileError> {
    if target.trim().is_empty() {
        return Err(MobileError::InvalidTarget);
    }
    if target.chars().any(|c| matches!(c, '\r' | '\n' | '<' | '>')) {
        return Err(MobileError::InvalidTarget);
    }
    Ok(())
}

// ── Main Engine ─────────────────────────────────────────────────────────────

pub struct AriaMobileEngine {
    gateway: Arc<gateway_client::GatewayClient>,
    /// Delivers every callback on its own thread.
    events: Arc<Dispatcher>,
    /// Platform audio bridge for mic/speaker I/O
    audio_bridge: RwLock<Option<Arc<dyn media::PlatformAudioBridge>>>,
    /// Active calls keyed by call_id
    calls: CallMap,
    /// Incoming calls that have been offered but not yet accepted or
    /// rejected, keyed by call_token, each with the stop flag of the poll
    /// that watches for the caller cancelling.
    pending_incoming: Arc<Mutex<HashMap<String, PendingIncoming>>>,
    /// Outgoing calls that are ringing, keyed by call_id. A call moves from
    /// here to `calls` when it is answered. When both locks are held, `calls`
    /// is taken first.
    pending_outgoing: Arc<Mutex<OutgoingCalls>>,
    /// Call tokens `accept_incoming_call` is accepting, counted against
    /// [`MAX_LIVE_CALLS`] until the call is in `calls` or the accept failed.
    /// Lock order: `calls`, then `pending_outgoing`, then this.
    accepting: Mutex<HashSet<String>>,
    /// Originate offers this engine accepted, newest last (at most
    /// [`ORIGINATE_CALLS_KEPT`]): the marker each carried and the route that
    /// holds the call, for `fetch_originate_refer`.
    originate_calls: Mutex<VecDeque<(String, OriginateMarker, Route)>>,
    /// Creation order of calls, for `get_calls`.
    next_seq: AtomicU64,
    /// The PBX-issued gateway token. Shared with the status-poll threads so
    /// they pick up a token replaced by `set_gateway_token`.
    auth: Arc<auth::GatewayAuth>,
    /// Registered device ID (shared with `registrar`)
    device_id: Arc<RwLock<Option<String>>>,
    /// Which gateway instance holds the registration; failover, failback
    /// and network-change recovery.
    registrar: Arc<registration::Registrar>,
    /// How long STUN may take when a live call's media is moved to a new
    /// socket after a network change. A field so tests can shorten it.
    rebind_stun_budget: Duration,
    /// (`INSTANCE_LOST_AFTER`, `INSTANCE_LOST_ALONE_AFTER`); fields so tests
    /// can shorten them.
    instance_lost_after: (Duration, Duration),
    /// (`MEDIA_SILENCE_LIMIT`, `HELD_MEDIA_SILENCE_LIMIT`); a field so tests
    /// can shorten them.
    media_silence: (Duration, Duration),
    /// Wakes hangups waiting to be retried (see [`HangUp`]). Only the engine
    /// holds it.
    retry_wake: tokio::sync::watch::Sender<()>,
    /// Finds the public IP (STUN); see [`StunProbe`].
    stun_probe: StunProbe,
    /// Leave a call's media alone on a network change that kept its path
    /// (see `Rebinder::path_unchanged`). A field so tests on one machine,
    /// whose route never changes, can move media anyway.
    keep_unchanged_path: bool,
    /// The public IP STUN found last, on which network (`network_epoch`)
    /// and when; reused to answer and pull calls without waiting.
    stun_hint: Arc<Mutex<Option<(String, u64, Instant)>>>,
    /// Counts network changes, so a STUN answer from before one is not kept.
    network_epoch: Arc<AtomicU64>,
    /// Offers fetched by `handle_push_notification`, by call token, for
    /// `accept_incoming_call` to reuse.
    fetched_offers: Mutex<HashMap<String, FetchedOffer>>,
    /// Network-change heartbeats: at most one in flight, latest wins.
    heartbeat: Arc<Mutex<HeartbeatState>>,
    /// On-device AI, created by `ai_init`. `None` until a host asks for it, so
    /// a build with the feature on still costs nothing until it is used.
    ai: RwLock<Option<Arc<ai::AiState>>>,
    /// Preferred codecs
    codec_prefs: RwLock<Vec<AudioCodec>>,
    /// The most recent device registration, retained so `update_push_token`
    /// can re-register with a rotated push token without the app re-supplying
    /// the full SIP credentials.
    last_registration: Arc<RwLock<Option<DeviceRegistration>>>,
    /// Call IDs that were ended by the remote party (detected via polling).
    /// Kept for apps that still poll `check_remote_hangup()`; the `Ended`
    /// event has already been emitted by the time an ID lands here.
    remote_ended: Arc<Mutex<Vec<String>>>,
    /// Interval between call-status polls. A field so tests can shorten it.
    poll_interval: Duration,
    /// How often, and for how long, `transfer_call` polls for the outcome
    /// after the PBX accepted the REFER. Fields so tests can shorten them.
    transfer_poll_interval: Duration,
    transfer_timeout: Duration,
}

/// An offered incoming call that has not been accepted or rejected yet.
struct PendingIncoming {
    /// Stops the poll that watches the call.
    stop: Arc<AtomicBool>,
    /// The gateway instance that offered the call.
    route: Route,
    /// The call as it would be reported, under `incoming-<call_token>`.
    info: CallInfo,
    /// Shared with the active call if it is accepted, so the offer and the
    /// call get exactly one `Ended` between them.
    events: Arc<CallEvents>,
    /// `accept_incoming_call` is sending the accept, so an `active` status
    /// is this handset answering, not another device.
    accepting: bool,
    /// The accept may or may not have reached the gateway (it timed out or
    /// the connection dropped), and the app has been told the call ended.
    /// The watch hangs the call up if it turns out to have been answered,
    /// and rejects it if it is still ringing.
    abandoned: bool,
    /// The watch has already rejected the abandoned call.
    rejected: bool,
}

/// A slot under [`MAX_LIVE_CALLS`] held by `accept_incoming_call` for one
/// call token, released when dropped.
struct AcceptReservation<'a> {
    accepting: &'a Mutex<HashSet<String>>,
    call_token: String,
}

impl Drop for AcceptReservation<'_> {
    fn drop(&mut self) {
        self.accepting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.call_token);
    }
}

/// Coalesces network-change heartbeats.
#[derive(Default)]
struct HeartbeatState {
    /// A heartbeat task is running.
    running: bool,
    /// Another network change arrived since the running task last started a
    /// heartbeat; it sends one more, with the state current at that time.
    requested: bool,
}

/// What a status poll does after a status answer.
enum PollAction {
    /// Keep polling.
    Continue,
    /// Stop polling.
    Stop,
    /// Reject the (still ringing) call, then keep polling.
    Reject,
    /// Hang the (answered) call up, then stop polling.
    HangUp,
    /// The core ended the connected call `call_id` by itself: hang it up
    /// without telling the app how that goes, then stop polling.
    HangUpQuietly(String),
}

/// How many outgoing call_ids are remembered once used, so that a late
/// hangup or a reused id is recognised rather than treated as new.
const USED_OUTGOING_IDS: usize = 256;

/// Outgoing calls that are not active (yet), and the ids already used.
#[derive(Default)]
struct OutgoingCalls {
    /// Ringing calls, keyed by call_id. A call moves to the call map when it
    /// is answered.
    ringing: HashMap<String, PendingOutgoing>,
    /// Recently used ids, oldest first, with whether each was hung up before
    /// `make_call_with_id` was called for it.
    used: VecDeque<(String, bool)>,
}

impl OutgoingCalls {
    fn used(&mut self, call_id: &str) -> Option<&mut bool> {
        self.used
            .iter_mut()
            .find(|(id, _)| id == call_id)
            .map(|(_, precancelled)| precancelled)
    }

    fn mark_used(&mut self, call_id: &str, precancelled: bool) {
        self.used.push_back((call_id.to_string(), precancelled));
        if self.used.len() > USED_OUTGOING_IDS {
            self.used.pop_front();
        }
    }
}

/// The `client_ref` part of a valid outgoing call_id: `outgoing-` followed by
/// 1-64 characters from `[A-Za-z0-9_-]`, the gateway's rule for a ref.
fn outgoing_client_ref(call_id: &str) -> Option<&str> {
    let client_ref = call_id.strip_prefix("outgoing-")?;
    let valid = (1..=64).contains(&client_ref.len())
        && client_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    valid.then_some(client_ref)
}

/// Whether `id` may be sent as a call to pull: 1-128 characters of
/// `[A-Za-z0-9_.:-]`, the gateway's rule for `pull`.
fn valid_pull_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// `advertise`, or the address of the interface that routes to the
/// internet when it is `None`.
async fn advertise_or_interface(advertise: Option<String>) -> String {
    match advertise {
        Some(ip) => ip,
        None => media::local_interface_ip_towards(None).await,
    }
}

/// A fresh outgoing call_id for `make_call_with_id`.
fn new_outgoing_call_id() -> String {
    format!("outgoing-{}", uuid::Uuid::new_v4().as_simple())
}

/// An outgoing call that has been reported `Dialing` and not answered yet.
struct PendingOutgoing {
    info: CallInfo,
    /// Creation order, carried over to the call once it is answered.
    seq: u64,
    events: Arc<CallEvents>,
    /// Sent with `POST /v1/calls` so the gateway can cancel the call by it
    /// before it has assigned a call token.
    client_ref: String,
    /// Set by `dial`, under the pending-map lock, just before it sends the
    /// call to the gateway. A hangup that finds it unset has nothing to
    /// cancel at the gateway.
    dialing: bool,
    /// Tells `dial` that `hangup` has taken the call.
    cancel: tokio::sync::oneshot::Sender<()>,
    /// The gateway instance `POST /v1/calls` was last sent to, which is the
    /// one ringing the call; a cancel goes there.
    route: Arc<Mutex<Option<Route>>>,
    /// Becomes true when `POST /v1/calls` has returned, however it ended.
    request_done: tokio::sync::watch::Receiver<bool>,
    /// What came of `hangup`'s cancel request: `Some(true)` when the gateway
    /// sent a CANCEL, `Some(false)` otherwise. Read before hanging up a call
    /// that was answered anyway, because the gateway ends a call whose answer
    /// crossed an accepted CANCEL itself.
    cancel_outcome: tokio::sync::watch::Sender<Option<bool>>,
}

/// How long a cancelled call that was answered anyway waits for the outcome
/// of the cancel request before hanging up. Longer than the HTTP timeout, so
/// the outcome is always known unless something is badly wrong.
const CANCEL_OUTCOME_WAIT: Duration = Duration::from_secs(35);

/// What `hangup` found for a call_id.
enum TakenCall {
    Active(Box<ActiveCallState>),
    Ringing(PendingOutgoing),
    /// An outgoing id `make_call_with_id` has not been called for yet.
    NotYetMade,
    Missing,
}

/// A reserved outgoing call, as `dial` carries it on.
struct ReservedOutgoing {
    info: CallInfo,
    client_ref: String,
    events: Arc<CallEvents>,
    cancel_rx: tokio::sync::oneshot::Receiver<()>,
    outcome_rx: tokio::sync::watch::Receiver<Option<bool>>,
    attempt: Arc<Mutex<Option<Route>>>,
    done_tx: tokio::sync::watch::Sender<bool>,
    /// The route of the other live call, which this one must use too (see
    /// `reserve_outgoing`).
    pin: Option<Route>,
}

struct ActiveCallState {
    info: CallInfo,
    /// Creation order, for `get_calls`.
    seq: u64,
    media: Option<media::MobileMediaSession>,
    /// For gateway-routed calls
    call_token: Option<String>,
    /// The gateway instance holding the call.
    route: Route,
    /// Set to true to stop the status polling loop
    poll_stop: Arc<AtomicBool>,
    /// Orders this call's events and stops anything after `Ended`.
    events: Arc<CallEvents>,
    /// The call's WAV recorder while `start_recording` is in effect.
    recorder: Option<Arc<media::CallRecorder>>,
}

impl AriaMobileEngine {
    pub fn new(gateway_config: GatewayConfig) -> Self {
        let gateway = Arc::new(gateway_client::GatewayClient::new(gateway_config.base_url));
        let events = Arc::new(Dispatcher::new());
        let auth = Arc::new(auth::GatewayAuth::new(gateway_config.api_key));
        let registrar = registration::Registrar::new(
            Arc::clone(&gateway),
            Arc::clone(&auth),
            Arc::clone(&events),
        );
        let engine = Self {
            gateway,
            events,
            device_id: Arc::clone(&registrar.device_id),
            last_registration: Arc::clone(&registrar.last),
            registrar,
            rebind_stun_budget: REBIND_STUN_BUDGET,
            instance_lost_after: (INSTANCE_LOST_AFTER, INSTANCE_LOST_ALONE_AFTER),
            media_silence: (MEDIA_SILENCE_LIMIT, HELD_MEDIA_SILENCE_LIMIT),
            retry_wake: tokio::sync::watch::Sender::new(()),
            stun_probe: Arc::new(|| Box::pin(media::stun_public_ip())),
            keep_unchanged_path: true,
            stun_hint: Arc::default(),
            network_epoch: Arc::default(),
            fetched_offers: Mutex::new(HashMap::new()),
            audio_bridge: RwLock::new(None),
            calls: Arc::new(Mutex::new(HashMap::new())),
            pending_incoming: Arc::new(Mutex::new(HashMap::new())),
            pending_outgoing: Arc::new(Mutex::new(OutgoingCalls::default())),
            accepting: Mutex::new(HashSet::new()),
            originate_calls: Mutex::new(VecDeque::new()),
            next_seq: AtomicU64::new(0),
            auth,
            heartbeat: Arc::default(),
            ai: RwLock::new(None),
            codec_prefs: RwLock::new(vec![AudioCodec::Opus, AudioCodec::Pcmu, AudioCodec::Pcma]),
            remote_ended: Arc::new(Mutex::new(Vec::new())),
            poll_interval: CALL_STATUS_POLL_INTERVAL,
            transfer_poll_interval: TRANSFER_POLL_INTERVAL,
            transfer_timeout: TRANSFER_TIMEOUT,
        };
        engine.registrar.set_busy(engine.busy_check());
        engine
    }

    pub fn set_event_handler(&self, handler: Box<dyn MobileEventHandler>) {
        self.events.set_handler(Some(Arc::from(handler)));
    }

    pub fn set_audio_bridge(&self, bridge: Box<dyn media::PlatformAudioBridge>) {
        let mut ab = self
            .audio_bridge
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *ab = Some(Arc::from(bridge));
    }

    #[allow(dead_code)]
    fn emit_error(&self, context: &str, message: &str) {
        let (context, message) = (context.to_string(), message.to_string());
        self.events.error(context, message);
    }

    /// Replace the bearer token used for every gateway request.
    ///
    /// The app gets the token from the PBX, at device registration and later
    /// from `POST /api/v1/devices/{id}/gateway-token`; the core never mints
    /// one. Background polls pick the new token up on their next request.
    pub fn set_gateway_token(&self, token: String) {
        self.auth.set(token);
        self.retry_wake.send_replace(());
        // A network-change recovery that stopped at a 401 resumes with it.
        if self.registrar.auth_blocked.swap(false, Ordering::SeqCst) {
            log::info!("New gateway token: resuming registration recovery");
            self.request_recovery(false);
        }
    }

    /// The gateway instance holding this device's registration, as
    /// `host:port` (the SRV target), or `None` before `register_device`.
    pub fn current_gateway(&self) -> Option<String> {
        self.gateway
            .registered_route()
            .map(|r| r.target().to_string())
    }

    /// Whether any call is live or being set up (a registration is never
    /// moved then).
    fn busy_check(&self) -> impl Fn() -> bool + Send + Sync + 'static {
        let calls = Arc::clone(&self.calls);
        let incoming = Arc::clone(&self.pending_incoming);
        let outgoing = Arc::clone(&self.pending_outgoing);
        move || {
            !calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
                || !incoming
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_empty()
                || !outgoing
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .ringing
                    .is_empty()
        }
    }

    fn hang_up(&self) -> HangUp {
        HangUp {
            gateway: Arc::clone(&self.gateway),
            auth: Arc::clone(&self.auth),
            events: Arc::downgrade(&self.events),
            wake: self.retry_wake.subscribe(),
        }
    }

    // ── Device Registration ─────────────────────────────────────────

    pub fn register_device(
        &self,
        registration: DeviceRegistration,
    ) -> Result<DeviceRegistrationResponse, MobileError> {
        let rt = runtime();
        rt.block_on(async {
            // The token is the one the PBX issued, from `GatewayConfig.api_key`
            // or `set_gateway_token`. The core does not mint tokens.
            let token = self.auth.token()?;

            let _ = token;

            // Pick up SRV failover targets before the first request.
            let _ = self.gateway.resolve_gateway().await;

            // Register on the instance already holding the device, else the
            // first in SRV order that can be connected to. The registration
            // is retained so a push-token rotation or a failover can
            // re-register without the app re-supplying SIP credentials.
            self.registrar
                .register_on(self.gateway.routes(), &registration)
                .await
        })
    }

    pub fn unregister_device(&self, device_id: String) -> Result<(), MobileError> {
        let rt = runtime();
        rt.block_on(async {
            let token = self.auth.token()?;
            self.gateway.unregister_device(&token, &device_id).await?;

            {
                let mut d = self
                    .device_id
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *d = None;
            }
            self.gateway.set_registered_route(None);

            self.events.registration_changed(
                device_id,
                registration::status::UNREGISTERED.to_string(),
                None,
            );

            Ok(())
        })
    }

    pub fn update_push_token(
        &self,
        _device_id: String,
        new_token: String,
    ) -> Result<(), MobileError> {
        // Re-register with the rotated push token. Previously this was a silent
        // no-op that returned Ok, so after the OS rotated the push token the
        // device would stop receiving call pushes entirely. We re-use the
        // retained registration, swap in the new token, and register again
        // (the gateway treats registration as an upsert keyed by device).
        let mut registration = {
            let last = self
                .last_registration
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            last.clone().ok_or(MobileError::InvalidState)?
        };
        registration.push_token = new_token;
        self.register_device(registration).map(|_| ())
    }

    pub fn update_alert_token(
        &self,
        _device_id: String,
        alert_token: Option<String>,
    ) -> Result<(), MobileError> {
        // Same upsert as `update_push_token`, for the APNs alert token.
        let mut registration = {
            let last = self
                .last_registration
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            last.clone().ok_or(MobileError::InvalidState)?
        };
        registration.alert_token = alert_token;
        self.register_device(registration).map(|_| ())
    }

    // ── Incoming Call Handling ───────────────────────────────────────

    pub fn handle_push_notification(
        &self,
        payload: PushCallPayload,
    ) -> Result<CallOffer, MobileError> {
        let rt = runtime();
        rt.block_on(async {
            let token = self.auth.token()?;
            let (offer, route, malformed) = match self
                .gateway
                .fetch_call_offer(&token, &payload.call_token)
                .await
            {
                Ok(fetched) => fetched,
                Err(OfferError::NotFound) => {
                    return Err(self.offer_gone(&token, &payload).await);
                }
                Err(OfferError::Other(e)) => return Err(e),
            };

            // Kept for the accept, which then sends its answer without
            // fetching the offer again; and the public address is looked up
            // now, while the call rings, so the answer need not wait for it.
            self.keep_fetched_offer(&offer, &route, malformed);
            self.warm_stun();

            // Watch for the caller giving up before the user answers. A push
            // can be delivered more than once for the same call; only one
            // watcher runs per call_token.
            self.start_pending_incoming_poll(&offer, route);

            let for_handler = offer.clone();
            self.events.incoming_call(for_handler);

            Ok(offer)
        })
    }

    /// A push whose offer no gateway instance has: the call may have ended
    /// (answered on another device, or the caller gave up) before this
    /// device fetched it. If an instance reports it ended, `Ended` for
    /// `incoming-<call_token>` is emitted with the reason, as the incoming
    /// watch would have, and the error is `CallFailed(ENDED_BEFORE_OFFER)`.
    /// Otherwise the error is the 404's, as before.
    async fn offer_gone(&self, token: &str, payload: &PushCallPayload) -> MobileError {
        let call_token = &payload.call_token;
        let Some(status) = self.gateway.find_ended_status(token, call_token).await else {
            return OfferError::NotFound.into_mobile();
        };
        // A watch already running for this token (an earlier push fetched
        // the offer) reports the end itself.
        let watched = self
            .pending_incoming
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(call_token);
        if !watched {
            let (reason, cancel_reason) = status.incoming_end();
            log::info!(
                "Incoming call {call_token} ended before its offer was fetched ({reason:?})"
            );
            let info = CallInfo {
                call_id: format!("incoming-{call_token}"),
                remote_uri: payload.caller_uri.clone(),
                remote_name: payload.caller_name.clone(),
                state: CallState::Ended,
                direction: CallDirection::Inbound,
                muted: false,
                on_hold: false,
                duration_secs: 0,
                end_reason: None,
                in_conference: false,
                recording: false,
                codec: None,
                encrypted: false,
                cancel_reason,
            };
            CallEvents::default().emit_ended(&self.events, &info, reason);
        }
        MobileError::CallFailed(ENDED_BEFORE_OFFER.into())
    }

    pub fn accept_incoming_call(
        &self,
        call_token: String,
        preferred_codecs: Vec<AudioCodec>,
    ) -> Result<CallInfo, MobileError> {
        self.accept_video_call(call_token, preferred_codecs, Vec::new())
    }

    /// A Rust-only hook for optional in-process DSP. Capture the target
    /// before preparing the filters. An ended dialog can never be reused.
    pub fn audio_filter_target(&self, call_id: &str) -> Option<Arc<AudioFilterTarget>> {
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let call = calls.get(call_id)?;
        if call.info.state != CallState::Connected || call.info.in_conference {
            return None;
        }
        Some(call.media.as_ref()?.filters.clone())
    }

    pub fn video_session(&self, call_id: String) -> Option<Arc<VideoSession>> {
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let call = calls.get(&call_id)?;
        if !matches!(call.info.state, CallState::Connected | CallState::OnHold) {
            return None;
        }
        call.media.as_ref()?.video.active()
    }

    pub fn accept_video_call(
        &self,
        call_token: String,
        preferred_codecs: Vec<AudioCodec>,
        video_codecs: Vec<VideoCodec>,
    ) -> Result<CallInfo, MobileError> {
        // Before anything else, so a refused accept has no side effects.
        let _reservation = self.reserve_accept(&call_token)?;
        let rt = runtime();
        rt.block_on(async {
            let token = self.auth.token()?;

            // Get the call offer to know what codecs the remote supports. The
            // instance that returns it holds the call, so the accept, the
            // status poll and everything after go there. The push fetched
            // it already, normally: that copy is used.
            let (offer, route, malformed_originate) = match self.take_fetched_offer(&call_token) {
                Some(fetched) => fetched,
                None => self.gateway.get_call_offer(&token, &call_token).await?,
            };

            // An originate marker that was present but unusable: never
            // answer it as an ordinary call with real media.
            if malformed_originate {
                log::warn!("Refusing to accept {call_token}: malformed originate marker");
                return Err(MobileError::InvalidState);
            }

            // Start local media and generate SDP answer
            let codecs = if preferred_codecs.is_empty() {
                self.codec_prefs
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            } else {
                preferred_codecs
            };

            // The PBX asking this device to place a call is not a call to
            // talk on: answer with inactive media and open no RTP socket.
            if let Some(marker) = offer.originate.clone() {
                let sdp_answer = originate::inactive_answer(&offer.sdp_offer);
                self.remember_originate(&offer.call_token, marker, route.clone());
                let call_token = offer.call_token.clone();
                let answered = self
                    .answer_offer(&token, offer, route, None, sdp_answer)
                    .await;
                if matches!(answered, Err(MobileError::InvalidState)) {
                    self.forget_originate(&call_token);
                }
                return answered;
            }

            let advertise = self.quick_public_ip().await;
            let (media_session, sdp_answer) =
                media::create_answer_session(&offer.sdp_offer, &codecs, advertise).await?;

            let sdp_answer = media_session
                .video
                .answer(&offer.sdp_offer, sdp_answer, &video_codecs)
                .await;
            self.answer_offer(&token, offer, route, Some(media_session), sdp_answer)
                .await
        })
    }

    /// Keep an offer fetched for a push, for `accept_incoming_call`.
    fn keep_fetched_offer(&self, offer: &CallOffer, route: &Route, malformed: bool) {
        let mut kept = self
            .fetched_offers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        kept.retain(|_, (_, _, _, at)| at.elapsed() < FETCHED_OFFER_MAX_AGE);
        while kept.len() >= FETCHED_OFFERS_KEPT {
            let Some(oldest) = kept
                .iter()
                .min_by_key(|(_, (_, _, _, at))| *at)
                .map(|(token, _)| token.clone())
            else {
                break;
            };
            kept.remove(&oldest);
        }
        kept.insert(
            offer.call_token.clone(),
            (offer.clone(), route.clone(), malformed, Instant::now()),
        );
    }

    /// The offer a push fetched for `call_token`, if it is recent; used once.
    fn take_fetched_offer(&self, call_token: &str) -> Option<(CallOffer, Route, bool)> {
        let (offer, route, malformed, at) = self
            .fetched_offers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(call_token)?;
        (at.elapsed() < FETCHED_OFFER_MAX_AGE).then_some((offer, route, malformed))
    }

    /// The public IP STUN found on the current network, if recent.
    fn fresh_stun_hint(&self) -> Option<String> {
        let epoch = self.network_epoch.load(Ordering::Acquire);
        self.stun_hint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|(_, on, at)| *on == epoch && at.elapsed() < STUN_HINT_MAX_AGE)
            .map(|(ip, _, _)| ip.clone())
    }

    /// Look the public IP up in the background, unless it is known.
    fn warm_stun(&self) {
        if self.fresh_stun_hint().is_some() {
            return;
        }
        let probe = Arc::clone(&self.stun_probe);
        let hint = Arc::clone(&self.stun_hint);
        let epoch = Arc::clone(&self.network_epoch);
        let budget = self.rebind_stun_budget;
        runtime().spawn(async move {
            let started = epoch.load(Ordering::Acquire);
            if let Ok(Some(ip)) = tokio::time::timeout(budget, probe()).await {
                remember_public_ip(&hint, &epoch, started, ip);
            }
        });
    }

    /// The public IP to advertise for a call being answered or pulled now:
    /// the one already known, or what STUN finds within
    /// [`QUICK_STUN_GRACE`]; `None` (advertise the interface address)
    /// otherwise. The lookup carries on in the background for the next call.
    async fn quick_public_ip(&self) -> Option<String> {
        if let Some(ip) = self.fresh_stun_hint() {
            return Some(ip);
        }
        self.warm_stun();
        let deadline = Instant::now() + QUICK_STUN_GRACE;
        while Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if let Some(ip) = self.fresh_stun_hint() {
                return Some(ip);
            }
        }
        log::info!("No public address yet; advertising the interface address");
        None
    }

    fn remember_originate(&self, call_token: &str, marker: OriginateMarker, route: Route) {
        let mut kept = self
            .originate_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        kept.retain(|(t, _, _)| t != call_token);
        kept.push_back((call_token.to_string(), marker, route));
        while kept.len() > ORIGINATE_CALLS_KEPT {
            kept.pop_front();
        }
    }

    fn forget_originate(&self, call_token: &str) {
        self.originate_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(t, _, _)| t != call_token);
    }

    /// Read the gateway's status for an originate call once and return the
    /// target it handed over, if it has.
    ///
    /// `None` means not yet: the call is still being set up or the PBX has
    /// not sent its REFER, so poll again (every ~500 ms, under the app's own
    /// deadline). `Some` is the only signal to place the call, and only when
    /// it equals the marker the offer carried; the app also checks it
    /// against the push, refuses emergency numbers and dials once per id.
    ///
    /// Errors: `InvalidState` for a call token that was not accepted here as
    /// an originate offer, or a refer that differs from the marker (never
    /// dial); `CallFailed` when the call ended without a refer (stop
    /// polling); `AuthenticationError` / `NetworkError` / `Timeout` are
    /// transient or need a new token, and the app may keep polling.
    pub fn fetch_originate_refer(
        &self,
        call_token: String,
    ) -> Result<Option<OriginateRefer>, MobileError> {
        let (marker, route) = self
            .originate_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(t, _, _)| *t == call_token)
            .map(|(_, m, r)| (m.clone(), r.clone()))
            .ok_or(MobileError::InvalidState)?;
        runtime().block_on(async {
            let (token, generation) = self.auth.snapshot();
            let timeout = self.gateway.status_timeouts().other;
            let status = match self
                .gateway
                .get_call_status(&route, &token, &call_token, timeout)
                .await
            {
                Err(MobileError::AuthenticationError) => {
                    report_auth_rejected(&self.auth, &self.events, generation);
                    return Err(MobileError::AuthenticationError);
                }
                other => other?,
            };
            match status.originate_refer {
                Some(refer) if marker.matches(&refer) => Ok(Some(refer)),
                Some(_) => {
                    log::warn!("Originate refer for {call_token} differs from its marker; refused");
                    Err(MobileError::InvalidState)
                }
                None if status.status == "ended" => Err(MobileError::CallFailed(
                    "the call ended before the PBX asked for the number".into(),
                )),
                None => Ok(None),
            }
        })
    }

    /// Count an accept of `call_token` against [`MAX_LIVE_CALLS`].
    ///
    /// An originate offer is not known to be one yet (the reservation is
    /// taken before the offer is fetched), so it counts like any other
    /// accept; exempting it would mean releasing a slot after the fetch,
    /// racing other accepts. It never holds another call (see
    /// `answer_offer`).
    ///
    /// Refuses (`InvalidState`) when two calls are already live, and an
    /// accept of a call that is already being accepted or is connected.
    /// Offered calls are not counted (see [`MAX_LIVE_CALLS`]), so the app
    /// can still show and decline a third call; it cannot answer it until
    /// one of the others ends.
    fn reserve_accept(&self, call_token: &str) -> Result<AcceptReservation<'_>, MobileError> {
        // Lock order: calls, then pending_outgoing, then accepting.
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let outgoing = self
            .pending_outgoing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut accepting = self
            .accepting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if accepting.contains(call_token) || calls.contains_key(&format!("incoming-{call_token}")) {
            return Err(MobileError::InvalidState);
        }
        if live_call_count(&calls, &outgoing, &accepting) >= MAX_LIVE_CALLS {
            log::warn!("Refusing to accept {call_token}: {MAX_LIVE_CALLS} calls are live");
            return Err(MobileError::InvalidState);
        }
        accepting.insert(call_token.to_string());
        Ok(AcceptReservation {
            accepting: &self.accepting,
            call_token: call_token.to_string(),
        })
    }

    /// Start a call's RTP loops with the platform audio bridge. Without this
    /// the media session exists but has no audio in either direction.
    fn start_media(&self, media: Option<&media::MobileMediaSession>, call_id: &str) {
        let Some(media) = media else { return };
        let events = Arc::clone(&self.events);
        let id = call_id.to_string();
        media.set_recovery_listener(Some(Arc::new(move |recovering| {
            events.media_recovering(id.clone(), recovering);
        })));
        match self
            .audio_bridge
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            Some(bridge) => {
                media.start_with_bridge(bridge);
                log::info!("Started RTP media for {call_id} with the audio bridge");
            }
            None => {
                // RTP must still flow (a moved call is hung up by the PBX if
                // nothing arrives in the first seconds): send silence.
                media.start_with_bridge(Arc::new(media::SilentBridge));
                log::warn!("No audio bridge set; {call_id} sends silence and has no audio");
            }
        }
    }

    /// Send the answer for an offered call and make it the active call.
    ///
    /// If the accept fails with a timeout or a transport error, the gateway
    /// may have accepted the call anyway. The app is told the call ended
    /// (exactly one `Ended` for `incoming-<call_token>`), and the call is
    /// handed to the incoming watch as abandoned: it hangs the call up if it
    /// shows up `active`, and rejects it while it still rings, so it is never
    /// left connected with nobody on this end. A refusal from the gateway
    /// leaves the call offered, as before. `media` is `None` only in tests.
    async fn answer_offer(
        &self,
        token: &str,
        offer: CallOffer,
        route: Route,
        media: Option<media::MobileMediaSession>,
        sdp_answer: String,
    ) -> Result<CallInfo, MobileError> {
        let call_token = offer.call_token.clone();
        let call_id = format!("incoming-{call_token}");
        let info = CallInfo {
            call_id: call_id.clone(),
            remote_uri: offer.caller_uri.clone(),
            remote_name: offer.caller_name.clone(),
            state: CallState::Connected,
            direction: CallDirection::Inbound,
            muted: false,
            on_hold: false,
            duration_secs: 0,
            end_reason: None,
            in_conference: false,
            recording: false,
            codec: media.as_ref().map(media::MobileMediaSession::codec_name),
            encrypted: media
                .as_ref()
                .is_some_and(media::MobileMediaSession::srtp_active),
            cancel_reason: None,
        };

        // From here an `active` status is this handset answering.
        let events = {
            let mut pending = self
                .pending_incoming
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match pending.get_mut(&call_token) {
                Some(entry) => {
                    entry.accepting = true;
                    Arc::clone(&entry.events)
                }
                None => Arc::default(),
            }
        };

        // RTP goes out as soon as the answer exists, not once the gateway
        // has confirmed the accept: the relay latches onto it and the NAT
        // opens meanwhile. Held (silence out, nothing played) while another
        // call has the speaker; it comes off hold below, once that call is.
        if let Some(media) = &media {
            let other_unheld = self
                .calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .values()
                .any(|c| c.info.state == CallState::Connected && !c.info.on_hold);
            media.set_hold(other_unheld);
            if offer.move_id.is_some() && !other_unheld {
                // A call moved here: chirp when its audio arrives.
                media.arm_landing_cue();
            }
            self.start_media(Some(media), &call_id);
        }

        match self
            .gateway
            .accept_call(&route, token, &call_token, &sdp_answer)
            .await
        {
            Ok(()) => {}
            Err(e @ (MobileError::Timeout | MobileError::NetworkError)) => {
                log::warn!("Accept of {call_id} has an unknown outcome ({e}); abandoning it");
                if let Some(media) = &media {
                    media.stop();
                }
                self.watch_incoming(&offer, route, true);
                events.emit_ended(&self.events, &info, EndReason::Failed);
                return Err(e);
            }
            Err(e) => {
                // Refused: the call is still offered and still watched.
                if let Some(entry) = self
                    .pending_incoming
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get_mut(&call_token)
                {
                    entry.accepting = false;
                }
                if let Some(media) = &media {
                    media.stop();
                }
                return Err(e);
            }
        }
        self.clear_pending_incoming(&call_token);

        let poll_stop = Arc::new(AtomicBool::new(false));
        let connected = {
            let mut calls = self
                .calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // The call now counts as connected rather than being accepted.
            self.accepting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&call_token);
            // Queued while the call-map lock is held, so nothing done to the
            // call afterwards can be delivered ahead of it. Refused when the
            // offer was already reported ended (the caller hung up as it
            // was answered). Any other connected call is put on hold, and
            // reported, first.
            // An originate leg carries no media and never takes the speaker
            // or microphone, so it must not hold the user's live calls.
            let connected = events.emit_after(&self.events, info.clone(), || {
                if offer.originate.is_none() {
                    hold_others(&mut calls, &call_id, &self.events);
                }
            });
            if connected {
                // Off hold only now that the other calls are held, so two
                // calls never share the speaker and microphone. (Media was
                // started before the accept; the remote RTP address was set
                // by `create_answer_session` from the caller's SDP offer.)
                if let Some(media) = &media {
                    media.set_hold(false);
                }
                calls.insert(
                    call_id.clone(),
                    ActiveCallState {
                        info: info.clone(),
                        seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
                        media,
                        call_token: Some(call_token.clone()),
                        route: route.clone(),
                        poll_stop: poll_stop.clone(),
                        events: Arc::clone(&events),
                        recorder: None,
                    },
                );
            } else if let Some(media) = &media {
                media.stop();
            }
            connected
        };
        if !connected {
            log::info!("{call_id} ended as it was answered; hanging up");
            self.hang_up().start(HangUpCall {
                route,
                call_id,
                call_token,
                report: true,
            });
            return Err(MobileError::InvalidState);
        }

        // Start polling for remote hangup only after Connected is queued,
        // so a remote hangup can never be reported ahead of it.
        self.start_call_status_poll(call_id, call_token, route, poll_stop);
        Ok(info)
    }

    pub fn reject_incoming_call(&self, call_token: String) -> Result<(), MobileError> {
        let rt = runtime();
        rt.block_on(async {
            let token = self.auth.token()?;
            let route = self
                .pending_incoming
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&call_token)
                .map(|p| p.route.clone())
                .unwrap_or_else(|| self.gateway.primary_route());
            self.gateway
                .reject_call(&route, &token, &call_token)
                .await?;
            // The app learned the call's id from the offer, so it gets the
            // call's one `Ended`, unless the caller had already hung up.
            if let Some(entry) = self.take_pending_incoming(&call_token) {
                entry
                    .events
                    .emit_ended(&self.events, &entry.info, EndReason::Rejected);
            }
            Ok(())
        })
    }

    // ── Outgoing Calls ──────────────────────────────────────────────

    /// Make an outgoing call with a call_id the core picks. The id is first
    /// learned from the `Dialing` event; `make_call_with_id` lets the app
    /// know it before dialing.
    pub fn make_call(
        &self,
        uri: String,
        credentials: SipCredentials,
        preferred_codecs: Vec<AudioCodec>,
    ) -> Result<CallInfo, MobileError> {
        self.make_call_with_id(new_outgoing_call_id(), uri, credentials, preferred_codecs)
    }

    /// Make an outgoing call under `call_id`, which the app chose (normally
    /// from `new_outgoing_call_id`), so that it can hang the call up at any
    /// point, even before this is called.
    pub fn make_call_with_id(
        &self,
        call_id: String,
        uri: String,
        credentials: SipCredentials,
        preferred_codecs: Vec<AudioCodec>,
    ) -> Result<CallInfo, MobileError> {
        self.make_video_call_with_id(call_id, uri, credentials, preferred_codecs, Vec::new())
    }

    pub fn make_video_call_with_id(
        &self,
        call_id: String,
        uri: String,
        credentials: SipCredentials,
        preferred_codecs: Vec<AudioCodec>,
        video_codecs: Vec<VideoCodec>,
    ) -> Result<CallInfo, MobileError> {
        let codecs = if preferred_codecs.is_empty() {
            self.codec_prefs
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        } else {
            preferred_codecs
        };
        let rt = runtime();
        rt.block_on(async {
            // Allocate RTP port and build SDP offer, once the call is
            // reserved, so a hangup meanwhile still finds it.
            let offer = async {
                let (media_session, mut sdp_offer) = media::create_offer_session(&codecs).await?;
                media_session
                    .video
                    .offer(&mut sdp_offer, &video_codecs)
                    .await;
                Ok((Some(media_session), sdp_offer))
            };
            self.dial(call_id, uri, credentials, offer).await
        })
    }

    /// "Move here": pull the user's call `pull_call_id` from another of
    /// their devices to this one, as an outgoing call to `*11` under
    /// `call_id`. See the UDL.
    pub fn pull_call(
        &self,
        call_id: String,
        pull_call_id: String,
        credentials: SipCredentials,
        preferred_codecs: Vec<AudioCodec>,
    ) -> Result<CallInfo, MobileError> {
        if !valid_pull_id(&pull_call_id) {
            log::warn!("Refusing to pull a call with a malformed id");
            return Err(MobileError::InvalidState);
        }
        let codecs = if preferred_codecs.is_empty() {
            self.codec_prefs
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        } else {
            preferred_codecs
        };
        runtime().block_on(async {
            // The audio is waiting on the other device: no STUN wait.
            let offer = async {
                let advertise = self.quick_public_ip().await;
                let (media_session, sdp_offer) = media::create_offer_session_at(
                    &codecs,
                    Some(advertise_or_interface(advertise).await),
                )
                .await?;
                Ok((Some(media_session), sdp_offer))
            };
            self.place_call(
                call_id,
                PULL_TARGET.to_string(),
                credentials,
                Some(pull_call_id),
                offer,
            )
            .await
        })
    }

    /// Reserve `call_id` for a new outgoing call and report it `Dialing`.
    ///
    /// Refuses an id that is malformed, in use or used recently
    /// (`InvalidState`), and one that was hung up before the call was made
    /// (`Cancelled`; its `Ended` has already been reported). Also refuses,
    /// with `InvalidState` and without using up the id, a call that would
    /// exceed [`MAX_LIVE_CALLS`].
    ///
    /// While another call is live, the new call is pinned to that call's
    /// gateway route: it is placed on the same gateway instance, with no
    /// failover to another SRV target, and fails if that instance cannot be
    /// reached. The PBX joins two calls in an attended transfer only when
    /// both reach it from the same gateway (the same source IP), and the
    /// gateway can only refer a pair of calls it holds itself, so a second
    /// call placed through a different instance could never be transferred
    /// to the first. Failing it is better than a consultation call that
    /// silently cannot complete the transfer the user placed it for.
    fn reserve_outgoing(
        &self,
        call_id: &str,
        uri: &str,
    ) -> Result<(String, ReservedOutgoing), MobileError> {
        let client_ref = outgoing_client_ref(call_id)
            .ok_or(MobileError::InvalidState)?
            .to_string();
        // Read before the other locks, which it is never taken under. Only
        // used below if the call is still being accepted then.
        let accepting_routes: Vec<(String, Route)> = self
            .pending_incoming
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, p)| p.accepting)
            .map(|(token, p)| (token.clone(), p.route.clone()))
            .collect();
        // Lock order: calls, then pending_outgoing.
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut outgoing = self
            .pending_outgoing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(precancelled) = outgoing.used(call_id) {
            if std::mem::take(precancelled) {
                log::info!("Outgoing call {call_id} was hung up before it was made");
                return Err(MobileError::Cancelled);
            }
            return Err(MobileError::InvalidState);
        }
        if calls.contains_key(call_id) || outgoing.ringing.contains_key(call_id) {
            return Err(MobileError::InvalidState);
        }
        let (live, pin) = {
            let accepting = self
                .accepting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let pin = live_call_route(&calls, &outgoing).or_else(|| {
                accepting_routes
                    .into_iter()
                    .find(|(token, _)| accepting.contains(token))
                    .map(|(_, route)| route)
            });
            (live_call_count(&calls, &outgoing, &accepting), pin)
        };
        if live >= MAX_LIVE_CALLS {
            log::warn!("Refusing to dial {call_id}: {MAX_LIVE_CALLS} calls are live");
            return Err(MobileError::InvalidState);
        }
        if let Some(route) = &pin {
            log::info!("Dialing {call_id} on {route:?}, the route of the other live call");
        }
        let token = self.auth.token()?;

        let events = Arc::new(CallEvents::default());
        let info = CallInfo {
            call_id: call_id.to_string(),
            remote_uri: uri.to_string(),
            remote_name: None,
            state: CallState::Dialing,
            direction: CallDirection::Outbound,
            muted: false,
            on_hold: false,
            duration_secs: 0,
            end_reason: None,
            in_conference: false,
            recording: false,
            codec: None,
            encrypted: false,
            cancel_reason: None,
        };
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let (outcome_tx, outcome_rx) = tokio::sync::watch::channel(None);
        let attempt: Arc<Mutex<Option<Route>>> = Arc::default();
        let (done_tx, done_rx) = tokio::sync::watch::channel(false);
        outgoing.mark_used(call_id, false);
        outgoing.ringing.insert(
            call_id.to_string(),
            PendingOutgoing {
                info: info.clone(),
                seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
                events: Arc::clone(&events),
                client_ref: client_ref.clone(),
                dialing: false,
                cancel: cancel_tx,
                route: Arc::clone(&attempt),
                request_done: done_rx,
                cancel_outcome: outcome_tx,
            },
        );
        // Queued under the lock, so a hangup's `Ended` follows it.
        events.emit(&self.events, info.clone());
        Ok((
            token,
            ReservedOutgoing {
                info,
                client_ref,
                events,
                cancel_rx,
                outcome_rx,
                attempt,
                done_tx,
                pin,
            },
        ))
    }

    /// Place an outgoing call through the gateway and follow it to
    /// `Connected`, a failure, or a hangup while it rings.
    ///
    /// The call is reserved and reported `Dialing` before anything else,
    /// and stays in `pending_outgoing` until it is answered, so `hangup` can
    /// find it at any point. Whichever of this method and `hangup` removes it
    /// from there owns its next transition. `offer` opens the media session
    /// and builds the SDP offer; tests pass one without media, which needs
    /// network access.
    async fn dial(
        &self,
        call_id: String,
        uri: String,
        credentials: SipCredentials,
        offer: impl std::future::Future<
            Output = Result<(Option<media::MobileMediaSession>, String), MobileError>,
        >,
    ) -> Result<CallInfo, MobileError> {
        self.place_call(call_id, uri, credentials, None, offer)
            .await
    }

    /// Publish only a change the app can act on. An unusable provisional
    /// SDP is not evidence of ringing and cannot enable the microphone.
    fn report_progress(
        &self,
        call_id: &str,
        session: Option<&media::MobileMediaSession>,
        progress: gateway_client::CallProgress,
    ) {
        use gateway_client::CallProgress;
        // Match the order used by hangup and the pending-to-active transition.
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pending = self
            .pending_outgoing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let speaker_busy = calls.values().any(|active| !active.info.on_hold)
            || pending
                .ringing
                .values()
                .any(|p| p.info.call_id != call_id && p.info.state == CallState::EarlyMedia);
        let Some(call) = pending.ringing.get_mut(call_id) else {
            return;
        };
        let previous = (
            call.info.state,
            call.info.codec.clone(),
            call.info.encrypted,
        );
        let state = match progress {
            CallProgress::Redial { plain } => {
                if let Some(session) = session {
                    session.pause_early();
                    session.video.cancel_offer();
                    if plain {
                        session.set_offered_srtp_key(None);
                    }
                }
                CallState::Dialing
            }
            // A retransmitted or forked, bodyless response must not talk
            // over an announcement already selected from this INVITE.
            CallProgress::Ringing if call.info.state == CallState::EarlyMedia => return,
            CallProgress::Ringing => CallState::Ringing,
            CallProgress::Early(sdp) => {
                if let Some(session) = session.filter(|_| !speaker_busy) {
                    if session.select_peer(&sdp).is_ok() {
                        let bridge = self
                            .audio_bridge
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone()
                            .unwrap_or_else(|| Arc::new(media::SilentBridge));
                        session.start_early(bridge);
                        call.info.codec = Some(session.codec_name());
                        call.info.encrypted = session.srtp_active();
                        CallState::EarlyMedia
                    } else {
                        session.pause_early();
                        CallState::Dialing
                    }
                } else {
                    if let Some(session) = session {
                        session.pause_early();
                    }
                    CallState::Dialing
                }
            }
        };
        call.info.state = state;
        if state != CallState::EarlyMedia {
            call.info.codec = None;
            call.info.encrypted = false;
        }
        if previous != (state, call.info.codec.clone(), call.info.encrypted) {
            call.events.emit(&self.events, call.info.clone());
        }
    }

    /// [`Self::dial`], pulling the call `pull` to this device when given
    /// (see `pull_call`).
    async fn place_call(
        &self,
        call_id: String,
        uri: String,
        credentials: SipCredentials,
        pull: Option<String>,
        offer: impl std::future::Future<
            Output = Result<(Option<media::MobileMediaSession>, String), MobileError>,
        >,
    ) -> Result<CallInfo, MobileError> {
        let (
            token,
            ReservedOutgoing {
                mut info,
                client_ref,
                events,
                mut cancel_rx,
                outcome_rx,
                attempt,
                done_tx,
                pin,
            },
        ) = self.reserve_outgoing(&call_id, &uri)?;

        // Opening media includes STUN, which can take a while. A hangup
        // meanwhile returns at once; dropping the unfinished offer drops any
        // session it had opened, which was never started.
        let offer = tokio::select! {
            offer = offer => offer,
            _ = &mut cancel_rx => {
                log::info!("Outgoing call {} hung up while setting up media", call_id);
                return Err(MobileError::Cancelled);
            }
        };
        let (media, sdp_offer) = match offer {
            Ok(offer) => offer,
            Err(e) => {
                // `Dialing` has been reported, so close the call, unless a
                // hangup already has.
                return match self.take_ringing(&call_id) {
                    Some(pending) => {
                        pending
                            .events
                            .emit_ended(&self.events, &pending.info, EndReason::Failed);
                        Err(e)
                    }
                    None => Err(MobileError::Cancelled),
                };
            }
        };

        // Mark the call as sent, unless it has already been hung up: then
        // nothing has been sent and there is nothing to cancel at the
        // gateway. Done under the lock `hangup` takes the call under, so a
        // hangup either sees the mark and cancels at the gateway, or removed
        // the call first and is seen here.
        let hung_up = {
            let mut pending = self
                .pending_outgoing
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match pending.ringing.get_mut(&call_id) {
                Some(call) => {
                    call.dialing = true;
                    false
                }
                None => true,
            }
        };
        if hung_up {
            if let Some(media) = &media {
                media.stop();
            }
            return Err(MobileError::Cancelled);
        }

        // Route the call through the gateway B2BUA — it sends the SIP
        // INVITE on our behalf and returns the SDP answer + call_token.
        //
        // The request runs as its own task so that a hangup can unblock
        // this method without abandoning it. `hangup` cancels the call by
        // its `client_ref`, after which the gateway fails this request with
        // 409; but a gateway without the cancel route, or a call answered
        // first, means the call can only be hung up once its token arrives.
        let gateway = Arc::clone(&self.gateway);
        let registrar = Arc::clone(&self.registrar);
        let destination = uri.clone();
        let pulling = pull.is_some();
        let (updates, mut progress) = tokio::sync::mpsc::channel(4);
        let mut request = tokio::spawn(async move {
            let place = |sdp_offer: String| {
                let (gateway, token, destination, credentials) =
                    (&gateway, &token, &destination, &credentials);
                let (client_ref, attempt, pin) = (&client_ref, &attempt, pin.as_ref());
                let pull = pull.as_deref();
                let updates = &updates;
                async move {
                    gateway
                        .make_call_with_progress(
                            token,
                            destination,
                            &sdp_offer,
                            credentials,
                            gateway_client::Placement {
                                client_ref,
                                attempt,
                                pin,
                                pull,
                            },
                            updates,
                        )
                        .await
                }
            };
            let mut result = place(sdp_offer.clone()).await;
            // The registered instance could not be connected to, so the
            // request was never delivered: move the registration to another
            // instance and place the call there. Not for a call pinned to
            // another live call's instance, which must not move.
            if matches!(result, Err(gateway_client::MakeCallFailure::NotDelivered)) && pin.is_none()
            {
                if let Some(dead) = gateway.registered_route() {
                    match registrar.move_off(&dead).await {
                        Ok(()) => result = place(sdp_offer.clone()).await,
                        Err(e) => log::warn!("Could not move the registration: {e}"),
                    }
                }
            }
            // A 488 for the combined offer does not establish that the
            // far end refused encryption. Retry voice with the SAME key.
            let audio_only = sdp_offer.split_once("m=video ").map(|(voice, _)| voice);
            if matches!(
                result,
                Err(gateway_client::MakeCallFailure::MediaNotAcceptable)
            ) {
                if let Some(voice) = audio_only {
                    let _ = updates
                        .send(gateway_client::CallProgress::Redial { plain: false })
                        .await;
                    result = place(voice.to_owned()).await;
                }
            }
            // The PBX refused SRTP outright (488, as the gateway reports
            // it): place the call once more offering plain RTP. The call is
            // then reported `encrypted = false`. Only on that explicit
            // report; a bare failure is never retried, since it may be
            // anything (busy, no route) and a second INVITE would ring the
            // far end twice.
            let mut downgraded = false;
            if matches!(
                result,
                Err(gateway_client::MakeCallFailure::MediaNotAcceptable)
            ) {
                if let Some(plain) = media::plain_rtp_offer(audio_only.unwrap_or(&sdp_offer)) {
                    log::warn!(
                        "The PBX refused SRTP (488); retrying once with plain RTP. \
                         The call will NOT be encrypted"
                    );
                    downgraded = true;
                    let _ = updates
                        .send(gateway_client::CallProgress::Redial { plain: true })
                        .await;
                    result = place(plain).await;
                }
            }
            let _ = done_tx.send(true);
            result
                .map(|(t, sdp, r)| (t, sdp, r, downgraded))
                .map_err(gateway_client::MakeCallFailure::into_error)
        });

        let answer = loop {
            tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                // `hangup` took the call while it was ringing and has
                // reported `Ended`.
                log::info!("Outgoing call {} cancelled while ringing", call_id);
                if let Some(media) = &media {
                    media.stop();
                }
                let answered = async move { request.await.ok()?.ok().map(|(t, _, r, _)| (t, r)) };
                self.hang_up_if_answered(call_id.clone(), answered, outcome_rx);
                return Err(MobileError::Cancelled);
            }
            Some(update) = progress.recv() => self.report_progress(&call_id, media.as_ref(), update),
            joined = &mut request => break joined.unwrap_or_else(|_| Err(MobileError::CallFailed("call request aborted".into()))),
            }
        };

        let (call_token, sdp_answer, route, downgraded) = match answer {
            Ok(answer) => answer,
            Err(e) => {
                if let Some(media) = &media {
                    media.stop();
                }
                // `Dialing` has been reported, so the failure must close the
                // call with `Ended`, unless a hangup already has.
                return match self.take_ringing(&call_id) {
                    Some(pending) => {
                        pending
                            .events
                            .emit_ended(&self.events, &pending.info, EndReason::Failed);
                        Err(e)
                    }
                    None => Err(MobileError::Cancelled),
                };
            }
        };

        if let Some(media_session) = &media {
            if downgraded {
                media_session.set_offered_srtp_key(None);
            }
            // A malformed final response must never start the microphone
            // toward the provisional peer or silently turn SRTP into RTP.
            if let Err(error) = media_session.select_peer(&sdp_answer) {
                media_session.stop();
                if let Some(pending) = self.take_ringing(&call_id) {
                    pending
                        .events
                        .emit_ended(&self.events, &pending.info, EndReason::Failed);
                    self.hang_up().start(HangUpCall {
                        route,
                        call_id: call_id.clone(),
                        call_token,
                        report: true,
                    });
                    return Err(error);
                }
                self.hang_up_if_answered(
                    call_id,
                    async move { Some((call_token, route)) },
                    outcome_rx,
                );
                return Err(MobileError::Cancelled);
            }
            media_session.video.confirm(&sdp_answer);
        }

        // Transition to connected
        info.state = CallState::Connected;
        info.codec = media.as_ref().map(media::MobileMediaSession::codec_name);
        info.encrypted = media
            .as_ref()
            .is_some_and(media::MobileMediaSession::srtp_active);
        if !info.encrypted {
            log::warn!("{call_id} is connected with plain RTP: call audio is NOT encrypted");
        }
        let poll_stop = Arc::new(AtomicBool::new(false));

        // Move the call from pending to active in one step with respect to
        // `hangup`, which also holds the call map while it checks the
        // pending map, so a hangup always finds the call in one of them.
        let unclaimed = {
            let mut calls = self
                .calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut pending = self
                .pending_outgoing
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(ringing) = pending.ringing.remove(&call_id) {
                // Any other connected call goes on hold, and is reported,
                // before this one connects and its media starts, so two
                // calls never share the speaker and microphone.
                hold_others(&mut calls, &call_id, &self.events);
                self.start_media(media.as_ref(), &call_id);
                if let (Some(media), true) = (&media, pulling) {
                    // Until the pulled call's audio arrives.
                    media.start_connecting_cue();
                }
                calls.insert(
                    call_id.clone(),
                    ActiveCallState {
                        info: info.clone(),
                        seq: ringing.seq,
                        media,
                        call_token: Some(call_token.clone()),
                        route: route.clone(),
                        poll_stop: poll_stop.clone(),
                        events: Arc::clone(&events),
                        recorder: None,
                    },
                );
                // Queued under the lock: a hold or hangup that finds the call
                // now is queued after this.
                events.emit(&self.events, info.clone());
                None
            } else {
                Some(media)
            }
        };
        if let Some(media) = unclaimed {
            // Hung up after the gateway answered but before the call was
            // active here; `Ended` has been reported.
            log::info!("Outgoing call {} answered after it was cancelled", call_id);
            if let Some(media) = media {
                media.stop();
            }
            self.hang_up_if_answered(
                call_id.clone(),
                std::future::ready(Some((call_token, route))),
                outcome_rx,
            );
            return Err(MobileError::Cancelled);
        }

        // The poll starts after Connected is queued, so a remote hangup can
        // never be reported ahead of it.
        self.start_call_status_poll(call_id.clone(), call_token, route, poll_stop);
        log::info!("Outgoing call to {} connected via gateway", uri);

        Ok(info)
    }

    /// Hang up an outgoing call cancelled by `hangup` if `answered` yields a
    /// call token, in the background; `make_call` has already returned.
    ///
    /// The call is left alone when the gateway accepted the cancel, since it
    /// ends a call whose answer crossed the CANCEL itself. Otherwise (the call
    /// was answered first, or the gateway has no cancel route) it is hung up
    /// here.
    fn hang_up_if_answered(
        &self,
        call_id: String,
        answered: impl std::future::Future<Output = Option<(String, Route)>> + Send + 'static,
        mut cancel_outcome: tokio::sync::watch::Receiver<Option<bool>>,
    ) {
        let hang_up = self.hang_up();
        runtime().spawn(async move {
            // A 409 (cancelled) or any other failure leaves nothing to hang up.
            let Some((call_token, route)) = answered.await else {
                return;
            };
            let accepted = tokio::time::timeout(
                CANCEL_OUTCOME_WAIT,
                cancel_outcome.wait_for(Option::is_some),
            )
            .await
            .is_ok_and(|outcome| outcome.is_ok_and(|o| *o == Some(true)));
            if accepted {
                log::info!("Cancelled call was answered; the gateway ends it");
                return;
            }
            log::info!("Cancelled outgoing call was answered; hanging it up");
            hang_up
                .run(HangUpCall {
                    route,
                    call_id,
                    call_token,
                    report: true,
                })
                .await;
        });
    }

    // ── Mid-call Controls ───────────────────────────────────────────

    /// Hang up a call. Never waits on the gateway.
    ///
    /// The call is torn down locally and `Ended` is queued at once; the
    /// gateway request (hangup for an active call, cancel for a ringing one)
    /// runs in the background. Returns `AuthenticationError` without sending
    /// anything when there is no gateway token; a token the gateway rejects
    /// is reported through `on_auth_required`, and any other failure through
    /// `on_error`, since the far end may then still be connected.
    pub fn hangup(&self, call_id: String) -> Result<(), MobileError> {
        let call = match self.take_for_hangup(&call_id) {
            TakenCall::Active(call) => call,
            TakenCall::Ringing(pending) => return self.cancel_ringing(pending),
            TakenCall::NotYetMade => {
                // Reported now: the app chose the id, so it knows it. The
                // later `make_call_with_id` returns `Cancelled` and sends
                // nothing.
                CallEvents::default().emit_ended(
                    &self.events,
                    &CallInfo {
                        call_id: call_id.clone(),
                        remote_uri: String::new(),
                        remote_name: None,
                        state: CallState::Ended,
                        direction: CallDirection::Outbound,
                        muted: false,
                        on_hold: false,
                        duration_secs: 0,
                        end_reason: None,
                        in_conference: false,
                        recording: false,
                        codec: None,
                        encrypted: false,
                        cancel_reason: None,
                    },
                    EndReason::Cancelled,
                );
                return Ok(());
            }
            TakenCall::Missing => return Err(MobileError::InvalidState),
        };
        emit_ended(&self.events, &call, EndReason::LocalHangup);

        let Some(call_token) = call.call_token.clone() else {
            return Ok(());
        };
        if self.auth.current().is_none() {
            log::warn!("No gateway token; call {call_id} was not hung up at the gateway");
            return Err(MobileError::AuthenticationError);
        }
        self.hang_up().start(HangUpCall {
            route: call.route.clone(),
            call_id,
            call_token,
            report: true,
        });
        Ok(())
    }

    /// Hang up an outgoing call that is still ringing.
    ///
    /// `Ended` is queued and `make_call` is released with `Cancelled` at once.
    /// The call is then cancelled at the gateway by its `client_ref`, in the
    /// background. If the gateway has no ringing call by that ref yet (the
    /// cancel overtook `POST /v1/calls`), the cancel is retried with backoff
    /// while that request is in flight. If it never lands (answered meanwhile,
    /// or a gateway without the route), `make_call`'s background task hangs
    /// the call up once its token arrives.
    fn cancel_ringing(&self, pending: PendingOutgoing) -> Result<(), MobileError> {
        pending
            .events
            .emit_ended(&self.events, &pending.info, EndReason::Cancelled);
        let _ = pending.cancel.send(());
        if !pending.dialing {
            return Ok(());
        }
        if self.auth.current().is_none() {
            // Nothing to cancel with; the call is hung up if it is answered,
            // and that request's 401 asks the app for a token.
            let _ = pending.cancel_outcome.send(Some(false));
            return Err(MobileError::AuthenticationError);
        }

        let gateway = Arc::clone(&self.gateway);
        let auth = Arc::clone(&self.auth);
        let events = Arc::clone(&self.events);
        let PendingOutgoing {
            info,
            client_ref,
            route,
            request_done,
            cancel_outcome,
            ..
        } = pending;
        runtime().spawn(async move {
            let target = CancelTarget {
                call_id: &info.call_id,
                client_ref: &client_ref,
                route: &route,
                request_done,
            };
            let accepted = cancel_at_gateway(&gateway, &auth, &events, target).await;
            let _ = cancel_outcome.send(Some(accepted));
        });
        Ok(())
    }

    /// Take a call out of the engine for `hangup`: an active call (with its
    /// poll and media stopped) or an outgoing call that is still ringing.
    fn take_for_hangup(&self, call_id: &str) -> TakenCall {
        let mut calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(mut call) = remove_call(&mut calls, call_id, &self.events) {
            drop(calls);
            stop_call(&mut call);
            return TakenCall::Active(Box::new(call));
        }
        // Still holding the call map, so `dial` cannot move the call from
        // pending to active between the two lookups.
        let mut outgoing = self
            .pending_outgoing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pending) = outgoing.ringing.remove(call_id) {
            return TakenCall::Ringing(pending);
        }
        // An outgoing id the core has not seen: the app is hanging up a call
        // it is about to make. Remember that, so the call is never dialed.
        if outgoing_client_ref(call_id).is_some() && outgoing.used(call_id).is_none() {
            outgoing.mark_used(call_id, true);
            return TakenCall::NotYetMade;
        }
        TakenCall::Missing
    }

    /// Remove a ringing outgoing call, if a hangup has not already.
    fn take_ringing(&self, call_id: &str) -> Option<PendingOutgoing> {
        self.pending_outgoing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ringing
            .remove(call_id)
    }

    /// Blind-transfer an active call to `target`, and wait for the outcome.
    ///
    /// The gateway sends the REFER and answers 202 once the PBX has accepted
    /// it. That is not yet success: the PBX reports the outcome later, so the
    /// call's status is then polled until it shows one.
    /// - Ended with reason `transferred`: this handset is out of the call; the
    ///   call and media are torn down, `Ended` is emitted, and this returns.
    /// - `transfer: failed`: `CallFailed` with the SIP status in the message.
    ///   The call stays fully up.
    /// - No outcome within `transfer_timeout`: `Timeout`, call still up.
    /// - The call ended for another reason meanwhile: `InvalidState`, and the
    ///   call is reported `Ended` like any remote hangup.
    /// - A gateway that does not report transfer outcomes (no `transfer` field
    ///   on the active call): the call is ended on the 202, as before.
    ///
    /// Any error from the REFER itself leaves the call as it was.
    pub fn transfer_call(&self, call_id: String, target: String) -> Result<(), MobileError> {
        let target = target.trim();
        validate_transfer_target(target)?;

        let (call_token, route) = {
            let calls = self
                .calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let call = calls.get(&call_id).ok_or(MobileError::InvalidState)?;
            // Only gateway-routed calls can be transferred: the REFER is sent
            // by the gateway on the call it holds.
            let call_token = call.call_token.clone().ok_or(MobileError::InvalidState)?;
            (call_token, call.route.clone())
        };

        let rt = runtime();
        rt.block_on(async {
            let token = self.auth.token()?;
            self.gateway
                .transfer_call(&route, &token, &call_token, target)
                .await?;
            log::info!(
                "Transfer of {} accepted by the PBX; waiting for the outcome",
                call_id
            );
            let leg = TransferLeg {
                call_id: &call_id,
                call_token: &call_token,
                route: &route,
            };
            self.await_transfer_outcome(&[leg]).await
        })
    }

    /// Attended-transfer: join the far ends of `call_id` and
    /// `consult_call_id` (typically a call to the transfer target the user
    /// placed while `call_id` was on hold) and drop this phone from both,
    /// then wait for the outcome. See `transfer_call` for how the outcome is
    /// followed; here it is followed on both calls.
    ///
    /// - Success: both calls end, each reported `Ended` once with reason
    ///   `Transferred`.
    /// - `transfer: failed`: `CallFailed` (or `Timeout` for 408), and both
    ///   calls stay up, as they were (either may be on hold here).
    /// - Either call ended for another reason meanwhile: `InvalidState`; that
    ///   call is reported `Ended`, and the other stays up.
    ///
    /// Each call may be incoming or outgoing, in any combination; the REFER
    /// goes on `call_id` with `Replaces` naming `consult_call_id`.
    ///
    /// Checked here before anything is sent, leaving both calls as they
    /// were: `InvalidState` unless both are distinct connected
    /// gateway-routed calls. Any error from the REFER itself also leaves
    /// both calls as they were, including `TransferUnsupported` from a
    /// gateway or PBX that cannot join these two calls.
    pub fn transfer_attended(
        &self,
        call_id: String,
        consult_call_id: String,
    ) -> Result<(), MobileError> {
        if call_id == consult_call_id {
            return Err(MobileError::InvalidState);
        }
        let (call_token, route, consult_token, consult_route) = {
            let calls = self
                .calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let call = calls.get(&call_id).ok_or(MobileError::InvalidState)?;
            let consult = calls
                .get(&consult_call_id)
                .ok_or(MobileError::InvalidState)?;
            let call_token = call.call_token.clone().ok_or(MobileError::InvalidState)?;
            let consult_token = consult
                .call_token
                .clone()
                .ok_or(MobileError::InvalidState)?;
            (
                call_token,
                call.route.clone(),
                consult_token,
                consult.route.clone(),
            )
        };

        let rt = runtime();
        rt.block_on(async {
            let token = self.auth.token()?;
            self.gateway
                .transfer_attended(&route, &token, &call_token, &consult_token)
                .await?;
            log::info!(
                "Attended transfer of {call_id} with {consult_call_id} accepted by the PBX; \
                 waiting for the outcome"
            );
            let legs = [
                TransferLeg {
                    call_id: &call_id,
                    call_token: &call_token,
                    route: &route,
                },
                TransferLeg {
                    call_id: &consult_call_id,
                    call_token: &consult_token,
                    route: &consult_route,
                },
            ];
            self.await_transfer_outcome(&legs).await
        })
    }

    /// Poll the calls of a transfer after the PBX accepted it until the
    /// outcome is known. See `transfer_call` and `transfer_attended`.
    ///
    /// The gateway reports an attended transfer's outcome on both calls, so
    /// the first verdict on either decides. On success each call ends with
    /// its own `Ended`; once one has, the others get
    /// [`TRANSFER_SETTLE`] to follow before they are ended here (and hung up
    /// at the gateway, in case they are somehow still up there).
    async fn await_transfer_outcome(&self, legs: &[TransferLeg<'_>]) -> Result<(), MobileError> {
        let deadline = Instant::now() + self.transfer_timeout;
        let mut gone: Vec<GoneDetector> = legs.iter().map(|_| GoneDetector::default()).collect();
        let mut transferred = vec![false; legs.len()];
        // Set once the first call is reported transferred.
        let mut settle_by: Option<Instant> = None;
        loop {
            tokio::time::sleep(self.transfer_poll_interval).await;
            let token = self.auth.token()?;
            for (i, leg) in legs.iter().enumerate() {
                if transferred[i] {
                    continue;
                }
                let call_id = leg.call_id;
                let status = match self
                    .gateway
                    .get_call_status(
                        leg.route,
                        &token,
                        leg.call_token,
                        self.gateway.status_timeouts().other,
                    )
                    .await
                {
                    Ok(status) => status,
                    // The calls are still up; the app must fetch a new token.
                    Err(MobileError::AuthenticationError) => {
                        return Err(MobileError::AuthenticationError)
                    }
                    Err(e) => {
                        log::warn!("Transfer status poll for {call_id} failed: {e}");
                        continue;
                    }
                };
                let succeeded = transferred.iter().any(|t| *t);
                // A gateway that merely forgot a call whose audio still
                // arrives has not ended it: the wait goes on.
                let forgotten = !succeeded
                    && status.status == "unknown"
                    && media_alive(&self.calls, call_id, self.media_silence);
                if gone[i].is_gone(&status.status) && !forgotten {
                    // The call is over at the gateway. Whoever removes it
                    // from the map (this, the status poll, or a hangup)
                    // reports `Ended`, once. After another call of the
                    // transfer was transferred, this one ending is the
                    // transfer completing, whatever the gateway calls it.
                    let reason = if succeeded {
                        EndReason::Transferred
                    } else {
                        EndReason::from_gateway(status.reason.as_deref(), EndReason::RemoteHangup)
                    };
                    let ended = end_call_locally(&self.calls, &self.events, call_id, reason);
                    // Given up on here, not ended by the gateway.
                    if ended && status.status == "unknown" && !succeeded {
                        self.hang_up().start(HangUpCall {
                            route: leg.route.clone(),
                            call_id: call_id.to_string(),
                            call_token: leg.call_token.to_string(),
                            report: false,
                        });
                    }
                    if reason == EndReason::Transferred {
                        log::info!("Call {call_id} transferred");
                        transferred[i] = true;
                        continue;
                    }
                    log::info!(
                        "Call {call_id} ended during its transfer (reason: {:?})",
                        status.reason
                    );
                    return Err(MobileError::InvalidState);
                }
                // Once a call has been transferred, the transfer succeeded;
                // the others are only waited on to end.
                if status.status != "active" || succeeded {
                    continue;
                }
                match status.transfer.as_deref() {
                    None => {
                        // A gateway that does not report outcomes: the 202
                        // is all there is.
                        log::info!("Gateway reports no transfer outcome; ending the call");
                        for leg in legs {
                            end_call_locally(
                                &self.calls,
                                &self.events,
                                leg.call_id,
                                EndReason::Transferred,
                            );
                        }
                        return Ok(());
                    }
                    // 408 means no outcome: the gateway's NOTIFY watchdog
                    // gave up, or the PBX itself timed out. The transfer did
                    // not happen, and the calls are still up.
                    Some("failed") if status.transfer_code == Some(408) => {
                        log::warn!("Transfer of {call_id} timed out (SIP 408)");
                        return Err(MobileError::Timeout);
                    }
                    Some("failed") => {
                        let code = status
                            .transfer_code
                            .map_or_else(|| "unknown".to_string(), |c| c.to_string());
                        log::warn!("Transfer of {call_id} failed: SIP {code}");
                        let still_up = if legs.len() > 1 {
                            "the calls are still up"
                        } else {
                            "the call is still up"
                        };
                        return Err(MobileError::CallFailed(format!(
                            "the transfer failed (SIP {code}); {still_up}"
                        )));
                    }
                    _ => {}
                }
            }
            if transferred.iter().all(|t| *t) {
                return Ok(());
            }
            let now = Instant::now();
            if transferred.iter().any(|t| *t) {
                let settle_by =
                    *settle_by.get_or_insert(now + TRANSFER_SETTLE.min(self.transfer_timeout));
                if now >= settle_by {
                    for (leg, _) in legs.iter().zip(&transferred).filter(|(_, t)| !**t) {
                        self.end_transferred_leg(leg);
                    }
                    return Ok(());
                }
            } else if now >= deadline {
                log::warn!("No transfer outcome; the call is still up");
                return Err(MobileError::Timeout);
            }
        }
    }

    /// End a call of a transfer that succeeded but which the gateway still
    /// reports up: here at once, and at the gateway in the background.
    fn end_transferred_leg(&self, leg: &TransferLeg<'_>) {
        let call_id = leg.call_id.to_string();
        log::warn!("{call_id} is still up after its transfer succeeded; hanging it up");
        if !end_call_locally(&self.calls, &self.events, &call_id, EndReason::Transferred) {
            return;
        }
        self.hang_up().start(HangUpCall {
            route: leg.route.clone(),
            call_id,
            call_token: leg.call_token.to_string(),
            report: true,
        });
    }

    /// Mute or unmute the microphone on a call. On a conferenced call the
    /// microphone is shared, so both calls are muted and reported, the named
    /// one first.
    pub fn set_mute(&self, call_id: String, muted: bool) -> Result<(), MobileError> {
        let mut calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !calls.contains_key(&call_id) {
            return Err(MobileError::InvalidState);
        }
        let mut ids = conference_members(&calls, &call_id);
        if ids.is_empty() {
            ids.push(call_id);
        }
        for id in ids {
            let call = calls.get_mut(&id).expect("listed from the map");
            if let Some(media) = &call.media {
                media.set_mute(muted);
            }
            call.info.muted = muted;
            // Queued under the call-map lock, so concurrent changes are
            // delivered in the order they were applied.
            call.events.emit(&self.events, call.info.clone());
        }
        Ok(())
    }

    /// Hold or resume a call, locally (no re-INVITE).
    ///
    /// Resuming a call first holds every other connected call, so at most
    /// one is ever off hold; each call whose hold state changed is reported.
    pub fn set_hold(&self, call_id: String, on_hold: bool) -> Result<(), MobileError> {
        let mut calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !calls.contains_key(&call_id) {
            return Err(MobileError::InvalidState);
        }
        // A conference is held and resumed as a whole: both calls, the named
        // one reported first. It stays a conference while held.
        let members = conference_members(&calls, &call_id);
        if !members.is_empty() {
            for (i, id) in members.iter().enumerate() {
                let call = calls.get_mut(id).expect("listed from the map");
                if apply_hold(call, on_hold) || i == 0 {
                    call.events.emit(&self.events, call.info.clone());
                }
            }
            return Ok(());
        }
        if !on_hold {
            hold_others(&mut calls, &call_id, &self.events);
        }
        let call = calls.get_mut(&call_id).expect("checked above");
        apply_hold(call, on_hold);
        // Queued under the call-map lock, so concurrent changes are
        // delivered in the order they were applied.
        call.events.emit(&self.events, call.info.clone());
        Ok(())
    }

    /// Put `active_call_id` on hold and resume `held_call_id`, in one step
    /// with respect to every other call control.
    ///
    /// Throws `InvalidState` unless both are distinct connected calls. Each
    /// call whose hold state changed is reported, the one going on hold
    /// first.
    pub fn swap_calls(
        &self,
        active_call_id: String,
        held_call_id: String,
    ) -> Result<(), MobileError> {
        if active_call_id == held_call_id {
            return Err(MobileError::InvalidState);
        }
        let mut calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !calls.contains_key(&active_call_id) || !calls.contains_key(&held_call_id) {
            return Err(MobileError::InvalidState);
        }
        // Conferenced calls are both active; split the conference first.
        if calls.values().any(|c| c.info.in_conference) {
            return Err(MobileError::InvalidState);
        }
        let active = calls.get_mut(&active_call_id).expect("checked above");
        if apply_hold(active, true) {
            active.events.emit(&self.events, active.info.clone());
        }
        hold_others(&mut calls, &held_call_id, &self.events);
        let held = calls.get_mut(&held_call_id).expect("checked above");
        if apply_hold(held, false) {
            held.events.emit(&self.events, held.info.clone());
        }
        log::info!("Swapped calls: {active_call_id} held, {held_call_id} active");
        Ok(())
    }

    /// Start recording a connected call to a new WAV file at `path`.
    ///
    /// 16-bit PCM mono at the call's codec rate. What the far end says is
    /// mixed with what is sent to it (the microphone and, in a conference,
    /// the other far end). Reports the call with `recording` true.
    pub fn start_recording(&self, call_id: String, path: String) -> Result<(), MobileError> {
        self.start_recording_inner(call_id, path, None)
    }

    /// `start_recording`, and play the recording consent tone: a short beep
    /// the far end hears (and the recording holds) when the recording starts,
    /// so they know the call is recorded. `repeat_secs` of 0 plays it once;
    /// any other value repeats it that often (at least 5 s) until
    /// `stop_recording` or the call ends. The beep is part of the audio that
    /// is sent, so it plays through mute and hold; it is not played on the
    /// local speaker.
    pub fn start_recording_with_consent_tone(
        &self,
        call_id: String,
        path: String,
        repeat_secs: u32,
    ) -> Result<(), MobileError> {
        self.start_recording_inner(call_id, path, Some(repeat_secs))
    }

    fn start_recording_inner(
        &self,
        call_id: String,
        path: String,
        consent_tone: Option<u32>,
    ) -> Result<(), MobileError> {
        let mut calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let call = calls.get_mut(&call_id).ok_or(MobileError::InvalidState)?;
        if call.recorder.is_some() {
            return Err(MobileError::InvalidState);
        }
        let rate = call
            .media
            .as_ref()
            .map_or(8000, media::MobileMediaSession::sample_rate);
        let recorder = media::CallRecorder::create(&path, rate).map_err(|e| {
            log::warn!("Cannot record {call_id}: {e}");
            MobileError::MediaError
        })?;
        let recorder = Arc::new(recorder);
        if let Some(media) = &call.media {
            media.set_recorder(Some(Arc::clone(&recorder)));
            if consent_tone.is_some() {
                media.set_consent_tone(consent_tone);
            }
        }
        call.recorder = Some(recorder);
        call.info.recording = true;
        call.events.emit(&self.events, call.info.clone());
        log::info!("Recording {call_id} at {rate} Hz");
        Ok(())
    }

    /// Stop recording a call, finish its WAV file and return the path.
    pub fn stop_recording(&self, call_id: String) -> Result<String, MobileError> {
        let mut calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let call = calls.get_mut(&call_id).ok_or(MobileError::InvalidState)?;
        let recorder = call.recorder.take().ok_or(MobileError::InvalidState)?;
        if let Some(media) = &call.media {
            media.set_recorder(None);
            media.set_consent_tone(None);
        }
        call.info.recording = false;
        call.events.emit(&self.events, call.info.clone());
        drop(calls);
        recorder.finish().map_err(|e| {
            log::warn!("Recording of {call_id} could not be finished: {e}");
            MobileError::MediaError
        })?;
        log::info!("Stopped recording {call_id}");
        Ok(recorder.path().to_string())
    }

    /// Whether a call is being recorded.
    pub fn is_recording(&self, call_id: String) -> bool {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&call_id)
            .is_some_and(|c| c.recorder.is_some())
    }

    /// Merge two connected calls into a local three-way conference.
    ///
    /// Both calls come off hold. Each far end hears the microphone plus the
    /// other far end, and the speaker plays both far ends, mixed here (no
    /// PBX conference bridge). Both are reported, `call_a` first, `Connected`
    /// with `in_conference` true.
    ///
    /// Throws `InvalidState` unless the two are distinct connected calls
    /// (held or not; not ringing, not ended) and neither is already in a
    /// conference.
    pub fn conference_merge(&self, call_a: String, call_b: String) -> Result<(), MobileError> {
        if call_a == call_b {
            return Err(MobileError::InvalidState);
        }
        let mut calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (Some(a), Some(b)) = (calls.get(&call_a), calls.get(&call_b)) else {
            return Err(MobileError::InvalidState);
        };
        if a.info.in_conference || b.info.in_conference {
            return Err(MobileError::InvalidState);
        }
        // Joined before either is taken off hold, so the two never read the
        // microphone or play to the speaker each on its own.
        if let (Some(a), Some(b)) = (&a.media, &b.media) {
            media::MobileMediaSession::join_conference(a, b);
        }
        for id in [&call_a, &call_b] {
            let call = calls.get_mut(id).expect("checked above");
            call.info.in_conference = true;
            apply_hold(call, false);
            call.events.emit(&self.events, call.info.clone());
        }
        log::info!("Conference: {call_a} and {call_b} merged");
        Ok(())
    }

    /// End the local conference and keep both calls: the most recently
    /// created call stays (or becomes) `Connected`, the other goes `OnHold`.
    /// Both are reported with `in_conference` false, the held one first.
    /// Throws `InvalidState` when there is no conference.
    pub fn conference_split(&self) -> Result<(), MobileError> {
        let mut calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut members: Vec<(u64, String)> = calls
            .iter()
            .filter(|(_, c)| c.info.in_conference)
            .map(|(id, c)| (c.seq, id.clone()))
            .collect();
        if members.is_empty() {
            return Err(MobileError::InvalidState);
        }
        members.sort();
        let (_, keep) = members.pop().expect("not empty");
        // Held before the mixer lets go, so the two never share the
        // microphone and speaker unmixed.
        for (_, id) in &members {
            let call = calls.get_mut(id).expect("listed from the map");
            apply_hold(call, true);
        }
        for (_, id) in members.iter().chain(std::iter::once(&(0, keep.clone()))) {
            let call = calls.get_mut(id).expect("listed from the map");
            if let Some(media) = &call.media {
                media.leave_conference();
            }
            call.info.in_conference = false;
        }
        for (_, id) in &members {
            let call = calls.get(id).expect("listed from the map");
            call.events.emit(&self.events, call.info.clone());
        }
        let call = calls.get_mut(&keep).expect("listed from the map");
        apply_hold(call, false);
        call.events.emit(&self.events, call.info.clone());
        log::info!("Conference split: {keep} stays active");
        Ok(())
    }

    pub fn send_dtmf(&self, call_id: String, digit: String) -> Result<(), MobileError> {
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let call = calls.get(&call_id).ok_or(MobileError::InvalidState)?;

        if let Some(media) = &call.media {
            media.send_dtmf(&digit);
        }

        Ok(())
    }

    // ── Call Status Polling ────────────────────────────────────────

    /// Spawn a background thread that polls the gateway for a call's status
    /// every `poll_interval` until `stop` is set, `on_status` returns true, or
    /// `max_age` (when given) has elapsed.
    ///
    /// The thread reads the current gateway token on every poll, so a token
    /// replaced by `set_gateway_token` is picked up rather than polling with
    /// an expired one.
    ///
    /// With `watch_instance`, an instance that stops answering is treated as
    /// gone: once it has been unreachable for [`INSTANCE_LOST_AFTER`] while
    /// another instance answers (or [`INSTANCE_LOST_ALONE_AFTER`] in any
    /// case), `on_status` gets [`INSTANCE_LOST`] with reason `gateway_lost`,
    /// on every poll until it answers again. A phone that is itself offline
    /// reaches no instance, so a short outage or a network handover does not
    /// end the call.
    fn spawn_status_poll(
        &self,
        route: Route,
        call_token: String,
        stop: Arc<AtomicBool>,
        max_age: Option<Duration>,
        watch_instance: bool,
        mut on_status: impl FnMut(&CallStatusResponse) -> PollAction + Send + 'static,
    ) {
        let started = Instant::now();
        let gateway = Arc::clone(&self.gateway);
        let auth = Arc::clone(&self.auth);
        let handler = Arc::clone(&self.events);
        let mut hang_up = Some(self.hang_up());
        let interval = self.poll_interval;
        let (lost_after, lost_alone_after) = self.instance_lost_after;
        let mut unreachable_since: Option<Instant> = None;
        let mut unauthorized_since: Option<Instant> = None;
        // Another instance answered after our last failed poll.
        let mut another_answered = false;

        // A task on the shared runtime rather than a thread with its own: no
        // thread per call, and the request goes out on the call's own route
        // with the engine's pinned clients. Callbacks it raises are delivered
        // on the dispatch thread, never on this task.
        runtime().spawn(async move {
            loop {
                tokio::time::sleep(interval).await;

                if stop.load(Ordering::Relaxed) {
                    log::debug!("Call status poll stopped for {}", call_token);
                    break;
                }
                if max_age.is_some_and(|age| started.elapsed() >= age) {
                    log::debug!("Call status poll expired for {}", call_token);
                    break;
                }

                // With no token at all the request goes out unauthenticated,
                // so the gateway's 401 reaches the app the same way.
                let (token, generation) = auth.snapshot();
                let timeouts = gateway.status_timeouts();
                let timeout = if watch_instance {
                    timeouts.connected
                } else {
                    timeouts.other
                };
                let polled = gateway
                    .get_call_status(&route, &token, &call_token, timeout)
                    .await;
                let polled = match polled {
                    Err(MobileError::NetworkError | MobileError::Timeout) if watch_instance => {
                        let since = *unreachable_since.get_or_insert_with(Instant::now);
                        let down = since.elapsed();
                        // This poll started after that answer: ours is still
                        // down while another is up.
                        let confirmed = std::mem::take(&mut another_answered);
                        if down >= lost_alone_after || (confirmed && down >= lost_after) {
                            log::debug!(
                                "Gateway instance {} holding {} has been unreachable for {:?}",
                                route.target(),
                                call_token,
                                down
                            );
                            if down < lost_alone_after {
                                another_answered = gateway.another_instance_up(&route).await;
                            }
                            Ok(instance_lost())
                        } else {
                            if down >= lost_after {
                                another_answered = gateway.another_instance_up(&route).await;
                            }
                            Err(MobileError::NetworkError)
                        }
                    }
                    // The instance answers, but says nothing about the call.
                    // A token nobody replaces must not keep a dead call up.
                    Err(MobileError::AuthenticationError) if watch_instance => {
                        unreachable_since = None;
                        another_answered = false;
                        let since = *unauthorized_since.get_or_insert_with(Instant::now);
                        if since.elapsed() >= lost_alone_after {
                            report_auth_rejected(&auth, &handler, generation);
                            Ok(instance_lost())
                        } else {
                            Err(MobileError::AuthenticationError)
                        }
                    }
                    answered => {
                        unreachable_since = None;
                        unauthorized_since = None;
                        another_answered = false;
                        answered
                    }
                };
                match polled {
                    Ok(status) => match on_status(&status) {
                        PollAction::Continue => {}
                        PollAction::Stop => {
                            stop.store(true, Ordering::Relaxed);
                            break;
                        }
                        PollAction::Reject => {
                            if let Err(e) = gateway.reject_call(&route, &token, &call_token).await {
                                log::warn!("Could not reject {}: {}", call_token, e);
                            }
                        }
                        PollAction::HangUp => {
                            stop.store(true, Ordering::Relaxed);
                            if let Some(hang_up) = hang_up.take() {
                                hang_up.start(HangUpCall {
                                    route: route.clone(),
                                    call_id: format!("incoming-{call_token}"),
                                    call_token: call_token.clone(),
                                    report: true,
                                });
                            }
                            break;
                        }
                        PollAction::HangUpQuietly(call_id) => {
                            stop.store(true, Ordering::Relaxed);
                            if let Some(hang_up) = hang_up.take() {
                                hang_up.start(HangUpCall {
                                    route: route.clone(),
                                    call_id,
                                    call_token: call_token.clone(),
                                    report: false,
                                });
                            }
                            break;
                        }
                    },
                    // An expired token says nothing about the call, so the
                    // poll keeps the call up and keeps polling; it resumes
                    // with the next token from `set_gateway_token`.
                    Err(MobileError::AuthenticationError) => {
                        report_auth_rejected(&auth, &handler, generation);
                    }
                    Err(e) => {
                        log::warn!("Call status poll error: {}", e);
                    }
                }
            }
        });
    }

    /// Poll an established call for a remote hangup (BYE from the PBX).
    ///
    /// When the gateway reports the call gone, the poll thread tears the call
    /// down and emits `Ended` itself, so apps learn of a remote hangup through
    /// `on_call_state_changed` without polling `check_remote_hangup`.
    ///
    /// Only `ended` is the gateway saying the call is over. When its instance
    /// is lost, or it says `unknown`, the call stays up while the far end's
    /// media arrives ([`media_alive`]) and polling goes on.
    fn start_call_status_poll(
        &self,
        call_id: String,
        call_token: String,
        route: Route,
        stop: Arc<AtomicBool>,
    ) {
        let calls = Arc::clone(&self.calls);
        let handler = Arc::clone(&self.events);
        let remote_ended = Arc::clone(&self.remote_ended);
        let mut gone = GoneDetector::default();
        let media_silence = self.media_silence;
        let mut kept = false;

        self.spawn_status_poll(route, call_token, stop, None, true, move |status| {
            if status.status != INSTANCE_LOST && !gone.is_gone(&status.status) {
                // An `unknown` short of the three says nothing either way.
                kept &= status.status == "unknown";
                return PollAction::Continue;
            }
            if status.status != "ended" && media_alive(&calls, &call_id, media_silence) {
                if !kept {
                    log::warn!(
                        "The gateway cannot speak for {call_id} ({}), but its audio still \
                         arrives; keeping it up",
                        status.status
                    );
                    kept = true;
                }
                return PollAction::Continue;
            }
            log::info!(
                "Remote hangup detected for {} (reason: {:?})",
                call_id,
                status.reason,
            );
            let reason = EndReason::from_gateway(status.reason.as_deref(), EndReason::RemoteHangup);
            let ended = if reason == EndReason::Moved {
                end_moved_call(&calls, &handler, &call_id)
            } else {
                end_call_locally(&calls, &handler, &call_id, reason)
            };
            if ended {
                let mut ended = remote_ended
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                ended.push(call_id.clone());
                if ended.len() > REMOTE_ENDED_BACKLOG {
                    let excess = ended.len() - REMOTE_ENDED_BACKLOG;
                    ended.drain(..excess);
                }
            }
            // `ended` is the gateway's word; otherwise it may still hold a
            // call the core has just given up on.
            if ended && status.status != "ended" && reason != EndReason::Moved {
                PollAction::HangUpQuietly(call_id.clone())
            } else {
                PollAction::Stop
            }
        });
    }

    /// Watch an offered incoming call for the caller hanging up before it is
    /// answered (a CANCEL at the PBX).
    ///
    /// If that happens while the call is still unanswered, `Ended` is emitted
    /// for the call_id the call would have had (`incoming-<call_token>`), so
    /// the app can dismiss its ringing UI. The watch stops as soon as the call
    /// is accepted or rejected.
    fn start_pending_incoming_poll(&self, offer: &CallOffer, route: Route) {
        self.watch_incoming(offer, route, false);
    }

    /// Watch an offered call, or mark an existing watch `abandoned`. Returns
    /// the events shared by everything that can report the call.
    ///
    /// Until the call is accepted or rejected the watch reports, with one
    /// `Ended` for `incoming-<call_token>`, the caller hanging up (`ended`,
    /// or `unknown` three times in a row) and the call being answered on
    /// another device (`active` while this handset is not accepting). For an
    /// abandoned call it instead hangs the call up if it is `active`, and
    /// rejects it once while it still rings; the app has already been told
    /// it ended.
    fn watch_incoming(&self, offer: &CallOffer, route: Route, abandoned: bool) -> Arc<CallEvents> {
        let call_token = offer.call_token.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let events = {
            let mut pending = self
                .pending_incoming
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = pending.get_mut(&call_token) {
                existing.abandoned |= abandoned;
                existing.accepting &= !abandoned;
                return Arc::clone(&existing.events);
            }
            let events: Arc<CallEvents> = Arc::default();
            pending.insert(
                call_token.clone(),
                PendingIncoming {
                    stop: Arc::clone(&stop),
                    route: route.clone(),
                    info: CallInfo {
                        call_id: format!("incoming-{call_token}"),
                        remote_uri: offer.caller_uri.clone(),
                        remote_name: offer.caller_name.clone(),
                        state: CallState::Ended,
                        direction: CallDirection::Inbound,
                        muted: false,
                        on_hold: false,
                        duration_secs: 0,
                        end_reason: None,
                        in_conference: false,
                        recording: false,
                        codec: None,
                        encrypted: false,
                        cancel_reason: None,
                    },
                    events: Arc::clone(&events),
                    accepting: false,
                    abandoned,
                    rejected: false,
                },
            );
            events
        };

        let pending = Arc::clone(&self.pending_incoming);
        let handler = Arc::clone(&self.events);
        let token = call_token.clone();
        // While the gateway hands a call from pending to active it can briefly
        // report "unknown", so only several in a row count as gone. "ended" is
        // definitive: the gateway records a CANCEL that way.
        let mut gone = GoneDetector::default();

        let deadline = Some(PENDING_INCOMING_MAX_WATCH);
        self.spawn_status_poll(route, call_token, stop, deadline, false, move |status| {
            // Decided under the pending lock, against accept, reject and
            // abandonment.
            let mut pending = pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = pending.get_mut(&token) else {
                // Accepted or rejected meanwhile: the app knows the outcome.
                return PollAction::Stop;
            };
            if status.status == "active" {
                let accepting = entry.accepting;
                let entry = pending.remove(&token).expect("present");
                if accepting {
                    // This handset is answering; accept reports the outcome.
                    return PollAction::Stop;
                }
                if entry.abandoned {
                    log::info!("Abandoned incoming call {} was answered; hanging up", token);
                    return PollAction::HangUp;
                }
                log::info!("Incoming call {} answered elsewhere", token);
                entry
                    .events
                    .emit_ended(&handler, &entry.info, EndReason::AnsweredElsewhere);
                return PollAction::Stop;
            }
            if gone.is_gone(&status.status) {
                let entry = pending.remove(&token).expect("present");
                if !entry.abandoned {
                    log::info!(
                        "Incoming call {} ended before answer (reason: {:?})",
                        token,
                        status.reason,
                    );
                    // A call answered elsewhere, or a round of a call
                    // coming back, is told apart from a caller giving up.
                    let (reason, cancel_reason) = status.incoming_end();
                    let info = CallInfo {
                        cancel_reason,
                        ..entry.info.clone()
                    };
                    entry.events.emit_ended(&handler, &info, reason);
                }
                return PollAction::Stop;
            }
            if entry.abandoned && !entry.rejected {
                entry.rejected = true;
                return PollAction::Reject;
            }
            PollAction::Continue
        });
        events
    }

    /// Stop watching an offered incoming call; it has been accepted or rejected.
    fn clear_pending_incoming(&self, call_token: &str) {
        self.take_pending_incoming(call_token);
    }

    /// Stop watching an offered incoming call and return its entry.
    fn take_pending_incoming(&self, call_token: &str) -> Option<PendingIncoming> {
        let removed = self
            .pending_incoming
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(call_token);
        if let Some(pending) = &removed {
            pending.stop.store(true, Ordering::Relaxed);
        }
        removed
    }

    /// Whether this call's audio is encrypted, including early media.
    #[must_use]
    pub fn call_is_encrypted(&self, call_id: String) -> bool {
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = calls.get(&call_id) {
            return active
                .media
                .as_ref()
                .is_some_and(media::MobileMediaSession::srtp_active);
        }
        self.pending_outgoing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ringing
            .get(&call_id)
            .is_some_and(|call| call.info.encrypted)
    }

    // ── On-device AI ────────────────────────────────────────────────

    /// Was this binary built with transcription support?
    pub fn ai_available(&self) -> bool {
        cfg!(feature = "ai")
    }

    /// Prepare on-device AI, storing models under `storage_dir`.
    pub fn ai_init(
        &self,
        storage_dir: String,
        insight_key: Option<Vec<u8>>,
    ) -> Result<(), MobileError> {
        // A wrong-length key would fail deep inside the cipher, so reject it
        // here where the message can say what was actually wrong.
        if let Some(k) = insight_key.as_ref() {
            if k.len() != 32 {
                log::error!("insight key must be 32 bytes, got {}", k.len());
                return Err(MobileError::InvalidState);
            }
        }
        let state = ai::AiState::new(&storage_dir, insight_key.as_deref())?;
        *self
            .ai
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(state));
        log::info!("on-device AI initialised at {storage_dir}");
        Ok(())
    }

    fn ai_state(&self) -> Result<Arc<ai::AiState>, MobileError> {
        self.ai
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or(MobileError::InvalidState)
    }

    pub fn ai_models(&self) -> Vec<AiModel> {
        self.ai_state().map(|s| s.models()).unwrap_or_default()
    }

    pub fn ai_start_download(&self, model_id: String) -> Result<(), MobileError> {
        self.ai_state()?.start_download(&model_id)
    }

    pub fn ai_download_progress(&self, model_id: String) -> Option<AiDownloadProgress> {
        self.ai_state().ok()?.download_progress(&model_id)
    }

    pub fn ai_cancel_download(&self, model_id: String) {
        if let Ok(s) = self.ai_state() {
            s.cancel_download(&model_id);
        }
    }

    pub fn ai_delete_model(&self, model_id: String) -> Result<(), MobileError> {
        self.ai_state()?.delete_model(&model_id)
    }

    /// Begin capturing this call's audio.
    ///
    /// The tap is attached to the live media session, so audio starts flowing
    /// to the AI from the next RTP packet and never crosses the FFI boundary.
    #[cfg(feature = "ai")]
    pub fn ai_start_capture(&self, call_id: String) -> Result<(), MobileError> {
        let state = self.ai_state()?;
        let session = state.start_capture(&call_id)?;
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let call = calls.get(&call_id).ok_or(MobileError::InvalidState)?;
        let media = call.media.as_ref().ok_or(MobileError::MediaError)?;
        media.set_ai_tap(Some(session));
        log::info!("AI capture started for {call_id}");
        Ok(())
    }

    #[cfg(not(feature = "ai"))]
    pub fn ai_start_capture(&self, _call_id: String) -> Result<(), MobileError> {
        Err(MobileError::InvalidState)
    }

    /// Stop feeding the AI, without discarding what was captured.
    pub fn ai_stop_capture(&self, call_id: String) {
        #[cfg(feature = "ai")]
        {
            let calls = self
                .calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(media) = calls.get(&call_id).and_then(|c| c.media.as_ref()) {
                media.set_ai_tap(None);
            }
        }
        if let Ok(s) = self.ai_state() {
            s.stop_capture(&call_id);
        }
    }

    /// Transcribe a captured call, summarising it when an LLM is installed.
    ///
    /// Runs inference, so this blocks for seconds to minutes. Call it off the
    /// UI thread.
    pub fn ai_transcribe(&self, call_id: String) -> Result<AiCallInsight, MobileError> {
        self.ai_stop_capture(call_id.clone());
        self.ai_state()?.transcribe(&call_id)
    }

    /// Past insights, newest first, for a history list.
    ///
    /// Returns an empty list rather than an error when no store is open, since
    /// "AI is off" and "no calls yet" are the same thing to a caller drawing a
    /// list.
    pub fn ai_insights(&self, limit: u32, offset: u32) -> Vec<AiInsightSummary> {
        self.ai_state()
            .map_or_else(|_| Vec::new(), |s| s.insights(limit, offset))
    }

    /// One stored insight with its transcript, or `None` if it was not stored.
    pub fn ai_insight(&self, call_id: String) -> Option<AiCallInsight> {
        self.ai_state().ok().and_then(|s| s.insight(&call_id))
    }

    /// Delete one stored insight. True if a row was removed.
    pub fn ai_delete_insight(&self, call_id: String) -> bool {
        self.ai_state().is_ok_and(|s| s.delete_insight(&call_id))
    }

    /// Delete every stored insight. Returns how many were removed.
    pub fn ai_clear_insights(&self) -> u64 {
        self.ai_state().map_or(0, |s| s.clear_insights())
    }

    /// Throw away a capture without transcribing it.
    pub fn ai_discard_capture(&self, call_id: String) {
        self.ai_stop_capture(call_id.clone());
        if let Ok(s) = self.ai_state() {
            s.discard(&call_id);
        }
    }

    /// Check if any active call was ended by the remote party.
    /// Returns the call_id if so, and cleans up the call state.
    /// The app should call this periodically (e.g., from a UI timer).
    pub fn check_remote_hangup(&self) -> Option<String> {
        let ended_id = self
            .remote_ended
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop();

        // The poll thread has normally torn the call down and emitted `Ended`
        // already; this only acts if it somehow has not.
        if let Some(call_id) = &ended_id {
            end_call_locally(&self.calls, &self.events, call_id, EndReason::RemoteHangup);
        }

        ended_id
    }

    // ── State Queries ───────────────────────────────────────────────

    /// The connected call that is off hold, if there is one; otherwise the
    /// most recently created live call (held, or outgoing and ringing).
    pub fn get_active_call(&self) -> Option<CallInfo> {
        // Lock order: calls, then pending_outgoing.
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Both calls of a conference are off hold: the newer one is reported.
        if let Some(call) = calls
            .values()
            .filter(|c| !c.info.on_hold)
            .max_by_key(|c| c.seq)
        {
            return Some(call.info.clone());
        }
        let outgoing = self
            .pending_outgoing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        live_calls(&calls, &outgoing).pop().map(|(_, info)| info)
    }

    /// Every live call (connected, held, or outgoing and ringing), oldest
    /// first. Offered incoming calls are not included until accepted.
    pub fn get_calls(&self) -> Vec<CallInfo> {
        // Lock order: calls, then pending_outgoing.
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let outgoing = self
            .pending_outgoing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        live_calls(&calls, &outgoing)
            .into_iter()
            .map(|(_, info)| info)
            .collect()
    }

    pub fn get_media_stats(&self, call_id: String) -> Option<MediaStats> {
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        calls
            .get(&call_id)
            .and_then(|c| c.media.as_ref())
            .map(|m| m.stats())
    }

    /// Live quality figures of a call with media (connected or held); null
    /// for an unknown call or one that has no media yet. Cheap: read it once
    /// a second while a stats view is open.
    pub fn call_stats(&self, call_id: String) -> Option<CallStats> {
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        calls
            .get(&call_id)
            .and_then(|c| c.media.as_ref())
            .map(|m| m.call_stats(call_id.clone()))
    }

    /// Get RX audio level (0.0 = silence, ~4000+ = loud speech).
    pub fn get_rx_audio_level(&self, call_id: String) -> f32 {
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        calls
            .get(&call_id)
            .and_then(|c| c.media.as_ref())
            .map(|m| m.rx_audio_level())
            .unwrap_or(0.0)
    }

    /// Get TX audio level (0.0 = silence, ~4000+ = loud speech).
    pub fn get_tx_audio_level(&self, call_id: String) -> f32 {
        let calls = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        calls
            .get(&call_id)
            .and_then(|c| c.media.as_ref())
            .map(|m| m.tx_audio_level())
            .unwrap_or(0.0)
    }

    pub fn set_codec_preferences(&self, codecs: Vec<AudioCodec>) {
        let mut prefs = self
            .codec_prefs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *prefs = codecs;
    }

    /// Notify the core that the network path changed (Wi-Fi to cellular, a
    /// new IP address, back online, the app returning to the foreground).
    ///
    /// Recovery runs in the background, coalesced (a burst of changes runs
    /// it once more after the current pass, not once per change):
    ///
    /// 1. Every live call is moved at once: its RTP socket is rebound on the
    ///    interface that now routes and swapped in (audio goes out from it
    ///    from the next 20 ms frame), and the gateway is asked
    ///    (`POST /v1/calls/{token}/media`, failing fast and retried) to
    ///    re-INVITE the PBX with the interface address. STUN runs in
    ///    parallel; a different public address is offered in a second
    ///    re-INVITE. An unheld call reports `on_media_recovering` and beeps
    ///    until audio is back. A newer change supersedes a call's move in
    ///    progress. The call is never ended by this, whatever the outcome.
    ///
    /// Pooled gateway connections are dropped first.
    /// 2. The gateway's SRV name is looked up again.
    /// 3. The registration is checked with a heartbeat on the instance
    ///    holding it: registered again if that instance no longer knows the
    ///    device, moved to another instance if it cannot be reached.
    ///    `on_registration_changed` reports `recovering`, then `registered`,
    ///    `failed` (with the reason) or `auth_required` (after
    ///    `on_auth_required`; recovery resumes by itself on
    ///    `set_gateway_token`).
    pub fn notify_network_change(&self) {
        log::info!("Network change detected by platform");
        // Connections pooled over the old network may be dead but not
        // closed; a request sent on one would wait out its timeout.
        self.gateway.reset_connections();
        self.retry_wake.send_replace(());
        self.request_recovery(true);
    }

    /// See the UDL: the platform's DNS servers for SRV lookups.
    pub fn set_dns_servers(&self, servers: Vec<String>) {
        // "fe80::1%wlan0" keeps its scope: the interface it is reachable on.
        let ips: Vec<dns::Server> = servers
            .iter()
            .filter_map(|s| dns::Server::parse(s))
            .collect();
        dns::resolver().set_servers(ips);
    }

    /// Run (or queue one more) recovery pass; `media` also moves live calls.
    fn request_recovery(&self, media: bool) {
        if media {
            self.move_live_media();
        }
        let mut heartbeat = self
            .heartbeat
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        heartbeat.requested = true;
        if heartbeat.running {
            log::debug!("Recovery already in flight; coalescing");
        } else {
            heartbeat.running = true;
            self.spawn_recovery();
        }
    }

    /// Move every live call's media to the new network, each call in its
    /// own task (see [`move_call_media`]).
    fn move_live_media(&self) {
        // The public address is the new network's now.
        self.network_epoch.fetch_add(1, Ordering::AcqRel);
        *self
            .stun_hint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let live: Vec<(String, media::Rebinder, Route, String, bool)> = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter_map(|c| {
                Some((
                    c.info.call_id.clone(),
                    c.media.as_ref()?.rebinder(),
                    c.route.clone(),
                    c.call_token.clone()?,
                    c.info.on_hold,
                ))
            })
            .collect();
        for (call_id, rebinder, route, call_token, held) in live {
            // Started here, in order, so a later change supersedes it.
            let pass = rebinder.begin_pass();
            let mover = MediaMove {
                gateway: Arc::clone(&self.gateway),
                auth: Arc::clone(&self.auth),
                events: Arc::clone(&self.events),
                calls: Arc::clone(&self.calls),
                call_id,
                route,
                call_token,
                rebinder,
                keep_unchanged_path: self.keep_unchanged_path,
            };
            let probe = Arc::clone(&self.stun_probe);
            let budget = self.rebind_stun_budget;
            let hint = Arc::clone(&self.stun_hint);
            let epoch = Arc::clone(&self.network_epoch);
            runtime().spawn(async move {
                move_call_media(mover, pass, held, probe, budget, hint, epoch).await;
            });
        }
    }
}

/// What moving one call's media needs.
struct MediaMove {
    gateway: Arc<gateway_client::GatewayClient>,
    auth: Arc<auth::GatewayAuth>,
    events: Arc<Dispatcher>,
    calls: CallMap,
    call_id: String,
    route: Route,
    call_token: String,
    rebinder: media::Rebinder,
    keep_unchanged_path: bool,
}

/// How long to wait before offering again after a 504 from the gateway.
const MEDIA_UPDATE_RESEND_DELAY: Duration = Duration::from_millis(500);

impl MediaMove {
    /// One media update with a fresh offer for `ip`:`port`.
    async fn send_offer(&self, token: &str, ip: &str, port: u16) -> Result<String, MobileError> {
        let sdp = self.rebinder.reoffer_sdp(ip, port);
        self.gateway
            .update_media(&self.route, token, &self.call_token, &sdp)
            .await
    }

    /// Offer `ip`:`port` to the PBX through the gateway and apply its
    /// answer. False when a later pass superseded this one meanwhile (the
    /// request is abandoned and nothing is applied).
    async fn reoffer(&self, pass: &mut media::RebindPass, ip: &str, port: u16) -> bool {
        let (token, generation) = self.auth.snapshot();
        let sent = self.send_offer(&token, ip, port);
        let Some(mut outcome) = pass.unless_superseded(sent).await else {
            return false;
        };
        if matches!(outcome, Err(MobileError::Timeout)) {
            // The gateway's re-INVITE timed out from here, but it may still
            // succeed, so the outcome is unknown. Offer once more, built
            // afresh from the current local state; a 409 `superseded` or
            // any other answer is final and not repeated.
            log::info!(
                "Media update of {} timed out; offering the current address again once",
                self.call_id
            );
            let again = async {
                tokio::time::sleep(MEDIA_UPDATE_RESEND_DELAY).await;
                self.send_offer(&token, ip, port).await
            };
            let Some(second) = pass.unless_superseded(again).await else {
                return false;
            };
            outcome = second;
        }
        let call_id = &self.call_id;
        match outcome {
            Ok(answer) => {
                if pass.superseded() {
                    return false;
                }
                let encrypted = self.rebinder.apply_answer(&answer);
                log::info!("Media of {call_id} moved to {ip}:{port} (encrypted: {encrypted})");
                report_encryption(&self.calls, &self.events, call_id, encrypted);
            }
            Err(MobileError::AuthenticationError) => {
                report_auth_rejected(&self.auth, &self.events, generation);
            }
            Err(e) => log::warn!(
                "Gateway did not move the media of {call_id} ({e}); \
                 audio continues if the PBX follows the new source"
            ),
        }
        true
    }
}

/// Move one call's media to the network that now routes, for `pass`.
///
/// 1. Wait for this call's earlier pass, if any, to finish (or give up:
///    this one supersedes it); skip if a later pass has started already.
/// 2. Report an unheld call recovering (`on_media_recovering`, the beep).
/// 3. Bind a new socket and swap it in at once.
/// 4. Re-offer with the interface address straight away, while STUN looks
///    for the public address in parallel (up to `budget`).
/// 5. Re-offer again with the public address only if it differs.
///
/// The call is never ended by this, whatever the outcome.
/// How long a call's media move waits for a burst of network changes to
/// settle; a later change in that time supersedes it.
const REBIND_SETTLE: Duration = Duration::from_millis(150);

async fn move_call_media(
    mover: MediaMove,
    mut pass: media::RebindPass,
    held: bool,
    probe: StunProbe,
    budget: Duration,
    hint: Arc<Mutex<Option<(String, u64, Instant)>>>,
    epoch: Arc<AtomicU64>,
) {
    let _turn = mover.rebinder.turn().await;
    // Platforms report a network change as a burst of callbacks: let it
    // settle, so the burst moves the media once.
    tokio::time::sleep(REBIND_SETTLE).await;
    if pass.superseded() {
        return;
    }
    let call_id = &mover.call_id;
    if mover.keep_unchanged_path && mover.rebinder.path_unchanged().await {
        log::info!("Media of {call_id} still arrives on the same route; not moving it");
        return;
    }
    if !held {
        mover.rebinder.begin_recovering();
    }
    let (port, ip) = match mover.rebinder.rebind().await {
        Ok(r) => r,
        Err(e) => {
            log::warn!("Could not rebind media of {call_id}: {e}");
            return;
        }
    };
    let started = epoch.load(Ordering::Acquire);
    let stun = runtime().spawn(async move { tokio::time::timeout(budget, probe()).await });
    if !mover.reoffer(&mut pass, &ip, port).await {
        stun.abort();
        return;
    }
    let public = match pass.unless_superseded(stun).await {
        None => return,
        Some(Ok(Ok(Some(public)))) => public,
        Some(_) => {
            log::info!("STUN found no public address for {call_id}; the interface address stands");
            return;
        }
    };
    remember_public_ip(&hint, &epoch, started, public.clone());
    if public != ip {
        log::info!("Public address of {call_id} is {public}, not {ip}; offering it");
        mover.reoffer(&mut pass, &public, port).await;
    }
}

/// Keep `ip` as the public address STUN found, unless the network changed
/// since the lookup started (`started` is the epoch then).
fn remember_public_ip(
    hint: &Mutex<Option<(String, u64, Instant)>>,
    epoch: &AtomicU64,
    started: u64,
    ip: String,
) {
    let mut hint = hint
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if epoch.load(Ordering::Acquire) == started {
        *hint = Some((ip, started, Instant::now()));
    }
}

/// Re-report `call_id` when its media encryption is no longer what was last
/// reported, so the app's padlock follows the call (a media re-offer whose
/// answer drops SRTP must not go unnoticed).
fn report_encryption(calls: &CallMap, events: &Arc<Dispatcher>, call_id: &str, encrypted: bool) {
    let mut calls = calls
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(call) = calls.get_mut(call_id) else {
        return;
    };
    if call.info.encrypted == encrypted {
        return;
    }
    call.info.encrypted = encrypted;
    if !encrypted {
        log::warn!("{call_id}: call audio is NOT encrypted any more");
    }
    call.events.emit(events, call.info.clone());
}

impl AriaMobileEngine {
    /// Recover until no network change is waiting.
    fn spawn_recovery(&self) {
        let state = Arc::clone(&self.heartbeat);
        let registrar = Arc::clone(&self.registrar);
        runtime().spawn(async move {
            loop {
                {
                    let mut state = state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !state.requested {
                        state.running = false;
                        return;
                    }
                    state.requested = false;
                }
                if let Err(e) = registrar.recover().await {
                    log::warn!("Registration recovery failed: {e}");
                }
                registrar.ensure_failback();
            }
        });
    }
}

/// A minimal HTTP/1.1 server standing in for the push gateway in tests.
///
/// The crate has no HTTP mocking dependency, and adding one for a handful of
/// canned responses is not worth it: this answers each request from a
/// caller-supplied function and records what it received.
#[cfg(test)]
pub(crate) mod mock_gateway {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[derive(Debug, Clone)]
    pub struct Request {
        pub method: String,
        pub path: String,
        pub authorization: Option<String>,
        pub accept: Option<String>,
        pub body: String,
        /// The status the mock answered with.
        pub status: u16,
    }

    pub struct MockGateway {
        pub base_url: String,
        requests: Arc<Mutex<Vec<Request>>>,
    }

    impl MockGateway {
        /// Serve until the test process exits, answering each request with
        /// `respond(&request) -> (status, json body)`.
        pub fn start(respond: impl Fn(&Request) -> (u16, String) + Send + Sync + 'static) -> Self {
            Self::start_with_stream(None, respond)
        }

        pub fn start_with_stream(
            streams: Option<std::sync::mpsc::Sender<std::net::TcpStream>>,
            respond: impl Fn(&Request) -> (u16, String) + Send + Sync + 'static,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock gateway");
            let base_url = format!("http://{}", listener.local_addr().unwrap());
            let requests = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&requests);
            let respond = Arc::new(respond);
            // One thread per connection, so a response the test holds back
            // (an outgoing call that is still ringing) does not stall the
            // requests behind it.
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let respond = Arc::clone(&respond);
                    let streams = streams.clone();
                    let seen = Arc::clone(&seen);
                    std::thread::spawn(move || {
                        let Some(mut req) = read_request(&mut stream) else {
                            return;
                        };
                        if req.method == "POST" && req.path == "/v1/calls" {
                            if let Some(streams) = streams {
                                req.status = 200;
                                seen.lock().unwrap().push(req);
                                let _ = streams.send(stream);
                                return;
                            }
                        }
                        let (status, body) = respond(&req);
                        req.status = status;
                        seen.lock().unwrap().push(req);
                        // Status 0: drop the connection without answering,
                        // as a request lost after it was delivered.
                        if status == 0 {
                            return;
                        }
                        let resp = format!(
                            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    });
                }
            });
            Self { base_url, requests }
        }

        pub fn requests(&self) -> Vec<Request> {
            self.requests.lock().unwrap().clone()
        }
    }

    fn read_request(stream: &mut std::net::TcpStream) -> Option<Request> {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let mut parts = line.split_whitespace();
        let method = parts.next()?.to_string();
        let path = parts.next()?.to_string();

        let mut content_length = 0usize;
        let mut authorization = None;
        let mut accept = None;
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).ok()?;
            let header = header.trim_end();
            if header.is_empty() {
                break;
            }
            let (name, value) = header.split_once(':')?;
            let value = value.trim();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => content_length = value.parse().ok()?,
                "authorization" => authorization = Some(value.to_string()),
                "accept" => accept = Some(value.to_string()),
                _ => {}
            }
        }

        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).ok()?;
        Some(Request {
            method,
            path,
            authorization,
            accept,
            body: String::from_utf8_lossy(&body).into_owned(),
            status: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mock_gateway::MockGateway;

    /// Records every callback so tests can assert on the event stream.
    #[derive(Default, Clone)]
    struct Recorder {
        states: Arc<Mutex<Vec<CallInfo>>>,
        auth_required: Arc<Mutex<u32>>,
        errors: Arc<Mutex<Vec<(String, String)>>>,
        /// `on_media_recovering` calls, in order.
        recovering: Arc<Mutex<Vec<(String, bool)>>>,
        /// Flushed before reading, since events are delivered on the
        /// dispatch thread. Weak, so the engine's handler slot holding this
        /// recorder does not keep the dispatcher alive.
        dispatcher: Arc<Mutex<std::sync::Weak<Dispatcher>>>,
    }

    impl Recorder {
        fn attach(&self, engine: &AriaMobileEngine) {
            *self.dispatcher.lock().unwrap() = Arc::downgrade(&engine.events);
        }

        fn flush(&self) {
            let dispatcher = self.dispatcher.lock().unwrap().upgrade();
            if let Some(d) = dispatcher {
                d.flush();
            }
        }

        fn states(&self) -> Vec<CallInfo> {
            self.flush();
            self.states.lock().unwrap().clone()
        }

        fn auth_required(&self) -> u32 {
            self.flush();
            *self.auth_required.lock().unwrap()
        }

        fn errors(&self) -> Vec<(String, String)> {
            self.flush();
            self.errors.lock().unwrap().clone()
        }

        /// Wait for at least `n` call-state events, for events emitted from
        /// a poll thread.
        fn wait_for(&self, n: usize) -> Vec<CallInfo> {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if self.states.lock().unwrap().len() >= n {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            self.states()
        }
    }

    impl MobileEventHandler for Recorder {
        fn on_registration_changed(&self, _: String, _: String, _: Option<String>) {}
        fn on_incoming_call(&self, _: CallOffer) {}
        fn on_call_state_changed(&self, info: CallInfo) {
            self.states.lock().unwrap().push(info);
        }
        fn on_media_stats(&self, _: String, _: MediaStats) {}
        fn on_error(&self, context: String, message: String) {
            self.errors.lock().unwrap().push((context, message));
        }
        fn on_auth_required(&self) {
            *self.auth_required.lock().unwrap() += 1;
        }
        fn on_media_recovering(&self, call_id: String, recovering: bool) {
            self.recovering.lock().unwrap().push((call_id, recovering));
        }
    }

    fn engine(base_url: &str) -> (AriaMobileEngine, Recorder) {
        init_runtime();
        let mut engine = AriaMobileEngine::new(GatewayConfig {
            base_url: base_url.to_string(),
            api_key: "jwt".to_string(),
        });
        engine.poll_interval = Duration::from_millis(20);
        engine.transfer_poll_interval = Duration::from_millis(10);
        engine.transfer_timeout = Duration::from_millis(500);
        let recorder = Recorder::default();
        recorder.attach(&engine);
        engine.set_event_handler(Box::new(recorder.clone()));
        (engine, recorder)
    }

    /// Put a connected, gateway-routed call in the engine without media.
    fn insert_call(engine: &AriaMobileEngine, call_id: &str, call_token: &str) -> Arc<AtomicBool> {
        let poll_stop = Arc::new(AtomicBool::new(false));
        engine.calls.lock().unwrap().insert(
            call_id.to_string(),
            ActiveCallState {
                info: CallInfo {
                    call_id: call_id.to_string(),
                    remote_uri: "sip:1001@pbx.example.com".to_string(),
                    remote_name: None,
                    state: CallState::Connected,
                    direction: CallDirection::Outbound,
                    muted: false,
                    on_hold: false,
                    duration_secs: 0,
                    end_reason: None,
                    in_conference: false,
                    recording: false,
                    codec: None,
                    encrypted: false,
                    cancel_reason: None,
                },
                seq: engine.next_seq.fetch_add(1, Ordering::Relaxed),
                media: None,
                call_token: Some(call_token.to_string()),
                route: engine.gateway.primary_route(),
                poll_stop: Arc::clone(&poll_stop),
                events: Arc::default(),
                recorder: None,
            },
        );
        poll_stop
    }

    /// An address nothing listens on, for tests that must not reach a gateway.
    const NO_GATEWAY: &str = "http://127.0.0.1:9";

    /// Put a connected call in the engine, as `insert_call` does, going
    /// `direction` and held on `route`.
    fn insert_call_on(
        engine: &AriaMobileEngine,
        call_id: &str,
        call_token: &str,
        direction: CallDirection,
        route: Route,
    ) -> Arc<AtomicBool> {
        let stop = insert_call(engine, call_id, call_token);
        let mut calls = engine.calls.lock().unwrap();
        let call = calls.get_mut(call_id).unwrap();
        call.info.direction = direction;
        call.route = route;
        stop
    }

    /// An incoming call `incoming-tok-in` and an outgoing consultation call
    /// `outgoing-c` (token `tok-out`), as after placing a call to the
    /// transfer target from a call on hold. Returns their poll stop flags.
    fn insert_attended_pair(engine: &AriaMobileEngine) -> (Arc<AtomicBool>, Arc<AtomicBool>) {
        let route = engine.gateway.primary_route();
        let incoming = insert_call_on(
            engine,
            "incoming-tok-in",
            "tok-in",
            CallDirection::Inbound,
            route.clone(),
        );
        let consult = insert_call_on(
            engine,
            "outgoing-c",
            "tok-out",
            CallDirection::Outbound,
            route,
        );
        (incoming, consult)
    }

    /// A gateway that accepts a transfer with 202 and answers each call's
    /// status polls with that call's script in turn, repeating the last
    /// answer: `scripts` maps a call token to its script.
    fn attended_gateway(scripts: &[(&'static str, &[&'static str])]) -> MockGateway {
        let scripts: HashMap<String, (Vec<&'static str>, usize)> = scripts
            .iter()
            .map(|(token, script)| (token.to_string(), (script.to_vec(), 0)))
            .collect();
        let scripts = Mutex::new(scripts);
        MockGateway::start(move |req| {
            if req.path.ends_with("/transfer") {
                return (202, "{}".into());
            }
            let token = req
                .path
                .strip_prefix("/v1/calls/")
                .and_then(|p| p.strip_suffix("/status"));
            let mut scripts = scripts.lock().unwrap();
            match token.and_then(|t| scripts.get_mut(t)) {
                Some((script, n)) => {
                    let body = script[(*n).min(script.len() - 1)];
                    *n += 1;
                    (200, body.into())
                }
                None => (200, "{}".into()),
            }
        })
    }

    const PENDING: &str = r#"{"status":"active","transfer":"pending"}"#;
    const TRANSFERRED: &str = r#"{"status":"ended","reason":"transferred"}"#;

    fn ended_reasons(recorder: &Recorder, call_id: &str) -> Vec<Option<EndReason>> {
        recorder
            .states()
            .iter()
            .filter(|i| i.call_id == call_id && i.state == CallState::Ended)
            .map(|i| i.end_reason)
            .collect()
    }

    #[test]
    fn attended_transfer_sends_replaces_and_ends_both_calls_once() {
        let gw = attended_gateway(&[
            ("tok-in", &[PENDING, PENDING, TRANSFERRED]),
            ("tok-out", &[PENDING, TRANSFERRED]),
        ]);
        let (engine, recorder) = engine(&gw.base_url);
        let (in_stop, out_stop) = insert_attended_pair(&engine);
        // The regular remote-hangup polls run too, and also see the calls
        // end; between them and the transfer, one Ended each.
        let route = engine.gateway.primary_route();
        engine.start_call_status_poll(
            "incoming-tok-in".into(),
            "tok-in".into(),
            route.clone(),
            Arc::clone(&in_stop),
        );
        engine.start_call_status_poll(
            "outgoing-c".into(),
            "tok-out".into(),
            route,
            Arc::clone(&out_stop),
        );

        engine
            .transfer_attended("outgoing-c".into(), "incoming-tok-in".into())
            .unwrap();

        let transfers: Vec<_> = gw
            .requests()
            .into_iter()
            .filter(|r| r.path.ends_with("/transfer"))
            .collect();
        assert_eq!(transfers.len(), 1);
        assert_eq!(transfers[0].method, "POST");
        assert_eq!(transfers[0].path, "/v1/calls/tok-out/transfer");
        assert_eq!(transfers[0].body, r#"{"replaces":"tok-in"}"#);

        assert!(engine.get_calls().is_empty());
        assert!(in_stop.load(Ordering::Relaxed) && out_stop.load(Ordering::Relaxed));
        std::thread::sleep(Duration::from_millis(100));
        for id in ["incoming-tok-in", "outgoing-c"] {
            assert_eq!(
                ended_reasons(&recorder, id),
                [Some(EndReason::Transferred)],
                "{id}"
            );
        }
        assert_eq!(recorder.states().len(), 2);
        // Nothing was hung up: the gateway ended both calls itself.
        assert!(gw.requests().iter().all(|r| !r.path.ends_with("/hangup")));
    }

    /// Two calls going the same way are sent to the gateway like any other
    /// pair: the PBX joins calls in any direction.
    #[test]
    fn attended_transfer_joins_two_calls_in_the_same_direction() {
        for direction in [CallDirection::Inbound, CallDirection::Outbound] {
            let gw = attended_gateway(&[("tok-a", &[TRANSFERRED]), ("tok-b", &[TRANSFERRED])]);
            let (engine, recorder) = engine(&gw.base_url);
            let route = engine.gateway.primary_route();
            insert_call_on(&engine, "call-a", "tok-a", direction, route.clone());
            insert_call_on(&engine, "call-b", "tok-b", direction, route);

            engine
                .transfer_attended("call-a".into(), "call-b".into())
                .unwrap();

            let transfers: Vec<_> = gw
                .requests()
                .into_iter()
                .filter(|r| r.path.ends_with("/transfer"))
                .collect();
            assert_eq!(transfers.len(), 1, "{direction:?}");
            assert_eq!(transfers[0].path, "/v1/calls/tok-a/transfer");
            assert_eq!(transfers[0].body, r#"{"replaces":"tok-b"}"#);
            assert!(engine.get_calls().is_empty(), "{direction:?}");
            for id in ["call-a", "call-b"] {
                assert_eq!(
                    ended_reasons(&recorder, id),
                    [Some(EndReason::Transferred)],
                    "{direction:?} {id}"
                );
            }
        }
    }

    #[test]
    fn a_failed_attended_transfer_keeps_both_calls_up() {
        let failed = r#"{"status":"active","transfer":"failed","transfer_code":503}"#;
        let gw = attended_gateway(&[
            ("tok-in", &[PENDING, failed]),
            ("tok-out", &[PENDING, failed]),
        ]);
        let (engine, recorder) = engine(&gw.base_url);
        let (in_stop, out_stop) = insert_attended_pair(&engine);

        let err = engine
            .transfer_attended("incoming-tok-in".into(), "outgoing-c".into())
            .unwrap_err();

        match &err {
            MobileError::CallFailed(message) => {
                assert!(message.contains("SIP 503"), "{message}");
                assert!(message.contains("still up"), "{message}");
            }
            other => panic!("expected CallFailed, got {other:?}"),
        }
        assert_eq!(engine.get_calls().len(), 2);
        assert!(!in_stop.load(Ordering::Relaxed) && !out_stop.load(Ordering::Relaxed));
        assert!(recorder.states().is_empty());
    }

    #[test]
    fn an_attended_transfer_failed_with_408_is_a_timeout() {
        let failed = r#"{"status":"active","transfer":"failed","transfer_code":408}"#;
        let gw = attended_gateway(&[("tok-in", &[PENDING, failed]), ("tok-out", &[failed])]);
        let (engine, recorder) = engine(&gw.base_url);
        insert_attended_pair(&engine);

        let err = engine
            .transfer_attended("incoming-tok-in".into(), "outgoing-c".into())
            .unwrap_err();

        assert!(matches!(err, MobileError::Timeout), "{err:?}");
        assert_eq!(engine.get_calls().len(), 2);
        assert!(recorder.states().is_empty());
    }

    /// The incoming call hangs up mid-transfer: it is reported ended, and
    /// the consultation call (released by the gateway with 487) stays up.
    #[test]
    fn a_call_that_ends_otherwise_during_an_attended_transfer_leaves_the_other_up() {
        let gw = attended_gateway(&[
            ("tok-in", &[PENDING, r#"{"status":"ended","reason":"bye"}"#]),
            (
                "tok-out",
                &[
                    PENDING,
                    r#"{"status":"active","transfer":"failed","transfer_code":487}"#,
                ],
            ),
        ]);
        let (engine, recorder) = engine(&gw.base_url);
        insert_attended_pair(&engine);

        let err = engine
            .transfer_attended("incoming-tok-in".into(), "outgoing-c".into())
            .unwrap_err();

        assert!(matches!(err, MobileError::InvalidState), "{err:?}");
        assert_eq!(
            ended_reasons(&recorder, "incoming-tok-in"),
            [Some(EndReason::RemoteHangup)]
        );
        assert_eq!(ids(&engine.get_calls()), ["outgoing-c"]);
    }

    /// A call the gateway still reports up after the other was transferred
    /// is ended here after a short wait, and hung up at the gateway.
    #[test]
    fn a_call_left_up_after_a_successful_attended_transfer_is_ended() {
        let gw = attended_gateway(&[("tok-in", &[PENDING, TRANSFERRED]), ("tok-out", &[PENDING])]);
        let (engine, recorder) = engine(&gw.base_url);
        insert_attended_pair(&engine);

        engine
            .transfer_attended("incoming-tok-in".into(), "outgoing-c".into())
            .unwrap();

        assert!(engine.get_calls().is_empty());
        for id in ["incoming-tok-in", "outgoing-c"] {
            assert_eq!(
                ended_reasons(&recorder, id),
                [Some(EndReason::Transferred)],
                "{id}"
            );
        }
        assert!(eventually(|| count(&gw, "/v1/calls/tok-out/hangup") == 1));
        assert_eq!(count(&gw, "/v1/calls/tok-in/hangup"), 0);
    }

    #[test]
    fn attended_transfer_is_checked_before_anything_is_sent() {
        let (engine, recorder) = engine(NO_GATEWAY);
        let route = engine.gateway.primary_route();
        insert_call_on(
            &engine,
            "incoming-a",
            "a",
            CallDirection::Inbound,
            route.clone(),
        );
        insert_call_on(
            &engine,
            "incoming-b",
            "b",
            CallDirection::Inbound,
            route.clone(),
        );
        insert_call_on(
            &engine,
            "outgoing-c",
            "c",
            CallDirection::Outbound,
            route.clone(),
        );
        insert_call_on(&engine, "outgoing-d", "d", CallDirection::Outbound, route);

        let invalid = [
            ("incoming-a", "incoming-a"),
            ("incoming-a", "nope"),
            ("nope", "outgoing-c"),
        ];
        for (a, b) in invalid {
            let err = engine.transfer_attended(a.into(), b.into()).unwrap_err();
            assert!(matches!(err, MobileError::InvalidState), "{a} {b}: {err:?}");
        }
        assert_eq!(engine.get_calls().len(), 4);
        assert!(recorder.states().is_empty());
    }

    /// A ringing outgoing call is not connected, so it cannot be one side.
    #[test]
    fn a_ringing_call_cannot_be_attended_transferred() {
        let gate = Gate::default();
        let opened = gate.clone();
        let gw = MockGateway::start(move |req| match req.path.as_str() {
            "/v1/calls" => {
                opened.wait();
                answer("ct-out")
            }
            _ => (200, r#"{"status":"active"}"#.into()),
        });
        let (engine, _) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        answer_here(&engine, "tok-1").unwrap();
        let ringing = dial_in_background(&engine);
        assert!(eventually(|| engine.get_calls().len() == 2));
        let out_id = engine.get_calls()[1].call_id.clone();

        let err = engine
            .transfer_attended("incoming-tok-1".into(), out_id)
            .unwrap_err();

        assert!(matches!(err, MobileError::InvalidState), "{err:?}");
        assert!(gw.requests().iter().all(|r| !r.path.ends_with("/transfer")));
        gate.open();
        ringing.recv().unwrap().unwrap();
    }

    #[test]
    fn attended_transfer_refusals_leave_both_calls_up() {
        // The gateway client's mapping is tested there; this checks that
        // every refusal leaves both calls alone.
        let cases = [
            (
                409,
                r#"{"error":"unsupported_by_pbx"}"#,
                "TransferUnsupported",
            ),
            (409, r#"{"error":"call_not_established"}"#, "InvalidState"),
            (409, "", "GatewayError"),
            (400, r#"{"error":"same_call"}"#, "InvalidState"),
            (404, "{}", "InvalidState"),
            (502, "{}", "CallFailed"),
        ];
        for (status, body, expected) in cases {
            let gw = MockGateway::start(move |_| (status, body.to_string()));
            let (engine, recorder) = engine(&gw.base_url);
            insert_attended_pair(&engine);

            let err = engine
                .transfer_attended("incoming-tok-in".into(), "outgoing-c".into())
                .unwrap_err();

            let got = match err {
                MobileError::TransferUnsupported => "TransferUnsupported",
                MobileError::InvalidState => "InvalidState",
                MobileError::GatewayError => "GatewayError",
                MobileError::CallFailed(_) => "CallFailed",
                other => panic!("HTTP {status} {body}: {other:?}"),
            };
            assert_eq!(got, expected, "HTTP {status} {body}");
            assert_eq!(engine.get_calls().len(), 2, "HTTP {status} {body}");
            assert!(recorder.states().is_empty(), "HTTP {status} {body}");
            assert_eq!(gw.requests().len(), 1, "HTTP {status} {body}");
        }
    }

    #[test]
    fn transfer_target_validation() {
        for ok in ["1002", "sip:1002@pbx.example.com", "+15551234567"] {
            assert!(
                validate_transfer_target(ok).is_ok(),
                "{ok:?} should be accepted"
            );
        }
        for bad in [
            "",
            "   ",
            "1002\r\nX-Injected: 1",
            "1002\n",
            "<sip:1002@pbx>",
            "sip:1002@pbx>;foo",
        ] {
            assert!(
                matches!(
                    validate_transfer_target(bad),
                    Err(MobileError::InvalidTarget)
                ),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn invalid_target_is_refused_before_the_gateway_and_keeps_the_call() {
        let (engine, recorder) = engine(NO_GATEWAY);
        insert_call(&engine, "c1", "tok");

        let err = engine
            .transfer_call("c1".into(), "1002\r\nVia: evil".into())
            .unwrap_err();

        assert!(matches!(err, MobileError::InvalidTarget));
        assert!(engine.get_active_call().is_some());
        assert!(recorder.states().is_empty());
    }

    #[test]
    fn transfer_of_an_unknown_call_is_invalid_state() {
        let (engine, _) = engine(NO_GATEWAY);
        let err = engine
            .transfer_call("nope".into(), "1002".into())
            .unwrap_err();
        assert!(matches!(err, MobileError::InvalidState));
    }

    #[test]
    fn successful_transfer_ends_the_call_and_emits_ended_once() {
        let gw = transfer_gateway(&[
            r#"{"status":"active","transfer":"pending"}"#,
            r#"{"status":"active","transfer":"pending"}"#,
            r#"{"status":"ended","reason":"transferred"}"#,
        ]);
        let (engine, recorder) = engine(&gw.base_url);
        let poll_stop = insert_call(&engine, "c1", "tok-42");

        engine
            .transfer_call("c1".into(), " sip:1002@pbx.example.com ".into())
            .unwrap();

        let reqs = gw.requests();
        assert_eq!(reqs[0].path, "/v1/calls/tok-42/transfer");
        assert_eq!(count(&gw, "/v1/calls/tok-42/status"), 3);
        // The target is trimmed before it is sent.
        assert_eq!(reqs[0].body, r#"{"target":"sip:1002@pbx.example.com"}"#);

        assert!(engine.get_active_call().is_none());
        assert!(
            poll_stop.load(Ordering::Relaxed),
            "status poll must be stopped"
        );
        let states = recorder.states();
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].call_id, "c1");
        assert_eq!(states[0].state, CallState::Ended);
        assert_eq!(states[0].end_reason, Some(EndReason::Transferred));
    }

    /// A gateway that accepts a REFER with 202 and then answers status polls
    /// with `script` in turn, repeating the last answer.
    fn transfer_gateway(script: &[&'static str]) -> MockGateway {
        let script: Vec<&'static str> = script.to_vec();
        let polls = Arc::new(Mutex::new(0usize));
        MockGateway::start(move |req| {
            if req.path.ends_with("/transfer") {
                return (202, "{}".into());
            }
            let mut n = polls.lock().unwrap();
            let body = script[(*n).min(script.len() - 1)];
            *n += 1;
            (200, body.into())
        })
    }

    #[test]
    fn a_transfer_the_pbx_fails_keeps_the_call_up() {
        let gw = transfer_gateway(&[
            r#"{"status":"active","transfer":"pending"}"#,
            r#"{"status":"active","transfer":"failed","transfer_code":486}"#,
        ]);
        let (engine, recorder) = engine(&gw.base_url);
        let poll_stop = insert_call(&engine, "c1", "tok");

        let err = engine
            .transfer_call("c1".into(), "1002".into())
            .unwrap_err();

        match &err {
            MobileError::CallFailed(message) => assert!(message.contains("486"), "{message}"),
            other => panic!("expected CallFailed, got {other:?}"),
        }
        assert!(err.to_string().contains("486"));
        assert!(engine.get_active_call().is_some());
        assert!(!poll_stop.load(Ordering::Relaxed));
        assert!(recorder.states().is_empty());
    }

    #[test]
    fn a_transfer_without_an_outcome_times_out_and_keeps_the_call_up() {
        let gw = transfer_gateway(&[r#"{"status":"active","transfer":"pending"}"#]);
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok");

        let err = engine
            .transfer_call("c1".into(), "1002".into())
            .unwrap_err();

        assert!(matches!(err, MobileError::Timeout), "{err:?}");
        assert!(engine.get_active_call().is_some());
        assert!(recorder.states().is_empty());
    }

    /// A 408 from the gateway (its NOTIFY watchdog, or a real 408 sipfrag)
    /// means no outcome, not a refusal: Timeout, with the call still up.
    #[test]
    fn a_transfer_failed_with_408_is_a_timeout() {
        let gw = transfer_gateway(&[
            r#"{"status":"active","transfer":"pending"}"#,
            r#"{"status":"active","transfer":"failed","transfer_code":408}"#,
        ]);
        let (engine, recorder) = engine(&gw.base_url);
        let poll_stop = insert_call(&engine, "c1", "tok");

        let err = engine
            .transfer_call("c1".into(), "1002".into())
            .unwrap_err();

        assert!(matches!(err, MobileError::Timeout), "{err:?}");
        assert!(engine.get_active_call().is_some());
        assert!(!poll_stop.load(Ordering::Relaxed));
        assert!(recorder.states().is_empty());
    }

    /// The core's own deadline outlasts the gateway's 30 s watchdog, so the
    /// gateway's verdict normally wins.
    #[test]
    fn the_transfer_deadline_outlasts_the_gateways_watchdog() {
        assert!(TRANSFER_TIMEOUT > Duration::from_secs(30));
    }

    /// A gateway that predates transfer outcomes: the active call has no
    /// `transfer` field, and the call ends on the 202 as before.
    #[test]
    fn an_old_gateway_ends_the_call_on_the_202() {
        let gw = transfer_gateway(&[r#"{"status":"active"}"#]);
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok");

        engine.transfer_call("c1".into(), "1002".into()).unwrap();

        assert!(engine.get_active_call().is_none());
        let states = recorder.states();
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].state, CallState::Ended);
        assert_eq!(states[0].end_reason, Some(EndReason::Transferred));
    }

    #[test]
    fn a_call_that_ends_otherwise_during_a_transfer_is_reported_once() {
        let gw = transfer_gateway(&[
            r#"{"status":"active","transfer":"pending"}"#,
            r#"{"status":"ended","reason":"bye"}"#,
        ]);
        let (engine, recorder) = engine(&gw.base_url);
        let stop = insert_call(&engine, "c1", "tok");
        // The regular remote-hangup poll runs too; between them, one Ended.
        engine.start_call_status_poll(
            "c1".into(),
            "tok".into(),
            engine.gateway.primary_route(),
            stop,
        );

        let err = engine
            .transfer_call("c1".into(), "1002".into())
            .unwrap_err();

        assert!(matches!(err, MobileError::InvalidState), "{err:?}");
        std::thread::sleep(Duration::from_millis(100));
        let states = recorder.states();
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].state, CallState::Ended);
        assert_eq!(states[0].end_reason, Some(EndReason::RemoteHangup));
    }

    #[test]
    fn failed_transfer_leaves_the_call_up() {
        for (status, check) in [
            (
                400,
                (|e| matches!(e, MobileError::InvalidTarget)) as fn(&MobileError) -> bool,
            ),
            (404, |e| matches!(e, MobileError::InvalidState)),
            (502, |e| matches!(e, MobileError::CallFailed(_))),
        ] {
            let gw = MockGateway::start(move |_| (status, "{}".into()));
            let (engine, recorder) = engine(&gw.base_url);
            insert_call(&engine, "c1", "tok");

            let err = engine
                .transfer_call("c1".into(), "1002".into())
                .unwrap_err();

            assert!(check(&err), "HTTP {status} gave {err:?}");
            assert!(engine.get_active_call().is_some(), "HTTP {status}");
            assert!(recorder.states().is_empty(), "HTTP {status}");
        }
    }

    #[test]
    fn remote_hangup_is_emitted_without_check_remote_hangup() {
        let polls = Arc::new(Mutex::new(0u32));
        let counter = Arc::clone(&polls);
        let gw = MockGateway::start(move |req| {
            assert_eq!(req.path, "/v1/calls/tok-7/status");
            let mut n = counter.lock().unwrap();
            *n += 1;
            if *n < 3 {
                (200, r#"{"status":"active"}"#.into())
            } else {
                (200, r#"{"status":"ended","reason":"bye"}"#.into())
            }
        });
        let (engine, recorder) = engine(&gw.base_url);
        let stop = insert_call(&engine, "c1", "tok-7");

        engine.start_call_status_poll(
            "c1".into(),
            "tok-7".into(),
            engine.gateway.primary_route(),
            stop,
        );

        let states = recorder.wait_for(1);
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].call_id, "c1");
        assert_eq!(states[0].state, CallState::Ended);
        assert_eq!(states[0].end_reason, Some(EndReason::RemoteHangup));
        assert!(engine.get_active_call().is_none());

        // Apps that still poll keep working, and see no second event.
        assert_eq!(engine.check_remote_hangup().as_deref(), Some("c1"));
        assert_eq!(engine.check_remote_hangup(), None);
        assert_eq!(recorder.states().len(), 1);
    }

    #[test]
    fn a_stray_unknown_status_does_not_end_a_live_call() {
        let polls = Arc::new(Mutex::new(0u32));
        let counter = Arc::clone(&polls);
        // unknown, active, unknown, unknown, active, ... then unknown x3.
        let script = [
            "unknown", "active", "unknown", "unknown", "active", "unknown", "unknown", "unknown",
        ];
        let gw = MockGateway::start(move |_| {
            let mut n = counter.lock().unwrap();
            let status = script.get(*n as usize).copied().unwrap_or("unknown");
            *n += 1;
            (200, format!(r#"{{"status":"{status}"}}"#))
        });
        let (engine, recorder) = engine(&gw.base_url);
        let stop = insert_call(&engine, "c1", "tok");
        engine.start_call_status_poll(
            "c1".into(),
            "tok".into(),
            engine.gateway.primary_route(),
            stop,
        );

        // Ended only after the third unknown in a row, the eighth answer.
        let states = recorder.wait_for(1);
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].state, CallState::Ended);
        assert!(*polls.lock().unwrap() >= 8);
    }

    #[test]
    fn gone_detector_needs_consecutive_unknowns() {
        let mut d = GoneDetector::default();
        assert!(!d.is_gone("unknown"));
        assert!(!d.is_gone("unknown"));
        assert!(!d.is_gone("active"));
        assert!(!d.is_gone("unknown"));
        assert!(!d.is_gone("unknown"));
        assert!(d.is_gone("unknown"));
        assert!(GoneDetector::default().is_gone("ended"));
    }

    #[test]
    fn hangup_after_remote_end_does_not_emit_twice() {
        let gw = MockGateway::start(|_| (200, r#"{"status":"ended"}"#.into()));
        let (engine, recorder) = engine(&gw.base_url);
        let stop = insert_call(&engine, "c1", "tok");
        engine.start_call_status_poll(
            "c1".into(),
            "tok".into(),
            engine.gateway.primary_route(),
            stop,
        );
        recorder.wait_for(1);

        assert!(matches!(
            engine.hangup("c1".into()),
            Err(MobileError::InvalidState)
        ));
        assert_eq!(recorder.states().len(), 1);
    }

    #[test]
    fn local_hangup_emits_ended() {
        let gw = MockGateway::start(|_| (200, "{}".into()));
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok");

        engine.hangup("c1".into()).unwrap();

        assert!(eventually(|| count(&gw, "/v1/calls/tok/hangup") == 1));
        let states = recorder.states();
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].state, CallState::Ended);
        assert_eq!(states[0].end_reason, Some(EndReason::LocalHangup));
    }

    /// hangup does not wait on the gateway: Ended is reported at once even
    /// when the gateway is slow to answer the hangup.
    #[test]
    fn hangup_does_not_wait_for_the_gateway() {
        let gw = MockGateway::start(|_| {
            std::thread::sleep(Duration::from_secs(2));
            (200, "{}".into())
        });
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok");

        let started = Instant::now();
        engine.hangup("c1".into()).unwrap();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(recorder.states()[0].state, CallState::Ended);
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(eventually(|| count(&gw, "/v1/calls/tok/hangup") == 1));
    }

    /// A gateway that does not know the call is retried once on the call's
    /// own instance, then reported through on_error with the call id.
    #[test]
    fn a_hangup_the_gateway_does_not_know_is_retried_then_reported() {
        let gw = MockGateway::start(|_| (404, "{}".into()));
        let (engine, recorder) = engine(NO_GATEWAY);
        engine
            .gateway
            .set_test_routes(&[NO_GATEWAY, gw.base_url.as_str()]);
        let stop = insert_call(&engine, "c1", "tok");
        // The call lives on the second instance.
        engine.calls.lock().unwrap().get_mut("c1").unwrap().route =
            engine.gateway.routes()[1].clone();

        engine.hangup("c1".into()).unwrap();

        assert!(eventually(|| !recorder.errors().is_empty()));
        assert_eq!(count(&gw, "/v1/calls/tok/hangup"), 2);
        let (context, message) = recorder.errors()[0].clone();
        assert_eq!(context, "hangup");
        assert!(message.contains("c1"), "{message}");
        assert!(message.contains("may still be connected"), "{message}");
        assert_eq!(recorder.states().len(), 1);
        assert!(stop.load(Ordering::Relaxed));
    }

    fn quick_retry(engine: &AriaMobileEngine, first: u64, give_up: u64) {
        engine
            .gateway
            .set_hangup_retry(gateway_client::HangupRetry {
                first: Duration::from_millis(first),
                max: Duration::from_secs(10),
                give_up: Duration::from_millis(give_up),
            });
    }

    /// Drops the first two hangups, then answers `then`.
    fn gateway_failing_twice_then(then: u16) -> MockGateway {
        let n = std::sync::atomic::AtomicUsize::new(0);
        MockGateway::start(move |_| {
            if n.fetch_add(1, Ordering::SeqCst) < 2 {
                (0, String::new())
            } else {
                (then, "{}".into())
            }
        })
    }

    #[test]
    fn a_retry_answered_404_stops() {
        let gw = gateway_failing_twice_then(404);
        let (engine, _) = engine(&gw.base_url);
        quick_retry(&engine, 20, 5000);
        insert_call(&engine, "c1", "tok");
        engine.hangup("c1".into()).unwrap();
        assert!(eventually(|| count(&gw, "/v1/calls/tok/hangup") == 3));
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(count(&gw, "/v1/calls/tok/hangup"), 3);
    }

    /// Tries at once, again at once, after 400 ms, and one last time when
    /// the wait that reaches the limit ends; none after it.
    #[test]
    fn one_last_try_is_made_at_the_give_up_time() {
        let gw = MockGateway::start(|_| (0, String::new()));
        let (engine, _) = engine(&gw.base_url);
        quick_retry(&engine, 400, 600);
        insert_call(&engine, "c1", "tok");
        engine.hangup("c1".into()).unwrap();
        std::thread::sleep(Duration::from_secs(2));
        assert_eq!(count(&gw, "/v1/calls/tok/hangup"), 4);
    }

    /// A wait for a token that runs out still ends with one last try.
    #[test]
    fn a_wait_for_a_token_ends_with_one_last_try() {
        let gw = MockGateway::start(|_| (401, "{}".into()));
        let (engine, _) = engine(&gw.base_url);
        quick_retry(&engine, 100, 400);
        insert_call(&engine, "c1", "tok");
        engine.hangup("c1".into()).unwrap();
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(count(&gw, "/v1/calls/tok/hangup"), 2);
    }

    /// Answer every `on_auth_required` with another token the gateway
    /// refuses, for `window`.
    fn feed_bad_tokens(engine: &AriaMobileEngine, recorder: &Recorder, window: Duration) {
        let until = Instant::now() + window;
        let mut answered = 0;
        while Instant::now() < until {
            if recorder.auth_required() > answered {
                answered += 1;
                engine.set_gateway_token(format!("bad{answered}"));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_gateway_refusing_every_token_is_not_asked_in_a_loop() {
        let gw = MockGateway::start(|_| (401, "{}".into()));
        let (engine, recorder) = engine(&gw.base_url);
        quick_retry(&engine, 200, 30_000);
        insert_call(&engine, "c1", "tok");
        engine.hangup("c1".into()).unwrap();

        feed_bad_tokens(&engine, &recorder, Duration::from_secs(2));

        // At once, at once with the first new token, then after 200, 400
        // and 800 ms.
        let sent = count(&gw, "/v1/calls/tok/hangup");
        assert!((3..=6).contains(&sent), "{sent} hangups");
        assert!(recorder.auth_required() <= 6);
    }

    /// The status poll asks no faster than it polls, whatever tokens arrive.
    #[test]
    fn a_status_poll_refusing_every_token_keeps_its_pace() {
        let gw = MockGateway::start(|_| (401, "{}".into()));
        let (mut engine, recorder) = engine(&gw.base_url);
        engine.poll_interval = Duration::from_millis(200);
        let stop = insert_call(&engine, "c1", "tok");
        let route = engine.gateway.primary_route();
        engine.start_call_status_poll("c1".into(), "tok".into(), route, stop);

        feed_bad_tokens(&engine, &recorder, Duration::from_secs(1));

        assert!(count(&gw, "/v1/calls/tok/status") <= 5);
    }

    /// Dropping the engine ends a hangup that waits for a token.
    #[test]
    fn a_wait_for_a_token_ends_with_the_engine() {
        let gw = MockGateway::start(|_| (401, "{}".into()));
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok");
        engine.hangup("c1".into()).unwrap();
        assert!(eventually(|| recorder.auth_required() == 1));
        std::thread::sleep(Duration::from_millis(100));
        let client = Arc::downgrade(&engine.gateway);
        drop(engine);
        assert!(eventually(|| client.upgrade().is_none()));
    }

    /// The dispatcher can outlive the engine, held by a task not yet done.
    #[test]
    fn a_dropped_engine_is_not_asked_even_while_its_dispatcher_lives() {
        let gw = MockGateway::start(|_| {
            std::thread::sleep(Duration::from_millis(300));
            (401, "{}".into())
        });
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok");
        engine.hangup("c1".into()).unwrap();
        let dispatcher = Arc::clone(&engine.events);
        drop(engine);
        std::thread::sleep(Duration::from_millis(700));
        dispatcher.flush();
        assert_eq!(*recorder.auth_required.lock().unwrap(), 0);
    }

    #[test]
    fn a_hangup_gives_up_by_the_wall_clock_too() {
        let secs = Duration::from_secs;
        // The phone slept: little time awake, much on the wall.
        assert_eq!(time_left(secs(600), secs(10), Ok(secs(700))), secs(0));
        assert_eq!(time_left(secs(600), secs(10), Ok(secs(100))), secs(500));
        // The wall clock was set back.
        let back = std::time::UNIX_EPOCH.duration_since(std::time::SystemTime::now());
        assert_eq!(time_left(secs(600), secs(10), back), secs(590));
    }

    #[test]
    fn a_transfer_that_gives_up_on_a_forgotten_call_hangs_it_up_quietly() {
        let gw = attended_gateway(&[("tok", &[r#"{"status":"unknown"}"#])]);
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok");

        assert!(matches!(
            engine.transfer_call("c1".into(), "1003".into()),
            Err(MobileError::InvalidState)
        ));

        assert!(eventually(|| count(&gw, "/v1/calls/tok/hangup") >= 1));
        assert_eq!(ended_reasons(&recorder, "c1").len(), 1);
        assert!(recorder.errors().is_empty());
    }

    #[test]
    fn a_rejected_hangup_is_sent_again_with_the_next_token() {
        let gw = MockGateway::start(|r| {
            if r.authorization.as_deref() == Some("Bearer fresh") {
                (200, "{}".into())
            } else {
                (401, "{}".into())
            }
        });
        let (engine, recorder) = engine(&gw.base_url);
        quick_retry(&engine, 20, 5000);
        insert_call(&engine, "c1", "tok");
        engine.hangup("c1".into()).unwrap();
        assert!(eventually(|| recorder.auth_required() == 1));
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(count(&gw, "/v1/calls/tok/hangup"), 1, "waits for a token");
        engine.set_gateway_token("fresh".into());
        assert!(eventually(|| count(&gw, "/v1/calls/tok/hangup") == 2));
    }

    #[test]
    fn a_cleared_token_stops_the_retries() {
        let gw = MockGateway::start(|_| (0, String::new()));
        let (engine, _) = engine(&gw.base_url);
        quick_retry(&engine, 200, 5000);
        insert_call(&engine, "c1", "tok");
        engine.hangup("c1".into()).unwrap();
        assert!(eventually(|| count(&gw, "/v1/calls/tok/hangup") == 2));
        engine.set_gateway_token(String::new());
        std::thread::sleep(Duration::from_millis(800));
        assert_eq!(count(&gw, "/v1/calls/tok/hangup"), 2);
    }

    #[test]
    fn a_dropped_engine_is_not_asked_for_a_token() {
        let gw = MockGateway::start(|_| {
            std::thread::sleep(Duration::from_millis(300));
            (401, "{}".into())
        });
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok");
        engine.hangup("c1".into()).unwrap();
        let dispatcher = Arc::downgrade(&engine.events);
        drop(engine);
        assert!(eventually(|| dispatcher.upgrade().is_none()));
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(*recorder.auth_required.lock().unwrap(), 0);
    }

    #[test]
    fn a_hangup_that_cannot_be_delivered_is_given_up() {
        // The connection is dropped without an answer.
        let gw = MockGateway::start(|_| (0, String::new()));
        let (engine, recorder) = engine(&gw.base_url);
        engine
            .gateway
            .set_hangup_retry(gateway_client::HangupRetry {
                first: Duration::from_millis(20),
                max: Duration::from_millis(40),
                give_up: Duration::from_millis(300),
            });
        insert_call(&engine, "c1", "tok");

        engine.hangup("c1".into()).unwrap();

        assert!(eventually(|| count(&gw, "/v1/calls/tok/hangup") >= 4));
        std::thread::sleep(Duration::from_millis(600));
        let sent = count(&gw, "/v1/calls/tok/hangup");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(count(&gw, "/v1/calls/tok/hangup"), sent);
        assert_eq!(recorder.errors().len(), 1);
    }

    #[test]
    fn a_hangup_that_succeeds_on_retry_is_not_reported() {
        let first = Arc::new(AtomicBool::new(true));
        let gw = MockGateway::start(move |_| {
            if first.swap(false, Ordering::SeqCst) {
                (404, "{}".into())
            } else {
                (200, "{}".into())
            }
        });
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok");

        engine.hangup("c1".into()).unwrap();

        assert!(eventually(|| count(&gw, "/v1/calls/tok/hangup") == 2));
        std::thread::sleep(Duration::from_millis(100));
        assert!(recorder.errors().is_empty());
    }

    #[test]
    fn hangup_without_a_token_ends_the_call_and_says_so() {
        let gw = MockGateway::start(|_| (200, "{}".into()));
        let (engine, recorder) = engine(&gw.base_url);
        engine.set_gateway_token(String::new());
        insert_call(&engine, "c1", "tok");

        assert!(is_auth_error(engine.hangup("c1".into())));
        assert_eq!(recorder.states().len(), 1);
        std::thread::sleep(Duration::from_millis(100));
        assert!(gw.requests().is_empty());
    }

    #[test]
    fn remote_ended_backlog_is_bounded() {
        let gw = MockGateway::start(|_| (200, r#"{"status":"ended"}"#.into()));
        let (engine, recorder) = engine(&gw.base_url);
        let n = REMOTE_ENDED_BACKLOG + 4;
        for i in 0..n {
            let id = format!("c{i}");
            let stop = insert_call(&engine, &id, &format!("tok{i}"));
            engine.start_call_status_poll(
                id,
                format!("tok{i}"),
                engine.gateway.primary_route(),
                stop,
            );
        }
        assert_eq!(recorder.wait_for(n).len(), n);
        assert_eq!(
            engine.remote_ended.lock().unwrap().len(),
            REMOTE_ENDED_BACKLOG
        );
    }

    fn offer(token: &str) -> CallOffer {
        CallOffer {
            call_token: token.to_string(),
            caller_uri: "sip:1001@pbx.example.com".to_string(),
            caller_name: Some("Alice".to_string()),
            sdp_offer: String::new(),
            move_id: None,
            hold_return_id: None,
            hold_return_name: None,
            originate: None,
            returning: None,
        }
    }

    #[test]
    fn caller_cancel_before_answer_emits_ended() {
        let gw = MockGateway::start(|_| (200, r#"{"status":"ended","reason":"cancelled"}"#.into()));
        let (engine, recorder) = engine(&gw.base_url);

        engine.start_pending_incoming_poll(&offer("tok-9"), engine.gateway.primary_route());

        let states = recorder.wait_for(1);
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].call_id, "incoming-tok-9");
        assert_eq!(states[0].state, CallState::Ended);
        assert_eq!(states[0].end_reason, Some(EndReason::CallerCancelled));
        assert_eq!(states[0].direction, CallDirection::Inbound);
        assert_eq!(states[0].remote_name.as_deref(), Some("Alice"));
        assert!(engine.pending_incoming.lock().unwrap().is_empty());
    }

    /// The `Ended` an unanswered incoming call gets for this `/status` body.
    fn incoming_end_for(body: &'static str) -> CallInfo {
        let gw = MockGateway::start(move |_| (200, body.into()));
        let (engine, recorder) = engine(&gw.base_url);
        engine.start_pending_incoming_poll(&offer("tok-c"), engine.gateway.primary_route());
        let states = recorder.wait_for(1);
        assert_eq!(states.len(), 1);
        states[0].clone()
    }

    #[test]
    fn a_call_canceled_because_it_was_answered_elsewhere_is_not_a_caller_cancel() {
        let info = incoming_end_for(
            r#"{"status":"ended","reason":"cancelled","cancel_reason":"answered_elsewhere"}"#,
        );
        assert_eq!(info.end_reason, Some(EndReason::AnsweredElsewhere));
        assert_eq!(info.cancel_reason, Some(CancelReason::AnsweredElsewhere));
    }

    #[test]
    fn a_returning_round_that_ended_says_so() {
        let info = incoming_end_for(
            r#"{"status":"ended","reason":"cancelled","cancel_reason":"round_ended"}"#,
        );
        assert_eq!(info.end_reason, Some(EndReason::CallerCancelled));
        assert_eq!(info.cancel_reason, Some(CancelReason::RoundEnded));
    }

    #[test]
    fn a_cancel_with_no_or_an_unknown_reason_is_the_caller_giving_up() {
        for body in [
            r#"{"status":"ended","reason":"cancelled"}"#,
            r#"{"status":"ended","reason":"cancelled","cancel_reason":null}"#,
            r#"{"status":"ended","reason":"cancelled","cancel_reason":"something_new"}"#,
        ] {
            let info = incoming_end_for(body);
            assert_eq!(info.end_reason, Some(EndReason::CallerCancelled), "{body}");
            assert_eq!(info.cancel_reason, None, "{body}");
        }
    }

    #[test]
    fn a_cancel_reason_counts_only_on_a_cancel() {
        let status: CallStatusResponse = serde_json::from_str(
            r#"{"status":"ended","reason":"bye_from_remote","cancel_reason":"answered_elsewhere"}"#,
        )
        .unwrap();
        assert_eq!(status.incoming_end(), (EndReason::RemoteHangup, None));
    }

    #[test]
    fn cancel_reasons_are_read_without_regard_to_case_or_space() {
        assert_eq!(
            CancelReason::from_gateway(Some(" Answered_Elsewhere ")),
            Some(CancelReason::AnsweredElsewhere)
        );
        assert_eq!(
            CancelReason::from_gateway(Some("ROUND_ENDED")),
            Some(CancelReason::RoundEnded)
        );
        assert_eq!(CancelReason::from_gateway(Some("")), None);
        assert_eq!(CancelReason::from_gateway(None), None);
    }

    #[test]
    fn answered_or_rejected_call_is_not_reported_as_cancelled() {
        let gw = MockGateway::start(|_| (200, r#"{"status":"ended"}"#.into()));
        let (engine, recorder) = engine(&gw.base_url);

        engine.start_pending_incoming_poll(&offer("tok-1"), engine.gateway.primary_route());
        engine.clear_pending_incoming("tok-1");

        std::thread::sleep(Duration::from_millis(200));
        assert!(recorder.states().is_empty());
    }

    #[test]
    fn a_brief_unknown_during_answer_is_not_a_cancel() {
        let polls = Arc::new(Mutex::new(0u32));
        let counter = Arc::clone(&polls);
        let gw = MockGateway::start(move |_| {
            let mut n = counter.lock().unwrap();
            *n += 1;
            match *n {
                1 => (200, r#"{"status":"pending"}"#.into()),
                2 => (200, r#"{"status":"unknown"}"#.into()),
                _ => (200, r#"{"status":"active"}"#.into()),
            }
        });
        let (engine, recorder) = engine(&gw.base_url);

        engine.start_pending_incoming_poll(&offer("tok-2"), engine.gateway.primary_route());
        // This handset is answering.
        engine
            .pending_incoming
            .lock()
            .unwrap()
            .get_mut("tok-2")
            .unwrap()
            .accepting = true;

        let deadline = Instant::now() + Duration::from_secs(5);
        while !engine.pending_incoming.lock().unwrap().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(engine.pending_incoming.lock().unwrap().is_empty());
        assert!(recorder.states().is_empty());
    }

    #[test]
    fn a_call_answered_on_another_device_is_reported_ended_once() {
        let gw = MockGateway::start(|_| (200, r#"{"status":"active"}"#.into()));
        let (engine, recorder) = engine(&gw.base_url);

        engine.start_pending_incoming_poll(&offer("tok-o"), engine.gateway.primary_route());

        let states = recorder.wait_for(1);
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].call_id, "incoming-tok-o");
        assert_eq!(states[0].state, CallState::Ended);
        assert_eq!(states[0].end_reason, Some(EndReason::AnsweredElsewhere));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(recorder.states().len(), 1);
        assert!(gw.requests().iter().all(|r| r.path.ends_with("/status")));
    }

    /// `answer_offer` with a mock gateway, without media.
    fn answer_here(engine: &AriaMobileEngine, token: &str) -> Result<CallInfo, MobileError> {
        runtime().block_on(engine.answer_offer(
            "jwt",
            offer(token),
            engine.gateway.primary_route(),
            None,
            "v=0".into(),
        ))
    }

    /// A gateway with one offered call, `tok-a`, whose accept the client
    /// never hears back about: the request arrives, the gateway acts on it
    /// (if `accepts`), and the connection drops without a response.
    fn gateway_that_drops_the_accept(accepts: bool) -> MockGateway {
        let state = Arc::new(Mutex::new("pending"));
        MockGateway::start(move |req| {
            let mut state = state.lock().unwrap();
            match req.path.as_str() {
                "/v1/calls/tok-a/accept" => {
                    if accepts {
                        *state = "active";
                    }
                    (0, String::new())
                }
                "/v1/calls/tok-a/status" => (200, format!(r#"{{"status":"{state}"}}"#)),
                "/v1/calls/tok-a/reject" | "/v1/calls/tok-a/hangup" => {
                    *state = "ended";
                    (200, "{}".into())
                }
                _ => (200, "{}".into()),
            }
        })
    }

    #[test]
    fn an_accept_that_reached_the_gateway_but_not_the_app_is_hung_up() {
        let gw = gateway_that_drops_the_accept(true);
        let (engine, recorder) = engine(&gw.base_url);
        engine.start_pending_incoming_poll(&offer("tok-a"), engine.gateway.primary_route());

        let err = answer_here(&engine, "tok-a").unwrap_err();
        assert!(
            matches!(err, MobileError::NetworkError | MobileError::Timeout),
            "{err:?}"
        );

        // The app hears the call ended, once, and the call is not left up.
        assert!(eventually(|| count(&gw, "/v1/calls/tok-a/hangup") == 1));
        std::thread::sleep(Duration::from_millis(100));
        let states = recorder.states();
        assert_eq!(states.len(), 1, "{states:?}");
        assert_eq!(states[0].call_id, "incoming-tok-a");
        assert_eq!(states[0].state, CallState::Ended);
        assert_eq!(states[0].end_reason, Some(EndReason::Failed));
        assert!(engine.get_active_call().is_none());
        assert_eq!(count(&gw, "/v1/calls/tok-a/reject"), 0);
    }

    #[test]
    fn an_accept_that_never_arrived_is_rejected_not_left_ringing() {
        let gw = gateway_that_drops_the_accept(false);
        let (engine, recorder) = engine(&gw.base_url);
        engine.start_pending_incoming_poll(&offer("tok-a"), engine.gateway.primary_route());

        answer_here(&engine, "tok-a").unwrap_err();

        assert!(eventually(|| count(&gw, "/v1/calls/tok-a/reject") == 1));
        assert!(eventually(|| engine
            .pending_incoming
            .lock()
            .unwrap()
            .is_empty()));
        let states = recorder.states();
        assert_eq!(states.len(), 1, "{states:?}");
        assert_eq!(states[0].state, CallState::Ended);
        assert_eq!(count(&gw, "/v1/calls/tok-a/hangup"), 0);
    }

    /// Without a push (no watch yet), a lost accept still gets a watch that
    /// hangs the call up.
    #[test]
    fn a_lost_accept_without_a_push_is_still_hung_up() {
        let gw = gateway_that_drops_the_accept(true);
        let (engine, recorder) = engine(&gw.base_url);

        answer_here(&engine, "tok-a").unwrap_err();

        assert!(eventually(|| count(&gw, "/v1/calls/tok-a/hangup") == 1));
        assert_eq!(recorder.states().len(), 1);
    }

    #[test]
    fn a_refused_accept_leaves_the_call_offered() {
        let gw = MockGateway::start(|req| match req.path.as_str() {
            "/v1/calls/tok-f/accept" => (404, "{}".into()),
            _ => (200, r#"{"status":"pending"}"#.into()),
        });
        let (engine, recorder) = engine(&gw.base_url);
        engine.start_pending_incoming_poll(&offer("tok-f"), engine.gateway.primary_route());

        let err = answer_here(&engine, "tok-f").unwrap_err();

        assert!(matches!(err, MobileError::CallFailed(_)), "{err:?}");
        std::thread::sleep(Duration::from_millis(100));
        assert!(recorder.states().is_empty());
        let pending = engine.pending_incoming.lock().unwrap();
        assert!(!pending["tok-f"].accepting && !pending["tok-f"].abandoned);
        drop(pending);
        engine.clear_pending_incoming("tok-f");
    }

    #[test]
    fn an_accepted_call_shares_the_offers_single_ended() {
        let gw = MockGateway::start(|_| (200, r#"{"status":"pending"}"#.into()));
        let (engine, recorder) = engine(&gw.base_url);
        engine.start_pending_incoming_poll(&offer("tok-s"), engine.gateway.primary_route());

        let info = answer_here(&engine, "tok-s").unwrap();
        assert_eq!(info.call_id, "incoming-tok-s");
        assert!(engine.pending_incoming.lock().unwrap().is_empty());
        engine.hangup(info.call_id).unwrap();

        let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
        assert_eq!(states, [CallState::Connected, CallState::Ended]);
    }

    #[test]
    fn rejecting_an_offered_call_reports_ended_rejected() {
        let gw = MockGateway::start(|req| match req.path.as_str() {
            "/v1/calls/tok-r/reject" => (200, "{}".into()),
            _ => (200, r#"{"status":"pending"}"#.into()),
        });
        let (engine, recorder) = engine(&gw.base_url);
        engine.start_pending_incoming_poll(&offer("tok-r"), engine.gateway.primary_route());

        engine.reject_incoming_call("tok-r".into()).unwrap();

        let states = recorder.states();
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].call_id, "incoming-tok-r");
        assert_eq!(states[0].state, CallState::Ended);
        assert_eq!(states[0].end_reason, Some(EndReason::Rejected));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(recorder.states().len(), 1);
    }

    /// A remote hangup takes its reason from the gateway's `/status`.
    #[test]
    fn a_remote_end_takes_its_reason_from_the_gateway() {
        for (reason, expected) in [
            ("bye_from_remote", EndReason::RemoteHangup),
            ("transferred", EndReason::Transferred),
            ("no_ack", EndReason::Failed),
        ] {
            let gw = MockGateway::start(move |_| {
                (200, format!(r#"{{"status":"ended","reason":"{reason}"}}"#))
            });
            let (engine, recorder) = engine(&gw.base_url);
            let stop = insert_call(&engine, "c1", "tok");
            engine.start_call_status_poll(
                "c1".into(),
                "tok".into(),
                engine.gateway.primary_route(),
                stop,
            );
            let states = recorder.wait_for(1);
            assert_eq!(states[0].end_reason, Some(expected), "{reason}");
        }
    }

    /// A Hold for me release takes its reason from the gateway's `/status`.
    #[test]
    fn a_held_for_you_end_takes_its_reason_from_the_gateway() {
        let gw = MockGateway::start(|_| {
            (
                200,
                r#"{"status":"ended","reason":"held_for_you"}"#.to_string(),
            )
        });
        let (engine, recorder) = engine(&gw.base_url);
        let stop = insert_call(&engine, "c1", "tok");
        engine.start_call_status_poll(
            "c1".into(),
            "tok".into(),
            engine.gateway.primary_route(),
            stop,
        );
        let states = recorder.wait_for(1);
        assert_eq!(states[0].end_reason, Some(EndReason::HeldForYou));
    }

    #[test]
    fn gateway_reasons_map_to_end_reasons() {
        use EndReason::*;
        for (reason, fallback, expected) in [
            (Some("transferred"), RemoteHangup, Transferred),
            (Some("bye_from_remote"), CallerCancelled, RemoteHangup),
            (Some("bye"), CallerCancelled, RemoteHangup),
            (Some("cancelled"), RemoteHangup, CallerCancelled),
            (Some("rejected"), RemoteHangup, Rejected),
            (
                Some("answered_elsewhere"),
                CallerCancelled,
                AnsweredElsewhere,
            ),
            (Some("no_ack"), RemoteHangup, Failed),
            (Some("held_for_you"), RemoteHangup, HeldForYou),
            (Some("held_for_you"), CallerCancelled, HeldForYou),
            (Some("moved"), RemoteHangup, Moved),
            (Some("moved"), CallerCancelled, Moved),
            (Some("something_new"), RemoteHangup, RemoteHangup),
            (None, CallerCancelled, CallerCancelled),
        ] {
            assert_eq!(
                EndReason::from_gateway(reason, fallback),
                expected,
                "{reason:?}"
            );
        }
    }

    /// Only Ended carries a reason, even if one is set on a non-final event.
    #[test]
    fn only_ended_events_carry_a_reason() {
        let (engine, recorder) = engine(NO_GATEWAY);
        insert_call(&engine, "c1", "tok");
        engine
            .calls
            .lock()
            .unwrap()
            .get_mut("c1")
            .unwrap()
            .info
            .end_reason = Some(EndReason::Failed);
        engine.set_hold("c1".into(), true).unwrap();
        engine.hangup("c1".into()).unwrap_or(());
        let states = recorder.states();
        assert_eq!(states[0].end_reason, None);
        assert_eq!(states[1].end_reason, Some(EndReason::LocalHangup));
    }

    #[test]
    fn duplicate_push_starts_one_watch() {
        let (engine, _) = engine(NO_GATEWAY);
        engine.start_pending_incoming_poll(&offer("tok-3"), engine.gateway.primary_route());
        let first = Arc::clone(
            &engine
                .pending_incoming
                .lock()
                .unwrap()
                .get("tok-3")
                .unwrap()
                .stop,
        );
        engine.start_pending_incoming_poll(&offer("tok-3"), engine.gateway.primary_route());
        let second = Arc::clone(
            &engine
                .pending_incoming
                .lock()
                .unwrap()
                .get("tok-3")
                .unwrap()
                .stop,
        );
        assert!(Arc::ptr_eq(&first, &second));
        engine.clear_pending_incoming("tok-3");
    }

    fn registration() -> DeviceRegistration {
        DeviceRegistration {
            platform: "android".into(),
            push_token: "push".into(),
            bundle_id: None,
            alert_token: None,
            originate: false,
            device_model: None,
            app_version: None,
            sip: SipCredentials {
                username: "1001".into(),
                password: "pw".into(),
                domain: "pbx.example.com".into(),
                registrar: None,
                transport: "udp".into(),
                port: 5060,
                auth_username: None,
                display_name: "Alice".into(),
            },
        }
    }

    #[test]
    fn registration_uses_the_pbx_token_and_never_mints_one() {
        let gw = MockGateway::start(|req| match req.path.as_str() {
            "/v1/devices" => (200, r#"{"device_id":"d1","status":"ok"}"#.into()),
            _ => (200, "{}".into()),
        });
        let (engine, _) = engine(&gw.base_url);

        let resp = engine.register_device(registration()).unwrap();
        assert_eq!(resp.device_id, "d1");
        assert_eq!(resp.auth_token, "jwt");

        engine.set_gateway_token("rotated".into());
        engine
            .update_push_token("d1".into(), "push2".into())
            .unwrap();
        insert_call(&engine, "c1", "tok");
        engine.hangup("c1".into()).unwrap();
        assert!(eventually(|| gw.requests().len() == 3));

        let reqs = gw.requests();
        assert!(reqs.iter().all(|r| r.path != "/v1/auth/token"));
        let auth: Vec<_> = reqs
            .iter()
            .map(|r| (r.path.as_str(), r.authorization.as_deref()))
            .collect();
        assert_eq!(
            auth,
            [
                ("/v1/devices", Some("Bearer jwt")),
                ("/v1/devices", Some("Bearer rotated")),
                ("/v1/calls/tok/hangup", Some("Bearer rotated")),
            ]
        );
    }

    const OID: &str = "0b9c6f4e-1d2a-4c3b-8e5f-6a7b8c9d0e1f";

    fn originate_offer_json(token: &str, to: &str) -> String {
        format!(
            r#"{{"call_token":"{token}","caller_uri":"sip:1001@pbx.example.com","caller_name":null,"sdp_offer":"v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=inactive\r\n","x_aria_originate":{{"id":"{OID}","to":"{to}"}}}}"#
        )
    }

    #[test]
    fn accepting_an_originate_offer_answers_inactive_and_starts_no_media() {
        let gw = MockGateway::start(|req| match req.path.as_str() {
            "/v1/calls/tok-o" => (200, originate_offer_json("tok-o", "5551234567")),
            p if p.ends_with("/status") => (200, r#"{"status":"active"}"#.into()),
            _ => (200, "{}".into()),
        });
        let (engine, _) = engine(&gw.base_url);
        let info = engine.accept_incoming_call("tok-o".into(), vec![]).unwrap();
        assert_eq!(info.codec, None);
        assert!(!info.encrypted);

        let accept = gw
            .requests()
            .into_iter()
            .find(|r| r.path == "/v1/calls/tok-o/accept")
            .expect("accept sent");
        let body: serde_json::Value = serde_json::from_str(&accept.body).unwrap();
        let sdp = body["sdp_answer"].as_str().unwrap();
        assert!(sdp.contains("a=inactive"), "{sdp}");
        assert!(
            !sdp.contains("a=sendrecv") && !sdp.contains("a=sendonly"),
            "{sdp}"
        );
        assert!(sdp.contains("m=audio"), "{sdp}");
        // No RTP port was allocated or advertised: nothing is sent or received.
        assert!(sdp.contains("c=IN IP4 0.0.0.0"), "{sdp}");
        let guard = engine.calls.lock().unwrap();
        assert!(guard.values().all(|c| c.media.is_none()));
    }

    #[test]
    fn accepting_an_originate_offer_leaves_a_connected_call_unheld() {
        let gw = MockGateway::start(|req| match req.path.as_str() {
            "/v1/calls/tok-o" => (200, originate_offer_json("tok-o", "5551234567")),
            p if p.ends_with("/status") => (200, r#"{"status":"active"}"#.into()),
            _ => (200, "{}".into()),
        });
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok-1");

        engine.accept_incoming_call("tok-o".into(), vec![]).unwrap();

        let calls = engine.calls.lock().unwrap();
        assert!(!calls["c1"].info.on_hold);
        assert_eq!(calls["c1"].info.state, CallState::Connected);
        drop(calls);
        assert!(
            holds(&recorder)
                .iter()
                .all(|(id, _, held)| id != "c1" && !held),
            "{:?}",
            holds(&recorder)
        );
    }

    #[test]
    fn an_originate_offer_with_a_malformed_marker_is_refused() {
        let gw = MockGateway::start(|req| match req.path.as_str() {
            "/v1/calls/tok-o" => (200, originate_offer_json("tok-o", "not-a-number")),
            _ => (200, "{}".into()),
        });
        let (engine, _) = engine(&gw.base_url);
        assert!(matches!(
            engine.accept_incoming_call("tok-o".into(), vec![]),
            Err(MobileError::InvalidState)
        ));
        assert!(gw
            .requests()
            .iter()
            .all(|r| r.path != "/v1/calls/tok-o/accept"));
        assert!(engine.calls.lock().unwrap().is_empty());
        assert!(engine.accepting.lock().unwrap().is_empty());
    }

    /// A gateway whose status for `ct` answers `statuses` in turn (the last
    /// repeats).
    fn status_gateway(offer_to: &'static str, statuses: Vec<String>) -> MockGateway {
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        MockGateway::start(move |req| match req.path.as_str() {
            "/v1/calls/tok-o" => (200, originate_offer_json("tok-o", offer_to)),
            "/v1/calls/tok-o/status" => {
                let i = n.fetch_add(1, Ordering::SeqCst);
                (200, statuses[i.min(statuses.len() - 1)].clone())
            }
            _ => (200, "{}".into()),
        })
    }

    fn refer_json(status: &str, id: &str, to: &str) -> String {
        format!(r#"{{"status":"{status}","originate_refer":{{"id":"{id}","to":"{to}"}}}}"#)
    }

    #[test]
    fn originate_refer_is_read_from_status_with_the_core_token() {
        let gw = status_gateway(
            "+15551234567",
            vec![
                r#"{"status":"active"}"#.into(),
                refer_json("active", OID, "+15551234567"),
            ],
        );
        let (engine, _) = engine(&gw.base_url);
        engine.accept_incoming_call("tok-o".into(), vec![]).unwrap();
        // Stop the background poll so only the explicit fetches count.
        engine
            .calls
            .lock()
            .unwrap()
            .values()
            .for_each(|c| c.poll_stop.store(true, Ordering::Relaxed));
        let polls = |gw: &MockGateway| count(gw, "/v1/calls/tok-o/status");
        let before = polls(&gw);

        assert!(engine
            .fetch_originate_refer("tok-o".into())
            .unwrap()
            .is_none());
        let refer = engine
            .fetch_originate_refer("tok-o".into())
            .unwrap()
            .expect("refer");
        assert_eq!(
            (refer.id.as_str(), refer.to.as_str()),
            (OID, "+15551234567")
        );
        assert!(polls(&gw) >= before + 2);
        let last = gw
            .requests()
            .into_iter()
            .rev()
            .find(|r| r.path == "/v1/calls/tok-o/status")
            .unwrap();
        assert_eq!(last.authorization.as_deref(), Some("Bearer jwt"));
    }

    #[test]
    fn originate_refer_survives_the_pbx_hangup() {
        let gw = status_gateway(
            "5551234567",
            vec![format!(
                r#"{{"status":"ended","reason":"bye_from_remote","originate_refer":{{"id":"{OID}","to":"5551234567"}}}}"#
            )],
        );
        let (engine, _) = engine(&gw.base_url);
        engine.accept_incoming_call("tok-o".into(), vec![]).unwrap();
        assert!(eventually(|| engine.get_calls().is_empty()));
        let refer = engine.fetch_originate_refer("tok-o".into()).unwrap();
        assert_eq!(refer.unwrap().to, "5551234567");
    }

    #[test]
    fn a_refer_that_differs_from_the_marker_is_refused() {
        for (id, to) in [
            ("11111111-1d2a-4c3b-8e5f-6a7b8c9d0e1f", "5551234567"),
            (OID, "5559999999"),
        ] {
            let gw = status_gateway("5551234567", vec![refer_json("active", id, to)]);
            let (engine, _) = engine(&gw.base_url);
            engine.accept_incoming_call("tok-o".into(), vec![]).unwrap();
            let r = engine.fetch_originate_refer("tok-o".into());
            assert!(
                matches!(r, Err(MobileError::InvalidState)),
                "{id} {to}: {r:?}"
            );
        }
    }

    #[test]
    fn originate_refer_needs_an_accepted_originate_call() {
        let gw = status_gateway("5551234567", vec![refer_json("active", OID, "5551234567")]);
        let (engine, _) = engine(&gw.base_url);
        // Never accepted (or not an originate offer): nothing is read.
        let r = engine.fetch_originate_refer("tok-o".into());
        assert!(matches!(r, Err(MobileError::InvalidState)), "{r:?}");
        assert_eq!(count(&gw, "/v1/calls/tok-o/status"), 0);
    }

    #[test]
    fn a_call_that_ended_without_a_refer_fails_fast() {
        let gw = status_gateway(
            "5551234567",
            vec![r#"{"status":"ended","reason":"bye_from_remote"}"#.into()],
        );
        let (engine, _) = engine(&gw.base_url);
        engine.accept_incoming_call("tok-o".into(), vec![]).unwrap();
        assert!(eventually(|| engine.get_calls().is_empty()));
        let r = engine.fetch_originate_refer("tok-o".into());
        assert!(matches!(r, Err(MobileError::CallFailed(_))), "{r:?}");
    }

    #[test]
    fn originate_is_sent_on_every_registration() {
        let gw = MockGateway::start(|_| (200, r#"{"device_id":"d1","status":"ok"}"#.into()));
        let (engine, _) = engine(&gw.base_url);
        let mut reg = registration();
        reg.originate = true;
        engine.register_device(reg).unwrap();
        engine
            .update_push_token("d1".into(), "push2".into())
            .unwrap();
        engine
            .update_alert_token("d1".into(), Some("cd34".into()))
            .unwrap();
        let mut plain = registration();
        plain.originate = false;
        engine.register_device(plain).unwrap();

        let bodies: Vec<serde_json::Value> = gw
            .requests()
            .iter()
            .map(|r| serde_json::from_str(&r.body).unwrap())
            .collect();
        assert_eq!(bodies.len(), 4);
        assert_eq!(bodies[0]["originate"], true);
        assert_eq!(bodies[1]["originate"], true, "push-token refresh");
        assert_eq!(bodies[2]["originate"], true, "alert-token refresh");
        assert_eq!(bodies[3]["originate"], false);
    }

    #[test]
    fn device_model_and_app_version_are_sent_sanitized_and_kept_on_refresh() {
        let gw = MockGateway::start(|_| (200, r#"{"device_id":"d1","status":"ok"}"#.into()));
        let (engine, _) = engine(&gw.base_url);
        let mut reg = registration();
        reg.device_model = Some("  Pixel (8); Pro\u{e9}  ".into());
        reg.app_version = Some("1.4.2".into());
        engine.register_device(reg).unwrap();
        engine
            .update_push_token("d1".into(), "push2".into())
            .unwrap();
        let mut blank = registration();
        blank.device_model = Some("   ".into());
        blank.app_version = None;
        engine.register_device(blank).unwrap();

        let bodies: Vec<serde_json::Value> = gw
            .requests()
            .iter()
            .map(|r| serde_json::from_str(&r.body).unwrap())
            .collect();
        assert_eq!(bodies.len(), 3);
        assert_eq!(bodies[0]["device_model"], "Pixel 8 Pro");
        assert_eq!(bodies[0]["app_version"], "1.4.2");
        assert_eq!(bodies[1]["device_model"], "Pixel 8 Pro", "token refresh");
        assert_eq!(bodies[1]["app_version"], "1.4.2", "token refresh");
        let sent = bodies[2].as_object().unwrap();
        assert!(!sent.contains_key("device_model"), "blank is not sent");
        assert!(!sent.contains_key("app_version"), "absent is not sent");
    }

    #[test]
    fn invalid_field_is_retried_once_without_the_fields_and_never_again() {
        let gw = MockGateway::start(|req| {
            let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
            if body.get("device_model").is_some() || body.get("app_version").is_some() {
                (
                    400,
                    r#"{"error":"invalid_field","field":"device_model"}"#.into(),
                )
            } else {
                (200, r#"{"device_id":"d1","status":"ok"}"#.into())
            }
        });
        let (lenient, _) = engine(&gw.base_url);
        let mut reg = registration();
        reg.device_model = Some("Pixel 8 Pro".into());
        reg.app_version = Some("1.4.2".into());
        lenient.register_device(reg).unwrap();
        assert_eq!(gw.requests().len(), 2, "one try, one bare retry");

        // A gateway that refuses even the bare request fails once, no loop.
        let gw = MockGateway::start(|_| (400, r#"{"error":"invalid_field","field":"x"}"#.into()));
        let (strict, _) = engine(&gw.base_url);
        let mut reg = registration();
        reg.device_model = Some("Pixel".into());
        assert!(strict.register_device(reg).is_err());
        assert_eq!(gw.requests().len(), 2);
    }

    #[test]
    fn alert_token_is_sent_at_registration_and_on_update() {
        let gw = MockGateway::start(|_| (200, r#"{"device_id":"d1","status":"ok"}"#.into()));
        let (engine, _) = engine(&gw.base_url);
        let mut reg = registration();
        reg.platform = "ios".into();
        reg.alert_token = Some("ab12".into());
        engine.register_device(reg).unwrap();
        engine
            .update_push_token("d1".into(), "push2".into())
            .unwrap();
        engine
            .update_alert_token("d1".into(), Some("cd34".into()))
            .unwrap();
        engine.update_alert_token("d1".into(), None).unwrap();

        let bodies: Vec<serde_json::Value> = gw
            .requests()
            .iter()
            .map(|r| serde_json::from_str(&r.body).unwrap())
            .collect();
        assert_eq!(bodies.len(), 4);
        assert_eq!(bodies[0]["alert_token"], "ab12");
        assert_eq!(bodies[1]["alert_token"], "ab12");
        assert_eq!(bodies[1]["push_token"], "push2");
        assert_eq!(bodies[2]["alert_token"], "cd34");
        assert!(bodies[3]["alert_token"].is_null());
    }

    #[test]
    fn without_a_token_registration_fails_without_a_request() {
        let gw = MockGateway::start(|_| (200, "{}".into()));
        init_runtime();
        let engine = AriaMobileEngine::new(GatewayConfig {
            base_url: gw.base_url.clone(),
            api_key: String::new(),
        });
        assert!(matches!(
            engine.register_device(registration()),
            Err(MobileError::AuthenticationError)
        ));
        assert!(gw.requests().is_empty());
    }

    fn is_auth_error<T>(r: Result<T, MobileError>) -> bool {
        matches!(r, Err(MobileError::AuthenticationError))
    }

    #[test]
    fn a_401_from_the_gateway_is_an_authentication_error() {
        let gw = MockGateway::start(|_| (401, "{}".into()));
        let (engine, _) = engine(&gw.base_url);

        assert!(is_auth_error(engine.register_device(registration())));
        assert!(is_auth_error(engine.unregister_device("d1".into())));
        assert!(is_auth_error(engine.handle_push_notification(
            PushCallPayload {
                call_token: "tok".into(),
                caller_uri: "sip:1001@pbx.example.com".into(),
                caller_name: None,
                gateway_url: gw.base_url.clone(),
            }
        )));
        assert!(is_auth_error(
            engine.accept_incoming_call("tok".into(), vec![])
        ));
        assert!(is_auth_error(engine.reject_incoming_call("tok".into())));
        insert_call(&engine, "c1", "tok");
        assert!(is_auth_error(
            engine.transfer_call("c1".into(), "1002".into())
        ));
        // A refused transfer leaves the call up.
        assert!(engine.get_active_call().is_some());
    }

    #[test]
    fn hangup_with_a_rejected_token_ends_the_call_and_asks_for_a_token() {
        let gw = MockGateway::start(|_| (401, "{}".into()));
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok");

        // The gateway request runs in the background, so its 401 arrives
        // through on_auth_required.
        engine.hangup("c1".into()).unwrap();

        assert!(engine.get_active_call().is_none());
        let states = recorder.states();
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].state, CallState::Ended);
        assert!(eventually(|| recorder.auth_required() == 1));
        assert!(recorder.errors().is_empty());
    }

    /// Wait until `f` holds, for state changed by a poll thread.
    fn eventually(mut f: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if f() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        f()
    }

    #[test]
    fn a_rejected_poll_asks_for_a_token_once_and_keeps_the_call() {
        // Reject every token except "fresh"; with "fresh" the call is live.
        let gw = MockGateway::start(|req| {
            if req.authorization.as_deref() == Some("Bearer fresh") {
                (200, r#"{"status":"active"}"#.into())
            } else {
                (401, "{}".into())
            }
        });
        let (engine, recorder) = engine(&gw.base_url);
        let stop = insert_call(&engine, "c1", "tok");
        engine.start_call_status_poll(
            "c1".into(),
            "tok".into(),
            engine.gateway.primary_route(),
            Arc::clone(&stop),
        );

        // Many rejected polls, one callback.
        assert!(eventually(|| gw.requests().len() >= 5));
        assert_eq!(recorder.auth_required(), 1);
        assert!(engine.get_active_call().is_some());
        assert!(recorder.states().is_empty());

        // A new token that is also rejected is reported again, once.
        engine.set_gateway_token("also-expired".into());
        let seen = gw.requests().len();
        assert!(eventually(|| gw.requests().len() >= seen + 5));
        assert_eq!(recorder.auth_required(), 2);

        // A working token resumes polling, and the call is still up.
        engine.set_gateway_token("fresh".into());
        assert!(eventually(|| gw
            .requests()
            .iter()
            .any(|r| r.authorization.as_deref() == Some("Bearer fresh"))));
        assert_eq!(recorder.auth_required(), 2);
        assert!(engine.get_active_call().is_some());
        assert!(recorder.states().is_empty());
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn a_poll_without_any_token_asks_for_one() {
        let gw = MockGateway::start(|req| match req.authorization.as_deref() {
            Some("Bearer fresh") => (200, r#"{"status":"active"}"#.into()),
            _ => (401, "{}".into()),
        });
        let (engine, recorder) = engine(&gw.base_url);
        engine.set_gateway_token(String::new());
        let stop = insert_call(&engine, "c1", "tok");
        engine.start_call_status_poll(
            "c1".into(),
            "tok".into(),
            engine.gateway.primary_route(),
            Arc::clone(&stop),
        );

        assert!(eventually(|| recorder.auth_required() == 1));
        let seen = gw.requests().len();
        assert!(eventually(|| gw.requests().len() >= seen + 3));
        assert_eq!(recorder.auth_required(), 1);
        assert!(engine.get_active_call().is_some());
        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn a_rejected_cancel_watch_asks_for_a_token_and_reports_no_cancel() {
        let gw = MockGateway::start(|_| (401, "{}".into()));
        let (engine, recorder) = engine(&gw.base_url);

        engine.start_pending_incoming_poll(&offer("tok-5"), engine.gateway.primary_route());

        assert!(eventually(|| gw.requests().len() >= 5));
        assert_eq!(recorder.auth_required(), 1);
        assert!(recorder.states().is_empty());
        engine.clear_pending_incoming("tok-5");
    }

    #[test]
    fn call_events_stop_after_ended() {
        let (engine, recorder) = engine(NO_GATEWAY);
        let events = CallEvents::default();
        let info = |state| CallInfo {
            call_id: "c1".into(),
            remote_uri: String::new(),
            remote_name: None,
            state,
            direction: CallDirection::Outbound,
            muted: false,
            on_hold: false,
            duration_secs: 0,
            end_reason: None,
            in_conference: false,
            recording: false,
            codec: None,
            encrypted: false,
            cancel_reason: None,
        };
        assert!(events.emit(&engine.events, info(CallState::Dialing)));
        assert!(events.emit(&engine.events, info(CallState::Ended)));
        assert!(!events.emit(&engine.events, info(CallState::Connected)));
        assert!(!events.emit(&engine.events, info(CallState::Ended)));
        let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
        assert_eq!(states, [CallState::Dialing, CallState::Ended]);
    }

    /// An event raised from inside a callback for the same call is delivered
    /// after that callback returns, not nested inside it, and the engine
    /// method the callback calls works (it is not inside the runtime).
    #[test]
    fn call_events_raised_from_a_callback_keep_their_order() {
        struct HangUpOnConnected {
            engine: Arc<AriaMobileEngine>,
            order: Arc<Mutex<Vec<(CallState, bool)>>>,
            in_callback: AtomicBool,
        }
        impl MobileEventHandler for HangUpOnConnected {
            fn on_registration_changed(&self, _: String, _: String, _: Option<String>) {}
            fn on_incoming_call(&self, _: CallOffer) {}
            fn on_call_state_changed(&self, info: CallInfo) {
                let nested = self.in_callback.swap(true, Ordering::SeqCst);
                self.order.lock().unwrap().push((info.state, nested));
                if info.state == CallState::Connected {
                    self.engine.hangup(info.call_id).unwrap();
                }
                self.in_callback.store(nested, Ordering::SeqCst);
            }
            fn on_media_stats(&self, _: String, _: MediaStats) {}
            fn on_error(&self, _: String, _: String) {}
            fn on_auth_required(&self) {}
        }

        let gw = MockGateway::start(|_| (200, "{}".into()));
        let (engine, _) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let order = Arc::new(Mutex::new(Vec::new()));
        engine.set_event_handler(Box::new(HangUpOnConnected {
            engine: Arc::clone(&engine),
            order: Arc::clone(&order),
            in_callback: AtomicBool::new(false),
        }));
        insert_call(&engine, "c1", "tok");
        engine.set_hold("c1".into(), false).unwrap();
        // Once for Connected, once more for the Ended its callback queued.
        engine.events.flush();
        engine.events.flush();

        assert_eq!(
            *order.lock().unwrap(),
            [(CallState::Connected, false), (CallState::Ended, false)]
        );
        engine.events.set_handler(None);
    }

    /// Held responses for `POST /v1/calls`: the far end "answers" when the
    /// test opens the gate.
    #[derive(Clone, Default)]
    struct Gate(Arc<(Mutex<bool>, std::sync::Condvar)>);

    impl Gate {
        fn open(&self) {
            *self.0 .0.lock().unwrap() = true;
            self.0 .1.notify_all();
        }

        fn wait(&self) {
            let mut open = self.0 .0.lock().unwrap();
            while !*open {
                open = self.0 .1.wait(open).unwrap();
            }
        }
    }

    fn answer(call_token: &str) -> (u16, String) {
        (
            200,
            format!(r#"{{"call_token":"{call_token}","sdp_answer":""}}"#),
        )
    }

    /// `make_call` without a media session, which needs network access.
    fn dial(engine: &AriaMobileEngine) -> Result<CallInfo, MobileError> {
        dial_with_id(engine, new_outgoing_call_id())
    }

    /// `make_call_with_id` without a media session.
    fn dial_with_id(engine: &AriaMobileEngine, call_id: String) -> Result<CallInfo, MobileError> {
        runtime().block_on(
            engine.dial(call_id, "1002".into(), registration().sip, async {
                Ok((None, "v=0".to_string()))
            }),
        )
    }

    /// Run `dial` on its own thread, as an app does while it rings.
    fn dial_in_background(
        engine: &Arc<AriaMobileEngine>,
    ) -> std::sync::mpsc::Receiver<Result<CallInfo, MobileError>> {
        let (tx, rx) = std::sync::mpsc::channel();
        let engine = Arc::clone(engine);
        std::thread::spawn(move || {
            let _ = tx.send(dial(&engine));
        });
        rx
    }

    fn count(gw: &MockGateway, path: &str) -> usize {
        gw.requests().iter().filter(|r| r.path == path).count()
    }

    #[test]
    fn without_a_cancel_route_a_ringing_hangup_hangs_up_once_answered() {
        let gate = Gate::default();
        let held = gate.clone();
        let gw = MockGateway::start(move |req| match req.path.as_str() {
            "/v1/calls" => {
                held.wait();
                answer("ct-1")
            }
            // A gateway that predates the cancel route.
            "/v1/calls/cancel" => (404, "{}".into()),
            // The token has expired by the time the call is answered.
            _ => (401, "{}".into()),
        });
        let (engine, recorder) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let result = dial_in_background(&engine);

        let ringing = recorder.wait_for(1);
        assert_eq!(ringing[0].state, CallState::Dialing);
        let call_id = ringing[0].call_id.clone();
        assert!(call_id.starts_with("outgoing-"));

        engine.hangup(call_id.clone()).unwrap();

        // make_call returns without waiting for the far end.
        let result = result.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(result, Err(MobileError::Cancelled)), "{result:?}");
        let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
        assert_eq!(states, [CallState::Dialing, CallState::Ended]);
        assert!(recorder.states().iter().all(|i| i.call_id == call_id));
        assert_eq!(count(&gw, "/v1/calls/ct-1/hangup"), 0);
        // The 404 is retried while POST /v1/calls is in flight.
        assert!(eventually(|| count(&gw, "/v1/calls/cancel") >= 1));

        // Once answered, the call is hung up at the gateway, and the 401 for
        // that background request asks the app for a token.
        gate.open();
        assert!(eventually(|| count(&gw, "/v1/calls/ct-1/hangup") == 1));
        assert!(eventually(|| recorder.auth_required() == 1));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(count(&gw, "/v1/calls/ct-1/hangup"), 1);
        assert_eq!(recorder.states().len(), 2);
        assert!(engine.get_active_call().is_none());
        assert!(matches!(
            engine.hangup(call_id),
            Err(MobileError::InvalidState)
        ));
    }

    /// A gateway's view of one outgoing call: it rings until it is answered
    /// or cancelled, whichever comes first.
    #[derive(Clone, Default)]
    struct RingingCall(Arc<(Mutex<Option<bool>>, std::sync::Condvar)>);

    impl RingingCall {
        /// Ring for up to `ring`, then answer. Returns false if the call was
        /// cancelled first.
        fn answer_after(&self, ring: Duration) -> bool {
            let (state, cv) = &*self.0;
            let state = state.lock().unwrap();
            let (mut state, _) = cv.wait_timeout_while(state, ring, |s| s.is_none()).unwrap();
            *state.get_or_insert(true)
        }

        /// Cancel the call if it is still ringing.
        fn cancel(&self) -> bool {
            let (state, cv) = &*self.0;
            let mut state = state.lock().unwrap();
            if state.is_some() {
                return false;
            }
            *state = Some(false);
            cv.notify_all();
            true
        }
    }

    /// A gateway with the cancel route, ringing for `ring` before answering.
    fn cancelling_gateway(call_token: &str, ring: Duration) -> MockGateway {
        let call = RingingCall::default();
        let token = call_token.to_string();
        MockGateway::start(move |req| match req.path.as_str() {
            "/v1/calls" => {
                if call.answer_after(ring) {
                    answer(&token)
                } else {
                    (409, r#"{"error":"cancelled"}"#.into())
                }
            }
            "/v1/calls/cancel" if call.cancel() => (202, "{}".into()),
            "/v1/calls/cancel" => (404, "{}".into()),
            p if p.ends_with("/status") => (200, r#"{"status":"active"}"#.into()),
            _ => (200, "{}".into()),
        })
    }

    #[test]
    fn hangup_while_ringing_cancels_at_the_gateway() {
        let gw = cancelling_gateway("ct-c", Duration::from_secs(30));
        let (engine, recorder) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let result = dial_in_background(&engine);

        let call_id = recorder.wait_for(1)[0].call_id.clone();
        engine.hangup(call_id.clone()).unwrap();

        let result = result.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(result, Err(MobileError::Cancelled)), "{result:?}");
        let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
        assert_eq!(states, [CallState::Dialing, CallState::Ended]);
        assert_eq!(recorder.states()[1].end_reason, Some(EndReason::Cancelled));

        // The call was placed and cancelled by the uuid part of its call_id.
        let client_ref = call_id.strip_prefix("outgoing-").unwrap();
        assert!(eventually(|| count(&gw, "/v1/calls") == 1));
        let reqs = gw.requests();
        let placed = reqs.iter().find(|r| r.path == "/v1/calls").unwrap();
        let placed: serde_json::Value = serde_json::from_str(&placed.body).unwrap();
        assert_eq!(placed["client_ref"], client_ref);
        let cancel = reqs.iter().find(|r| r.path == "/v1/calls/cancel").unwrap();
        assert_eq!(cancel.body, format!(r#"{{"client_ref":"{client_ref}"}}"#));
        assert_eq!(cancel.authorization.as_deref(), Some("Bearer jwt"));

        // The 409 leaves nothing to hang up.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(count(&gw, "/v1/calls/ct-c/hangup"), 0);
        assert_eq!(recorder.states().len(), 2);
    }

    /// A cancel that reaches the gateway before it has registered the call's
    /// client_ref gets 404; it is retried until it lands, so the callee stops
    /// ringing instead of ringing until the INVITE times out.
    #[test]
    fn an_early_cancel_is_retried_until_the_gateway_knows_the_call() {
        let call = RingingCall::default();
        let received = Arc::new(AtomicBool::new(false));
        let registered = Arc::new(AtomicBool::new(false));
        let (seen, known) = (Arc::clone(&received), Arc::clone(&registered));
        let gw = MockGateway::start(move |req| match req.path.as_str() {
            "/v1/calls" => {
                seen.store(true, Ordering::SeqCst);
                // The gateway takes a while to register the ref.
                std::thread::sleep(Duration::from_millis(300));
                known.store(true, Ordering::SeqCst);
                if call.answer_after(Duration::from_secs(30)) {
                    answer("ct-e")
                } else {
                    (409, r#"{"error":"cancelled"}"#.into())
                }
            }
            "/v1/calls/cancel" if known.load(Ordering::SeqCst) && call.cancel() => {
                (202, "{}".into())
            }
            "/v1/calls/cancel" => (404, "{}".into()),
            _ => (200, "{}".into()),
        });
        let (engine, recorder) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let result = dial_in_background(&engine);

        let call_id = recorder.wait_for(1)[0].call_id.clone();
        assert!(eventually(|| received.load(Ordering::SeqCst)));
        engine.hangup(call_id).unwrap();

        assert!(matches!(
            result.recv_timeout(Duration::from_secs(5)).unwrap(),
            Err(MobileError::Cancelled)
        ));
        // At least one 404 before the ref was known, then a 202, then the
        // ringing POST /v1/calls is answered with 409.
        assert!(eventually(|| gw
            .requests()
            .iter()
            .any(|r| r.path == "/v1/calls" && r.status == 409)));
        let cancels: Vec<_> = gw
            .requests()
            .iter()
            .filter(|r| r.path == "/v1/calls/cancel")
            .map(|r| r.status)
            .collect();
        assert_eq!(cancels.last(), Some(&202), "{cancels:?}");
        assert!(cancels.len() >= 2, "{cancels:?}");
        assert_eq!(count(&gw, "/v1/calls/ct-e/hangup"), 0);
        let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
        assert_eq!(states, [CallState::Dialing, CallState::Ended]);
    }

    /// A cancel that keeps getting 404 stops once POST /v1/calls returns.
    #[test]
    fn cancel_retries_stop_when_the_call_is_answered() {
        let gate = Gate::default();
        let held = gate.clone();
        let gw = MockGateway::start(move |req| match req.path.as_str() {
            "/v1/calls" => {
                held.wait();
                answer("ct-s")
            }
            "/v1/calls/cancel" => (404, "{}".into()),
            _ => (200, "{}".into()),
        });
        let (engine, recorder) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let result = dial_in_background(&engine);
        let call_id = recorder.wait_for(1)[0].call_id.clone();
        std::thread::sleep(Duration::from_millis(50));
        engine.hangup(call_id).unwrap();
        result
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap_err();
        std::thread::sleep(Duration::from_millis(150));
        gate.open();

        // Answered: hung up once, and the cancels stop.
        assert!(eventually(|| count(&gw, "/v1/calls/ct-s/hangup") == 1));
        let cancels = count(&gw, "/v1/calls/cancel");
        std::thread::sleep(Duration::from_millis(1600));
        assert_eq!(count(&gw, "/v1/calls/cancel"), cancels);
        assert!(cancels <= 1 + CANCEL_RETRY_DELAYS.len());
    }

    /// The gateway ends a call whose answer crossed an accepted CANCEL, so
    /// the core must not hang it up a second time.
    #[test]
    fn an_answer_that_crosses_an_accepted_cancel_is_left_to_the_gateway() {
        let gate = Gate::default();
        let held = gate.clone();
        let gw = MockGateway::start(move |req| match req.path.as_str() {
            "/v1/calls" => {
                held.wait();
                answer("ct-x")
            }
            "/v1/calls/cancel" => (202, "{}".into()),
            _ => (200, "{}".into()),
        });
        let (engine, recorder) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let result = dial_in_background(&engine);

        let call_id = recorder.wait_for(1)[0].call_id.clone();
        engine.hangup(call_id).unwrap();
        assert!(matches!(
            result.recv_timeout(Duration::from_secs(5)).unwrap(),
            Err(MobileError::Cancelled)
        ));

        gate.open();
        assert!(eventually(|| count(&gw, "/v1/calls") == 1));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(count(&gw, "/v1/calls/ct-x/hangup"), 0);
        assert_eq!(recorder.states().len(), 2);
    }

    #[test]
    fn a_rejected_cancel_still_ends_the_call_and_hangs_up_on_answer() {
        let gate = Gate::default();
        let held = gate.clone();
        let gw = MockGateway::start(move |req| match req.path.as_str() {
            "/v1/calls" => {
                held.wait();
                answer("ct-r")
            }
            "/v1/calls/cancel" => (401, "{}".into()),
            _ => (200, "{}".into()),
        });
        let (engine, recorder) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let result = dial_in_background(&engine);

        let call_id = recorder.wait_for(1)[0].call_id.clone();
        engine.hangup(call_id).unwrap();
        assert!(eventually(|| recorder.auth_required() == 1));
        assert!(matches!(
            result.recv_timeout(Duration::from_secs(5)).unwrap(),
            Err(MobileError::Cancelled)
        ));
        let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
        assert_eq!(states, [CallState::Dialing, CallState::Ended]);

        gate.open();
        assert!(eventually(|| count(&gw, "/v1/calls/ct-r/hangup") == 1));
        assert_eq!(recorder.states().len(), 2);
    }

    #[test]
    fn hangup_from_the_ringing_callback_ends_the_call_once() {
        struct HangUpOnRinging {
            engine: Mutex<Option<Arc<AriaMobileEngine>>>,
            recorder: Recorder,
        }
        impl MobileEventHandler for HangUpOnRinging {
            fn on_registration_changed(&self, _: String, _: String, _: Option<String>) {}
            fn on_incoming_call(&self, _: CallOffer) {}
            fn on_call_state_changed(&self, info: CallInfo) {
                self.recorder.on_call_state_changed(info.clone());
                let engine = self.engine.lock().unwrap().clone();
                if let (CallState::Dialing, Some(engine)) = (info.state, engine) {
                    engine.hangup(info.call_id).unwrap();
                }
            }
            fn on_media_stats(&self, _: String, _: MediaStats) {}
            fn on_error(&self, _: String, _: String) {}
            fn on_auth_required(&self) {}
        }

        let gw = MockGateway::start(|_| answer("ct-2"));
        let (engine, _) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let recorder = Recorder::default();
        recorder.attach(&engine);
        engine.set_event_handler(Box::new(HangUpOnRinging {
            engine: Mutex::new(Some(Arc::clone(&engine))),
            recorder: recorder.clone(),
        }));

        // `Dialing` is delivered on the dispatch thread, so the hangup races
        // the dial; either way the call ends exactly once.
        let result = dial(&engine);
        assert!(
            matches!(result, Ok(_) | Err(MobileError::Cancelled)),
            "{result:?}"
        );
        assert!(eventually(|| recorder
            .states()
            .last()
            .is_some_and(|i| i.state == CallState::Ended)));
        std::thread::sleep(Duration::from_millis(100));
        let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
        assert_eq!(states.first(), Some(&CallState::Dialing));
        assert_eq!(
            states.iter().filter(|s| **s == CallState::Ended).count(),
            1,
            "{states:?}"
        );
        engine.events.set_handler(None);
    }

    #[test]
    fn a_failed_outgoing_call_reports_ended_and_the_error() {
        for (status, check) in [
            (
                502,
                (|e| matches!(e, MobileError::CallFailed(_))) as fn(&MobileError) -> bool,
            ),
            (401, |e| matches!(e, MobileError::AuthenticationError)),
        ] {
            let gw = MockGateway::start(move |_| (status, "{}".into()));
            let (engine, recorder) = engine(&gw.base_url);

            let err = dial(&engine).unwrap_err();

            assert!(check(&err), "HTTP {status} gave {err:?}");
            let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
            assert_eq!(
                states,
                [CallState::Dialing, CallState::Ended],
                "HTTP {status}"
            );
            let states = recorder.states();
            assert_eq!(states[0].end_reason, None, "Ringing has no reason");
            assert_eq!(states[1].end_reason, Some(EndReason::Failed));
            assert!(engine.pending_outgoing.lock().unwrap().ringing.is_empty());
        }
    }

    #[test]
    fn an_answered_call_connects_and_hangs_up_through_the_gateway() {
        let gw = MockGateway::start(|req| match req.path.as_str() {
            "/v1/calls" => answer("ct-3"),
            "/v1/calls/ct-3/status" => (200, r#"{"status":"active"}"#.into()),
            _ => (200, "{}".into()),
        });
        let (engine, recorder) = engine(&gw.base_url);

        let info = dial(&engine).unwrap();
        assert_eq!(info.state, CallState::Connected);
        assert!(engine.pending_outgoing.lock().unwrap().ringing.is_empty());
        engine.hangup(info.call_id.clone()).unwrap();

        assert!(eventually(|| count(&gw, "/v1/calls/ct-3/hangup") == 1));
        let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
        assert_eq!(
            states,
            [CallState::Dialing, CallState::Connected, CallState::Ended]
        );
    }

    /// Hang up at a random moment around the answer, many times over. Whoever
    /// wins, the call gets exactly one `Ended`, nothing after it, and exactly
    /// one hangup at the gateway.
    #[test]
    fn hangup_racing_the_answer_ends_the_call_exactly_once() {
        use rand::RngExt;

        // A cancel the gateway accepted; it then fails the call with 409.
        fn cancels_accepted(gw: &MockGateway) -> bool {
            gw.requests()
                .iter()
                .any(|r| r.path == "/v1/calls/cancel" && r.status == 202)
        }

        for round in 0..60 {
            let call_token = format!("ct-race-{round}");
            let hangup_path = format!("/v1/calls/{call_token}/hangup");
            let ring = Duration::from_micros(rand::rng().random_range(0..4000));
            let gw = cancelling_gateway(&call_token, ring);
            let (engine, recorder) = engine(&gw.base_url);
            let engine = Arc::new(engine);
            let result = dial_in_background(&engine);

            // Spin rather than `wait_for`, whose 10 ms step would let the
            // answer win almost every round.
            let deadline = Instant::now() + Duration::from_secs(5);
            while recorder.states().is_empty() && Instant::now() < deadline {
                std::thread::yield_now();
            }
            let call_id = recorder.states()[0].call_id.clone();
            std::thread::sleep(Duration::from_micros(rand::rng().random_range(0..4000)));
            engine.hangup(call_id.clone()).unwrap();

            let result = result.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(
                matches!(result, Ok(_) | Err(MobileError::Cancelled)),
                "round {round}: {result:?}"
            );

            // Exactly one of: a CANCEL the gateway accepted, or a hangup.
            let ended_at_gateway = || {
                gw.requests()
                    .iter()
                    .filter(|r| r.path == hangup_path)
                    .count()
                    + usize::from(cancels_accepted(&gw))
            };
            assert!(
                eventually(|| ended_at_gateway() == 1),
                "round {round}: the call was never ended at the gateway"
            );
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(ended_at_gateway(), 1, "round {round}");

            let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
            assert!(recorder.states().iter().all(|i| i.call_id == call_id));
            assert_eq!(states.first(), Some(&CallState::Dialing), "round {round}");
            assert_eq!(states.last(), Some(&CallState::Ended), "round {round}");
            assert_eq!(
                states.iter().filter(|s| **s == CallState::Ended).count(),
                1,
                "round {round}: {states:?}"
            );
            let connected = states.contains(&CallState::Connected);
            assert!(
                states.len() == 2 || (states.len() == 3 && connected),
                "round {round}: {states:?}"
            );
            if result.is_ok() {
                assert!(connected, "round {round}");
            }
            assert!(engine.get_active_call().is_none(), "round {round}");
            assert!(engine.pending_outgoing.lock().unwrap().ringing.is_empty());
        }
    }

    /// Every callback type, including those raised inside `block_on` and on
    /// the status-poll tasks, can call the blocking engine methods. They used
    /// to run inline inside the runtime, where `block_on` panics.
    /// The engine after `handle_push_notification` for `tok-gone`, whose offer
    /// is gone (404) and whose `/status` answers `status_body`.
    fn push_for_a_gone_offer(
        status: u16,
        status_body: &'static str,
    ) -> (Result<CallOffer, MobileError>, Recorder) {
        let gw = MockGateway::start(move |req| match req.path.as_str() {
            "/v1/devices" => (200, r#"{"device_id":"d1","status":"ok"}"#.into()),
            "/v1/calls/tok-gone/status" => (status, status_body.into()),
            _ => (404, "{}".into()),
        });
        let (engine, recorder) = engine(&gw.base_url);
        engine.register_device(registration()).unwrap();
        let result = engine.handle_push_notification(PushCallPayload {
            call_token: "tok-gone".into(),
            caller_uri: "2000@pbx".into(),
            caller_name: Some("Ann".into()),
            gateway_url: gw.base_url.clone(),
        });
        (result, recorder)
    }

    fn is_ended_before_offer(result: &Result<CallOffer, MobileError>) -> bool {
        matches!(result, Err(MobileError::CallFailed(m)) if m == ENDED_BEFORE_OFFER)
    }

    #[test]
    fn a_push_for_a_call_answered_elsewhere_before_its_offer_ends_it_answered_elsewhere() {
        let (result, recorder) = push_for_a_gone_offer(
            200,
            r#"{"status":"ended","reason":"cancelled","cancel_reason":"answered_elsewhere"}"#,
        );
        assert!(is_ended_before_offer(&result), "{result:?}");
        let states = recorder.wait_for(1);
        assert_eq!(states.len(), 1);
        let info = &states[0];
        assert_eq!(info.call_id, "incoming-tok-gone");
        assert_eq!(info.state, CallState::Ended);
        assert_eq!(info.direction, CallDirection::Inbound);
        assert_eq!(info.remote_uri, "2000@pbx");
        assert_eq!(info.end_reason, Some(EndReason::AnsweredElsewhere));
        assert_eq!(info.cancel_reason, Some(CancelReason::AnsweredElsewhere));
    }

    #[test]
    fn a_push_for_a_call_the_caller_gave_up_on_before_its_offer_ends_it_missed() {
        let (result, recorder) =
            push_for_a_gone_offer(200, r#"{"status":"ended","reason":"cancelled"}"#);
        assert!(is_ended_before_offer(&result), "{result:?}");
        let states = recorder.wait_for(1);
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].end_reason, Some(EndReason::CallerCancelled));
        assert_eq!(states[0].cancel_reason, None);
    }

    #[test]
    fn a_missing_offer_for_a_call_not_known_to_have_ended_fails_as_before() {
        for (code, body) in [
            (200, r#"{"status":"unknown"}"#),
            (200, r#"{"status":"pending"}"#),
            (500, "{}"),
            (200, "not json"),
        ] {
            let (result, recorder) = push_for_a_gone_offer(code, body);
            assert!(
                matches!(&result, Err(MobileError::CallFailed(m)) if m != ENDED_BEFORE_OFFER),
                "{body}: {result:?}"
            );
            std::thread::sleep(Duration::from_millis(100));
            assert!(recorder.states().is_empty(), "{body}");
        }
    }

    #[test]
    fn a_pushed_call_coming_back_reaches_the_app_with_returning() {
        let gw = MockGateway::start(|req| {
            match req.path.as_str() {
            "/v1/devices" => (200, r#"{"device_id":"d1","status":"ok"}"#.into()),
            "/v1/calls/tok-rt" => (
                200,
                r#"{"call_token":"tok-rt","caller_uri":"2000@pbx","caller_name":"Ann","sdp_offer":"","x_aria_returning":"move"}"#
                    .into(),
            ),
            "/v1/calls/tok-rt/status" => (200, r#"{"status":"pending"}"#.into()),
            _ => (404, "{}".into()),
        }
        });
        let (engine, _) = engine(&gw.base_url);
        engine.register_device(registration()).unwrap();
        let offer = engine
            .handle_push_notification(PushCallPayload {
                call_token: "tok-rt".into(),
                caller_uri: "2000@pbx".into(),
                caller_name: None,
                gateway_url: gw.base_url.clone(),
            })
            .unwrap();
        assert_eq!(offer.returning, Some(CallReturning::Move));
        assert_eq!(offer.caller_name.as_deref(), Some("Ann"));
    }

    #[test]
    fn engine_methods_work_from_every_callback() {
        #[derive(Default)]
        struct Reenter {
            engine: Mutex<Option<Arc<AriaMobileEngine>>>,
            /// Callback kind -> what each engine method returned.
            ran: Mutex<HashMap<&'static str, Vec<String>>>,
        }
        impl Reenter {
            fn battery(&self, kind: &'static str) {
                let Some(engine) = self.engine.lock().unwrap().clone() else {
                    return;
                };
                if self.ran.lock().unwrap().contains_key(kind) {
                    return;
                }
                let run = |f: &dyn Fn() -> String| {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
                        .unwrap_or_else(|_| "PANIC".to_string())
                };
                let results = vec![
                    run(&|| format!("{:?}", engine.hangup("c-none".into()).err())),
                    run(&|| {
                        format!(
                            "{:?}",
                            engine.accept_incoming_call("t".into(), vec![]).err()
                        )
                    }),
                    run(&|| format!("{:?}", engine.reject_incoming_call("t".into()).err())),
                    run(&|| {
                        format!(
                            "{:?}",
                            engine.transfer_call("c-none".into(), "1002".into()).err()
                        )
                    }),
                    run(&|| {
                        // Without a token make_call stops before opening media.
                        engine.set_gateway_token(String::new());
                        let r = engine.make_call("1002".into(), registration().sip, vec![]);
                        engine.set_gateway_token("jwt".into());
                        format!("{:?}", r.err())
                    }),
                ];
                self.ran.lock().unwrap().insert(kind, results);
            }
        }
        struct Handler(Arc<Reenter>);
        impl MobileEventHandler for Handler {
            fn on_registration_changed(&self, _: String, _: String, _: Option<String>) {
                self.0.battery("registration");
            }
            fn on_incoming_call(&self, _: CallOffer) {
                self.0.battery("incoming");
            }
            fn on_call_state_changed(&self, info: CallInfo) {
                match info.state {
                    CallState::Connected => self.0.battery("connected"),
                    CallState::Ended => self.0.battery("ended-by-poll"),
                    _ => {}
                }
            }
            fn on_media_stats(&self, _: String, _: MediaStats) {}
            fn on_error(&self, _: String, _: String) {}
            fn on_auth_required(&self) {
                self.0.battery("auth-required-by-poll");
            }
        }

        let gw = MockGateway::start(|req| {
            match req.path.as_str() {
            "/v1/devices" => (200, r#"{"device_id":"d1","status":"ok"}"#.into()),
            "/v1/calls/tok-in" => (
                200,
                r#"{"call_token":"tok-in","caller_uri":"sip:a@b","caller_name":null,"sdp_offer":""}"#
                    .into(),
            ),
            "/v1/calls/tok-in/status" => (200, r#"{"status":"pending"}"#.into()),
            "/v1/calls" => answer("ct-r"),
            "/v1/calls/ct-r/status" => (200, r#"{"status":"ended"}"#.into()),
            _ => (401, "{}".into()),
        }
        });
        let (engine, _) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let reenter = Arc::new(Reenter::default());
        *reenter.engine.lock().unwrap() = Some(Arc::clone(&engine));
        engine.set_event_handler(Box::new(Handler(Arc::clone(&reenter))));

        engine.register_device(registration()).unwrap();
        engine
            .handle_push_notification(PushCallPayload {
                call_token: "tok-in".into(),
                caller_uri: "sip:a@b".into(),
                caller_name: None,
                gateway_url: gw.base_url.clone(),
            })
            .unwrap();
        dial(&engine).unwrap();
        // Let the poll end that call first, so the call below is the only
        // one up and the accept in its callback is not refused by the
        // two-call limit before it reaches the gateway.
        assert!(eventually(|| engine.get_calls().is_empty()));
        let stop = insert_call(&engine, "c-401", "tok-401");
        engine.start_call_status_poll(
            "c-401".into(),
            "tok-401".into(),
            engine.gateway.primary_route(),
            Arc::clone(&stop),
        );

        let kinds = [
            "registration",
            "incoming",
            "connected",
            "ended-by-poll",
            "auth-required-by-poll",
        ];
        assert!(
            eventually(|| kinds
                .iter()
                .all(|k| reenter.ran.lock().unwrap().contains_key(k))),
            "ran: {:?}",
            reenter.ran.lock().unwrap().keys().collect::<Vec<_>>()
        );
        for (kind, results) in reenter.ran.lock().unwrap().iter() {
            assert!(!results.iter().any(|r| r == "PANIC"), "{kind}: {results:?}");
            // Each method reached its own logic: the unknown call is refused
            // locally, the rest are refused by the gateway or for no token.
            assert_eq!(
                results,
                &[
                    "Some(InvalidState)",
                    "Some(AuthenticationError)",
                    "Some(AuthenticationError)",
                    "Some(InvalidState)",
                    "Some(AuthenticationError)",
                ],
                "{kind}"
            );
        }
        stop.store(true, Ordering::Relaxed);
        engine.clear_pending_incoming("tok-in");
        *reenter.engine.lock().unwrap() = None;
        engine.events.set_handler(None);
    }

    /// Concurrent mute/hold changes are delivered in the order they were
    /// applied, so the last event always matches the call's final state.
    #[test]
    fn concurrent_mute_and_hold_deliver_the_final_state_last() {
        let (engine, recorder) = engine(NO_GATEWAY);
        let engine = Arc::new(engine);
        insert_call(&engine, "c1", "tok");
        for round in 0..30 {
            let threads: Vec<_> = (0..4)
                .map(|t| {
                    let engine = Arc::clone(&engine);
                    std::thread::spawn(move || {
                        for i in 0..50 {
                            let on = (i + t + round) % 2 == 0;
                            if t % 2 == 0 {
                                engine.set_hold("c1".into(), on).unwrap();
                            } else {
                                engine.set_mute("c1".into(), on).unwrap();
                            }
                        }
                    })
                })
                .collect();
            for t in threads {
                t.join().unwrap();
            }
            let last = recorder.states().last().cloned().unwrap();
            let current = engine.get_active_call().unwrap();
            assert_eq!(
                (last.on_hold, last.muted, last.state),
                (current.on_hold, current.muted, current.state),
                "round {round}"
            );
        }
    }

    /// Everything about a call goes to the gateway instance that placed it,
    /// not to the primary route.
    #[test]
    fn an_outgoing_call_stays_on_the_instance_that_placed_it() {
        let gw = MockGateway::start(|req| match req.path.as_str() {
            "/v1/calls" => answer("ct-pin"),
            "/v1/calls/ct-pin/status" => (200, r#"{"status":"active"}"#.into()),
            _ => (200, "{}".into()),
        });
        // Neither the base URL nor the primary route accepts connections, so
        // the call can only work on the second route.
        let (engine, _) = engine(NO_GATEWAY);
        engine
            .gateway
            .set_test_routes(&[NO_GATEWAY, gw.base_url.as_str()]);

        let info = dial(&engine).unwrap();
        assert!(eventually(|| count(&gw, "/v1/calls/ct-pin/status") >= 2));
        engine.hangup(info.call_id).unwrap();

        assert!(eventually(|| count(&gw, "/v1/calls/ct-pin/hangup") == 1));
    }

    #[test]
    fn an_incoming_call_stays_on_the_instance_that_offered_it() {
        let gw = MockGateway::start(|req| {
            match req.path.as_str() {
            "/v1/calls/tok-pin" => (
                200,
                r#"{"call_token":"tok-pin","caller_uri":"sip:a@b","caller_name":null,"sdp_offer":""}"#
                    .into(),
            ),
            "/v1/calls/tok-pin/status" => (200, r#"{"status":"pending"}"#.into()),
            _ => (200, "{}".into()),
        }
        });
        let (engine, _) = engine(NO_GATEWAY);
        engine
            .gateway
            .set_test_routes(&[NO_GATEWAY, gw.base_url.as_str()]);

        engine
            .handle_push_notification(PushCallPayload {
                call_token: "tok-pin".into(),
                caller_uri: "sip:a@b".into(),
                caller_name: None,
                gateway_url: gw.base_url.clone(),
            })
            .unwrap();
        assert!(eventually(|| count(&gw, "/v1/calls/tok-pin/status") >= 2));
        engine.reject_incoming_call("tok-pin".into()).unwrap();
        assert_eq!(count(&gw, "/v1/calls/tok-pin/reject"), 1);
    }

    /// A second call goes to the gateway instance holding the first, even
    /// when another instance comes first in the SRV order, so the two can
    /// be joined by an attended transfer.
    #[test]
    fn a_call_placed_while_another_is_up_uses_the_same_gateway() {
        let first = call_waiting_gateway();
        let held = call_waiting_gateway();
        let (engine, _) = engine(&first.base_url);
        engine
            .gateway
            .set_test_routes(&[first.base_url.as_str(), held.base_url.as_str()]);
        let held_route = engine.gateway.routes()[1].clone();
        insert_call_on(
            &engine,
            "incoming-tok-1",
            "tok-1",
            CallDirection::Inbound,
            held_route,
        );

        let out = dial(&engine).unwrap();

        assert_eq!(count(&held, "/v1/calls"), 1);
        assert_eq!(count(&first, "/v1/calls"), 0);
        assert_eq!(
            engine.calls.lock().unwrap()[&out.call_id].route.base_url(),
            held.base_url
        );
    }

    /// If the instance holding the other call cannot be reached, the new
    /// call fails rather than going to another instance.
    #[test]
    fn a_call_pinned_to_an_unreachable_gateway_fails_without_failover() {
        let other = call_waiting_gateway();
        let (engine, recorder) = engine(&other.base_url);
        engine
            .gateway
            .set_test_routes(&[NO_GATEWAY, other.base_url.as_str()]);
        let dead_route = engine.gateway.routes()[0].clone();
        insert_call_on(
            &engine,
            "incoming-tok-1",
            "tok-1",
            CallDirection::Inbound,
            dead_route,
        );

        let err = dial(&engine).unwrap_err();

        assert!(matches!(err, MobileError::NetworkError), "{err:?}");
        assert_eq!(count(&other, "/v1/calls"), 0);
        let ended: Vec<_> = recorder
            .states()
            .into_iter()
            .filter(|i| i.state == CallState::Ended)
            .collect();
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].end_reason, Some(EndReason::Failed));
        assert_eq!(ids(&engine.get_calls()), ["incoming-tok-1"]);
    }

    /// With no other call, a call still fails over between instances.
    #[test]
    fn a_lone_call_still_fails_over() {
        let gw = call_waiting_gateway();
        let (engine, _) = engine(&gw.base_url);
        engine
            .gateway
            .set_test_routes(&[NO_GATEWAY, gw.base_url.as_str()]);

        dial(&engine).unwrap();

        assert_eq!(count(&gw, "/v1/calls"), 1);
    }

    /// `make_call_with_id` with an offer (media setup) that takes `setup`.
    fn dial_slowly(
        engine: &AriaMobileEngine,
        call_id: String,
        setup: Duration,
    ) -> Result<CallInfo, MobileError> {
        runtime().block_on(
            engine.dial(call_id, "1002".into(), registration().sip, async move {
                tokio::time::sleep(setup).await;
                Ok((None, "v=0".to_string()))
            }),
        )
    }

    fn ended_count(recorder: &Recorder, call_id: &str) -> usize {
        recorder
            .states()
            .iter()
            .filter(|i| i.call_id == call_id && i.state == CallState::Ended)
            .count()
    }

    #[test]
    fn outgoing_ids_are_validated() {
        let gw = MockGateway::start(|_| answer("ct-v"));
        let (engine, _) = engine(&gw.base_url);
        for bad in [
            "",
            "incoming-x",
            "outgoing-",
            "outgoing-a b",
            "outgoing-a/b",
        ] {
            assert!(
                matches!(
                    dial_with_id(&engine, bad.into()),
                    Err(MobileError::InvalidState)
                ),
                "{bad:?}"
            );
        }
        let long = format!("outgoing-{}", "a".repeat(65));
        assert!(matches!(
            dial_with_id(&engine, long),
            Err(MobileError::InvalidState)
        ));
        assert!(gw.requests().is_empty());

        let id = new_outgoing_call_id();
        assert!(outgoing_client_ref(&id).is_some());
        dial_with_id(&engine, id.clone()).unwrap();
        // In use, and later already used: both refused.
        assert!(matches!(
            dial_with_id(&engine, id.clone()),
            Err(MobileError::InvalidState)
        ));
        engine.hangup(id.clone()).unwrap();
        assert!(matches!(
            dial_with_id(&engine, id.clone()),
            Err(MobileError::InvalidState)
        ));
        assert!(matches!(engine.hangup(id), Err(MobileError::InvalidState)));
    }

    /// A hangup while media is being set up (STUN can take a long time)
    /// returns from make_call at once, without dialing.
    #[test]
    fn hangup_during_media_setup_returns_at_once() {
        let gw = MockGateway::start(|_| answer("ct-m"));
        let (engine, recorder) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let id = new_outgoing_call_id();
        let (tx, result) = std::sync::mpsc::channel();
        let (e, i) = (Arc::clone(&engine), id.clone());
        std::thread::spawn(move || {
            let r = runtime().block_on(e.dial(
                i,
                "1002".into(),
                registration().sip,
                // An offer that never finishes, like STUN that never answers.
                std::future::pending(),
            ));
            let _ = tx.send(r);
        });

        assert_eq!(recorder.wait_for(1)[0].state, CallState::Dialing);
        let started = Instant::now();
        engine.hangup(id).unwrap();
        let r = result.recv_timeout(Duration::from_secs(5)).unwrap();

        assert!(matches!(r, Err(MobileError::Cancelled)), "{r:?}");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "{:?}",
            started.elapsed()
        );
        let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
        assert_eq!(states, [CallState::Dialing, CallState::Ended]);
        assert!(gw.requests().is_empty());
    }

    /// STUN that never answers is cut off at the budget, and the SDP gets the
    /// local interface address instead.
    #[test]
    fn stun_that_never_answers_falls_back_to_the_interface_address() {
        let started = Instant::now();
        let ip = runtime().block_on(media::advertised_ip(
            std::future::pending(),
            Duration::from_millis(100),
            None,
        ));
        assert!(started.elapsed() < Duration::from_millis(1000));
        assert!(ip.parse::<std::net::IpAddr>().is_ok(), "{ip}");

        // A failed STUN falls back too, and a working one wins.
        let ip = runtime().block_on(media::advertised_ip(
            async { None },
            Duration::from_millis(100),
            None,
        ));
        assert!(ip.parse::<std::net::IpAddr>().is_ok(), "{ip}");
        let ip = runtime().block_on(media::advertised_ip(
            async { Some("203.0.113.7".to_string()) },
            Duration::from_millis(100),
            None,
        ));
        assert_eq!(ip, "203.0.113.7");
        assert!(media::STUN_BUDGET <= Duration::from_secs(4));
    }

    #[test]
    fn hangup_before_make_call_means_it_is_never_dialed() {
        let gw = MockGateway::start(|_| answer("ct-b"));
        let (engine, recorder) = engine(&gw.base_url);
        let id = new_outgoing_call_id();

        engine.hangup(id.clone()).unwrap();
        let states = recorder.states();
        assert_eq!(states.len(), 1);
        assert_eq!(
            (states[0].call_id.as_str(), states[0].state),
            (id.as_str(), CallState::Ended)
        );
        assert_eq!(states[0].end_reason, Some(EndReason::Cancelled));

        assert!(matches!(
            dial_with_id(&engine, id.clone()),
            Err(MobileError::Cancelled)
        ));
        // Only once; the id is used up after that.
        assert!(matches!(
            dial_with_id(&engine, id.clone()),
            Err(MobileError::InvalidState)
        ));
        assert!(matches!(
            engine.hangup(id.clone()),
            Err(MobileError::InvalidState)
        ));

        std::thread::sleep(Duration::from_millis(100));
        assert!(gw.requests().is_empty());
        assert_eq!(recorder.states().len(), 1);
    }

    #[test]
    fn hangup_during_the_post_cancels_with_one_ended() {
        let received = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&received);
        let call = RingingCall::default();
        let gw = MockGateway::start(move |req| match req.path.as_str() {
            "/v1/calls" => {
                seen.store(true, Ordering::SeqCst);
                if call.answer_after(Duration::from_secs(30)) {
                    answer("ct-p")
                } else {
                    (409, r#"{"error":"cancelled"}"#.into())
                }
            }
            "/v1/calls/cancel" if call.cancel() => (202, "{}".into()),
            "/v1/calls/cancel" => (404, "{}".into()),
            _ => (200, "{}".into()),
        });
        let (engine, recorder) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let id = new_outgoing_call_id();
        let (tx, result) = std::sync::mpsc::channel();
        let (e, i) = (Arc::clone(&engine), id.clone());
        std::thread::spawn(move || {
            let _ = tx.send(dial_with_id(&e, i));
        });

        assert!(eventually(|| received.load(Ordering::SeqCst)));
        engine.hangup(id.clone()).unwrap();

        assert!(matches!(
            result.recv_timeout(Duration::from_secs(5)).unwrap(),
            Err(MobileError::Cancelled)
        ));
        assert!(eventually(|| count(&gw, "/v1/calls") == 1));
        let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
        assert_eq!(states, [CallState::Dialing, CallState::Ended]);
        assert_eq!(ended_count(&recorder, &id), 1);
    }

    #[test]
    fn hangup_after_ringing_with_a_chosen_id_cancels_with_one_ended() {
        let gw = cancelling_gateway("ct-a", Duration::from_secs(30));
        let (engine, recorder) = engine(&gw.base_url);
        let engine = Arc::new(engine);
        let id = new_outgoing_call_id();
        let (tx, result) = std::sync::mpsc::channel();
        let (e, i) = (Arc::clone(&engine), id.clone());
        std::thread::spawn(move || {
            let _ = tx.send(dial_slowly(&e, i, Duration::from_millis(50)));
        });

        assert_eq!(recorder.wait_for(1)[0].call_id, id);
        engine.hangup(id.clone()).unwrap();

        assert!(matches!(
            result.recv_timeout(Duration::from_secs(5)).unwrap(),
            Err(MobileError::Cancelled)
        ));
        std::thread::sleep(Duration::from_millis(100));
        let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
        assert_eq!(states, [CallState::Dialing, CallState::Ended]);
    }

    /// Hang up at a random point from before make_call_with_id until after
    /// the answer. Every round gets exactly one Ended, nothing after it, and
    /// at most one cancel or hangup at the gateway (none when it never
    /// dialed).
    #[test]
    fn hangup_at_any_point_ends_a_chosen_id_exactly_once() {
        use rand::RngExt;

        for round in 0..60 {
            let mut rng = rand::rng();
            let ring = Duration::from_micros(rng.random_range(0..4000));
            let start = Duration::from_micros(rng.random_range(0..3000));
            let setup = Duration::from_micros(rng.random_range(0..3000));
            let hang = Duration::from_micros(rng.random_range(0..12000));
            let call_token = format!("ct-any-{round}");
            let gw = cancelling_gateway(&call_token, ring);
            let (engine, recorder) = engine(&gw.base_url);
            let engine = Arc::new(engine);
            let id = new_outgoing_call_id();

            let (tx, result) = std::sync::mpsc::channel();
            let (e, i) = (Arc::clone(&engine), id.clone());
            std::thread::spawn(move || {
                std::thread::sleep(start);
                let _ = tx.send(dial_slowly(&e, i, setup));
            });
            std::thread::sleep(hang);
            engine.hangup(id.clone()).unwrap();

            let result = result.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(
                matches!(result, Ok(_) | Err(MobileError::Cancelled)),
                "round {round}: {result:?}"
            );
            assert!(
                eventually(|| ended_count(&recorder, &id) == 1),
                "round {round}"
            );

            // Let the ringing POST (at most a few ms, or a 409) and any
            // background cancel or hangup finish.
            std::thread::sleep(Duration::from_millis(150));
            let ended_at_gateway = || {
                gw.requests()
                    .iter()
                    .filter(|r| {
                        r.path == format!("/v1/calls/{call_token}/hangup")
                            || (r.path == "/v1/calls/cancel" && r.status == 202)
                    })
                    .count()
            };
            if gw.requests().iter().any(|r| r.path == "/v1/calls") {
                assert!(
                    eventually(|| ended_at_gateway() == 1),
                    "round {round}: the dialed call was not ended at the gateway"
                );
            } else {
                assert_eq!(ended_at_gateway(), 0, "round {round}");
                assert!(gw.requests().is_empty(), "round {round}");
            }
            let states: Vec<_> = recorder.states().iter().map(|i| i.state).collect();
            assert_eq!(ended_count(&recorder, &id), 1, "round {round}: {states:?}");
            assert_eq!(states.last(), Some(&CallState::Ended), "round {round}");
            if result.is_ok() {
                assert!(states.contains(&CallState::Connected), "round {round}");
            }
            assert!(engine.get_active_call().is_none(), "round {round}");
            assert!(engine.pending_outgoing.lock().unwrap().ringing.is_empty());
        }
    }

    /// A burst of network changes sends at most one heartbeat at a time,
    /// plus one more for the changes during it, not one per change.
    #[test]
    fn network_change_heartbeats_are_coalesced() {
        let gw = MockGateway::start(|req| match req.path.as_str() {
            "/v1/devices" => (200, r#"{"device_id":"d1","status":"ok"}"#.into()),
            _ => {
                std::thread::sleep(Duration::from_millis(200));
                (200, "{}".into())
            }
        });
        let (engine, _) = engine(&gw.base_url);
        engine.register_device(registration()).unwrap();

        for _ in 0..50 {
            engine.notify_network_change();
        }
        assert!(eventually(|| !engine.heartbeat.lock().unwrap().running));
        let sent = count(&gw, "/v1/devices/d1/heartbeat");
        assert!((1..=2).contains(&sent), "{sent} heartbeats for one burst");

        // A later change sends a fresh one.
        engine.notify_network_change();
        assert!(eventually(
            || count(&gw, "/v1/devices/d1/heartbeat") == sent + 1
        ));
    }

    /// A callback that re-enters the engine must not deadlock: the handler is
    /// cloned out of its lock before it is invoked.
    #[test]
    fn handler_can_replace_itself_from_a_callback() {
        struct Reentrant {
            engine: Arc<AriaMobileEngine>,
            fired: Arc<AtomicBool>,
        }
        impl MobileEventHandler for Reentrant {
            fn on_registration_changed(&self, _: String, _: String, _: Option<String>) {}
            fn on_incoming_call(&self, _: CallOffer) {}
            fn on_call_state_changed(&self, _: CallInfo) {
                self.fired.store(true, Ordering::Relaxed);
                self.engine.set_event_handler(Box::new(Recorder::default()));
            }
            fn on_media_stats(&self, _: String, _: MediaStats) {}
            fn on_error(&self, _: String, _: String) {}
            fn on_auth_required(&self) {}
        }

        let (engine, _) = engine(NO_GATEWAY);
        let engine = Arc::new(engine);
        let fired = Arc::new(AtomicBool::new(false));
        engine.set_event_handler(Box::new(Reentrant {
            engine: Arc::clone(&engine),
            fired: Arc::clone(&fired),
        }));
        insert_call(&engine, "c1", "tok");

        end_call_locally(&engine.calls, &engine.events, "c1", EndReason::LocalHangup);
        engine.events.flush();

        assert!(fired.load(Ordering::Relaxed));
        // Break the Arc cycle (engine -> handler -> engine).
        engine.events.set_handler(None);
    }

    // ── Call waiting ────────────────────────────────────────────────

    /// A gateway on which every call is up and every request succeeds, and
    /// an outgoing call is answered with `ct-out`.
    fn call_waiting_gateway() -> MockGateway {
        MockGateway::start(|req| match req.path.as_str() {
            "/v1/calls" => answer("ct-out"),
            p if p.ends_with("/status") => (200, r#"{"status":"active"}"#.into()),
            _ => (200, "{}".into()),
        })
    }

    /// (call_id, state, on_hold) of each call-state event, in order.
    fn holds(recorder: &Recorder) -> Vec<(String, CallState, bool)> {
        recorder
            .states()
            .into_iter()
            .map(|i| (i.call_id, i.state, i.on_hold))
            .collect()
    }

    fn ids(calls: &[CallInfo]) -> Vec<&str> {
        calls.iter().map(|c| c.call_id.as_str()).collect()
    }

    #[test]
    fn two_calls_can_be_up_at_once() {
        let gw = call_waiting_gateway();
        let (engine, _recorder) = engine(&gw.base_url);
        answer_here(&engine, "tok-1").unwrap();
        let out = dial(&engine).unwrap();

        let calls = engine.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls.contains_key("incoming-tok-1"));
        assert!(calls.contains_key(&out.call_id));
    }

    #[test]
    fn an_answered_outgoing_call_holds_the_connected_one_first() {
        let gw = call_waiting_gateway();
        let (engine, recorder) = engine(&gw.base_url);
        answer_here(&engine, "tok-1").unwrap();
        let out = dial(&engine).unwrap();
        assert!(!out.on_hold);

        assert_eq!(
            holds(&recorder),
            [
                ("incoming-tok-1".to_string(), CallState::Connected, false),
                (out.call_id.clone(), CallState::Dialing, false),
                ("incoming-tok-1".to_string(), CallState::OnHold, true),
                (out.call_id.clone(), CallState::Connected, false),
            ]
        );
        assert_eq!(engine.get_active_call().unwrap().call_id, out.call_id);
    }

    #[test]
    fn an_accepted_call_holds_the_connected_one_first() {
        let gw = call_waiting_gateway();
        let (engine, recorder) = engine(&gw.base_url);
        let out = dial(&engine).unwrap();
        answer_here(&engine, "tok-2").unwrap();

        assert_eq!(
            holds(&recorder)[2..],
            [
                (out.call_id.clone(), CallState::OnHold, true),
                ("incoming-tok-2".to_string(), CallState::Connected, false),
            ]
        );
        let calls = engine.get_calls();
        assert_eq!(ids(&calls), [out.call_id.as_str(), "incoming-tok-2"]);
        assert!(calls[0].on_hold && !calls[1].on_hold);
        assert_eq!(engine.get_active_call().unwrap().call_id, "incoming-tok-2");
    }

    #[test]
    fn an_accept_of_a_call_that_already_ended_holds_nothing() {
        let gw = call_waiting_gateway();
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok-c1");
        // The offer is reported ended (the caller hung up) as it is answered.
        let entry_events =
            engine.watch_incoming(&offer("tok-x"), engine.gateway.primary_route(), false);
        let info = engine.pending_incoming.lock().unwrap()["tok-x"]
            .info
            .clone();
        entry_events.emit_ended(&engine.events, &info, EndReason::CallerCancelled);

        assert!(matches!(
            answer_here(&engine, "tok-x"),
            Err(MobileError::InvalidState)
        ));
        assert!(!engine.calls.lock().unwrap()["c1"].info.on_hold);
        assert_eq!(holds(&recorder).len(), 1, "only the offer's Ended");
    }

    #[test]
    fn get_calls_lists_live_calls_oldest_first() {
        let (engine, _recorder) = engine(NO_GATEWAY);
        assert!(engine.get_calls().is_empty());
        assert!(engine.get_active_call().is_none());

        insert_call(&engine, "c1", "tok-1");
        let ringing = "outgoing-ringing".to_string();
        engine.reserve_outgoing(&ringing, "1003").unwrap();
        assert_eq!(ids(&engine.get_calls()), ["c1", ringing.as_str()]);
        // The un-held connected call wins over a newer ringing one...
        assert_eq!(engine.get_active_call().unwrap().call_id, "c1");
        // ...and with every connected call held, the newest live call.
        engine.set_hold("c1".into(), true).unwrap();
        assert_eq!(engine.get_active_call().unwrap().call_id, ringing);

        // Order is by creation, not by map order or id.
        let (engine, _recorder) = self::engine(NO_GATEWAY);
        for id in ["z", "a", "m"] {
            insert_call(&engine, id, id);
        }
        engine.calls.lock().unwrap().remove("a");
        insert_call(&engine, "a", "a");
        assert_eq!(ids(&engine.get_calls()), ["z", "m", "a"]);
    }

    #[test]
    fn a_third_call_is_refused_without_side_effects() {
        let gw = call_waiting_gateway();
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok-1");
        insert_call(&engine, "c2", "tok-2");
        let before = gw.requests().len();

        let id = new_outgoing_call_id();
        assert!(matches!(
            dial_with_id(&engine, id.clone()),
            Err(MobileError::InvalidState)
        ));
        assert!(matches!(
            engine.accept_incoming_call("tok-3".into(), vec![]),
            Err(MobileError::InvalidState)
        ));
        assert_eq!(gw.requests().len(), before, "nothing sent");
        assert!(recorder.states().is_empty(), "nothing reported");
        assert!(engine.accepting.lock().unwrap().is_empty());
        assert_eq!(engine.get_calls().len(), 2);

        // The refused id was not used up: once a call ends it can be dialed.
        engine.hangup("c2".into()).unwrap();
        assert_eq!(
            dial_with_id(&engine, id).unwrap().state,
            CallState::Connected
        );
    }

    #[test]
    fn ringing_and_accepting_calls_count_against_the_cap() {
        let (engine, _recorder) = engine(NO_GATEWAY);
        insert_call(&engine, "c1", "tok-1");
        engine.reserve_outgoing("outgoing-ring", "1003").unwrap();
        assert!(matches!(
            engine.reserve_accept("tok-3"),
            Err(MobileError::InvalidState)
        ));
        assert!(matches!(
            engine.reserve_outgoing("outgoing-third", "1004"),
            Err(MobileError::InvalidState)
        ));

        let (engine, _recorder) = self::engine(NO_GATEWAY);
        insert_call(&engine, "c1", "tok-1");
        let reservation = engine.reserve_accept("tok-2").unwrap();
        // The same call cannot be accepted twice at once.
        assert!(engine.reserve_accept("tok-2").is_err());
        assert!(matches!(
            engine.reserve_outgoing("outgoing-third", "1004"),
            Err(MobileError::InvalidState)
        ));
        // A failed accept gives its slot back.
        drop(reservation);
        assert!(engine.reserve_outgoing("outgoing-third", "1004").is_ok());
    }

    #[test]
    fn a_third_call_can_still_be_offered() {
        let gw = MockGateway::start(|req| {
            match req.path.as_str() {
            "/v1/calls/tok-3" => (
                200,
                r#"{"call_token":"tok-3","caller_uri":"sip:1003@pbx","caller_name":null,"sdp_offer":"v=0"}"#
                    .into(),
            ),
            _ => (200, r#"{"status":"pending"}"#.into()),
        }
        });
        let (engine, _recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok-1");
        insert_call(&engine, "c2", "tok-2");
        let offer = engine
            .handle_push_notification(PushCallPayload {
                call_token: "tok-3".into(),
                caller_uri: "sip:1003@pbx".into(),
                caller_name: None,
                gateway_url: gw.base_url.clone(),
            })
            .unwrap();
        assert_eq!(offer.call_token, "tok-3");
        engine.clear_pending_incoming("tok-3");
    }

    #[test]
    fn resuming_a_call_holds_the_other_first() {
        let (engine, recorder) = engine(NO_GATEWAY);
        insert_call(&engine, "c1", "tok-1");
        insert_call(&engine, "c2", "tok-2");
        engine.set_hold("c1".into(), true).unwrap();
        engine.set_hold("c1".into(), false).unwrap();

        assert_eq!(
            holds(&recorder),
            [
                ("c1".to_string(), CallState::OnHold, true),
                ("c2".to_string(), CallState::OnHold, true),
                ("c1".to_string(), CallState::Connected, false),
            ]
        );
        // A call that is already held is not reported again.
        engine.set_hold("c1".into(), false).unwrap();
        assert_eq!(holds(&recorder).len(), 4);
        assert_eq!(engine.get_active_call().unwrap().call_id, "c1");
    }

    #[test]
    fn swap_holds_one_call_and_resumes_the_other() {
        let gw = call_waiting_gateway();
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok-1");
        insert_call(&engine, "c2", "tok-2");
        engine.set_hold("c1".into(), true).unwrap();
        let skip = holds(&recorder).len();

        engine.swap_calls("c2".into(), "c1".into()).unwrap();
        assert_eq!(
            holds(&recorder)[skip..],
            [
                ("c2".to_string(), CallState::OnHold, true),
                ("c1".to_string(), CallState::Connected, false),
            ]
        );
        let calls = engine.get_calls();
        assert!(!calls[0].on_hold && calls[1].on_hold);
        assert_eq!(engine.get_active_call().unwrap().call_id, "c1");

        for (a, b) in [("c1", "c1"), ("c1", "nope"), ("nope", "c1")] {
            assert!(matches!(
                engine.swap_calls(a.into(), b.into()),
                Err(MobileError::InvalidState)
            ));
        }
        assert_eq!(
            holds(&recorder).len(),
            skip + 2,
            "a refused swap reports nothing"
        );

        // Both hang up cleanly, with one Ended each.
        engine.hangup("c1".into()).unwrap();
        engine.hangup("c2".into()).unwrap();
        assert_eq!(ended_count(&recorder, "c1"), 1);
        assert_eq!(ended_count(&recorder, "c2"), 1);
        assert!(engine.get_calls().is_empty());
    }

    // ── Conference ──────────────────────────────────────────────────────────

    /// (call_id, state, on_hold, in_conference) of every call-state event.
    fn conf_events(recorder: &Recorder) -> Vec<(String, CallState, bool, bool)> {
        recorder
            .states()
            .into_iter()
            .map(|i| (i.call_id, i.state, i.on_hold, i.in_conference))
            .collect()
    }

    fn ev(
        id: &str,
        state: CallState,
        on_hold: bool,
        conf: bool,
    ) -> (String, CallState, bool, bool) {
        (id.to_string(), state, on_hold, conf)
    }

    /// Two connected calls, `c1` older and held, `c2` newer and active, as
    /// after placing a second call; events so far are discarded.
    fn conference_pair(base_url: &str) -> (AriaMobileEngine, Recorder, usize) {
        let (engine, recorder) = engine(base_url);
        insert_call(&engine, "c1", "tok-1");
        insert_call(&engine, "c2", "tok-2");
        engine.set_hold("c1".into(), true).unwrap();
        let skip = recorder.states().len();
        (engine, recorder, skip)
    }

    #[test]
    fn emergency_numbers_match_the_desktop_list() {
        for dial in [
            "911",
            " 112 ",
            "999",
            "000",
            "9-1-1",
            "1 1 2",
            "sip:911@pbx.example",
            "sips:999@pbx.example;user=phone",
            "tel:000",
            "tel:9 1 1",
        ] {
            assert!(is_emergency_number(dial.into()), "{dial}");
        }
        for dial in [
            "9111",
            "1911",
            "+1911",
            "+911",
            "91",
            "",
            "sip:1001@pbx.example",
            "sip:x@911",
            "0000",
            "1001",
            "(911)",
            "911#",
        ] {
            assert!(!is_emergency_number(dial.into()), "{dial}");
        }
    }

    #[test]
    fn merge_resumes_both_calls_and_marks_them_conferenced() {
        let (engine, recorder, skip) = conference_pair(NO_GATEWAY);
        engine.conference_merge("c1".into(), "c2".into()).unwrap();
        assert_eq!(
            conf_events(&recorder)[skip..],
            [
                ev("c1", CallState::Connected, false, true),
                ev("c2", CallState::Connected, false, true),
            ]
        );
        let calls = engine.get_calls();
        assert!(calls
            .iter()
            .all(|c| c.in_conference && !c.on_hold && c.state == CallState::Connected));
        // Both are active; the newer one is reported as the active call.
        assert_eq!(engine.get_active_call().unwrap().call_id, "c2");
    }

    #[test]
    fn merge_is_refused_unless_two_distinct_connected_calls_outside_a_conference() {
        let (engine, recorder, skip) = conference_pair(NO_GATEWAY);
        for (a, b) in [("c1", "c1"), ("c1", "nope"), ("nope", "c2")] {
            assert!(matches!(
                engine.conference_merge(a.into(), b.into()),
                Err(MobileError::InvalidState)
            ));
        }
        assert_eq!(recorder.states().len(), skip, "a refused merge reported");
        engine.conference_merge("c1".into(), "c2".into()).unwrap();
        assert!(matches!(
            engine.conference_merge("c2".into(), "c1".into()),
            Err(MobileError::InvalidState)
        ));
        // Without a conference there is nothing to split.
        let (engine, _r, _) = conference_pair(NO_GATEWAY);
        assert!(matches!(
            engine.conference_split(),
            Err(MobileError::InvalidState)
        ));
    }

    #[test]
    fn split_keeps_the_newest_call_connected_and_holds_the_other() {
        let (engine, recorder, _) = conference_pair(NO_GATEWAY);
        engine.conference_merge("c2".into(), "c1".into()).unwrap();
        let skip = recorder.states().len();
        engine.conference_split().unwrap();
        assert_eq!(
            conf_events(&recorder)[skip..],
            [
                ev("c1", CallState::OnHold, true, false),
                ev("c2", CallState::Connected, false, false),
            ]
        );
        assert_eq!(engine.get_active_call().unwrap().call_id, "c2");
        assert!(matches!(
            engine.conference_split(),
            Err(MobileError::InvalidState)
        ));
        // Ordinary call waiting works again afterwards.
        engine.swap_calls("c2".into(), "c1".into()).unwrap();
        assert_eq!(engine.get_active_call().unwrap().call_id, "c1");
    }

    #[test]
    fn hold_and_resume_apply_to_the_whole_conference() {
        let (engine, recorder, _) = conference_pair(NO_GATEWAY);
        engine.conference_merge("c1".into(), "c2".into()).unwrap();
        let skip = recorder.states().len();

        engine.set_hold("c2".into(), true).unwrap();
        engine.set_hold("c1".into(), false).unwrap();
        assert_eq!(
            conf_events(&recorder)[skip..],
            [
                ev("c2", CallState::OnHold, true, true),
                ev("c1", CallState::OnHold, true, true),
                ev("c1", CallState::Connected, false, true),
                ev("c2", CallState::Connected, false, true),
            ]
        );
        // Resuming a conference holds nothing: both stay in it.
        assert!(engine
            .get_calls()
            .iter()
            .all(|c| c.in_conference && !c.on_hold));
    }

    #[test]
    fn swapping_conferenced_calls_is_refused() {
        let (engine, recorder, _) = conference_pair(NO_GATEWAY);
        engine.conference_merge("c1".into(), "c2".into()).unwrap();
        let before = recorder.states().len();
        assert!(matches!(
            engine.swap_calls("c1".into(), "c2".into()),
            Err(MobileError::InvalidState)
        ));
        assert_eq!(recorder.states().len(), before);
        assert!(engine.get_calls().iter().all(|c| c.in_conference));
    }

    #[test]
    fn mute_applies_to_both_conferenced_calls() {
        let (engine, recorder, _) = conference_pair(NO_GATEWAY);
        engine.conference_merge("c1".into(), "c2".into()).unwrap();
        let skip = recorder.states().len();
        engine.set_mute("c2".into(), true).unwrap();
        let muted: Vec<(String, bool)> = recorder.states()[skip..]
            .iter()
            .map(|i| (i.call_id.clone(), i.muted))
            .collect();
        assert_eq!(muted, [("c2".into(), true), ("c1".into(), true)]);
        assert!(engine.get_calls().iter().all(|c| c.muted));
    }

    #[test]
    fn hanging_up_one_party_ends_the_conference_and_keeps_the_other() {
        let gw = MockGateway::start(|_| (200, "{}".into()));
        let (engine, recorder, _) = conference_pair(&gw.base_url);
        engine.conference_merge("c1".into(), "c2".into()).unwrap();
        let skip = recorder.states().len();

        engine.hangup("c1".into()).unwrap();
        let events = conf_events(&recorder);
        assert_eq!(
            events[skip..],
            [
                ev("c2", CallState::Connected, false, false),
                ev("c1", CallState::Ended, false, true),
            ]
        );
        let calls = engine.get_calls();
        assert_eq!(ids(&calls), ["c2"]);
        assert!(!calls[0].in_conference && !calls[0].on_hold);
    }

    #[test]
    fn hanging_up_a_held_conference_party_leaves_the_other_held() {
        let gw = MockGateway::start(|_| (200, "{}".into()));
        let (engine, recorder, _) = conference_pair(&gw.base_url);
        engine.conference_merge("c1".into(), "c2".into()).unwrap();
        engine.set_hold("c1".into(), true).unwrap();
        let skip = recorder.states().len();
        engine.hangup("c2".into()).unwrap();
        assert_eq!(
            conf_events(&recorder)[skip..][0],
            ev("c1", CallState::OnHold, true, false)
        );
    }

    #[test]
    fn a_remote_bye_ends_the_conference_and_keeps_the_survivor() {
        let gw = MockGateway::start(|req| {
            if req.path == "/v1/calls/tok-2/status" {
                (
                    200,
                    r#"{"status":"ended","reason":"bye_from_remote"}"#.into(),
                )
            } else {
                (200, r#"{"status":"active"}"#.into())
            }
        });
        let (engine, recorder, _) = conference_pair(&gw.base_url);
        engine.conference_merge("c1".into(), "c2".into()).unwrap();
        let skip = recorder.states().len();
        let stop = engine.calls.lock().unwrap()["c2"].poll_stop.clone();
        engine.start_call_status_poll(
            "c2".into(),
            "tok-2".into(),
            engine.gateway.primary_route(),
            stop,
        );
        let events = recorder.wait_for(skip + 2);
        assert_eq!(
            conf_events(&recorder)[skip..],
            [
                ev("c1", CallState::Connected, false, false),
                ev("c2", CallState::Ended, false, true),
            ]
        );
        assert_eq!(
            events.last().unwrap().end_reason,
            Some(EndReason::RemoteHangup)
        );
        assert!(!engine.get_calls()[0].in_conference);
    }

    #[test]
    fn an_attended_transfer_of_a_conferenced_pair_ends_both_once() {
        let gw = attended_gateway(&[("tok-in", &[TRANSFERRED]), ("tok-out", &[TRANSFERRED])]);
        let (engine, recorder) = engine(&gw.base_url);
        insert_attended_pair(&engine);
        engine
            .conference_merge("incoming-tok-in".into(), "outgoing-c".into())
            .unwrap();
        engine
            .transfer_attended("incoming-tok-in".into(), "outgoing-c".into())
            .unwrap();
        assert_eq!(
            ended_reasons(&recorder, "incoming-tok-in"),
            [Some(EndReason::Transferred)]
        );
        assert_eq!(
            ended_reasons(&recorder, "outgoing-c"),
            [Some(EndReason::Transferred)]
        );
        assert!(engine.get_calls().is_empty());
    }

    // ── Recording ───────────────────────────────────────────────────────────

    use crate::media::recording_tests::{read_wav, temp_wav};

    fn recording_flags(recorder: &Recorder, call_id: &str) -> Vec<(CallState, bool)> {
        recorder
            .states()
            .into_iter()
            .filter(|i| i.call_id == call_id)
            .map(|i| (i.state, i.recording))
            .collect()
    }

    #[test]
    fn start_and_stop_recording_report_the_flag_and_return_the_path() {
        let (engine, recorder) = engine(NO_GATEWAY);
        insert_call(&engine, "c1", "tok-1");
        let path = temp_wav("engine");
        assert!(!engine.is_recording("c1".into()));
        engine.start_recording("c1".into(), path.clone()).unwrap();
        assert!(engine.is_recording("c1".into()));
        assert!(engine.get_calls()[0].recording);
        assert_eq!(engine.stop_recording("c1".into()).unwrap(), path);
        assert!(!engine.is_recording("c1".into()));
        assert_eq!(
            recording_flags(&recorder, "c1"),
            [(CallState::Connected, true), (CallState::Connected, false)]
        );
        let (rate, _) = read_wav(&path);
        assert_eq!(rate, 8000);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn recording_with_a_consent_tone_reports_and_stops_like_a_recording() {
        let (engine, recorder) = engine(NO_GATEWAY);
        insert_call(&engine, "c1", "tok-1");
        let path = temp_wav("tone-engine");
        engine
            .start_recording_with_consent_tone("c1".into(), path.clone(), 30)
            .unwrap();
        assert!(engine.is_recording("c1".into()));
        assert!(matches!(
            engine.start_recording_with_consent_tone("c1".into(), path.clone(), 0),
            Err(MobileError::InvalidState)
        ));
        assert_eq!(engine.stop_recording("c1".into()).unwrap(), path);
        assert_eq!(
            recording_flags(&recorder, "c1"),
            [(CallState::Connected, true), (CallState::Connected, false)]
        );
        assert!(matches!(
            engine.start_recording_with_consent_tone("nope".into(), path.clone(), 0),
            Err(MobileError::InvalidState)
        ));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn recording_refusals_report_nothing() {
        let (engine, recorder) = engine(NO_GATEWAY);
        insert_call(&engine, "c1", "tok-1");
        let path = temp_wav("refused");
        assert!(matches!(
            engine.start_recording("nope".into(), path.clone()),
            Err(MobileError::InvalidState)
        ));
        assert!(matches!(
            engine.stop_recording("c1".into()),
            Err(MobileError::InvalidState)
        ));
        assert!(matches!(
            engine.start_recording("c1".into(), "/nonexistent-dir/x.wav".into()),
            Err(MobileError::MediaError)
        ));
        assert!(recorder.states().is_empty());
        engine.start_recording("c1".into(), path.clone()).unwrap();
        assert!(matches!(
            engine.start_recording("c1".into(), temp_wav("second")),
            Err(MobileError::InvalidState)
        ));
        assert!(!engine.is_recording("nope".into()));
        engine.stop_recording("c1".into()).unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn recording_stops_by_itself_when_the_call_ends() {
        let gw = MockGateway::start(|_| (200, "{}".into()));
        let (engine, recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok-1");
        let path = temp_wav("auto");
        engine.start_recording("c1".into(), path.clone()).unwrap();
        engine.hangup("c1".into()).unwrap();
        assert_eq!(
            recording_flags(&recorder, "c1"),
            [(CallState::Connected, true), (CallState::Ended, false)]
        );
        // Finished before `Ended` was queued: the header is final.
        read_wav(&path);
        assert!(matches!(
            engine.stop_recording("c1".into()),
            Err(MobileError::InvalidState)
        ));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_remote_end_stops_the_recording_too() {
        let gw = MockGateway::start(|_| (200, r#"{"status":"ended","reason":"bye"}"#.into()));
        let (engine, recorder) = engine(&gw.base_url);
        let stop = insert_call(&engine, "c1", "tok-1");
        let path = temp_wav("remote");
        engine.start_recording("c1".into(), path.clone()).unwrap();
        engine.start_call_status_poll(
            "c1".into(),
            "tok-1".into(),
            engine.gateway.primary_route(),
            stop,
        );
        recorder.wait_for(2);
        assert_eq!(
            recording_flags(&recorder, "c1"),
            [(CallState::Connected, true), (CallState::Ended, false)]
        );
        read_wav(&path);
        let _ = std::fs::remove_file(path);
    }

    // ── Handover: network changes, answering fast, pull and move ──────────

    /// A bridge with a silent microphone that counts loud speaker frames.
    #[derive(Default)]
    struct Speaker {
        loud: AtomicU64,
        captured: AtomicU64,
    }

    impl media::PlatformAudioBridge for Speaker {
        fn on_playback_audio(&self, samples: Vec<i16>, _: u32) {
            if samples.iter().any(|s| s.unsigned_abs() > 1000) {
                self.loud.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn on_capture_audio(&self, _: u32, frame_size: u32) -> Vec<i16> {
            self.captured.fetch_add(1, Ordering::SeqCst);
            vec![0; frame_size as usize]
        }
    }

    /// Give call `call_id` a media session sending to `remote`, not started.
    fn attach_media(engine: &AriaMobileEngine, call_id: &str, remote: std::net::SocketAddr) {
        let session = runtime()
            .block_on(media::MobileMediaSession::new(remote, AudioCodec::Pcmu))
            .unwrap();
        engine.calls.lock().unwrap().get_mut(call_id).unwrap().media = Some(session);
    }

    fn port_of(engine: &AriaMobileEngine, call_id: &str) -> u16 {
        engine.calls.lock().unwrap()[call_id]
            .media
            .as_ref()
            .unwrap()
            .local_port()
    }

    fn media_bodies(gw: &MockGateway) -> Vec<String> {
        gw.requests()
            .iter()
            .filter(|r| r.path.ends_with("/media"))
            .map(|r| {
                let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
                v["sdp"].as_str().unwrap().to_string()
            })
            .collect()
    }

    fn media_answer(port: u16) -> (u16, String) {
        (
            200,
            serde_json::json!({
                "sdp_answer": format!(
                    "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
                ),
            })
            .to_string(),
        )
    }

    fn stun_answering(ip: Option<&'static str>, after: Duration) -> StunProbe {
        Arc::new(move || {
            Box::pin(async move {
                tokio::time::sleep(after).await;
                ip.map(str::to_string)
            })
        })
    }

    /// The new socket is in and re-offered with the interface address long
    /// before STUN answers; the public address STUN then finds is offered
    /// in a second re-offer, on the same port.
    #[test]
    fn a_network_change_swaps_before_stun_and_reoffers_a_different_public_address() {
        let gw = MockGateway::start(|req| {
            if req.path.ends_with("/media") {
                media_answer(5004)
            } else {
                (200, r#"{"status":"active"}"#.into())
            }
        });
        let (mut engine, _recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(Some("203.0.113.9"), Duration::from_millis(600));
        insert_call(&engine, "c1", "tok-1");
        attach_media(&engine, "c1", "127.0.0.1:5004".parse().unwrap());
        let before = port_of(&engine, "c1");

        let started = Instant::now();
        engine.move_live_media();
        assert!(eventually(|| !media_bodies(&gw).is_empty()));
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "the first re-offer waited for STUN: {:?}",
            started.elapsed()
        );
        let port = port_of(&engine, "c1");
        assert_ne!(port, before);
        let first = &media_bodies(&gw)[0];
        assert!(first.contains("c=IN IP4 127.0.0.1"), "{first}");
        assert!(first.contains(&format!("m=audio {port} ")), "{first}");

        assert!(eventually(|| media_bodies(&gw).len() >= 2));
        let second = &media_bodies(&gw)[1];
        assert!(second.contains("c=IN IP4 203.0.113.9"), "{second}");
        assert!(second.contains(&format!("m=audio {port} ")), "{second}");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(media_bodies(&gw).len(), 2);
        // Kept for the next answer on this network.
        assert_eq!(engine.fresh_stun_hint().as_deref(), Some("203.0.113.9"));
    }

    /// No NAT (STUN says what the interface says): one re-offer only.
    #[test]
    fn a_public_address_equal_to_the_interface_is_not_reoffered() {
        let gw = MockGateway::start(|req| {
            if req.path.ends_with("/media") {
                media_answer(5004)
            } else {
                (200, r#"{"status":"active"}"#.into())
            }
        });
        let (mut engine, _recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(Some("127.0.0.1"), Duration::from_millis(50));
        insert_call(&engine, "c1", "tok-1");
        attach_media(&engine, "c1", "127.0.0.1:5004".parse().unwrap());
        engine.move_live_media();
        assert!(eventually(|| !media_bodies(&gw).is_empty()));
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(media_bodies(&gw).len(), 1);
    }

    /// A second network change while the first move's re-offer is still in
    /// flight: the first is abandoned and its late answer never applied,
    /// and the call ends up on the second socket, as its re-offer says.
    #[test]
    fn a_newer_network_change_supersedes_a_move_in_flight() {
        let (arrived_tx, arrived_rx) = std::sync::mpsc::channel();
        let arrived_tx = Mutex::new(arrived_tx);
        let n = std::sync::atomic::AtomicUsize::new(0);
        let gw = MockGateway::start(move |req| {
            if !req.path.ends_with("/media") {
                return (200, r#"{"status":"active"}"#.into());
            }
            let i = n.fetch_add(1, Ordering::SeqCst);
            let _ = arrived_tx.lock().unwrap().send(i);
            if i == 0 {
                std::thread::sleep(Duration::from_millis(600));
                media_answer(1111)
            } else {
                media_answer(2222)
            }
        });
        let (mut engine, _recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(None, Duration::ZERO);
        insert_call(&engine, "c1", "tok-1");
        attach_media(&engine, "c1", "127.0.0.1:5004".parse().unwrap());

        engine.move_live_media();
        assert_eq!(arrived_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
        let first_port = port_of(&engine, "c1");
        engine.move_live_media();
        assert_eq!(arrived_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 1);
        let second_port = port_of(&engine, "c1");
        assert_ne!(first_port, second_port);

        // Past the first answer's arrival, had it not been abandoned.
        std::thread::sleep(Duration::from_millis(900));
        let media = engine.calls.lock().unwrap()["c1"]
            .media
            .as_ref()
            .map(media::MobileMediaSession::remote)
            .unwrap();
        assert_eq!(media.port(), 2222, "the newer answer stands");
        assert_eq!(port_of(&engine, "c1"), second_port);
        // (The mock records a request once it has answered it.)
        let bodies = media_bodies(&gw);
        assert_eq!(bodies.len(), 2, "no re-offer after the newer one");
        for port in [first_port, second_port] {
            let m = format!("m=audio {port} ");
            assert!(bodies.iter().any(|b| b.contains(&m)), "{port}");
        }
    }

    /// A moved call reports recovering, beeps, and reports recovered at the
    /// first packet on its new socket.
    #[test]
    fn a_moved_call_reports_recovering_until_audio_returns() {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_port = peer.local_addr().unwrap().port();
        let gw = MockGateway::start(move |req| {
            if req.path.ends_with("/media") {
                media_answer(peer_port)
            } else {
                (200, r#"{"status":"active"}"#.into())
            }
        });
        let (mut engine, recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(None, Duration::ZERO);
        let speaker = Arc::new(Speaker::default());
        engine.set_audio_bridge(Box::new(ArcBridge(Arc::clone(&speaker))));
        insert_call(&engine, "c1", "tok-1");
        attach_media(&engine, "c1", peer.local_addr().unwrap());
        {
            let calls = engine.calls.lock().unwrap();
            engine.start_media(calls["c1"].media.as_ref(), "c1");
        }

        engine.move_live_media();
        assert!(eventually(|| {
            recorder.flush();
            *recorder.recovering.lock().unwrap() == [("c1".to_string(), true)]
        }));
        assert!(eventually(|| speaker.loud.load(Ordering::SeqCst) > 0));
        assert!(eventually(|| !media_bodies(&gw).is_empty()));

        let mut packet = rtp_engine::rtp::RtpHeader::new(0, 1, 160, 0x42).to_bytes();
        packet.extend([0xFF_u8; 160]);
        let to = std::net::SocketAddr::from(([127, 0, 0, 1], port_of(&engine, "c1")));
        peer.send_to(&packet, to).unwrap();
        assert!(eventually(|| {
            recorder.flush();
            recorder.recovering.lock().unwrap().len() == 2
        }));
        assert_eq!(
            *recorder.recovering.lock().unwrap(),
            [("c1".to_string(), true), ("c1".to_string(), false)]
        );
        engine.hangup("c1".into()).unwrap();
    }

    /// `Box<dyn PlatformAudioBridge>` for a shared `Speaker`.
    struct ArcBridge(Arc<Speaker>);

    impl media::PlatformAudioBridge for ArcBridge {
        fn on_playback_audio(&self, samples: Vec<i16>, rate: u32) {
            self.0.on_playback_audio(samples, rate);
        }
        fn on_capture_audio(&self, rate: u32, frame_size: u32) -> Vec<i16> {
            self.0.on_capture_audio(rate, frame_size)
        }
    }

    /// An offered call whose media is the UDP socket `media_port`.
    fn incoming_offer_json(token: &str, media_port: u16) -> String {
        serde_json::json!({
            "call_token": token,
            "caller_uri": "sip:2000@pbx.example.com",
            "caller_name": null,
            "sdp_offer": format!(
                "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                 m=audio {media_port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
            ),
        })
        .to_string()
    }

    fn push(engine: &AriaMobileEngine, token: &str) {
        engine
            .handle_push_notification(PushCallPayload {
                call_token: token.into(),
                caller_uri: "sip:2000@pbx.example.com".into(),
                caller_name: None,
                gateway_url: String::new(),
            })
            .unwrap();
    }

    /// A gateway offering `tok-m` with media at `media_port`, answering its
    /// accept with `accept` after `delay`.
    fn offering_gateway(media_port: u16, accept: u16, delay: Duration) -> MockGateway {
        MockGateway::start(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/calls/tok-m") => (200, incoming_offer_json("tok-m", media_port)),
            ("POST", "/v1/calls/tok-m/accept") => {
                std::thread::sleep(delay);
                (accept, "{}".into())
            }
            (_, path) if path.ends_with("/status") => (200, r#"{"status":"active"}"#.into()),
            _ => (200, "{}".into()),
        })
    }

    fn answer_sdp_sent(gw: &MockGateway) -> String {
        let accept = gw
            .requests()
            .into_iter()
            .find(|r| r.path.ends_with("/accept"))
            .expect("an accept");
        let v: serde_json::Value = serde_json::from_str(&accept.body).unwrap();
        v["sdp_answer"].as_str().unwrap().to_string()
    }

    /// Answering does not wait on a slow STUN (the interface address goes
    /// in the answer) and does not fetch the offer the push fetched again.
    #[test]
    fn answering_reuses_the_pushed_offer_and_does_not_wait_for_stun() {
        let gw = offering_gateway(4000, 200, Duration::ZERO);
        let (mut engine, _recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(Some("203.0.113.1"), Duration::from_secs(10));
        push(&engine, "tok-m");
        let started = Instant::now();
        let info = engine
            .accept_incoming_call("tok-m".into(), vec![AudioCodec::Pcmu])
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(
            count(&gw, "/v1/calls/tok-m"),
            1,
            "the offer was fetched once"
        );
        let answer = answer_sdp_sent(&gw);
        assert!(answer.contains("c=IN IP4 127.0.0.1"), "{answer}");
        engine.hangup(info.call_id).unwrap();
    }

    /// A public address STUN found while the call rang is in the answer.
    #[test]
    fn a_public_address_found_while_ringing_is_answered_with() {
        let gw = offering_gateway(4000, 200, Duration::ZERO);
        let (mut engine, _recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(Some("203.0.113.1"), Duration::ZERO);
        push(&engine, "tok-m");
        assert!(eventually(|| engine.fresh_stun_hint().is_some()));
        let info = engine
            .accept_incoming_call("tok-m".into(), vec![AudioCodec::Pcmu])
            .unwrap();
        let answer = answer_sdp_sent(&gw);
        assert!(answer.contains("c=IN IP4 203.0.113.1"), "{answer}");
        engine.hangup(info.call_id).unwrap();
    }

    fn drain(socket: &std::net::UdpSocket, wait: Duration) -> usize {
        socket.set_read_timeout(Some(wait)).unwrap();
        let mut buf = [0_u8; 2048];
        let mut n = 0;
        while socket.recv_from(&mut buf).is_ok() {
            n += 1;
        }
        n
    }

    /// RTP goes out while the gateway is still taking the accept.
    #[test]
    fn rtp_starts_before_the_accept_returns() {
        let far = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let gw = offering_gateway(
            far.local_addr().unwrap().port(),
            200,
            Duration::from_millis(400),
        );
        let (mut engine, _recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(None, Duration::ZERO);
        engine.set_audio_bridge(Box::new(ArcBridge(Arc::default())));
        push(&engine, "tok-m");
        let info = engine
            .accept_incoming_call("tok-m".into(), vec![AudioCodec::Pcmu])
            .unwrap();
        // Queued at the far end while the accept was in flight.
        let early = drain(&far, Duration::from_millis(1));
        assert!(early >= 5, "{early}");
        engine.hangup(info.call_id).unwrap();
    }

    /// An accept the gateway refuses stops the media started early.
    #[test]
    fn a_refused_accept_stops_the_early_media() {
        let far = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let gw = offering_gateway(
            far.local_addr().unwrap().port(),
            403,
            Duration::from_millis(200),
        );
        let (mut engine, _recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(None, Duration::ZERO);
        engine.set_audio_bridge(Box::new(ArcBridge(Arc::default())));
        push(&engine, "tok-m");
        assert!(engine
            .accept_incoming_call("tok-m".into(), vec![AudioCodec::Pcmu])
            .is_err());
        assert!(drain(&far, Duration::from_millis(1)) > 0, "it had started");
        std::thread::sleep(Duration::from_millis(100));
        drain(&far, Duration::from_millis(1));
        assert_eq!(drain(&far, Duration::from_millis(300)), 0, "and stopped");
        assert!(engine.get_calls().is_empty());
        engine.clear_pending_incoming("tok-m");
    }

    mod progress;

    /// `pull_call` places a call to `*11` with `pull` in the request.
    #[test]
    fn pull_call_sends_the_call_to_pull() {
        let far = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = far.local_addr().unwrap().port();
        let gw = MockGateway::start(move |req| {
            match req.path.as_str() {
            "/v1/calls" => (200, serde_json::json!({
                "call_token": "tok-p",
                "sdp_answer": format!("v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio {port} RTP/AVP 0\r\n")
            }).to_string()),
            p if p.ends_with("/status") => (200, r#"{"status":"active"}"#.into()),
            _ => (200, "{}".into()),
        }
        });
        let (mut engine, recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(None, Duration::ZERO);
        let id = new_outgoing_call_id();
        let info = engine
            .pull_call(
                id.clone(),
                "call-1234.a:b_c-d".into(),
                registration().sip,
                vec![AudioCodec::Pcmu],
            )
            .unwrap();
        assert_eq!(info.state, CallState::Connected);
        assert_eq!(info.remote_uri, "*11");
        let req = gw
            .requests()
            .into_iter()
            .find(|r| r.path == "/v1/calls")
            .unwrap();
        let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
        assert_eq!(body["pull"], "call-1234.a:b_c-d");
        assert_eq!(body["destination_uri"], "*11");
        assert_eq!(
            recorder
                .states()
                .iter()
                .map(|s| s.state)
                .collect::<Vec<_>>(),
            [CallState::Dialing, CallState::Connected]
        );
        engine.hangup(id).unwrap();
    }

    #[test]
    fn an_ordinary_call_sends_no_pull() {
        let gw = MockGateway::start(|req| match req.path.as_str() {
            "/v1/calls" => answer("tok-o"),
            _ => (200, r#"{"status":"active"}"#.into()),
        });
        let (engine, _recorder) = engine(&gw.base_url);
        let info = dial(&engine).unwrap();
        let req = gw
            .requests()
            .into_iter()
            .find(|r| r.path == "/v1/calls")
            .unwrap();
        let body: serde_json::Value = serde_json::from_str(&req.body).unwrap();
        assert!(body.get("pull").is_none(), "{body}");
        engine.hangup(info.call_id).unwrap();
    }

    /// The PBX's pull refusals (docs/call-move.md) reach the app as errors
    /// it can act on: 404 "No Call To Pull" falls back to the move API, 491
    /// is retried. The same SIP statuses on an ordinary call stay
    /// `CallFailed`.
    #[test]
    fn pull_refusals_are_told_apart_and_only_for_a_pull() {
        let cases = [
            (404, "NothingToPull"),
            (481, "NothingToPull"),
            (491, "PullBusy"),
            (403, "CallFailed"),
            (400, "CallFailed"),
            (486, "CallFailed"),
        ];
        for (sip, expected) in cases {
            let body = format!(r#"{{"error":"call_failed","sip_status":{sip}}}"#);
            let gw = MockGateway::start(move |req| match req.path.as_str() {
                "/v1/calls" => (502, body.clone()),
                _ => (200, "{}".into()),
            });
            let (engine, recorder) = engine(&gw.base_url);
            let id = new_outgoing_call_id();
            let err = engine
                .pull_call(id.clone(), "call-1".into(), registration().sip, vec![])
                .unwrap_err();
            let got = match err {
                MobileError::NothingToPull => "NothingToPull",
                MobileError::PullBusy => "PullBusy",
                MobileError::CallFailed(_) => "CallFailed",
                other => panic!("SIP {sip}: {other:?}"),
            };
            assert_eq!(got, expected, "SIP {sip}");
            // The failed pull is closed like any failed call.
            assert_eq!(
                recorder.states().last().map(|s| s.state),
                Some(CallState::Ended),
                "SIP {sip}"
            );
            assert!(engine.get_calls().is_empty(), "SIP {sip}");

            // An ordinary call refused with the same status is just failed.
            let err = dial(&engine).unwrap_err();
            assert!(
                matches!(err, MobileError::CallFailed(_)),
                "SIP {sip}: {err:?}"
            );
        }
    }

    /// A pulled call sends RTP as soon as `pull_call` returns, even with no
    /// audio bridge set: the PBX hangs it up (`no_media`) if nothing arrives
    /// within about 4 s of the ACK.
    #[test]
    fn a_pulled_call_sends_rtp_at_once_without_a_bridge() {
        let far = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = far.local_addr().unwrap().port();
        let sdp = format!(
            "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
        );
        let body = serde_json::json!({"call_token": "tok-p", "sdp_answer": sdp}).to_string();
        let gw = MockGateway::start(move |req| match req.path.as_str() {
            "/v1/calls" => (200, body.clone()),
            p if p.ends_with("/status") => (200, r#"{"status":"active"}"#.into()),
            _ => (200, "{}".into()),
        });
        let (mut engine, _recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(None, Duration::ZERO);
        let id = new_outgoing_call_id();
        engine
            .pull_call(
                id.clone(),
                "call-1".into(),
                registration().sip,
                vec![AudioCodec::Pcmu],
            )
            .unwrap();
        far.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut buf = [0_u8; 2048];
        assert!(far.recv_from(&mut buf).is_ok(), "no RTP within 500 ms");
        engine.hangup(id).unwrap();
    }

    #[test]
    fn a_malformed_pull_id_is_refused_before_anything_is_sent() {
        let gw = MockGateway::start(|_| (200, "{}".into()));
        let (engine, recorder) = engine(&gw.base_url);
        for bad in ["", "has space", "slash/", "semi;colon", &"x".repeat(129)] {
            let err = engine
                .pull_call(
                    new_outgoing_call_id(),
                    bad.to_string(),
                    registration().sip,
                    vec![],
                )
                .unwrap_err();
            assert!(matches!(err, MobileError::InvalidState), "{bad:?}");
        }
        assert!(valid_pull_id(&"x".repeat(128)));
        assert!(gw.requests().is_empty());
        assert!(recorder.states().is_empty());
    }

    /// The PBX moved the call to another device: the handoff chirp plays on
    /// the speaker before `Ended` (`Moved`) is delivered.
    #[test]
    fn a_moved_call_chirps_then_ends_moved() {
        let gw = MockGateway::start(|_| (200, r#"{"status":"ended","reason":"moved"}"#.into()));
        let (engine, _recorder) = engine(&gw.base_url);
        let speaker = Arc::new(Speaker::default());
        engine.set_audio_bridge(Box::new(ArcBridge(Arc::clone(&speaker))));

        /// Loud frames played by the time `Ended` arrived, and its reason.
        type SeenAtEnd = Option<(u64, Option<EndReason>)>;
        /// Notes how many loud frames had played when `Ended` arrived.
        struct AtEnd {
            speaker: Arc<Speaker>,
            seen: Arc<Mutex<SeenAtEnd>>,
        }
        impl MobileEventHandler for AtEnd {
            fn on_registration_changed(&self, _: String, _: String, _: Option<String>) {}
            fn on_incoming_call(&self, _: CallOffer) {}
            fn on_call_state_changed(&self, info: CallInfo) {
                if info.state == CallState::Ended {
                    *self.seen.lock().unwrap() =
                        Some((self.speaker.loud.load(Ordering::SeqCst), info.end_reason));
                }
            }
            fn on_media_stats(&self, _: String, _: MediaStats) {}
            fn on_error(&self, _: String, _: String) {}
            fn on_auth_required(&self) {}
        }
        let seen = Arc::default();
        engine.set_event_handler(Box::new(AtEnd {
            speaker: Arc::clone(&speaker),
            seen: Arc::clone(&seen),
        }));

        let far = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let stop = insert_call(&engine, "c1", "tok-1");
        attach_media(&engine, "c1", far.local_addr().unwrap());
        {
            let calls = engine.calls.lock().unwrap();
            engine.start_media(calls["c1"].media.as_ref(), "c1");
        }
        engine.start_call_status_poll(
            "c1".into(),
            "tok-1".into(),
            engine.gateway.primary_route(),
            stop,
        );
        assert!(eventually(|| seen.lock().unwrap().is_some()));
        let (loud, reason) = seen.lock().unwrap().unwrap();
        assert_eq!(reason, Some(EndReason::Moved));
        // 2 tones of 120 and 140 ms: about 13 loud 20 ms frames.
        assert!((10..=16).contains(&loud), "{loud}");
        assert!(engine.get_calls().is_empty());
        // The media stopped after the chirp.
        drain(&far, Duration::from_millis(100));
        assert_eq!(drain(&far, Duration::from_millis(200)), 0);
    }

    /// A 504 leaves the update's outcome unknown: the current offer is sent
    /// once more, freshly built, and the second answer is applied.
    #[test]
    fn a_504_media_update_is_offered_again_once() {
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n2 = Arc::clone(&n);
        let gw = MockGateway::start(move |req| {
            if req.path.ends_with("/media") {
                if n2.fetch_add(1, Ordering::SeqCst) == 0 {
                    (504, r#"{"error":"timeout"}"#.into())
                } else {
                    media_answer(5004)
                }
            } else {
                (200, r#"{"status":"active"}"#.into())
            }
        });
        let (mut engine, _recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(None, Duration::from_millis(1));
        insert_call(&engine, "c1", "tok-1");
        attach_media(&engine, "c1", "127.0.0.1:5004".parse().unwrap());
        engine.move_live_media();
        assert!(eventually(|| media_bodies(&gw).len() == 2));
        std::thread::sleep(Duration::from_millis(800));
        let bodies = media_bodies(&gw);
        assert_eq!(bodies.len(), 2, "one resend, no loop");
        assert!(bodies[1].contains(&format!("m=audio {} ", port_of(&engine, "c1"))));
    }

    /// 409 `superseded` is final: no resend.
    #[test]
    fn a_superseded_media_update_is_not_offered_again() {
        let gw = MockGateway::start(|req| {
            if req.path.ends_with("/media") {
                (409, r#"{"error":"superseded"}"#.into())
            } else {
                (200, r#"{"status":"active"}"#.into())
            }
        });
        let (mut engine, _recorder) = engine(&gw.base_url);
        engine.stun_probe = stun_answering(None, Duration::from_millis(1));
        insert_call(&engine, "c1", "tok-1");
        attach_media(&engine, "c1", "127.0.0.1:5004".parse().unwrap());
        engine.move_live_media();
        assert!(eventually(|| !media_bodies(&gw).is_empty()));
        std::thread::sleep(Duration::from_millis(900));
        assert_eq!(media_bodies(&gw).len(), 1);
    }

    /// A call answered before the app has set an audio bridge still sends
    /// RTP (silence) at once: the PBX drops a moved call that sends nothing.
    #[test]
    fn media_without_an_audio_bridge_still_sends_rtp() {
        let far = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let gw = MockGateway::start(|_| (200, "{}".into()));
        let (engine, _recorder) = engine(&gw.base_url);
        insert_call(&engine, "c1", "tok-1");
        attach_media(&engine, "c1", far.local_addr().unwrap());
        {
            let calls = engine.calls.lock().unwrap();
            engine.start_media(calls["c1"].media.as_ref(), "c1");
        }
        // The stream never pauses, so count for a bounded time.
        far.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let end = Instant::now() + Duration::from_millis(400);
        let mut buf = [0_u8; 2048];
        let mut packets = 0;
        while Instant::now() < end {
            if far.recv_from(&mut buf).is_ok() {
                packets += 1;
            }
        }
        assert!(packets >= 5, "{packets} packets");
    }
}
