//! Shared types for the mobile core, matching the UDL definitions.

/// Configuration for connecting to the push gateway.
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub base_url: String,
    pub api_key: String,
}

/// SIP account credentials.
#[derive(Debug, Clone)]
pub struct SipCredentials {
    pub username: String,
    pub password: String,
    pub domain: String,
    pub registrar: Option<String>,
    pub transport: String,
    pub port: u16,
    pub auth_username: Option<String>,
    pub display_name: String,
}

/// Device registration request.
#[derive(Debug, Clone)]
pub struct DeviceRegistration {
    pub platform: String,
    pub push_token: String,
    pub bundle_id: Option<String>,
    /// iOS only: the regular APNs device token (hex), for text-message alerts.
    pub alert_token: Option<String>,
    /// This build places a call itself when the PBX asks (click to call from
    /// another device). Sent as `originate` on every registration, including
    /// a push-token or alert-token refresh; the gateway then marks the device
    /// so the PBX may send it an originate request. Apps that handle the
    /// request set this to true.
    pub originate: bool,
    /// Hardware model shown to the user in the device list, e.g. "Pixel 8 Pro".
    /// The core sanitizes it before sending (printable ASCII, no `( ) ; ,`,
    /// at most 64 characters) and omits it when nothing is left, which keeps
    /// what the gateway has stored.
    pub device_model: Option<String>,
    /// App version, e.g. "1.4.2". Sanitized and omitted like `device_model`.
    pub app_version: Option<String>,
    pub sip: SipCredentials,
}

/// Response from device registration.
#[derive(Debug, Clone)]
pub struct DeviceRegistrationResponse {
    pub device_id: String,
    pub auth_token: String,
}

/// Incoming call offer from the gateway.
#[derive(Debug, Clone)]
pub struct CallOffer {
    pub call_token: String,
    pub caller_uri: String,
    pub caller_name: Option<String>,
    pub sdp_offer: String,
    /// The `X-Aria-Move` value when this INVITE is the PBX moving a call to
    /// this device; the app compares it with the move it requested.
    pub move_id: Option<String>,
    /// The `X-Aria-Hold-Return` value: the far party of a Hold for me wait is back.
    pub hold_return_id: Option<String>,
    /// The `X-Aria-Hold-Return-Name` value: who is back.
    pub hold_return_name: Option<String>,
    /// Set when this INVITE is the PBX asking the app to place a call
    /// (`x_aria_originate`). Accepting such an offer answers with inactive
    /// media. The marker alone never authorizes a dial: only
    /// `fetch_originate_refer` does.
    pub originate: Option<OriginateMarker>,
    /// Set when the INVITE carried `X-Aria-Returning`: the PBX is ringing
    /// the user's own call back to them. The caller is the far party.
    pub returning: Option<CallReturning>,
}

/// Why the PBX is ringing a call back to the user (`X-Aria-Returning`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallReturning {
    /// `move`: a call move failed and the old device was already gone.
    Move,
    /// A value this core does not know yet; still a call coming back.
    Other,
}

impl CallReturning {
    /// The reason for an `X-Aria-Returning` value, compared without regard
    /// to case or surrounding space; `None` when empty.
    pub fn from_header(value: &str) -> Option<Self> {
        let v = value.trim();
        if v.is_empty() {
            None
        } else if v.eq_ignore_ascii_case("move") {
            Some(Self::Move)
        } else {
            Some(Self::Other)
        }
    }
}

/// The PBX's originate request as the offer (and push) carry it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct OriginateMarker {
    /// The request's id (a lowercase UUID); the app dials at most once per id.
    pub id: String,
    /// The number to call: an optional `+` and 1 to 32 digits.
    pub to: String,
}

/// The target the gateway handed to the app after the PBX's REFER
/// (`originate_refer` in the call status). This, and only this, tells the
/// app to place the call.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct OriginateRefer {
    pub id: String,
    pub to: String,
}

impl OriginateMarker {
    /// Whether `id` is a hyphenated UUID and `to` an optional `+` and 1 to
    /// 32 ASCII digits, the gateway's own rule. Anything else is not acted on.
    pub(crate) fn is_well_formed(&self) -> bool {
        fn uuid(s: &str) -> bool {
            s.len() == 36
                && s.bytes().enumerate().all(|(i, b)| match i {
                    8 | 13 | 18 | 23 => b == b'-',
                    _ => b.is_ascii_hexdigit(),
                })
        }
        let digits = self.to.strip_prefix('+').unwrap_or(&self.to);
        uuid(&self.id)
            && (1..=32).contains(&digits.len())
            && digits.bytes().all(|b| b.is_ascii_digit())
    }

    /// Whether a status `originate_refer` is this request.
    pub(crate) fn matches(&self, refer: &OriginateRefer) -> bool {
        self.id.eq_ignore_ascii_case(&refer.id) && self.to == refer.to
    }
}

/// Current call state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallState {
    Idle,
    Incoming,
    Ringing,
    Connecting,
    Connected,
    OnHold,
    Ended,
    /// Outgoing placement. The far endpoint has not reported ringing yet.
    Dialing,
    /// Playing provisional audio from the far end. No capture or RTP send.
    EarlyMedia,
}

/// Call direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallDirection {
    Inbound,
    Outbound,
}

/// Why a call ended. Set only on the `Ended` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    /// This handset hung up.
    LocalHangup,
    /// The far end hung up (BYE).
    RemoteHangup,
    /// The caller hung up an incoming call before it was answered.
    CallerCancelled,
    /// An incoming call was answered on another device.
    AnsweredElsewhere,
    /// An incoming call was rejected.
    Rejected,
    /// The call was transferred away from this handset (blind or attended).
    Transferred,
    /// The call could not be set up: an outgoing call failed, or an accept
    /// had an unknown outcome.
    Failed,
    /// An outgoing call was hung up before it was answered.
    Cancelled,
    /// The PBX released this handset into a Hold for me wait; the far party is still on the line.
    HeldForYou,
    /// The call moved to another device of the same user ("Move here" or a
    /// pull there); it goes on without this handset.
    Moved,
    /// A call moved to this device was hung up by the PBX because this
    /// device sent no audio in time (`no_media`); the call stayed on the
    /// other device. Show "The other device didn't connect audio, so the
    /// call stayed here" on the device the call returned to.
    NoMedia,
}

impl EndReason {
    /// Map the gateway's `/status` `reason` for an ended call, or `fallback`
    /// when it is absent or unrecognized.
    pub fn from_gateway(reason: Option<&str>, fallback: EndReason) -> EndReason {
        match reason {
            Some("transferred") => EndReason::Transferred,
            Some("bye_from_remote" | "bye") => EndReason::RemoteHangup,
            Some("cancelled") => EndReason::CallerCancelled,
            Some("rejected" | "declined") => EndReason::Rejected,
            Some("answered_elsewhere") => EndReason::AnsweredElsewhere,
            Some("no_ack" | "gateway_lost") => EndReason::Failed,
            Some("held_for_you") => EndReason::HeldForYou,
            Some("moved") => EndReason::Moved,
            Some("no_media") => EndReason::NoMedia,
            _ => fallback,
        }
    }
}

/// Why the PBX canceled an incoming call that rang here, as the gateway
/// reports it (`cancel_reason` in `/status`, from the CANCEL's RFC 3326
/// `Reason`). Only on the `Ended` of an unanswered incoming call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelReason {
    /// `answered_elsewhere` (`SIP;cause=200`): another device or person
    /// answered. Not a missed call; `end_reason` is `AnsweredElsewhere`.
    AnsweredElsewhere,
    /// `round_ended` (`SIP;cause=480`): one 30 s round of a call coming back
    /// (`returning`) timed out and the PBX rings it again. File one missed
    /// call for the rounds, not one per round.
    RoundEnded,
}

impl CancelReason {
    /// The reason for the gateway's `cancel_reason`, compared without regard
    /// to case or surrounding space; `None` for anything else.
    pub fn from_gateway(value: Option<&str>) -> Option<Self> {
        let v = value?.trim();
        if v.eq_ignore_ascii_case("answered_elsewhere") {
            Some(Self::AnsweredElsewhere)
        } else if v.eq_ignore_ascii_case("round_ended") {
            Some(Self::RoundEnded)
        } else {
            None
        }
    }
}

/// Information about an active call.
#[derive(Debug, Clone)]
pub struct CallInfo {
    pub call_id: String,
    pub remote_uri: String,
    pub remote_name: Option<String>,
    pub state: CallState,
    pub direction: CallDirection,
    pub muted: bool,
    pub on_hold: bool,
    pub duration_secs: u64,
    /// Why the call ended; set only when `state` is `Ended`.
    pub end_reason: Option<EndReason>,
    /// Mixed into a local three-way conference with the other live call
    /// (`conference_merge`).
    pub in_conference: bool,
    /// This call is being recorded (`start_recording`).
    pub recording: bool,
    /// The negotiated audio codec by its SDP name (`PCMU`, `PCMA`, `opus`,
    /// `G729`), once the call has media.
    pub codec: Option<String>,
    /// Call audio is SRTP-encrypted to the PBX, as actually negotiated (not
    /// as configured). False until `Connected`, and on any call where the
    /// far side declined SRTP; see "Media encryption" in the README.
    pub encrypted: bool,
    /// On the `Ended` of an unanswered incoming call the PBX canceled: why,
    /// when the gateway said. `None` otherwise (the caller gave up).
    pub cancel_reason: Option<CancelReason>,
}

/// Audio codec selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCodec {
    Pcmu,
    Pcma,
    Opus,
    G729,
    G722,
}

impl AudioCodec {
    pub fn to_rtp_codec(self) -> rtp_engine::CodecType {
        match self {
            AudioCodec::Pcmu => rtp_engine::CodecType::Pcmu,
            AudioCodec::Pcma => rtp_engine::CodecType::Pcma,
            AudioCodec::Opus => rtp_engine::CodecType::Opus,
            AudioCodec::G729 => rtp_engine::CodecType::G729,
            AudioCodec::G722 => rtp_engine::CodecType::G722,
        }
    }

    pub fn payload_type(self) -> u8 {
        self.to_rtp_codec().payload_type()
    }

    pub fn name(self) -> &'static str {
        self.to_rtp_codec().name()
    }

    /// Timestamp, jitter and SDP clock. G.722 uses 8 kHz on the wire.
    pub fn clock_rate(self) -> u32 {
        self.to_rtp_codec().clock_rate()
    }

    /// Samples handed to audio devices, recordings and the mixer.
    pub fn pcm_rate(self) -> u32 {
        self.to_rtp_codec().pcm_rate()
    }
}

/// RTP media statistics.
#[derive(Debug, Clone, Default)]
pub struct MediaStats {
    pub packets_sent: u64,
    pub packets_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub jitter_ms: f64,
    pub packet_loss: u32,
    pub rtt_ms: f64,
}

/// The good/fair/poor rating of a call's audio, from its estimated MOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallQuality {
    /// On hold, or too little audio yet to judge.
    Unknown,
    Good,
    Fair,
    Poor,
}

/// Live quality figures of one call; see `call_stats` in the UDL.
#[derive(Debug, Clone, PartialEq)]
pub struct CallStats {
    pub call_id: String,
    pub codec: String,
    pub clock_rate: u32,
    pub encrypted: bool,
    pub on_hold: bool,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packets_expected: u64,
    pub packets_lost: u64,
    pub loss_percent: f64,
    pub recent_loss_percent: f64,
    pub jitter_ms: f64,
    pub sent_per_second: Option<f64>,
    pub received_per_second: Option<f64>,
    pub mic_gaps: u64,
    pub ms_since_last_packet: Option<u64>,
    pub rtt_ms: Option<f64>,
    pub remote_address: String,
    pub local_port: u16,
    pub mos: Option<f64>,
    pub quality: CallQuality,
    pub late_sends: u64,
    pub cpu_percent: Option<f64>,
    pub heavy_load: bool,
}

/// Push notification payload.
#[derive(Debug, Clone)]
pub struct PushCallPayload {
    pub call_token: String,
    pub caller_uri: String,
    pub caller_name: Option<String>,
    pub gateway_url: String,
}

/// Response from call status polling.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct CallStatusResponse {
    pub status: String,
    /// Reason the call ended (if status == "ended"). Like every optional
    /// field here, a value of the wrong type is read as absent rather than
    /// making the whole status unreadable.
    #[serde(default, deserialize_with = "lenient_string")]
    pub reason: Option<String>,
    /// On an active call after a transfer was accepted: "pending"
    /// while the PBX works on it, "failed" when its NOTIFY reported a
    /// failure. Absent on a gateway that does not report transfer outcomes.
    #[serde(default, deserialize_with = "lenient_string")]
    pub transfer: Option<String>,
    /// The SIP status of a failed transfer.
    #[serde(default, deserialize_with = "lenient_u16")]
    pub transfer_code: Option<u16>,
    /// The call the PBX asked the app to place, once its REFER was accepted.
    /// On `active`, and kept on `ended` for a while.
    #[serde(default)]
    pub originate_refer: Option<OriginateRefer>,
    /// With `"reason": "cancelled"`: why the PBX canceled the ringing call
    /// (`answered_elsewhere`, `round_ended`). Absent from older gateways and
    /// when the CANCEL gave no reason. Only a label, so a value that is not a
    /// string is dropped rather than making the whole status unreadable.
    #[serde(default, deserialize_with = "lenient_string")]
    pub cancel_reason: Option<String>,
}

/// An optional number field read leniently: anything but a whole number that
/// fits in a `u16` is `None`.
pub(crate) fn lenient_u16<'de, D>(deserializer: D) -> Result<Option<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    Ok(serde_json::Value::deserialize(deserializer)?
        .as_u64()
        .and_then(|n| u16::try_from(n).ok()))
}

/// An optional string field read leniently: anything but a string is `None`.
pub(crate) fn lenient_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    Ok(match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(s) => Some(s),
        _ => None,
    })
}

impl CallStatusResponse {
    /// Why an unanswered incoming call ended, and the CANCEL's reason: a
    /// call answered elsewhere is `AnsweredElsewhere`, not `CallerCancelled`.
    pub fn incoming_end(&self) -> (EndReason, Option<CancelReason>) {
        let cancel = if self.reason.as_deref() == Some("cancelled") {
            CancelReason::from_gateway(self.cancel_reason.as_deref())
        } else {
            None
        };
        let reason = match cancel {
            Some(CancelReason::AnsweredElsewhere) => EndReason::AnsweredElsewhere,
            _ => EndReason::from_gateway(self.reason.as_deref(), EndReason::CallerCancelled),
        };
        (reason, cancel)
    }
}

/// Errors from the mobile engine.
#[derive(Debug, thiserror::Error)]
pub enum MobileError {
    #[error("Network error")]
    NetworkError,
    #[error("Authentication error")]
    AuthenticationError,
    #[error("Registration failed")]
    RegistrationFailed,
    /// The message says why, for example the SIP status of a failed
    /// transfer. It reaches the app as the error's message.
    #[error("Call failed: {0}")]
    CallFailed(String),
    #[error("Media error")]
    MediaError,
    #[error("Invalid state")]
    InvalidState,
    #[error("Gateway error")]
    GatewayError,
    #[error("Timeout")]
    Timeout,
    #[error("Invalid target")]
    InvalidTarget,
    #[error("Cancelled")]
    Cancelled,
    /// An attended transfer between two calls the gateway or PBX cannot
    /// join (`409 unsupported_by_pbx`; older PBX releases join only a call
    /// this phone received with one it placed).
    #[error("Transfer unsupported: the PBX cannot join these two calls")]
    TransferUnsupported,
    /// `pull_call`: no such call to pull on the node the INVITE reached
    /// (SIP 404). The app falls back to the move API.
    #[error("Nothing to pull: the PBX has no such call here")]
    NothingToPull,
    /// `pull_call`: a transfer or another move of the call is under way
    /// (SIP 491).
    #[error("Pull busy: the call is being transferred or moved")]
    PullBusy,
}

impl From<reqwest::Error> for MobileError {
    fn from(e: reqwest::Error) -> Self {
        log::error!("HTTP error: {}", e);
        if e.is_timeout() {
            MobileError::Timeout
        } else {
            MobileError::NetworkError
        }
    }
}

// ── On-device AI (mirrors the `Ai*` dictionaries in aria_mobile.udl) ─────────

/// One model the user can install.
#[derive(Debug, Clone)]
pub struct AiModel {
    pub id: String,
    pub display_name: String,
    pub kind: String,
    pub size_bytes: u64,
    pub available: bool,
    pub unavailable_reason: Option<String>,
    pub installed: bool,
}

/// Progress of a model download. Polled, not pushed.
#[derive(Debug, Clone)]
pub struct AiDownloadProgress {
    pub model_id: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub state: String,
    pub error: Option<String>,
}

/// One utterance in a transcript.
#[derive(Debug, Clone)]
pub struct AiTranscriptSegment {
    pub speaker: String,
    pub start_ms: u32,
    pub end_ms: u32,
    pub text: String,
}

/// The finished result for one call.
#[derive(Debug, Clone)]
pub struct AiCallInsight {
    pub call_id: String,
    pub created_at: i64,
    pub duration_secs: u32,
    pub segments: Vec<AiTranscriptSegment>,
    pub language: Option<String>,
    pub summary_headline: Option<String>,
    pub summary_points: Vec<String>,
    pub status: String,
}

/// A stored insight in list form: enough for a history row, without carrying
/// the transcript text until something actually opens it.
#[derive(Debug, Clone)]
pub struct AiInsightSummary {
    pub call_id: String,
    pub created_at: i64,
    pub duration_secs: u32,
    pub status: String,
}
