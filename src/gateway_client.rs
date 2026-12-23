//! HTTP client for the Aria push gateway REST API.
//!
//! When the gateway base URL contains a domain name, the client resolves it
//! via DNS SRV records before connecting. If the primary server fails, it
//! automatically tries the next target in the SRV priority list.

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::dns;
use crate::provision;
use crate::types::*;

/// Maximum size of a gateway JSON response we will buffer. Gateway payloads are
/// small (tokens, SDP, call metadata); anything larger is treated as hostile.
/// Bounding this prevents a malicious or MITM'd gateway from OOM-ing the app by
/// streaming an unbounded body.
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Read and deserialize a JSON response body, aborting if it exceeds
/// [`MAX_RESPONSE_BYTES`]. Rejects up front on an oversized declared
/// `Content-Length`, and also streams the body so a chunked response with no
/// (or a lying) `Content-Length` is capped as it arrives rather than after the
/// whole thing is buffered.
async fn read_json_capped<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, MobileError> {
    if let Some(len) = resp.content_length() {
        if len > MAX_RESPONSE_BYTES as u64 {
            log::warn!("gateway response declared {len} bytes, exceeds cap; rejecting");
            return Err(MobileError::GatewayError);
        }
    }

    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| MobileError::NetworkError)?;
        if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
            log::warn!("gateway response exceeded {MAX_RESPONSE_BYTES} byte cap; aborting");
            return Err(MobileError::GatewayError);
        }
        buf.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&buf).map_err(|_| MobileError::GatewayError)
}

/// The error for a failed gateway response: `AuthenticationError` when the
/// gateway rejected the bearer token (401), otherwise `otherwise`.
///
/// A 401 always means the token is missing, expired or revoked, and the app
/// must fetch a new one from the PBX, so every route reports it the same way.
fn status_error(status: reqwest::StatusCode, otherwise: MobileError) -> MobileError {
    if status == reqwest::StatusCode::UNAUTHORIZED {
        MobileError::AuthenticationError
    } else {
        otherwise
    }
}

/// Why a call offer could not be fetched.
#[derive(Debug)]
pub(crate) enum OfferError {
    /// No gateway instance has the offer (HTTP 404 from the last one asked).
    NotFound,
    Other(MobileError),
}

impl OfferError {
    /// The error `get_call_offer` has always reported.
    pub(crate) fn into_mobile(self) -> MobileError {
        match self {
            Self::NotFound => MobileError::CallFailed("no call offer (HTTP 404 Not Found)".into()),
            Self::Other(e) => e,
        }
    }
}

/// A route's HTTP client, shared by every clone of the route so that
/// [`GatewayClient::reset_connections`] replaces it for all of them.
type ClientSlot = Arc<RwLock<reqwest::Client>>;

pub struct GatewayClient {
    base_url: String,
    /// The client of routes to the base URL (no SRV).
    http: ClientSlot,
    /// Resolved gateway failover targets from SRV lookup, ordered by priority.
    /// First entry is the primary; rest are failover targets.
    ///
    /// Each keeps the **original gateway hostname** as its URL host so TLS SNI
    /// and certificate validation are performed against the domain, while its
    /// client is pinned so the connection goes to the resolved IP address.
    /// Building the URL as `https://<ip>:<port>` instead makes rustls reject
    /// the certificate on a hostname mismatch, which broke HTTPS failover.
    resolved_targets: RwLock<Vec<Route>>,
    /// The instance holding this device's registration. New calls, offers
    /// and heartbeats go there first: an instance only places calls for, and
    /// pushes, devices registered on it.
    registered: RwLock<Option<Route>>,
    /// Timeouts and retries of `update_media`; a field so tests can shorten
    /// them.
    media_update: RwLock<MediaUpdateTiming>,
    hangup_retry: RwLock<HangupRetry>,
    status_timeouts: RwLock<StatusTimeouts>,
}

/// How `update_media` fails fast and retries; see [`GatewayClient::update_media`].
#[derive(Debug, Clone, Copy)]
pub struct MediaUpdateTiming {
    /// To set up a new connection.
    pub connect: Duration,
    /// For one attempt, connection included.
    pub total: Duration,
    /// Attempts in all.
    pub attempts: u32,
    /// Before the second attempt; doubled before each later one.
    pub backoff: Duration,
}

impl Default for MediaUpdateTiming {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(2),
            // Longer than the gateway may take: it waits for a pending
            // accept, then retransmits the re-INVITE for up to 8 s.
            total: Duration::from_secs(12),
            attempts: 3,
            backoff: Duration::from_millis(250),
        }
    }
}

/// `host:port` of a URL (the URL itself if it does not parse).
fn authority_of(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) => match (u.host_str(), u.port_or_known_default()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            _ => url.to_string(),
        },
        Err(_) => url.to_string(),
    }
}

/// How a device heartbeat went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeartbeatOutcome {
    /// The instance re-registered the device's SIP binding.
    Ok,
    /// The instance does not know the device (404/410): register again.
    UnknownDevice,
    /// The token was refused (401).
    Unauthorized,
    /// The instance could not be connected to: it is down or unreachable.
    Unreachable,
    /// Anything else (a timeout, a 5xx).
    Failed(String),
}

/// Progress is local to one placement. Never log the provisional SDP.
pub(crate) enum CallProgress {
    Ringing,
    Early(String),
    Redial { plain: bool },
}

#[derive(Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum CallLine {
    Progress {
        sip_status: u16,
        sdp: Option<String>,
    },
    Answered {
        call_token: String,
        sdp_answer: String,
    },
    Failed {
        http_status: u16,
        error: Option<String>,
        sip_status: Option<u16>,
    },
}

/// Read one answered/failed record and at most a bounded amount of progress.
/// An HTTP read error after delivery cannot justify another INVITE.
async fn read_call_stream(
    response: reqwest::Response,
    pull: bool,
    progress: &tokio::sync::mpsc::Sender<CallProgress>,
) -> Result<(String, String), MakeCallFailure> {
    const MAX_LINE: usize = 128 * 1024;
    let mut stream = response.bytes_stream();
    let mut buffer = Vec::new();
    let mut total = 0;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| MobileError::NetworkError)?;
        if chunk.len() > MAX_RESPONSE_BYTES - total {
            return Err(MobileError::GatewayError.into());
        }
        total += chunk.len();
        for piece in chunk.split_inclusive(|b| *b == b'\n') {
            if piece.len() > MAX_LINE - buffer.len() {
                return Err(MobileError::GatewayError.into());
            }
            buffer.extend_from_slice(piece);
            if !buffer.ends_with(b"\n") {
                continue;
            }
            let line = serde_json::from_slice::<CallLine>(&buffer)
                .map_err(|_| MobileError::GatewayError)?;
            buffer.clear();
            match line {
                CallLine::Progress {
                    sip_status: 180 | 183,
                    sdp,
                } => {
                    let update = sdp
                        .filter(|body| !body.trim().is_empty())
                        .map_or(CallProgress::Ringing, CallProgress::Early);
                    // A cancelled placement can still need the terminal answer
                    // to hang up a crossed 200 OK. Keep reading in that case.
                    let _ = progress.send(update).await;
                }
                CallLine::Progress { .. } => {}
                CallLine::Answered {
                    call_token,
                    sdp_answer,
                } => {
                    if call_token.is_empty() {
                        return Err(MobileError::GatewayError.into());
                    }
                    return Ok((call_token, sdp_answer));
                }
                CallLine::Failed {
                    http_status: 409,
                    error,
                    ..
                } => {
                    return Err(if error.as_deref() == Some("cancelled") {
                        MobileError::Cancelled
                    } else {
                        MobileError::GatewayError
                    }
                    .into());
                }
                CallLine::Failed {
                    http_status,
                    error,
                    sip_status,
                } => {
                    if http_status == 502 {
                        if (SipErrorBody { error, sip_status }).media_not_acceptable() {
                            return Err(MakeCallFailure::MediaNotAcceptable);
                        }
                        if let Some(reason) = sip_status.filter(|_| pull).and_then(pull_refusal) {
                            return Err(reason.into());
                        }
                    }
                    return Err(MobileError::CallFailed(format!(
                        "the call did not connect (HTTP {http_status})"
                    ))
                    .into());
                }
            }
        }
    }
    Err(MobileError::GatewayError.into())
}

/// Why `POST /v1/calls` failed.
#[derive(Debug)]
pub enum MakeCallFailure {
    /// The instance could not be connected to, so the request was never
    /// delivered and may be sent elsewhere.
    NotDelivered,
    /// The PBX refused the offered media with 488 Not Acceptable Here,
    /// reported by the gateway as 502 `{"error":"media_not_acceptable"}`
    /// (or any error body with `"sip_status":488`). A gateway that does not
    /// say why gives a bare 502, which is [`Self::Error`].
    MediaNotAcceptable,
    /// Anything else.
    Error(MobileError),
}

impl MakeCallFailure {
    /// The error the app sees.
    pub fn into_error(self) -> MobileError {
        match self {
            Self::NotDelivered => MobileError::NetworkError,
            Self::MediaNotAcceptable => {
                MobileError::CallFailed("the PBX refused the call's media (SIP 488)".into())
            }
            Self::Error(e) => e,
        }
    }
}

impl From<MobileError> for MakeCallFailure {
    fn from(e: MobileError) -> Self {
        Self::Error(e)
    }
}

/// Timeout of a `/health` probe.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(3);

/// Build a failover URL that keeps `domain` as the host (so TLS validates
/// against it) using the target `port`. The port is omitted when it is the
/// scheme default, mirroring how the base URL is normally written.
fn build_target_url(scheme: &str, domain: &str, port: u16, path_prefix: &str) -> String {
    let is_tls = scheme == "https";
    let host_port = if (is_tls && port == 443) || (!is_tls && port == 80) {
        domain.to_string()
    } else {
        format!("{domain}:{port}")
    };
    format!("{scheme}://{host_port}{path_prefix}")
}

#[derive(Serialize)]
struct RegisterDeviceRequest {
    platform: String,
    push_token: String,
    bundle_id: Option<String>,
    alert_token: Option<String>,
    originate: bool,
    sip_username: String,
    sip_password: String,
    sip_domain: String,
    sip_registrar: Option<String>,
    sip_transport: String,
    sip_port: u16,
    sip_auth_username: Option<String>,
    sip_display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_version: Option<String>,
}

/// Longest `device_model` / `app_version` the gateway accepts.
const DEVICE_FIELD_MAX: usize = 64;

/// Make an app-supplied `device_model` or `app_version` acceptable to the
/// gateway (`POST /v1/devices`): every character outside printable ASCII, and
/// each of `( ) ; , \ "`, becomes a space; runs of spaces collapse; the result is
/// trimmed and cut to 64 characters. `None` when nothing is left.
pub(crate) fn sanitize_device_field(raw: Option<&str>) -> Option<String> {
    let mut out = String::new();
    for c in raw?.chars() {
        let ok =
            matches!(c, '\u{20}'..='\u{7e}') && !matches!(c, '(' | ')' | ';' | ',' | '\\' | '"');
        let c = if ok { c } else { ' ' };
        if c == ' ' && (out.is_empty() || out.ends_with(' ')) {
            continue;
        }
        out.push(c);
    }
    // Everything left is ASCII, so cutting at a byte index is a char boundary.
    out.truncate(DEVICE_FIELD_MAX);
    let out = out.trim_end();
    if out.is_empty() {
        None
    } else {
        Some(out.to_string())
    }
}

/// True when a 400 body is the gateway's `{"error":"invalid_field"}`.
fn is_invalid_field(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str().map(str::to_owned)))
        .as_deref()
        == Some("invalid_field")
}

#[derive(Deserialize)]
struct RegisterDeviceResponse {
    device_id: String,
    #[allow(dead_code)]
    status: String,
}

#[derive(Deserialize)]
struct GatewayCallOffer {
    call_token: String,
    caller_uri: String,
    caller_name: Option<String>,
    sdp_offer: String,
    /// The INVITE's `X-Aria-Move` header, when the gateway passes it on.
    #[serde(default)]
    x_aria_move: Option<String>,
    /// The INVITE's `X-Aria-Hold-Return` header, when the gateway passes it on.
    #[serde(default)]
    x_aria_hold_return: Option<String>,
    /// The INVITE's `X-Aria-Hold-Return-Name` header.
    #[serde(default)]
    x_aria_hold_return_name: Option<String>,
    /// The INVITE's `X-Aria-Originate` marker: the PBX asks the app to
    /// place a call.
    #[serde(default)]
    x_aria_originate: Option<OriginateMarker>,
    /// The INVITE's `X-Aria-Returning` header (`move`): the PBX is ringing
    /// the user's own call back to them. Only a label, so a value that is
    /// not a string is dropped rather than failing the whole offer.
    #[serde(default, deserialize_with = "lenient_string")]
    x_aria_returning: Option<String>,
}

/// Whether the offer carried an originate marker that is not well formed.
/// `offer_from` drops such a marker, so the offer would look like an
/// ordinary call; the caller of `get_call_offer` must refuse it instead.
fn has_malformed_originate(body: &GatewayCallOffer) -> bool {
    body.x_aria_originate
        .as_ref()
        .is_some_and(|m| !m.is_well_formed())
}

fn offer_from(body: GatewayCallOffer) -> CallOffer {
    CallOffer {
        call_token: body.call_token,
        caller_uri: body.caller_uri,
        caller_name: body.caller_name,
        sdp_offer: body.sdp_offer,
        move_id: body.x_aria_move.filter(|m| !m.is_empty()),
        hold_return_id: body.x_aria_hold_return.filter(|v| !v.is_empty()),
        hold_return_name: body
            .x_aria_hold_return_name
            .map(|n| provision::clean_text(&n, 64))
            .filter(|n| !n.is_empty()),
        originate: body.x_aria_originate.filter(|m| {
            let ok = m.is_well_formed();
            if !ok {
                log::warn!("Ignoring a malformed originate marker on the call offer");
            }
            ok
        }),
        returning: body
            .x_aria_returning
            .as_deref()
            .and_then(CallReturning::from_header),
    }
}

#[derive(Serialize)]
struct AcceptCallRequest {
    sdp_answer: String,
}

#[derive(Serialize)]
struct MakeCallRequest {
    destination_uri: String,
    sdp_offer: String,
    sip_username: String,
    sip_password: String,
    sip_domain: String,
    sip_registrar: Option<String>,
    sip_transport: String,
    sip_port: u16,
    sip_auth_username: Option<String>,
    sip_display_name: String,
    /// Our reference for the call, so it can be cancelled while it rings,
    /// before the gateway has assigned a call token.
    client_ref: String,
    /// The call to pull to this device, for a call to `*11`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pull: Option<String>,
}

/// The JSON body of a gateway error response.
#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

/// A gateway error body that may say which SIP final response caused it.
#[derive(Deserialize, Default)]
struct SipErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    sip_status: Option<u16>,
}

/// What a pull's SIP refusal means to the app (aria-cloud-pbx
/// docs/call-move.md): 404 (or 481) is "no such call here", which a call on
/// the other node of a cluster also gets, so the app falls back to the move
/// API; 491 is a transfer or another move under way, worth one more try.
/// Anything else stays an ordinary failed call.
pub(crate) fn pull_refusal(sip_status: u16) -> Option<MobileError> {
    match sip_status {
        404 | 481 => Some(MobileError::NothingToPull),
        491 => Some(MobileError::PullBusy),
        403 => Some(MobileError::CallFailed(
            "the call belongs to someone else (SIP 403)".into(),
        )),
        400 => Some(MobileError::CallFailed(
            "the PBX did not take the call id (SIP 400)".into(),
        )),
        _ => None,
    }
}

impl SipErrorBody {
    fn media_not_acceptable(&self) -> bool {
        self.error.as_deref() == Some("media_not_acceptable") || self.sip_status == Some(488)
    }
}

#[derive(Serialize)]
struct CancelCallRequest<'a> {
    client_ref: &'a str,
}

#[derive(Serialize)]
struct TransferCallRequest<'a> {
    target: &'a str,
}

/// The body of an attended transfer: the token of the other call.
#[derive(Serialize)]
struct AttendedTransferRequest<'a> {
    replaces: &'a str,
}

#[derive(Deserialize)]
struct MakeCallResponse {
    call_token: String,
    sdp_answer: String,
}

/// Enforce TLS on the gateway base URL to protect the SIP password and JWT
/// bearer token in transit. A `http://` URL to a non-loopback host is upgraded
/// to `https://` (an on-path attacker on a cleartext link could otherwise
/// capture full account credentials). Cleartext is tolerated only for local
/// development against loopback / `.local` hosts.
fn enforce_https(base_url: String) -> String {
    if let Some(rest) = base_url.strip_prefix("http://") {
        // Take the authority, then drop any userinfo before reading the host.
        //
        // Splitting straight on ':' treated "localhost:80@evil.example.com" as
        // the host "localhost", so the loopback exemption applied and the URL
        // was left cleartext — while reqwest's WHATWG parser resolves the real
        // host as evil.example.com. base_url comes from the PBX's device
        // registration response, and the bodies sent to it carry the SIP
        // password in the clear, so this handed an attacker those credentials
        // over plain HTTP.
        let authority = rest.split('/').next().unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or("");
        let host = host_port.split(':').next().unwrap_or("");
        let is_local =
            host == "localhost" || host == "127.0.0.1" || host == "::1" || host.ends_with(".local");
        // Userinfo has no business in a gateway URL; if it is present, do not
        // grant the exemption whatever the host looks like.
        let has_userinfo = authority.contains('@');
        if !is_local || has_userinfo {
            log::warn!(
                "Gateway base_url used cleartext http://; upgrading to https:// to protect credentials"
            );
            return format!("https://{rest}");
        }
    }
    base_url
}

/// One gateway instance: the base URL requests to it use, and a client that
/// connects to it.
///
/// For an SRV target the URL keeps the gateway's domain (so TLS validates
/// against it) while the client is pinned to the resolved address. Calls live
/// on one gateway instance, so everything about a call after it is placed or
/// offered (accept, reject, cancel, status, hangup, transfer) is sent on the
/// route that placed or offered it, never re-chosen.
#[derive(Clone)]
pub struct Route {
    url: String,
    client: ClientSlot,
    /// The gateway domain and the address it is pinned to (an SRV target),
    /// to build a fresh client the same way.
    pin: Option<(String, std::net::SocketAddr)>,
    /// Which instance this is: the SRV target `host:port` (several routes
    /// share one URL, since each keeps the gateway's domain), or the base
    /// URL's authority when there is no SRV.
    target: String,
}

impl std::fmt::Debug for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Route")
            .field(&self.url)
            .field(&self.target)
            .finish()
    }
}

impl Route {
    /// Whether both name the same gateway instance.
    pub fn same(&self, other: &Route) -> bool {
        self.url == other.url && self.target == other.target
    }

    /// The instance, as `host:port`.
    pub fn target(&self) -> &str {
        &self.target
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.url.trim_end_matches('/'), path)
    }

    /// This route's (pooled) HTTP client.
    fn client(&self) -> reqwest::Client {
        self.client
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// A client of its own for one request: no pooled connection, which may
    /// be dead after a network change, and short timeouts.
    fn fresh_client(&self, timing: &MediaUpdateTiming) -> reqwest::Client {
        let mut builder = reqwest::Client::builder()
            .use_preconfigured_tls(crate::tls::client_config())
            .connect_timeout(timing.connect)
            .timeout(timing.total)
            .pool_max_idle_per_host(0)
            .redirect(reqwest::redirect::Policy::none());
        if let Some((domain, addr)) = &self.pin {
            builder = builder.resolve(domain, *addr);
        }
        builder.build().unwrap_or_else(|e| {
            log::warn!("Could not build a fresh HTTP client ({e}); using the pooled one");
            self.client()
        })
    }

    /// The base URL this route sends to.
    #[allow(dead_code)]
    pub fn base_url(&self) -> &str {
        &self.url
    }
}

/// How one `update_media` attempt failed.
enum MediaUpdateFailure {
    /// Worth another attempt.
    Retry(MobileError),
    Final(MobileError),
}

/// Where `make_call` places a call, and how it reports the attempt.
pub struct Placement<'a> {
    /// Sent with the call so it can be cancelled before it has a token.
    pub client_ref: &'a str,
    /// Set to each route before the request is sent on it, so a cancel
    /// issued while the request is in flight goes to the instance ringing
    /// the call.
    pub attempt: &'a std::sync::Mutex<Option<Route>>,
    /// Place the call on this route only, with no failover: if it cannot be
    /// reached the call fails. `None` tries every route in turn.
    pub pin: Option<&'a Route>,
    /// Pull this call of the user's to this device (`pull` in the request,
    /// `X-Aria-Pull` on the INVITE); see `pull_call`.
    pub pull: Option<&'a str>,
}

impl<'a> Placement<'a> {
    /// A placement on any route, failing over on connect errors.
    #[cfg(test)]
    pub fn any(client_ref: &'a str, attempt: &'a std::sync::Mutex<Option<Route>>) -> Self {
        Self {
            client_ref,
            attempt,
            pin: None,
            pull: None,
        }
    }
}

/// How long `POST /v1/calls` may take. Longer than the gateway's 30 s INVITE
/// timeout, so the gateway, not the client, decides that an unanswered call
/// has failed; a client that gave up first would orphan a call answered at
/// the last moment.
const MAKE_CALL_TIMEOUT: Duration = Duration::from_secs(45);

/// How long a hangup request may take. It runs in the background after the
/// call has already ended locally, so it must not hang around.
pub const HANGUP_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a call status poll may take.
#[derive(Debug, Clone, Copy)]
pub struct StatusTimeouts {
    /// The watch on a connected call. Short, so that a gateway whose packets
    /// vanish is noticed, and a call it can no longer report on is judged by
    /// its media, within seconds.
    pub connected: Duration,
    /// Every other poll (a ringing call, a transfer), which has no media to
    /// judge by and only loses by giving up on a slow answer.
    pub other: Duration,
}

impl Default for StatusTimeouts {
    fn default() -> Self {
        Self {
            connected: Duration::from_secs(5),
            other: Duration::from_secs(12),
        }
    }
}

/// How a hangup that could not reach its gateway is tried again: after
/// `first`, doubling to `max`, until `give_up` has passed. The PBX does not
/// end a call by itself while the other party stays on the line.
#[derive(Debug, Clone, Copy)]
pub struct HangupRetry {
    pub first: Duration,
    pub max: Duration,
    pub give_up: Duration,
}

impl Default for HangupRetry {
    fn default() -> Self {
        Self {
            first: Duration::from_secs(1),
            max: Duration::from_secs(60),
            give_up: Duration::from_secs(600),
        }
    }
}

/// A heartbeat that is not answered by now means the path is dead (a
/// half-open socket after a network change): fail it and try elsewhere.
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout for every other request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

impl GatewayClient {
    pub fn new(base_url: String) -> Self {
        Self {
            base_url: enforce_https(base_url),
            http: Arc::new(RwLock::new(Self::build_client())),
            resolved_targets: RwLock::new(Vec::new()),
            registered: RwLock::new(None),
            media_update: RwLock::new(MediaUpdateTiming::default()),
            hangup_retry: RwLock::new(HangupRetry::default()),
            status_timeouts: RwLock::new(StatusTimeouts::default()),
        }
    }

    fn build_client() -> reqwest::Client {
        reqwest::Client::builder()
            .use_preconfigured_tls(crate::tls::client_config())
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("Failed to create HTTP client")
    }

    /// Drop every pooled connection, after a network change: one opened
    /// over the old network can be dead without having been closed, and a
    /// request sent on it waits out its whole timeout. Each route gets a new
    /// client; requests already in flight finish on the old one.
    pub fn reset_connections(&self) {
        *self
            .http
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Self::build_client();
        for route in self
            .resolved_targets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            if let Some((domain, addr)) = &route.pin {
                *route
                    .client
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Self::build_pinned_client(domain, *addr);
            }
        }
        log::info!("Gateway connections reset after a network change");
    }

    pub fn status_timeouts(&self) -> StatusTimeouts {
        *self
            .status_timeouts
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Shorten the status poll timeouts (tests).
    #[cfg(test)]
    pub fn set_status_timeouts(&self, timeouts: StatusTimeouts) {
        *self.status_timeouts.write().unwrap() = timeouts;
    }

    pub fn hangup_retry(&self) -> HangupRetry {
        *self
            .hangup_retry
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Shorten the hangup retries (tests).
    #[cfg(test)]
    pub fn set_hangup_retry(&self, retry: HangupRetry) {
        *self.hangup_retry.write().unwrap() = retry;
    }

    /// Shorten `update_media`'s timeouts and backoff (tests).
    #[cfg(test)]
    pub fn set_media_update_timing(&self, timing: MediaUpdateTiming) {
        *self.media_update.write().unwrap() = timing;
    }

    /// Build an HTTP client pinned so that `domain` resolves to `addr`. This
    /// lets us connect to a specific SRV-resolved IP while TLS still validates
    /// the certificate against the original hostname (SNI + cert SANs).
    fn build_pinned_client(domain: &str, addr: std::net::SocketAddr) -> reqwest::Client {
        reqwest::Client::builder()
            .use_preconfigured_tls(crate::tls::client_config())
            .timeout(REQUEST_TIMEOUT)
            // Never follow a redirect: a 307/308 would re-send the body,
            // SIP password included, to wherever it points, cleartext
            // `http://` too. The gateway never redirects.
            .redirect(reqwest::redirect::Policy::none())
            .resolve(domain, addr)
            .build()
            .expect("Failed to create pinned HTTP client")
    }

    /// The routes to try, in priority order: the SRV targets when resolved,
    /// otherwise the base URL alone.
    pub fn routes(&self) -> Vec<Route> {
        let mut routes = self.srv_routes();
        if let Some(reg) = self.registered_route() {
            if let Some(i) = routes.iter().position(|r| r.same(&reg)) {
                let r = routes.remove(i);
                routes.insert(0, r);
            }
        }
        routes
    }

    /// The routes in SRV order (the first is the preferred instance).
    pub fn srv_routes(&self) -> Vec<Route> {
        let resolved = self
            .resolved_targets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if resolved.is_empty() {
            vec![self.primary_route()]
        } else {
            resolved.clone()
        }
    }

    /// The instance holding the device registration, if any.
    pub fn registered_route(&self) -> Option<Route> {
        self.registered
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn set_registered_route(&self, route: Option<Route>) {
        *self
            .registered
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = route;
    }

    /// After a new SRV answer: point the registration at the route object
    /// of the same instance in the new list (fresh pinned client), if it is
    /// still there.
    fn reconcile_registered(&self) {
        let Some(reg) = self.registered_route() else {
            return;
        };
        if let Some(fresh) = self.srv_routes().into_iter().find(|r| r.same(&reg)) {
            self.set_registered_route(Some(fresh));
        }
    }

    /// Whether the registration is on the preferred (first SRV) instance.
    pub fn registered_on_preferred(&self) -> bool {
        match (self.registered_route(), self.srv_routes().first()) {
            (Some(reg), Some(first)) => reg.same(first),
            _ => true,
        }
    }

    /// `GET /health` on `route`: whether the instance answers.
    pub async fn health(&self, route: &Route) -> bool {
        matches!(
            route
                .client()
                .get(route.url("/health"))
                .timeout(HEALTH_TIMEOUT)
                .send()
                .await,
            Ok(r) if r.status().is_success()
        )
    }

    /// Whether any instance other than `except` answers `/health`.
    pub async fn another_instance_up(&self, except: &Route) -> bool {
        for r in self.srv_routes() {
            if !r.same(except) && self.health(&r).await {
                return true;
            }
        }
        false
    }

    /// Replace the failover routes, standing in for SRV resolution in tests.
    #[cfg(test)]
    pub fn set_test_routes(&self, urls: &[&str]) {
        self.set_registered_route(None);
        *self.resolved_targets.write().unwrap() = urls
            .iter()
            .map(|u| Route {
                url: u.to_string(),
                client: Arc::clone(&self.http),
                pin: None,
                target: authority_of(u),
            })
            .collect();
    }

    /// The base URL as a route, for calls whose instance is not known.
    pub fn primary_route(&self) -> Route {
        let resolved = self
            .resolved_targets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        resolved.first().cloned().unwrap_or_else(|| Route {
            url: self.base_url.clone(),
            client: Arc::clone(&self.http),
            pin: None,
            target: authority_of(&self.base_url),
        })
    }

    /// Send a request on each route in turn until one is connected to.
    ///
    /// Moves to the next route only when the connection could not be
    /// established, so the request was certainly never delivered. Any later
    /// failure (a timeout, a reset after sending) is returned as is: the
    /// request may have reached the gateway, and sending a non-idempotent
    /// request such as `POST /v1/calls` again could act twice, ringing the
    /// callee twice. Returns the response and the route that produced it.
    async fn send(
        &self,
        what: &str,
        build: impl Fn(&Route) -> reqwest::RequestBuilder,
    ) -> Result<(reqwest::Response, Route), MobileError> {
        Self::send_on(self.routes(), what, build).await
    }

    /// [`send`](Self::send) over the given routes rather than all of them.
    async fn send_on(
        routes: Vec<Route>,
        what: &str,
        build: impl Fn(&Route) -> reqwest::RequestBuilder,
    ) -> Result<(reqwest::Response, Route), MobileError> {
        let mut last_err = MobileError::NetworkError;
        for route in routes {
            match build(&route).send().await {
                Ok(resp) => return Ok((resp, route)),
                Err(e) if e.is_connect() => {
                    log::warn!(
                        "{what}: could not connect to {} ({e}); trying next",
                        route.url
                    );
                    last_err = e.into();
                }
                Err(e) => {
                    log::warn!("{what} to {} failed: {e}", route.url);
                    return Err(e.into());
                }
            }
        }
        Err(last_err)
    }

    /// Resolve the gateway domain via SRV records and populate the
    /// failover routes. Called before registering.
    ///
    /// The base_url is expected to be an HTTP(S) URL like
    /// `https://gateway.example.com` or `https://gateway.example.com:8443`.
    pub async fn resolve_gateway(&self) -> Result<(), String> {
        let url = match reqwest::Url::parse(&self.base_url) {
            Ok(u) => u,
            Err(_) => {
                log::debug!("Gateway base_url is not a parseable URL, skipping SRV resolution");
                return Ok(());
            }
        };

        let domain = match url.host_str() {
            Some(h) => h.to_string(),
            None => return Ok(()),
        };

        // If the host is already an IP address, skip SRV resolution
        if domain.parse::<std::net::IpAddr>().is_ok() {
            log::debug!("Gateway URL uses IP address, skipping SRV resolution");
            return Ok(());
        }

        let is_tls = url.scheme() == "https";
        let default_port = if is_tls { 443 } else { 80 };
        let port = url.port().unwrap_or(default_port);

        let transport = if is_tls {
            dns::SipTransport::Tls
        } else {
            dns::SipTransport::Tcp
        };

        match dns::resolve_sip_server(&domain, transport, port).await {
            Ok(targets) if !targets.is_empty() => {
                let scheme = url.scheme();
                let path_prefix = url.path().trim_end_matches('/');

                // For each SRV target, keep the ORIGINAL domain in the URL (so
                // TLS validates against it) and pin the client's DNS to the
                // resolved IP. This is what makes HTTPS failover work: a URL
                // with a bare IP host would fail rustls hostname verification.
                let routes: Vec<Route> = targets
                    .iter()
                    .map(|t| Route {
                        url: build_target_url(scheme, &domain, t.port, path_prefix),
                        client: Arc::new(RwLock::new(Self::build_pinned_client(&domain, t.addr))),
                        pin: Some((domain.clone(), t.addr)),
                        target: format!("{}:{}", t.host, t.port),
                    })
                    .collect();

                log::info!(
                    "Gateway SRV resolved {} -> {} targets (primary: {} via {})",
                    domain,
                    routes.len(),
                    routes[0].url,
                    targets[0].addr,
                );

                *self
                    .resolved_targets
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = routes;
                self.reconcile_registered();
            }
            Ok(_) => {
                log::debug!("No SRV targets for gateway domain {}", domain);
            }
            Err(e) => {
                log::debug!(
                    "Gateway SRV resolution failed: {} (will use base_url directly)",
                    e
                );
            }
        }

        Ok(())
    }

    /// Register on the first of `routes` that can be connected to; the
    /// route that took it becomes the registered instance.
    pub async fn register_device_on(
        &self,
        routes: Vec<Route>,
        token: &str,
        registration: &DeviceRegistration,
    ) -> Result<(DeviceRegistrationResponse, Route), MobileError> {
        // Let the gateway handle SIP registrar resolution itself —
        // passing a resolved IP:port can break the gateway's DNS parser.
        let mut req = RegisterDeviceRequest {
            platform: registration.platform.clone(),
            push_token: registration.push_token.clone(),
            bundle_id: registration.bundle_id.clone(),
            alert_token: registration.alert_token.clone(),
            originate: registration.originate,
            sip_username: registration.sip.username.clone(),
            sip_password: registration.sip.password.clone(),
            sip_domain: registration.sip.domain.clone(),
            sip_registrar: registration.sip.registrar.clone(),
            sip_transport: registration.sip.transport.clone(),
            sip_port: registration.sip.port,
            sip_auth_username: registration.sip.auth_username.clone(),
            sip_display_name: registration.sip.display_name.clone(),
            device_model: sanitize_device_field(registration.device_model.as_deref()),
            app_version: sanitize_device_field(registration.app_version.as_deref()),
        };

        let (mut resp, mut route) = Self::send_on(routes.clone(), "Device registration", |r| {
            r.client()
                .post(r.url("/v1/devices"))
                .bearer_auth(token)
                .json(&req)
        })
        .await?;
        if resp.status() == reqwest::StatusCode::BAD_REQUEST
            && (req.device_model.is_some() || req.app_version.is_some())
        {
            // The core sanitizes both fields, so this means the gateway's
            // rule moved. Registration (and with it call pushes) matters more
            // than a device name: send once more without them, never again.
            let body = resp.bytes().await.unwrap_or_default();
            if is_invalid_field(&body) {
                log::warn!("gateway refused device_model/app_version; registering without them");
                req.device_model = None;
                req.app_version = None;
                (resp, route) = Self::send_on(routes, "Device registration", |r| {
                    r.client()
                        .post(r.url("/v1/devices"))
                        .bearer_auth(token)
                        .json(&req)
                })
                .await?;
            } else {
                log::error!("Device registration failed: 400");
                return Err(MobileError::RegistrationFailed);
            }
        }
        if !resp.status().is_success() {
            log::error!("Device registration failed: {}", resp.status());
            return Err(status_error(resp.status(), MobileError::RegistrationFailed));
        }
        let body: RegisterDeviceResponse = read_json_capped(resp).await?;
        log::info!("Device registered on gateway instance {}", route.target);
        self.set_registered_route(Some(route.clone()));
        Ok((
            DeviceRegistrationResponse {
                device_id: body.device_id,
                auth_token: token.to_string(),
            },
            route,
        ))
    }

    /// Heartbeat on the instance holding the registration (no failover:
    /// another instance does not know the device).
    pub async fn heartbeat_on(
        &self,
        route: &Route,
        token: &str,
        device_id: &str,
    ) -> HeartbeatOutcome {
        let path = format!("/v1/devices/{device_id}/heartbeat");
        match route
            .client()
            .post(route.url(&path))
            .bearer_auth(token)
            .timeout(HEARTBEAT_TIMEOUT)
            .send()
            .await
        {
            Ok(resp) => match resp.status().as_u16() {
                s if (200..300).contains(&s) => HeartbeatOutcome::Ok,
                401 => HeartbeatOutcome::Unauthorized,
                404 | 410 => HeartbeatOutcome::UnknownDevice,
                s => HeartbeatOutcome::Failed(format!("heartbeat refused (HTTP {s})")),
            },
            Err(e) if e.is_connect() || e.is_timeout() => HeartbeatOutcome::Unreachable,
            Err(e) => HeartbeatOutcome::Failed(e.to_string()),
        }
    }

    /// Unregister on one instance, best effort (after moving the device).
    pub async fn unregister_device_on(&self, route: &Route, token: &str, device_id: &str) {
        let path = format!("/v1/devices/{device_id}");
        match route
            .client()
            .delete(route.url(&path))
            .bearer_auth(token)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() || r.status() == reqwest::StatusCode::NOT_FOUND => {}
            Ok(r) => log::warn!("Unregister on {} answered {}", route.target, r.status()),
            Err(e) => log::warn!("Unregister on {} failed: {e}", route.target),
        }
    }

    /// Ask the instance holding the call to move its media: the gateway
    /// re-INVITEs the PBX with `sdp` and returns the PBX's answer.
    ///
    /// Fails fast, since audio waits on it: each attempt opens a fresh
    /// connection (a pooled one may be dead after the network change that
    /// prompted this), within a 2 s connect and 12 s total timeout (longer
    /// than the gateway's own re-INVITE window). A timeout or a transport
    /// error is retried, three attempts in all with 250 ms then 500 ms
    /// between them; the gateway queues concurrent updates of a call and
    /// sends only the newest, so sending the same offer again is harmless.
    ///
    /// A gateway answer is final: 404 (unknown call, or a gateway without
    /// the route) is `InvalidState`; 409 (the gateway relays this call's
    /// media itself, or `superseded`: a newer update replaced this one)
    /// `GatewayError`; 502 `CallFailed`; 504 `Timeout`; a 2xx
    /// whose body cannot be read `GatewayError` (the re-INVITE is done, so
    /// it is not sent again).
    pub async fn update_media(
        &self,
        route: &Route,
        token: &str,
        call_token: &str,
        sdp: &str,
    ) -> Result<String, MobileError> {
        let timing = *self
            .media_update
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut last = MobileError::NetworkError;
        let mut backoff = timing.backoff;
        for attempt in 1..=timing.attempts.max(1) {
            if attempt > 1 {
                tokio::time::sleep(backoff).await;
                backoff *= 2;
            }
            match Self::update_media_once(route, token, call_token, sdp, &timing).await {
                Ok(answer) => return Ok(answer),
                Err(MediaUpdateFailure::Retry(e)) => {
                    log::warn!("Media update of {call_token}, attempt {attempt}: {e}");
                    last = e;
                }
                Err(MediaUpdateFailure::Final(e)) => return Err(e),
            }
        }
        Err(last)
    }

    async fn update_media_once(
        route: &Route,
        token: &str,
        call_token: &str,
        sdp: &str,
        timing: &MediaUpdateTiming,
    ) -> Result<String, MediaUpdateFailure> {
        #[derive(Serialize)]
        struct Body<'a> {
            sdp: &'a str,
        }
        #[derive(Deserialize)]
        struct Answer {
            sdp_answer: String,
        }
        let resp = route
            .fresh_client(timing)
            .post(route.url(&format!("/v1/calls/{call_token}/media")))
            .bearer_auth(token)
            .json(&Body { sdp })
            .send()
            .await
            .map_err(|e| MediaUpdateFailure::Retry(e.into()))?;
        let status = resp.status();
        if status.is_success() {
            return match read_json_capped::<Answer>(resp).await {
                Ok(a) => Ok(a.sdp_answer),
                Err(e) => {
                    log::warn!("Media update answered, but its body was unreadable: {e}");
                    Err(MediaUpdateFailure::Final(MobileError::GatewayError))
                }
            };
        }
        Err(match status.as_u16() {
            401 => MediaUpdateFailure::Final(MobileError::AuthenticationError),
            404 => MediaUpdateFailure::Final(MobileError::InvalidState),
            409 => MediaUpdateFailure::Final(MobileError::GatewayError),
            502 => MediaUpdateFailure::Final(MobileError::CallFailed(
                "the PBX refused the new media address".into(),
            )),
            504 => MediaUpdateFailure::Final(MobileError::Timeout),
            _ => MediaUpdateFailure::Final(MobileError::GatewayError),
        })
    }

    /// Unregister a device.
    pub async fn unregister_device(&self, token: &str, device_id: &str) -> Result<(), MobileError> {
        let path = format!("/v1/devices/{device_id}");
        let (resp, _) = self
            .send("Device unregister", |r| {
                r.client().delete(r.url(&path)).bearer_auth(token)
            })
            .await?;

        if !resp.status().is_success() {
            log::error!("Device unregister failed: {}", resp.status());
            return Err(status_error(resp.status(), MobileError::GatewayError));
        }

        Ok(())
    }

    /// Get the call offer for a pending incoming call, together with the
    /// route of the gateway instance that holds it. The flag is set when the
    /// offer carried an originate marker that was malformed (and so dropped
    /// from the `CallOffer`): such an offer must not be answered as a call.
    pub async fn get_call_offer(
        &self,
        token: &str,
        call_token: &str,
    ) -> Result<(CallOffer, Route, bool), MobileError> {
        self.fetch_call_offer(token, call_token)
            .await
            .map_err(OfferError::into_mobile)
    }

    /// [`Self::get_call_offer`], telling apart an offer no instance has
    /// (`OfferError::NotFound`): the call may have ended before the fetch.
    pub(crate) async fn fetch_call_offer(
        &self,
        token: &str,
        call_token: &str,
    ) -> Result<(CallOffer, Route, bool), OfferError> {
        let path = format!("/v1/calls/{call_token}");
        // The instance holding the registration offered the call, so it is
        // asked first. A GET is safe to repeat, so a 404 (or a connect
        // failure) moves on to the other instances: the registration may
        // have moved after the push was sent.
        let routes = self.routes();
        let last = routes.len().saturating_sub(1);
        let mut found = None;
        for (i, r) in routes.into_iter().enumerate() {
            match r.client().get(r.url(&path)).bearer_auth(token).send().await {
                Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND && i < last => {
                    log::info!("Call offer not on {}; asking the next instance", r.target);
                }
                Ok(resp) => {
                    found = Some((resp, r));
                    break;
                }
                Err(e) if e.is_connect() && i < last => {
                    log::warn!(
                        "Get call offer: could not connect to {}; trying next",
                        r.target
                    );
                }
                Err(e) => return Err(OfferError::Other(e.into())),
            }
        }
        let (resp, route) = found.ok_or(OfferError::Other(MobileError::NetworkError))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            log::warn!("Get call offer: no instance has the call");
            return Err(OfferError::NotFound);
        }
        if !resp.status().is_success() {
            log::error!("Get call offer failed: {}", resp.status());
            return Err(OfferError::Other(status_error(
                resp.status(),
                MobileError::CallFailed(format!("no call offer (HTTP {})", resp.status())),
            )));
        }

        let body: GatewayCallOffer = read_json_capped(resp).await.map_err(OfferError::Other)?;
        let malformed = has_malformed_originate(&body);
        Ok((offer_from(body), route, malformed))
    }

    /// The status of a call that has `ended`, from whichever instance still
    /// reports it (the gateway keeps an ended call's status for a while);
    /// `None` when no instance says it ended, or none could be asked.
    pub(crate) async fn find_ended_status(
        &self,
        token: &str,
        call_token: &str,
    ) -> Option<CallStatusResponse> {
        for route in self.routes() {
            let timeout = self.status_timeouts().other;
            match self
                .get_call_status(&route, token, call_token, timeout)
                .await
            {
                Ok(status) if status.status == "ended" => return Some(status),
                Ok(_) => {}
                Err(e) => log::info!("Status of a call with no offer: {} ({e})", route.target),
            }
        }
        None
    }

    /// Accept an incoming call by sending the SDP answer.
    pub async fn accept_call(
        &self,
        route: &Route,
        token: &str,
        call_token: &str,
        sdp_answer: &str,
    ) -> Result<(), MobileError> {
        let resp = route
            .client()
            .post(route.url(&format!("/v1/calls/{call_token}/accept")))
            .bearer_auth(token)
            .json(&AcceptCallRequest {
                sdp_answer: sdp_answer.to_string(),
            })
            .send()
            .await?;

        if !resp.status().is_success() {
            log::error!("Accept call failed: {}", resp.status());
            return Err(status_error(
                resp.status(),
                MobileError::CallFailed(format!("accept refused (HTTP {})", resp.status())),
            ));
        }

        Ok(())
    }

    /// Reject an incoming call.
    pub async fn reject_call(
        &self,
        route: &Route,
        token: &str,
        call_token: &str,
    ) -> Result<(), MobileError> {
        let resp = route
            .client()
            .post(route.url(&format!("/v1/calls/{call_token}/reject")))
            .bearer_auth(token)
            .send()
            .await?;

        if !resp.status().is_success() {
            log::error!("Reject call failed: {}", resp.status());
            return Err(status_error(
                resp.status(),
                MobileError::CallFailed(format!("reject refused (HTTP {})", resp.status())),
            ));
        }

        Ok(())
    }

    /// Initiate an outgoing call via the gateway, with SRV failover on
    /// connect errors only. The gateway acts as a B2BUA — it sends the SIP
    /// INVITE on our behalf and returns the SDP answer from the remote party.
    ///
    /// See [`Placement`] for where the call goes. Returns the call token, the
    /// SDP answer, and the route.
    #[cfg(test)]
    pub async fn make_call(
        &self,
        token: &str,
        destination_uri: &str,
        sdp_offer: &str,
        credentials: &crate::types::SipCredentials,
        placement: Placement<'_>,
    ) -> Result<(String, String, Route), MobileError> {
        self.make_call_detailed(token, destination_uri, sdp_offer, credentials, placement)
            .await
            .map_err(MakeCallFailure::into_error)
    }

    /// [`Self::make_call`], telling a request that was never delivered (no
    /// instance could be connected to) from other failures, so the caller
    /// can move the registration and try again.
    #[cfg(test)]
    pub async fn make_call_detailed(
        &self,
        token: &str,
        destination_uri: &str,
        sdp_offer: &str,
        credentials: &crate::types::SipCredentials,
        placement: Placement<'_>,
    ) -> Result<(String, String, Route), MakeCallFailure> {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        self.make_call_with_progress(
            token,
            destination_uri,
            sdp_offer,
            credentials,
            placement,
            &tx,
        )
        .await
    }

    /// The same call POST also carries 180/183 on gateways with streaming support.
    pub(crate) async fn make_call_with_progress(
        &self,
        token: &str,
        destination_uri: &str,
        sdp_offer: &str,
        credentials: &crate::types::SipCredentials,
        placement: Placement<'_>,
        progress: &tokio::sync::mpsc::Sender<CallProgress>,
    ) -> Result<(String, String, Route), MakeCallFailure> {
        let Placement {
            client_ref,
            attempt,
            pin,
            pull,
        } = placement;
        // Let the gateway handle DNS resolution — passing pre-resolved
        // IP:port breaks the gateway's DNS parser.
        let req = MakeCallRequest {
            destination_uri: destination_uri.to_string(),
            sdp_offer: sdp_offer.to_string(),
            sip_username: credentials.username.clone(),
            sip_password: credentials.password.clone(),
            sip_domain: credentials.domain.clone(),
            sip_registrar: credentials.registrar.clone(),
            sip_transport: credentials.transport.clone(),
            sip_port: credentials.port,
            sip_auth_username: credentials.auth_username.clone(),
            sip_display_name: credentials.display_name.clone(),
            client_ref: client_ref.to_string(),
            pull: pull.map(str::to_string),
        };

        // An instance places calls only for devices registered on it, so a
        // call goes to the registered instance alone; if it cannot be
        // reached the caller moves the registration and asks again.
        let routes = match (pin, self.registered_route()) {
            (Some(route), _) => vec![route.clone()],
            (None, Some(reg)) => vec![reg],
            (None, None) => self.routes(),
        };
        let mut delivered = None;
        for r in routes {
            *attempt
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(r.clone());
            match r
                .client()
                .post(r.url("/v1/calls"))
                .header(
                    reqwest::header::ACCEPT,
                    "application/x-ndjson, application/json",
                )
                .timeout(MAKE_CALL_TIMEOUT)
                .bearer_auth(token)
                .json(&req)
                .send()
                .await
            {
                Ok(resp) => {
                    delivered = Some((resp, r));
                    break;
                }
                Err(e) if e.is_connect() => {
                    log::warn!("Make call: could not connect to {} ({e})", r.target);
                }
                Err(e) => return Err(MakeCallFailure::Error(e.into())),
            }
        }
        let (resp, route) = delivered.ok_or(MakeCallFailure::NotDelivered)?;
        if resp.status() == reqwest::StatusCode::CONFLICT {
            // 409 carries a reason. Only `cancelled` means the call was
            // cancelled through `cancel_call` while it rang; anything else
            // (such as `client_ref_in_use`) is a gateway-side refusal.
            let body: Option<ErrorBody> = read_json_capped(resp).await.ok();
            return Err(MakeCallFailure::Error(
                match body.as_ref().map(|b| b.error.as_str()) {
                    Some("cancelled") => {
                        log::info!("Outgoing call cancelled at the gateway");
                        MobileError::Cancelled
                    }
                    other => {
                        log::error!("Make call refused with 409: {:?}", other);
                        MobileError::GatewayError
                    }
                },
            ));
        }
        if !resp.status().is_success() {
            let status = resp.status();
            log::error!("Make call failed: {status}");
            if status == reqwest::StatusCode::BAD_GATEWAY {
                let body: SipErrorBody = read_json_capped(resp).await.unwrap_or_default();
                if body.media_not_acceptable() {
                    return Err(MakeCallFailure::MediaNotAcceptable);
                }
                if pull.is_some() {
                    if let Some(error) = body.sip_status.and_then(pull_refusal) {
                        return Err(MakeCallFailure::Error(error));
                    }
                }
            }
            return Err(MakeCallFailure::Error(status_error(
                status,
                MobileError::CallFailed(format!("the call did not connect (HTTP {status})")),
            )));
        }
        if resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|header| header.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/x-ndjson"))
        {
            let (call_token, sdp_answer) = read_call_stream(resp, pull.is_some(), progress).await?;
            return Ok((call_token, sdp_answer, route));
        }
        let body: MakeCallResponse = read_json_capped(resp).await?;
        Ok((body.call_token, body.sdp_answer, route))
    }

    /// Cancel an outgoing call that is still ringing, by the `client_ref` it
    /// was placed with. The gateway sends a SIP CANCEL and the blocked
    /// `make_call` then fails with `Cancelled` (HTTP 409).
    ///
    /// Returns `Ok(true)` when the gateway sent the CANCEL (202) and
    /// `Ok(false)` when it has no ringing call with that ref (404): not
    /// registered yet, already answered, unknown, or a gateway that predates
    /// the route.
    pub async fn cancel_call(
        &self,
        route: &Route,
        token: &str,
        client_ref: &str,
    ) -> Result<bool, MobileError> {
        let resp = route
            .client()
            .post(route.url("/v1/calls/cancel"))
            .bearer_auth(token)
            .json(&CancelCallRequest { client_ref })
            .send()
            .await?;

        let status = resp.status();
        if status.is_success() {
            return Ok(true);
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        log::error!("Cancel call failed: {}", status);
        Err(status_error(status, MobileError::GatewayError))
    }

    /// Poll the status of a call. Returns "active", "ended", "cancelled", etc.
    ///
    /// A 5xx is `NetworkError`, like no answer at all: a proxy stands in
    /// front of the gateway and answers 502 or 503 for one that is down.
    pub async fn get_call_status(
        &self,
        route: &Route,
        token: &str,
        call_token: &str,
        timeout: Duration,
    ) -> Result<CallStatusResponse, MobileError> {
        let resp = route
            .client()
            .get(route.url(&format!("/v1/calls/{call_token}/status")))
            .timeout(timeout)
            .bearer_auth(token)
            .send()
            .await?;

        if resp.status().is_server_error() {
            log::debug!("Call status: HTTP {}", resp.status());
            return Err(MobileError::NetworkError);
        }
        if !resp.status().is_success() {
            return Err(status_error(
                resp.status(),
                MobileError::CallFailed(format!("no call status (HTTP {})", resp.status())),
            ));
        }

        let body: CallStatusResponse = read_json_capped(resp).await?;
        Ok(body)
    }

    /// Hang up an active call via the gateway. Bounded by [`HANGUP_TIMEOUT`].
    ///
    /// A 404 means the gateway has no such call and is reported as
    /// `InvalidState`.
    pub async fn hangup_call(
        &self,
        route: &Route,
        token: &str,
        call_token: &str,
    ) -> Result<(), MobileError> {
        let resp = route
            .client()
            .post(route.url(&format!("/v1/calls/{call_token}/hangup")))
            .timeout(HANGUP_TIMEOUT)
            .bearer_auth(token)
            .send()
            .await?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        log::error!("Hangup call failed: {}", status);
        Err(if status == reqwest::StatusCode::NOT_FOUND {
            MobileError::InvalidState
        } else {
            status_error(
                status,
                MobileError::CallFailed(format!("hangup refused (HTTP {status})")),
            )
        })
    }

    /// Blind-transfer an active call via the gateway, which sends a SIP REFER
    /// to the PBX.
    ///
    /// Status mapping: 202 (or any 2xx) is success; 400 means the gateway
    /// refused the target; 404 means the gateway has no active call for the
    /// token (unknown, or not answered yet) or, on a gateway that predates the
    /// route, has no such route; 502 means the PBX rejected the REFER; 504
    /// means the PBX did not answer the REFER in time.
    ///
    /// The gateway can hold this request for up to 8 s while it waits on the
    /// PBX, which the client's 30 s timeout covers.
    pub async fn transfer_call(
        &self,
        route: &Route,
        token: &str,
        call_token: &str,
        target: &str,
    ) -> Result<(), MobileError> {
        let resp = route
            .client()
            .post(route.url(&format!("/v1/calls/{call_token}/transfer")))
            .bearer_auth(token)
            .json(&TransferCallRequest { target })
            .send()
            .await?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        log::error!("Transfer call failed: {}", status);
        Err(match status.as_u16() {
            400 => MobileError::InvalidTarget,
            401 | 403 => MobileError::AuthenticationError,
            404 => MobileError::InvalidState,
            502 => MobileError::CallFailed("the PBX refused the transfer".into()),
            504 => MobileError::Timeout,
            _ => MobileError::GatewayError,
        })
    }

    /// Attended-transfer: join the far ends of two of the user's calls and
    /// drop this phone from both. The gateway sends a REFER on `call_token`'s
    /// call with `Replaces` naming `replaces_token`'s, whichever direction
    /// each call has; both calls must be on this route's gateway instance.
    ///
    /// Status mapping, in line with [`transfer_call`](Self::transfer_call):
    /// 202 (or any 2xx) is success; 400 (`same_call`, or a body the gateway
    /// could not read), 404 (either call unknown here) and 409
    /// `call_not_established` mean the calls cannot be transferred as they
    /// are (`InvalidState`); 409 `unsupported_by_pbx` means the gateway or
    /// PBX cannot join these two calls (`TransferUnsupported`); any other
    /// 409 (a transfer of either call already in progress) is a
    /// `GatewayError`; 502 and 504 are as for a blind transfer.
    pub async fn transfer_attended(
        &self,
        route: &Route,
        token: &str,
        call_token: &str,
        replaces_token: &str,
    ) -> Result<(), MobileError> {
        let resp = route
            .client()
            .post(route.url(&format!("/v1/calls/{call_token}/transfer")))
            .bearer_auth(token)
            .json(&AttendedTransferRequest {
                replaces: replaces_token,
            })
            .send()
            .await?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        log::error!("Attended transfer failed: {}", status);
        Err(match status.as_u16() {
            400 | 404 => MobileError::InvalidState,
            401 | 403 => MobileError::AuthenticationError,
            409 => {
                let body: Option<ErrorBody> = read_json_capped(resp).await.ok();
                match body.as_ref().map(|b| b.error.as_str()) {
                    Some("call_not_established") => MobileError::InvalidState,
                    Some("unsupported_by_pbx") => MobileError::TransferUnsupported,
                    _ => MobileError::GatewayError,
                }
            }
            502 => MobileError::CallFailed("the PBX refused the transfer".into()),
            504 => MobileError::Timeout,
            _ => MobileError::GatewayError,
        })
    }
}

#[cfg(test)]
mod tests {
    fn clean(s: &str) -> Option<String> {
        sanitize_device_field(Some(s))
    }

    #[test]
    fn device_field_keeps_plain_ascii() {
        assert_eq!(clean("Pixel 8 Pro").as_deref(), Some("Pixel 8 Pro"));
        assert_eq!(clean("1.4.2-beta+7").as_deref(), Some("1.4.2-beta+7"));
    }

    #[test]
    fn device_field_replaces_forbidden_characters_with_spaces() {
        assert_eq!(
            clean("Galaxy S24 (Ultra)").as_deref(),
            Some("Galaxy S24 Ultra")
        );
        assert_eq!(clean("a;b,c").as_deref(), Some("a b c"));
        assert_eq!(clean("a\r\nb\tc\0d\x7fe").as_deref(), Some("a b c d e"));
        assert_eq!(
            clean("iPhone 15 Pr\u{f6} \u{1f4f1}").as_deref(),
            Some("iPhone 15 Pr")
        );
        assert_eq!(clean("caf\u{e9}").as_deref(), Some("caf"));
    }

    #[test]
    fn device_field_replaces_backslashes_and_quotes() {
        assert_eq!(clean("1.4.2\\").as_deref(), Some("1.4.2"));
        assert_eq!(clean("a\\b").as_deref(), Some("a b"));
        assert_eq!(clean("say \"hi\"").as_deref(), Some("say hi"));
        assert_eq!(clean("\\\\\\"), None);
        assert_eq!(clean("\"\\\""), None);
    }

    #[test]
    fn device_field_collapses_and_trims_spaces() {
        assert_eq!(clean("  a   b  ").as_deref(), Some("a b"));
        assert_eq!(clean("(x)").as_deref(), Some("x"));
    }

    #[test]
    fn device_field_is_cut_to_64_characters() {
        let sixty_four = "a".repeat(64);
        assert_eq!(clean(&sixty_four).as_deref(), Some(sixty_four.as_str()));
        assert_eq!(clean(&"a".repeat(65)).as_deref(), Some(sixty_four.as_str()));
        assert_eq!(clean(&"a".repeat(500)).unwrap().len(), 64);
        // A cut that lands after a space leaves no trailing space.
        let spaced = format!("{} b", "a".repeat(63));
        assert_eq!(clean(&spaced).as_deref(), Some("a".repeat(63).as_str()));
        // Multi-byte text is replaced before the cut, so no boundary splits.
        assert_eq!(clean(&"\u{e9}".repeat(100)), None);
    }

    #[test]
    fn device_field_is_omitted_when_nothing_is_left() {
        assert_eq!(sanitize_device_field(None), None);
        assert_eq!(clean(""), None);
        assert_eq!(clean("   \t\n "), None);
        assert_eq!(clean("();,"), None);
        assert_eq!(clean("\u{65e5}\u{672c}"), None);
    }

    use super::*;

    // Regression test for the SRV-failover TLS hostname bug: failover URLs must
    // keep the ORIGINAL domain as the host (never a bare IP), otherwise rustls
    // rejects the certificate on a hostname mismatch and HTTPS failover breaks.
    #[test]
    fn failover_url_keeps_domain_not_ip() {
        // Default TLS port -> host only, no explicit port.
        assert_eq!(
            build_target_url("https", "gw.example.com", 443, ""),
            "https://gw.example.com"
        );
        // Non-default TLS port -> domain:port, path preserved.
        assert_eq!(
            build_target_url("https", "gw.example.com", 8443, "/api"),
            "https://gw.example.com:8443/api"
        );
        // Default plain-HTTP port -> host only.
        assert_eq!(
            build_target_url("http", "gw.local", 80, ""),
            "http://gw.local"
        );
        // Non-default plain-HTTP port -> domain:port.
        assert_eq!(
            build_target_url("http", "127.0.0.1", 8080, ""),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn call_offer_carries_the_move_header() {
        let with: GatewayCallOffer = serde_json::from_str(
            r#"{"call_token":"t","caller_uri":"sip:a@b","caller_name":null,"sdp_offer":"","x_aria_move":"m-1"}"#,
        )
        .unwrap();
        assert_eq!(with.x_aria_move.as_deref(), Some("m-1"));
        let without: GatewayCallOffer = serde_json::from_str(
            r#"{"call_token":"t","caller_uri":"sip:a@b","caller_name":null,"sdp_offer":""}"#,
        )
        .unwrap();
        assert_eq!(without.x_aria_move, None);
    }

    const ORIGINATE_ID: &str = "0b9c6f4e-1d2a-4c3b-8e5f-6a7b8c9d0e1f";

    #[test]
    fn call_offer_carries_the_originate_marker() {
        // The exact shape of aria-push-gateway #32.
        let body: GatewayCallOffer = serde_json::from_str(&format!(
            r#"{{"call_token":"t","caller_uri":"u","sdp_offer":"v=0","x_aria_originate":{{"id":"{ORIGINATE_ID}","to":"+15551234567"}}}}"#
        ))
        .unwrap();
        let offer = offer_from(body);
        let marker = offer.originate.expect("marker");
        assert_eq!(marker.id, ORIGINATE_ID);
        assert_eq!(marker.to, "+15551234567");

        let plain: GatewayCallOffer =
            serde_json::from_str(r#"{"call_token":"t","caller_uri":"u","sdp_offer":"v=0"}"#)
                .unwrap();
        assert!(offer_from(plain).originate.is_none());
    }

    #[test]
    fn a_malformed_originate_marker_is_dropped() {
        for (id, to) in [
            ("not-a-uuid", "5551234567"),
            (ORIGINATE_ID, "555 1234"),
            (ORIGINATE_ID, "sip:evil@host"),
            (ORIGINATE_ID, ""),
            (ORIGINATE_ID, "123456789012345678901234567890123"),
            (ORIGINATE_ID, "++1"),
        ] {
            let body: GatewayCallOffer = serde_json::from_str(&format!(
                r#"{{"call_token":"t","caller_uri":"u","sdp_offer":"v=0","x_aria_originate":{{"id":"{id}","to":"{to}"}}}}"#
            ))
            .unwrap();
            assert!(offer_from(body).originate.is_none(), "{id} {to}");
        }
    }

    #[test]
    fn status_carries_originate_refer_on_active_and_ended() {
        let active: CallStatusResponse = serde_json::from_str(&format!(
            r#"{{"status":"active","originate_refer":{{"id":"{ORIGINATE_ID}","to":"5551234567"}}}}"#
        ))
        .unwrap();
        assert_eq!(active.originate_refer.unwrap().to, "5551234567");
        let ended: CallStatusResponse = serde_json::from_str(&format!(
            r#"{{"status":"ended","reason":"bye_from_remote","ended_at":"2026-12-03T10:00:00Z","originate_refer":{{"id":"{ORIGINATE_ID}","to":"+15551234567"}}}}"#
        ))
        .unwrap();
        assert_eq!(ended.originate_refer.unwrap().id, ORIGINATE_ID);
        let none: CallStatusResponse = serde_json::from_str(r#"{"status":"active"}"#).unwrap();
        assert!(none.originate_refer.is_none());
    }

    #[test]
    fn status_fields_of_the_wrong_type_are_read_as_absent() {
        let status: CallStatusResponse = serde_json::from_str(
            r#"{"status":"ended","reason":7,"transfer":{"x":1},"transfer_code":"486"}"#,
        )
        .unwrap();
        assert_eq!(status.status, "ended");
        assert_eq!(status.reason, None);
        assert_eq!(status.transfer, None);
        assert_eq!(status.transfer_code, None);
        // An unanswered call whose reason could not be read is a caller cancel.
        assert_eq!(status.incoming_end(), (EndReason::CallerCancelled, None));
        // Out of range for a SIP status: absent, not a failure.
        let big: CallStatusResponse =
            serde_json::from_str(r#"{"status":"active","transfer_code":70000}"#).unwrap();
        assert_eq!(big.transfer_code, None);
        // Well-formed values still come through.
        let ok: CallStatusResponse = serde_json::from_str(
            r#"{"status":"active","reason":"x","transfer":"failed","transfer_code":486}"#,
        )
        .unwrap();
        assert_eq!(ok.reason.as_deref(), Some("x"));
        assert_eq!(ok.transfer.as_deref(), Some("failed"));
        assert_eq!(ok.transfer_code, Some(486));
    }

    #[test]
    fn a_cancel_reason_that_is_not_a_string_still_reads_the_status() {
        // Only a label: a gateway that sends it in another shape must not
        // make every status unreadable (the ring would never be dismissed).
        for v in ["200", "true", "{}", "[]", "{\"cause\":200}"] {
            let status: CallStatusResponse = serde_json::from_str(&format!(
                r#"{{"status":"ended","reason":"cancelled","cancel_reason":{v}}}"#
            ))
            .unwrap_or_else(|e| panic!("{v}: {e}"));
            assert_eq!(status.cancel_reason, None, "{v}");
            assert_eq!(
                status.incoming_end(),
                (EndReason::CallerCancelled, None),
                "{v}"
            );
        }
    }

    fn offer_json(extra: &str) -> CallOffer {
        let json = format!(
            r#"{{"call_token":"t","caller_uri":"2000@pbx","caller_name":"Ann","sdp_offer":"v=0"{extra}}}"#
        );
        offer_from(serde_json::from_str(&json).unwrap())
    }

    #[test]
    fn call_offer_carries_returning_for_a_failed_move() {
        let offer = offer_json(r#","x_aria_returning":"move""#);
        assert_eq!(offer.returning, Some(CallReturning::Move));
        // The far party is the caller, exactly as the gateway reports it.
        assert_eq!(offer.caller_uri, "2000@pbx");
        assert_eq!(offer.caller_name.as_deref(), Some("Ann"));
        assert!(offer.move_id.is_none());
    }

    #[test]
    fn an_offer_without_returning_is_an_ordinary_call() {
        assert_eq!(offer_json("").returning, None);
        assert_eq!(offer_json(r#","x_aria_returning":null"#).returning, None);
        assert_eq!(offer_json(r#","x_aria_returning":"  ""#).returning, None);
    }

    #[test]
    fn returning_is_matched_without_regard_to_case() {
        for v in ["MOVE", "Move", " move "] {
            let offer = offer_json(&format!(r#","x_aria_returning":"{v}""#));
            assert_eq!(offer.returning, Some(CallReturning::Move), "{v}");
        }
    }

    #[test]
    fn a_returning_value_that_is_not_a_string_is_ignored_not_fatal() {
        for v in ["1", "true", "{}", "[]"] {
            let offer = offer_json(&format!(r#","x_aria_returning":{v}"#));
            assert_eq!(offer.returning, None, "{v}");
            assert_eq!(offer.call_token, "t");
        }
    }

    #[test]
    fn returning_travels_beside_a_move_or_hold_return() {
        let offer = offer_json(
            r#","x_aria_returning":"move","x_aria_move":"m-1","x_aria_hold_return":"hw-1""#,
        );
        assert_eq!(offer.returning, Some(CallReturning::Move));
        assert_eq!(offer.move_id.as_deref(), Some("m-1"));
        assert_eq!(offer.hold_return_id.as_deref(), Some("hw-1"));
    }

    #[test]
    fn an_unknown_returning_value_still_marks_the_call_as_coming_back() {
        let offer = offer_json(r#","x_aria_returning":"park""#);
        assert_eq!(offer.returning, Some(CallReturning::Other));
    }

    #[test]
    fn call_offer_carries_the_hold_return() {
        let body: GatewayCallOffer = serde_json::from_str(r#"{"call_token":"t","caller_uri":"u","sdp_offer":"v=0","x_aria_hold_return":"hw-1","x_aria_hold_return_name":"Acme Bank"}"#).unwrap();
        let offer = offer_from(body);
        assert_eq!(offer.hold_return_id.as_deref(), Some("hw-1"));
        assert_eq!(offer.hold_return_name.as_deref(), Some("Acme Bank"));
        assert_eq!(offer.move_id, None);
    }

    #[test]
    fn an_offer_without_hold_return_keys_still_decodes() {
        let body: GatewayCallOffer =
            serde_json::from_str(r#"{"call_token":"t","caller_uri":"u","sdp_offer":"v=0"}"#)
                .unwrap();
        let offer = offer_from(body);
        assert!(offer.hold_return_id.is_none() && offer.hold_return_name.is_none());
    }

    #[test]
    fn a_hold_return_name_is_cleaned_in_the_core_too() {
        let body: GatewayCallOffer = serde_json::from_str(r#"{"call_token":"t","caller_uri":"u","sdp_offer":"v=0","x_aria_hold_return":"hw-1","x_aria_hold_return_name":"Acme\"<b>"}"#).unwrap();
        assert!(!offer_from(body)
            .hold_return_name
            .unwrap()
            .contains(['"', '<', '>']));
    }

    #[test]
    fn a_hold_return_name_that_cleans_to_nothing_is_none_and_a_long_one_is_capped() {
        let body: GatewayCallOffer = serde_json::from_str(
            r#"{"call_token":"t","caller_uri":"u","sdp_offer":"v=0","x_aria_hold_return":"hw-1","x_aria_hold_return_name":"<>\""}"#,
        )
        .unwrap();
        assert_eq!(offer_from(body).hold_return_name, None);

        let long = "a".repeat(100);
        let json = format!(
            r#"{{"call_token":"t","caller_uri":"u","sdp_offer":"v=0","x_aria_hold_return":"hw-1","x_aria_hold_return_name":"{long}"}}"#
        );
        let body: GatewayCallOffer = serde_json::from_str(&json).unwrap();
        assert_eq!(
            offer_from(body).hold_return_name.unwrap().chars().count(),
            64
        );
    }

    // The pinned client must build successfully so TLS can validate against the
    // domain while connecting to the resolved IP.
    #[test]
    fn pinned_client_builds() {
        let addr: std::net::SocketAddr = "203.0.113.10:443".parse().unwrap();
        let _ = GatewayClient::build_pinned_client("gw.example.com", addr);
    }
}

#[cfg(test)]
mod enforce_https_tests {
    use super::enforce_https;

    /// The regression: splitting the authority on ':' before '@' read
    /// "localhost:80@evil.example.com" as the host "localhost", so the
    /// loopback exemption applied and the URL stayed cleartext — while the
    /// HTTP client resolves the real host as evil.example.com. The request
    /// bodies carry the SIP password in the clear.
    #[test]
    fn userinfo_cannot_forge_the_loopback_exemption() {
        assert_eq!(
            enforce_https("http://localhost:80@evil.example.com/v1".to_string()),
            "https://localhost:80@evil.example.com/v1",
            "a userinfo-disguised remote host must still be upgraded"
        );
    }

    #[test]
    fn a_remote_host_is_upgraded() {
        assert_eq!(
            enforce_https("http://gw.example.com/v1".to_string()),
            "https://gw.example.com/v1"
        );
    }

    /// Genuine local development must keep working.
    #[test]
    fn real_loopback_is_left_alone() {
        for url in [
            "http://localhost:8080/v1",
            "http://127.0.0.1:8080/v1",
            "http://dev.local/v1",
        ] {
            assert_eq!(enforce_https(url.to_string()), url);
        }
    }

    #[test]
    fn https_is_untouched() {
        assert_eq!(
            enforce_https("https://gw.example.com/v1".to_string()),
            "https://gw.example.com/v1"
        );
    }
}

#[cfg(test)]
mod transfer_tests {
    use super::{GatewayClient, Placement};
    use crate::mock_gateway::MockGateway;
    use crate::types::MobileError;

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn transfer_posts_the_target_to_the_call_route() {
        let gw = MockGateway::start(|_| (202, "{}".into()));
        let client = GatewayClient::new(gw.base_url.clone());

        block_on(client.transfer_call(
            &client.primary_route(),
            "jwt",
            "tok-1",
            "sip:1002@pbx.example.com",
        ))
        .unwrap();

        let reqs = gw.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].path, "/v1/calls/tok-1/transfer");
        assert_eq!(reqs[0].authorization.as_deref(), Some("Bearer jwt"));
        let body: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({ "target": "sip:1002@pbx.example.com" })
        );
    }

    #[test]
    fn transfer_maps_gateway_statuses_to_errors() {
        let cases = [
            (400, "InvalidTarget"),
            (401, "AuthenticationError"),
            (404, "InvalidState"),
            (502, "CallFailed"),
            (504, "Timeout"),
            (500, "GatewayError"),
        ];
        for (status, expected) in cases {
            let gw = MockGateway::start(move |_| (status, "{}".into()));
            let client = GatewayClient::new(gw.base_url.clone());
            let err = block_on(client.transfer_call(&client.primary_route(), "jwt", "tok", "1002"))
                .unwrap_err();
            let got = match err {
                MobileError::InvalidTarget => "InvalidTarget",
                MobileError::AuthenticationError => "AuthenticationError",
                MobileError::InvalidState => "InvalidState",
                MobileError::CallFailed(_) => "CallFailed",
                MobileError::GatewayError => "GatewayError",
                MobileError::Timeout => "Timeout",
                other => panic!("unexpected error for {status}: {other:?}"),
            };
            assert_eq!(got, expected, "HTTP {status}");
        }
    }

    #[test]
    fn attended_transfer_posts_the_other_calls_token_as_replaces() {
        let gw = MockGateway::start(|_| (202, "{}".into()));
        let client = GatewayClient::new(gw.base_url.clone());

        block_on(client.transfer_attended(&client.primary_route(), "jwt", "tok-1", "tok-2"))
            .unwrap();

        let reqs = gw.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].path, "/v1/calls/tok-1/transfer");
        assert_eq!(reqs[0].authorization.as_deref(), Some("Bearer jwt"));
        let body: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
        assert_eq!(body, serde_json::json!({ "replaces": "tok-2" }));
    }

    #[test]
    fn attended_transfer_maps_gateway_statuses_to_errors() {
        let cases = [
            (400, r#"{"error":"same_call"}"#, "InvalidState"),
            (401, "{}", "AuthenticationError"),
            (404, "{}", "InvalidState"),
            (409, r#"{"error":"call_not_established"}"#, "InvalidState"),
            (
                409,
                r#"{"error":"unsupported_by_pbx"}"#,
                "TransferUnsupported",
            ),
            // No body: a transfer of either call is already in progress.
            (409, "", "GatewayError"),
            (502, "{}", "CallFailed"),
            (504, "{}", "Timeout"),
            (500, "{}", "GatewayError"),
        ];
        for (status, body, expected) in cases {
            let gw = MockGateway::start(move |_| (status, body.into()));
            let client = GatewayClient::new(gw.base_url.clone());
            let err =
                block_on(client.transfer_attended(&client.primary_route(), "jwt", "tok", "tok-2"))
                    .unwrap_err();
            let got = match err {
                MobileError::AuthenticationError => "AuthenticationError",
                MobileError::InvalidState => "InvalidState",
                MobileError::TransferUnsupported => "TransferUnsupported",
                MobileError::CallFailed(_) => "CallFailed",
                MobileError::GatewayError => "GatewayError",
                MobileError::Timeout => "Timeout",
                other => panic!("unexpected error for {status}: {other:?}"),
            };
            assert_eq!(got, expected, "HTTP {status} {body}");
        }
    }

    /// Only a 502 that says the PBX refused the media (488) is told apart,
    /// so the core can retry with plain RTP; every other failure is not.
    #[test]
    fn a_488_from_the_pbx_is_told_apart_from_other_failures() {
        let cases: [(u16, &str, bool); 6] = [
            (
                502,
                r#"{"error":"media_not_acceptable","sip_status":488}"#,
                true,
            ),
            (
                502,
                r#"{"error":"media_not_acceptable","sip_status":606}"#,
                true,
            ),
            (502, r#"{"sip_status":488}"#, true),
            (502, r#"{"error":"call_failed","sip_status":486}"#, false),
            (502, "", false),
            (500, r#"{"error":"media_not_acceptable"}"#, false),
        ];
        for (status, body, refused) in cases {
            let gw = MockGateway::start(move |_| (status, body.into()));
            let client = GatewayClient::new(gw.base_url.clone());
            let attempt = std::sync::Mutex::new(None);
            let err = block_on(client.make_call_detailed(
                "jwt",
                "1002",
                "v=0",
                &creds(),
                Placement {
                    client_ref: "ref",
                    attempt: &attempt,
                    pin: None,
                    pull: None,
                },
            ))
            .unwrap_err();
            assert_eq!(
                matches!(err, super::MakeCallFailure::MediaNotAcceptable),
                refused,
                "HTTP {status} {body}: {err:?}"
            );
        }
    }

    /// A pinned call goes to its route even when another comes first.
    #[test]
    fn a_pinned_call_goes_only_to_its_route() {
        let answer = || (200, r#"{"call_token":"ct","sdp_answer":""}"#.to_string());
        let first = MockGateway::start(move |_| answer());
        let second = MockGateway::start(move |_| answer());
        let client = GatewayClient::new(first.base_url.clone());
        client.set_test_routes(&[&first.base_url, &second.base_url]);
        let pin = client.routes()[1].clone();
        let attempt = std::sync::Mutex::new(None);

        let (_, _, route) = block_on(client.make_call(
            "jwt",
            "1002",
            "v=0",
            &creds(),
            Placement {
                client_ref: "ref",
                attempt: &attempt,
                pin: Some(&pin),
                pull: None,
            },
        ))
        .unwrap();

        assert_eq!(route.base_url(), second.base_url);
        assert!(first.requests().is_empty());
        assert_eq!(second.requests().len(), 1);
    }

    /// A pinned route that cannot be connected to fails the call instead of
    /// failing over.
    #[test]
    fn a_pinned_call_does_not_fail_over() {
        let gw = MockGateway::start(|_| (200, r#"{"call_token":"ct","sdp_answer":""}"#.into()));
        let client = GatewayClient::new(gw.base_url.clone());
        client.set_test_routes(&["http://127.0.0.1:9", &gw.base_url]);
        let pin = client.routes()[0].clone();
        let attempt = std::sync::Mutex::new(None);

        let err = block_on(client.make_call(
            "jwt",
            "1002",
            "v=0",
            &creds(),
            Placement {
                client_ref: "ref",
                attempt: &attempt,
                pin: Some(&pin),
                pull: None,
            },
        ))
        .unwrap_err();

        assert!(matches!(err, MobileError::NetworkError), "{err:?}");
        assert!(gw.requests().is_empty(), "the pinned call failed over");
    }

    #[test]
    fn a_cancelled_outgoing_call_is_a_cancelled_error() {
        let gw = MockGateway::start(|_| (409, r#"{"error":"cancelled"}"#.into()));
        let client = GatewayClient::new(gw.base_url.clone());
        let creds = crate::types::SipCredentials {
            username: "1001".into(),
            password: "pw".into(),
            domain: "pbx.example.com".into(),
            registrar: None,
            transport: "udp".into(),
            port: 5060,
            auth_username: None,
            display_name: "Alice".into(),
        };
        let err = block_on(client.make_call(
            "jwt",
            "1002",
            "v=0",
            &creds,
            Placement::any("ref1", &Default::default()),
        ))
        .unwrap_err();
        assert!(matches!(err, MobileError::Cancelled), "{err:?}");
        let body: serde_json::Value = serde_json::from_str(&gw.requests()[0].body).unwrap();
        assert_eq!(body["client_ref"], "ref1");
    }

    #[test]
    fn cancel_posts_the_ref_and_maps_statuses() {
        for (status, expected) in [
            (202, Ok(true)),
            (404, Ok(false)),
            (401, Err("AuthenticationError")),
            (500, Err("GatewayError")),
        ] {
            let gw = MockGateway::start(move |_| (status, "{}".into()));
            let client = GatewayClient::new(gw.base_url.clone());
            let got =
                block_on(client.cancel_call(&client.primary_route(), "jwt", "ref1")).map_err(|e| {
                    match e {
                        MobileError::AuthenticationError => "AuthenticationError",
                        MobileError::GatewayError => "GatewayError",
                        other => panic!("unexpected error for {status}: {other:?}"),
                    }
                });
            assert_eq!(got, expected, "HTTP {status}");
            let reqs = gw.requests();
            assert_eq!(reqs[0].path, "/v1/calls/cancel");
            assert_eq!(reqs[0].body, r#"{"client_ref":"ref1"}"#);
            assert_eq!(reqs[0].authorization.as_deref(), Some("Bearer jwt"));
        }
    }

    fn creds() -> crate::types::SipCredentials {
        crate::types::SipCredentials {
            username: "1001".into(),
            password: "pw".into(),
            domain: "pbx.example.com".into(),
            registrar: None,
            transport: "udp".into(),
            port: 5060,
            auth_username: None,
            display_name: "Alice".into(),
        }
    }

    /// The client must outlast the gateway's 30 s INVITE timeout, or an
    /// answer at the last moment arrives after the client has given up.
    #[test]
    fn make_call_outlasts_the_gateways_invite_timeout() {
        assert!(super::MAKE_CALL_TIMEOUT > std::time::Duration::from_secs(30));
    }

    /// A route that cannot be connected to is skipped.
    #[test]
    fn make_call_fails_over_when_it_cannot_connect() {
        let gw = MockGateway::start(|_| (200, r#"{"call_token":"ct","sdp_answer":""}"#.into()));
        let client = GatewayClient::new(gw.base_url.clone());
        client.set_test_routes(&["http://127.0.0.1:9", &gw.base_url]);
        let attempt = std::sync::Mutex::new(None);

        let (token, _, route) = block_on(client.make_call(
            "jwt",
            "1002",
            "v=0",
            &creds(),
            Placement::any("ref", &attempt),
        ))
        .unwrap();

        assert_eq!(token, "ct");
        assert_eq!(route.base_url(), gw.base_url);
        assert_eq!(
            attempt.lock().unwrap().as_ref().unwrap().base_url(),
            gw.base_url
        );
    }

    /// Once the request may have been delivered, it is never sent to another
    /// route: a second `POST /v1/calls` would ring the callee twice.
    #[test]
    fn make_call_never_resends_a_request_that_may_have_been_delivered() {
        use std::io::Read;
        // Accepts, reads the request, then hangs up without answering.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dropping = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
            }
        });
        let second = MockGateway::start(|_| (200, r#"{"call_token":"ct","sdp_answer":""}"#.into()));
        let client = GatewayClient::new(dropping.clone());
        client.set_test_routes(&[&dropping, &second.base_url]);

        let result = block_on(client.make_call(
            "jwt",
            "1002",
            "v=0",
            &creds(),
            Placement::any("ref", &Default::default()),
        ));

        assert!(result.is_err());
        assert!(second.requests().is_empty(), "the call was sent twice");
    }

    #[test]
    fn only_a_cancelled_409_is_a_cancel() {
        for (body, cancelled) in [
            (r#"{"error":"cancelled"}"#, true),
            (r#"{"error":"client_ref_in_use"}"#, false),
            ("{}", false),
            ("not json", false),
        ] {
            let body = body.to_string();
            let gw = MockGateway::start(move |_| (409, body.clone()));
            let client = GatewayClient::new(gw.base_url.clone());
            let err = block_on(client.make_call(
                "jwt",
                "1002",
                "v=0",
                &creds(),
                Placement::any("ref", &Default::default()),
            ))
            .unwrap_err();
            if cancelled {
                assert!(matches!(err, MobileError::Cancelled), "{err:?}");
            } else {
                assert!(matches!(err, MobileError::GatewayError), "{err:?}");
            }
        }
    }
}

/// `update_media` fails fast and retries what is worth retrying.
#[cfg(test)]
mod media_update_tests {
    use super::*;
    use crate::mock_gateway::MockGateway;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    const ANSWER: &str = r#"{"sdp_answer":"v=0 answer"}"#;

    fn quick(client: &GatewayClient) {
        client.set_media_update_timing(MediaUpdateTiming {
            connect: Duration::from_millis(200),
            total: Duration::from_millis(300),
            attempts: 3,
            backoff: Duration::from_millis(10),
        });
    }

    /// A gateway answering the n-th media update (from 0) with `script(n)`.
    fn scripted(script: impl Fn(usize) -> (u16, String) + Send + Sync + 'static) -> MockGateway {
        let n = AtomicUsize::new(0);
        MockGateway::start(move |_| script(n.fetch_add(1, Ordering::SeqCst)))
    }

    fn update(client: &GatewayClient) -> Result<String, MobileError> {
        block_on(client.update_media(&client.primary_route(), "jwt", "tok", "v=0 offer"))
    }

    /// Transport failures are retried, a bounded number of times.
    #[test]
    fn retries_are_bounded() {
        let gw = scripted(|_| (0, String::new()));
        let client = GatewayClient::new(gw.base_url.clone());
        quick(&client);
        assert!(update(&client).is_err());
        assert_eq!(gw.requests().len(), 3);
    }

    #[test]
    fn a_final_answer_is_not_retried() {
        for (status, want) in [
            (404, MobileError::InvalidState),
            (401, MobileError::AuthenticationError),
            (504, MobileError::Timeout),
            // The gateway relays this call's media: no update will do.
            (409, MobileError::GatewayError),
            // Answered, but unreadable: the re-INVITE is done already.
            (200, MobileError::GatewayError),
        ] {
            let body = if status == 200 { "not json" } else { "{}" };
            let gw = scripted(move |_| (status, body.into()));
            let client = GatewayClient::new(gw.base_url.clone());
            quick(&client);
            let err = update(&client).unwrap_err();
            assert_eq!(
                std::mem::discriminant(&err),
                std::mem::discriminant(&want),
                "{status}: {err:?}"
            );
            assert_eq!(gw.requests().len(), 1, "{status}");
        }
    }

    /// A gateway that does not answer in time: the attempt is cut at the
    /// total timeout, not the 30 s of other requests, and tried again.
    #[test]
    fn a_stalled_attempt_times_out_fast_and_is_retried() {
        let gw = scripted(|n| {
            if n == 0 {
                std::thread::sleep(Duration::from_millis(1500));
            }
            (200, ANSWER.into())
        });
        let client = GatewayClient::new(gw.base_url.clone());
        quick(&client);
        let started = Instant::now();
        assert_eq!(update(&client).unwrap(), "v=0 answer");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
    }

    /// A connection lost after the request was sent is retried too.
    #[test]
    fn a_dropped_connection_is_retried() {
        let gw = scripted(|n| {
            if n == 0 {
                (0, String::new())
            } else {
                (200, ANSWER.into())
            }
        });
        let client = GatewayClient::new(gw.base_url.clone());
        quick(&client);
        assert_eq!(update(&client).unwrap(), "v=0 answer");
    }

    /// Nothing listening: refused at once, three times, then a network error.
    #[test]
    fn an_unreachable_gateway_fails_after_three_quick_attempts() {
        let client = GatewayClient::new("http://127.0.0.1:9".into());
        quick(&client);
        let started = Instant::now();
        assert!(matches!(update(&client), Err(MobileError::NetworkError)));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// After a network change every route gets a new client: the slot it
    /// lives in is shared by every clone of a route, so the routes calls
    /// hold pick it up too.
    #[test]
    fn routes_held_by_calls_share_the_client_that_reset_replaces() {
        let client = GatewayClient::new("http://127.0.0.1:9".into());
        let held = client.primary_route();
        assert!(Arc::ptr_eq(&held.client, &client.primary_route().client));
        client.reset_connections();
        assert!(Arc::ptr_eq(&held.client, &client.primary_route().client));
    }
}
