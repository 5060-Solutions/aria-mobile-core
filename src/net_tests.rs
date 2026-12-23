//! Reliability end to end: a network switch in the middle of a call, and a
//! gateway instance that goes away and comes back.
//!
//! Two pieces stand in for the far side:
//!
//! - [`Instance`]: one push-gateway instance over HTTP, which can be killed
//!   (its port refuses connections) and revived on the same port. Like the
//!   real gateway it places calls only for devices registered on it.
//! - [`Relay`]: the PBX media relay with the behaviour of aria-cloud-pbx's
//!   re-point on re-INVITE: it sends to, and accepts only from, the address
//!   signalling gave it; a media update (`POST /v1/calls/{t}/media`) moves
//!   it to the new address, and a packet from anywhere else is dropped.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;

// ── Fake media relay ──────────────────────────────────────────────────────

/// The PBX side of the call's media.
struct Relay {
    codec: AudioCodec,
    socket: Arc<UdpSocket>,
    /// Where it sends and the only source it accepts.
    signaled: Arc<Mutex<Option<SocketAddr>>>,
    /// Packets accepted, by source port.
    from_ports: Arc<Mutex<Vec<u16>>>,
    dropped: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    /// SDES-SRTP like the PBX relay's per-leg SRTP: when on, the relay
    /// answers RTP/SAVP with its own key, opens what the phone sends with the
    /// phone's key, and seals what it sends.
    srtp: Arc<Mutex<RelaySrtp>>,
    /// Packets from the signalled address that failed to authenticate.
    undecryptable: Arc<AtomicU64>,
    /// Send nothing: the far end hung up, or says nothing.
    quiet: AtomicBool,
    /// Send without SRTP although the call negotiated it.
    unsealed: AtomicBool,
}

#[derive(Default)]
struct RelaySrtp {
    on: bool,
    /// The relay's key, as in its crypto line.
    key: String,
    out: Option<rtp_engine::srtp::SrtpContext>,
    inbound: Option<rtp_engine::srtp::SrtpContext>,
    /// The phone's key the inbound context was made from.
    phone_key: Option<String>,
}

impl Relay {
    fn start() -> Arc<Self> {
        let tone = (0..160)
            .map(|i| if i % 2 == 0 { 0x10 } else { 0x90 })
            .collect();
        Self::with_audio(AudioCodec::Pcmu, vec![tone])
    }

    /// Repeat a sequence of pre-encoded 20 ms audio frames on the test call.
    fn with_audio(codec: AudioCodec, payloads: Vec<Vec<u8>>) -> Arc<Self> {
        assert!(!payloads.is_empty());
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        let relay = Arc::new(Self {
            codec,
            socket,
            signaled: Arc::default(),
            from_ports: Arc::default(),
            dropped: Arc::default(),
            stop: Arc::default(),
            srtp: Arc::default(),
            undecryptable: Arc::default(),
            quiet: AtomicBool::default(),
            unsealed: AtomicBool::default(),
        });
        let weak = Arc::downgrade(&relay);
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut seq: u16 = 1;
            let mut next_send = Instant::now();
            let mut timestamp = codec.clock_rate() / 50;
            while let Some(r) = weak.upgrade() {
                if r.stop.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok((n, from)) = r.socket.recv_from(&mut buf) {
                    if n >= 12 {
                        if *r.signaled.lock().unwrap() == Some(from) {
                            let mut srtp = r.srtp.lock().unwrap();
                            if let Some(ctx) = srtp.inbound.as_mut() {
                                if ctx.unprotect_rtp(&buf[..n]).is_err() {
                                    r.undecryptable.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                            }
                            r.from_ports.lock().unwrap().push(from.port());
                        } else {
                            r.dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                if Instant::now() >= next_send {
                    next_send += Duration::from_millis(20);
                    let to = *r.signaled.lock().unwrap();
                    if let Some(to) = to.filter(|_| !r.quiet.load(Ordering::Relaxed)) {
                        let payload = &payloads[usize::from(seq.wrapping_sub(1)) % payloads.len()];
                        let mut packet = Vec::with_capacity(12 + payload.len() + 10);
                        packet.extend_from_slice(&[0x80, codec.payload_type()]);
                        packet.extend_from_slice(&seq.to_be_bytes());
                        packet.extend_from_slice(&timestamp.to_be_bytes());
                        packet.extend_from_slice(&0x5eed_u32.to_be_bytes());
                        packet.extend_from_slice(payload);
                        timestamp = timestamp.wrapping_add(codec.clock_rate() / 50);
                        let sealed = !r.unsealed.load(Ordering::Relaxed);
                        if let Some(ctx) = r.srtp.lock().unwrap().out.as_mut().filter(|_| sealed) {
                            packet = ctx.protect_rtp(&packet).unwrap();
                        }
                        let _ = r.socket.send_to(&packet, to);
                        seq = seq.wrapping_add(1);
                    }
                }
            }
        });
        relay
    }

    fn port(&self) -> u16 {
        self.socket.local_addr().unwrap().port()
    }

    /// Point at the address an SDP gives (all on loopback here).
    fn signal(&self, sdp: &str) {
        let port = sdp
            .lines()
            .find_map(|l| l.strip_prefix("m=audio "))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|p| p.parse::<u16>().ok())
            .expect("an m=audio port");
        *self.signaled.lock().unwrap() = Some(SocketAddr::from(([127, 0, 0, 1], port)));
        // Follow the phone's crypto line: its key opens what it sends.
        let mut srtp = self.srtp.lock().unwrap();
        let phone_key = rtp_engine::srtp::parse_sdp_crypto(sdp).filter(|_| srtp.on);
        let Some(key) = phone_key else {
            srtp.out = None;
            srtp.inbound = None;
            srtp.phone_key = None;
            return;
        };
        if srtp.phone_key.as_deref() != Some(key.as_str()) {
            srtp.inbound = Some(rtp_engine::srtp::SrtpContext::from_base64(&key).unwrap());
            srtp.phone_key = Some(key);
            if srtp.out.is_none() {
                srtp.out = Some(rtp_engine::srtp::SrtpContext::from_base64(&srtp.key).unwrap());
            }
        }
    }

    /// Answer RTP/SAVP with the relay's own key from now on (`on`), or
    /// plain RTP/AVP.
    fn use_srtp(&self, on: bool) {
        let mut srtp = self.srtp.lock().unwrap();
        srtp.on = on;
        if on && srtp.key.is_empty() {
            srtp.key = rtp_engine::srtp::SrtpContext::generate().unwrap().1;
        }
    }

    fn relay_key(&self) -> String {
        self.srtp.lock().unwrap().key.clone()
    }

    fn answer_sdp(&self) -> String {
        let srtp = self.srtp.lock().unwrap();
        let (profile, crypto) = if srtp.on && srtp.phone_key.is_some() {
            (
                "RTP/SAVP",
                rtp_engine::srtp::build_sdp_crypto_line(&srtp.key),
            )
        } else {
            ("RTP/AVP", String::new())
        };
        let pt = self.codec.payload_type();
        let channels = if self.codec == AudioCodec::Opus {
            "/2"
        } else {
            ""
        };
        format!(
            "v=0\r\no=pbx 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
             m=audio {} {profile} {pt}\r\na=rtpmap:{pt} {}/{}{channels}\r\n{crypto}a=sendrecv\r\n",
            self.port(),
            self.codec.name(),
            self.codec.clock_rate()
        )
    }

    /// An incoming call's offer, as the PBX sends it: RTP/SAVP with the
    /// relay's key when SRTP is on (tag 7, to check the answer echoes it).
    fn offer_sdp(&self) -> String {
        let srtp = self.srtp.lock().unwrap();
        let (profile, crypto) = if srtp.on {
            (
                "RTP/SAVP",
                format!(
                    "a=crypto:7 AES_CM_128_HMAC_SHA1_80 inline:{}|2^31\r\n",
                    srtp.key
                ),
            )
        } else {
            ("RTP/AVP", String::new())
        };
        format!(
            "v=0\r\no=pbx 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
             m=audio {} {profile} 0 101\r\na=rtpmap:0 PCMU/8000\r\n\
             a=rtpmap:101 telephone-event/8000\r\n{crypto}a=sendrecv\r\n",
            self.port()
        )
    }

    fn heard_from(&self, port: u16) -> usize {
        self.from_ports
            .lock()
            .unwrap()
            .iter()
            .filter(|p| **p == port)
            .count()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

// ── Fake gateway instance ─────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    body: String,
}

struct InstanceState {
    name: String,
    port: u16,
    alive: AtomicBool,
    seen: Mutex<Vec<Seen>>,
    devices: Mutex<HashSet<String>>,
    next: AtomicUsize,
    relay: Mutex<Option<Arc<Relay>>>,
    /// Answer 401 to heartbeats (an expired token).
    reject_tokens: AtomicBool,
    /// Refuse an RTP/SAVP call offer as a PBX without SRTP does (488),
    /// reported the way the gateway reports it (`Some(body)` is the 502 body).
    refuse_savp: Mutex<Option<String>>,
    refuse_video: AtomicBool,
    video: video::VideoSlot,
    /// What a status poll answers instead of `active`.
    status: Mutex<Option<&'static str>>,
    /// Run when `/health` is asked.
    on_health: Mutex<Option<Box<dyn Fn() + Send>>>,
}

/// One gateway instance on loopback.
struct Instance(Arc<InstanceState>);

impl Drop for Instance {
    fn drop(&mut self) {
        self.0.video.stop();
        if self.0.alive.swap(false, Ordering::SeqCst) {
            // Drop also runs during a panic. Wake accept without asserting
            // or waiting for any of the connection handlers to finish.
            let _ = std::net::TcpStream::connect(("127.0.0.1", self.0.port));
        }
    }
}

impl Instance {
    fn start(name: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(InstanceState {
            name: name.into(),
            port,
            alive: AtomicBool::new(true),
            seen: Mutex::default(),
            devices: Mutex::default(),
            next: AtomicUsize::new(1),
            relay: Mutex::new(None),
            reject_tokens: AtomicBool::new(false),
            refuse_savp: Mutex::new(None),
            refuse_video: AtomicBool::new(false),
            video: video::VideoSlot::default(),
            status: Mutex::default(),
            on_health: Mutex::default(),
        });
        Self::serve(Arc::clone(&state), listener);
        Self(state)
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.0.port)
    }

    fn authority(&self) -> String {
        format!("127.0.0.1:{}", self.0.port)
    }

    fn with_relay(&self, relay: &Arc<Relay>) {
        *self.0.relay.lock().unwrap() = Some(Arc::clone(relay));
    }

    /// Stop listening: connections are refused from now on.
    fn kill(&self) {
        self.0.alive.store(false, Ordering::SeqCst);
        // Wake the accept loop so it drops the listener now.
        let _ = std::net::TcpStream::connect(("127.0.0.1", self.0.port));
        let deadline = Instant::now() + Duration::from_secs(2);
        while std::net::TcpStream::connect(("127.0.0.1", self.0.port)).is_ok() {
            assert!(Instant::now() < deadline, "instance still listening");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Listen again on the same port (it has forgotten nothing).
    fn revive(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let listener = loop {
            match TcpListener::bind(("127.0.0.1", self.0.port)) {
                Ok(l) => break l,
                Err(e) => {
                    assert!(Instant::now() < deadline, "rebind: {e}");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };
        self.0.alive.store(true, Ordering::SeqCst);
        Self::serve(Arc::clone(&self.0), listener);
    }

    /// Answer status polls with `status` from now on.
    fn says(&self, status: &'static str) {
        *self.0.status.lock().unwrap() = Some(status);
    }

    /// How many hangups of `token`'s call this instance has been sent.
    fn hangups(&self, token: &str) -> usize {
        self.count("POST", &format!("/v1/calls/{token}/hangup"))
    }

    /// Wait for `n` more status polls.
    fn wait_for_polls(&self, n: usize) {
        let from = self.count("GET", "/v1/calls/");
        wait_until("status polls", Duration::from_secs(5), || {
            self.count("GET", "/v1/calls/") >= from + n
        });
    }

    fn count(&self, method: &str, prefix: &str) -> usize {
        self.0
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.method == method && s.path.starts_with(prefix))
            .count()
    }

    fn serve(state: Arc<InstanceState>, listener: TcpListener) {
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if !state.alive.load(Ordering::SeqCst) {
                    return; // drops the listener
                }
                let Ok(stream) = stream else { continue };
                let state = Arc::clone(&state);
                std::thread::spawn(move || handle(&state, stream));
            }
        });
    }
}

fn handle(state: &InstanceState, mut stream: std::net::TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let mut parts = line.split_whitespace();
    let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
        return;
    };
    let (method, path) = (method.to_string(), path.to_string());
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).is_err() {
            return;
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((n, v)) = h.split_once(':') {
            if n.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; len];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let body = String::from_utf8_lossy(&body).into_owned();
    state.seen.lock().unwrap().push(Seen {
        method: method.clone(),
        path: path.clone(),
        body: body.clone(),
    });
    let (status, json) = respond(state, &method, &path, &body);
    // Status 0: the connection is dropped without an answer.
    if status == 0 {
        return;
    }
    let resp = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{json}",
        json.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    // Let the client close first, so this port is free to listen on again.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let mut sink = [0u8; 64];
    let _ = stream.read(&mut sink);
}

fn respond(state: &InstanceState, method: &str, path: &str, body: &str) -> (u16, String) {
    let relay = state.relay.lock().unwrap().clone();
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (method, segs.as_slice()) {
        ("GET", ["health"]) => {
            if let Some(then) = state.on_health.lock().unwrap().as_ref() {
                then();
            }
            (200, "\"ok\"".into())
        }
        ("POST", ["v1", "devices"]) => {
            let n = state.next.fetch_add(1, Ordering::Relaxed);
            let id = format!("{}-dev{n}", state.name);
            state.devices.lock().unwrap().insert(id.clone());
            (
                200,
                format!(r#"{{"device_id":"{id}","status":"registering"}}"#),
            )
        }
        ("POST", ["v1", "devices", _, "heartbeat"])
            if state.reject_tokens.load(Ordering::SeqCst) =>
        {
            (401, String::new())
        }
        ("GET", ["v1", "calls", tok]) if tok.starts_with(&state.name) => (
            200,
            serde_json::json!({
                "call_token": tok,
                "caller_uri": "2000@pbx",
                "caller_name": null,
                "sdp_offer": relay.map_or_else(
                    || "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 4000 RTP/AVP 0\r\n".to_string(),
                    |r| r.offer_sdp(),
                ),
            })
            .to_string(),
        ),
        ("POST", ["v1", "calls", _, "accept"]) => {
            if let Some(relay) = relay {
                let req: serde_json::Value = serde_json::from_str(body).unwrap();
                relay.signal(req["sdp_answer"].as_str().unwrap());
            }
            (200, "{}".into())
        }
        ("POST", ["v1", "devices", id, "heartbeat"]) => {
            if state.devices.lock().unwrap().contains(*id) {
                (204, String::new())
            } else {
                (404, String::new())
            }
        }
        ("DELETE", ["v1", "devices", id]) => {
            state.devices.lock().unwrap().remove(*id);
            (204, String::new())
        }
        ("POST", ["v1", "calls"]) => {
            // Like the gateway: only for a device registered here.
            if state.devices.lock().unwrap().is_empty() {
                return (404, String::new());
            }
            let Some(relay) = relay else {
                return (502, String::new());
            };
            let offer: serde_json::Value = serde_json::from_str(body).unwrap();
            let sdp = offer["sdp_offer"].as_str().unwrap();
            if let Some(refusal) = state.refuse_savp.lock().unwrap().clone() {
                if sdp.contains("RTP/SAVP") {
                    return (502, refusal);
                }
            }
            if sdp.contains("m=video ") && state.refuse_video.load(Ordering::Relaxed) {
                return (
                    502,
                    r#"{"error":"media_not_acceptable","sip_status":488}"#.into(),
                );
            }
            relay.signal(sdp);
            let mut reply = relay.answer_sdp();
            if sdp.contains("m=video ") {
                let local = sdp
                    .lines()
                    .map(|line| {
                        if line.starts_with("c=") {
                            "c=IN IP4 127.0.0.1"
                        } else {
                            line
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\r\n");
                reply = runtime().block_on(state.video.answer(
                    &local,
                    reply,
                    &[VideoCodec::H264, VideoCodec::Vp8],
                ));
            }
            let n = state.next.fetch_add(1, Ordering::Relaxed);
            let answer = serde_json::json!({
                "call_token": format!("{}-call{n}", state.name),
                "sdp_answer": reply,
            });
            (200, answer.to_string())
        }
        ("GET", ["v1", "calls", _, "status"]) => {
            let status = state.status.lock().unwrap().unwrap_or("active");
            match status {
                "drop" => (0, String::new()),
                // Slower than the connected watch waits, in these tests.
                "slow_ended" => {
                    std::thread::sleep(Duration::from_millis(600));
                    (200, r#"{"status":"ended"}"#.into())
                }
                "hang" => {
                    std::thread::sleep(Duration::from_secs(30));
                    (0, String::new())
                }
                "http401" => (401, String::new()),
                "http502" => (502, String::new()),
                _ => (200, format!(r#"{{"status":"{status}"}}"#)),
            }
        }
        ("POST", ["v1", "calls", _, "media"]) => {
            let Some(relay) = relay else {
                return (404, String::new());
            };
            let req: serde_json::Value = serde_json::from_str(body).unwrap();
            // The PBX re-points the leg to the address in the re-INVITE.
            relay.signal(req["sdp"].as_str().unwrap());
            (
                200,
                serde_json::json!({ "sdp_answer": relay.answer_sdp() }).to_string(),
            )
        }
        ("POST", ["v1", "calls", _, "hangup"]) => (200, "{}".into()),
        _ => (404, String::new()),
    }
}

// ── The app ───────────────────────────────────────────────────────────────

#[derive(Default)]
struct Speaker {
    /// Loud frames played, so silence (hold, nothing arriving) is not
    /// counted as audio.
    loud_frames: AtomicU64,
    /// Frames that are exactly the relay's tone, decoded: proof that SRTP
    /// was opened, since sealed bytes played as PCMU are loud noise too.
    tone_frames: AtomicU64,
}

struct Bridge(Arc<Speaker>);

impl media::PlatformAudioBridge for Bridge {
    fn on_playback_audio(&self, samples: Vec<i16>, _sample_rate: u32) {
        if samples.iter().any(|s| s.unsigned_abs() > 1000) {
            self.0.loud_frames.fetch_add(1, Ordering::Relaxed);
        }
        let is_tone = samples.len() >= 2
            && samples[0] != samples[1]
            && samples
                .chunks(2)
                .all(|p| p.len() < 2 || (p[0], p[1]) == (samples[0], samples[1]));
        if is_tone {
            self.0.tone_frames.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn on_capture_audio(&self, _sample_rate: u32, frame_size: u32) -> Vec<i16> {
        (0..frame_size)
            .map(|i| if i % 2 == 0 { 8000 } else { -8000 })
            .collect()
    }
}

/// (device_id, status, error) of one `on_registration_changed`.
type RegEvent = (String, String, Option<String>);

#[derive(Default, Clone)]
struct App {
    auth_required: Arc<AtomicUsize>,
    calls: Arc<Mutex<Vec<CallInfo>>>,
    registration: Arc<Mutex<Vec<RegEvent>>>,
    errors: Arc<Mutex<Vec<String>>>,
}

impl MobileEventHandler for App {
    fn on_registration_changed(&self, device_id: String, status: String, error: Option<String>) {
        self.registration
            .lock()
            .unwrap()
            .push((device_id, status, error));
    }
    fn on_incoming_call(&self, _offer: CallOffer) {}
    fn on_call_state_changed(&self, info: CallInfo) {
        self.calls.lock().unwrap().push(info);
    }
    fn on_media_stats(&self, _call_id: String, _stats: MediaStats) {}
    fn on_error(&self, _context: String, message: String) {
        self.errors.lock().unwrap().push(message);
    }
    fn on_auth_required(&self) {
        self.auth_required.fetch_add(1, Ordering::SeqCst);
    }
}

impl App {
    fn ended(&self, call_id: &str) -> Vec<CallInfo> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.call_id == call_id && c.state == CallState::Ended)
            .cloned()
            .collect()
    }

    fn statuses(&self) -> Vec<String> {
        self.registration
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.1.clone())
            .collect()
    }
}

fn registration() -> DeviceRegistration {
    DeviceRegistration {
        platform: "ios".into(),
        push_token: "push".into(),
        bundle_id: None,
        alert_token: None,
        originate: false,
        device_model: None,
        app_version: None,
        sip: SipCredentials {
            username: "1001".into(),
            password: "pw".into(),
            domain: "sip.example.com".into(),
            registrar: None,
            transport: "tls".into(),
            port: 5061,
            auth_username: None,
            display_name: "Alice".into(),
        },
    }
}

fn engine(instances: &[&Instance]) -> (AriaMobileEngine, App, Arc<Speaker>) {
    init_runtime();
    let mut engine = AriaMobileEngine::new(GatewayConfig {
        base_url: instances[0].url(),
        api_key: "jwt".into(),
    });
    engine.poll_interval = Duration::from_millis(50);
    engine.rebind_stun_budget = Duration::from_millis(10);
    // No STUN: the interface address (loopback here) is what is offered.
    engine.stun_probe = Arc::new(|| Box::pin(async { None }));
    // One machine's route never changes: move the media on every change.
    engine.keep_unchanged_path = false;
    engine.instance_lost_after = (Duration::from_millis(300), Duration::from_secs(3));
    engine.media_silence = (ACTIVE_SILENCE, HELD_SILENCE);
    engine
        .gateway
        .set_hangup_retry(gateway_client::HangupRetry {
            first: Duration::from_millis(50),
            max: Duration::from_millis(200),
            give_up: Duration::from_secs(20),
        });
    *engine.registrar.failback_timing.write().unwrap() = registration::FailbackTiming {
        first: Duration::from_millis(200),
        max: Duration::from_millis(400),
    };
    // Quiet unless a test speeds it up (`fast_supervisor`).
    *engine.registrar.supervisor_timing.write().unwrap() = slow_supervisor();
    let urls: Vec<String> = instances.iter().map(|i| i.url()).collect();
    let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
    engine.gateway.set_test_routes(&urls);
    let app = App::default();
    engine.set_event_handler(Box::new(app.clone()));
    let speaker = Arc::new(Speaker::default());
    engine.set_audio_bridge(Box::new(Bridge(Arc::clone(&speaker))));
    (engine, app, speaker)
}

fn slow_supervisor() -> registration::SupervisorTiming {
    registration::SupervisorTiming {
        keepalive: Duration::from_secs(3600),
        first: Duration::from_secs(3600),
        max: Duration::from_secs(3600),
    }
}

fn fast_supervisor(engine: &AriaMobileEngine, keepalive_ms: u64) {
    *engine.registrar.supervisor_timing.write().unwrap() = registration::SupervisorTiming {
        keepalive: Duration::from_millis(keepalive_ms),
        first: Duration::from_millis(50),
        max: Duration::from_millis(200),
    };
}

fn flush(engine: &AriaMobileEngine) {
    engine.events.flush();
}

fn wait_until(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < limit, "{what}: not within {limit:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn call(engine: &AriaMobileEngine) -> String {
    let id = new_outgoing_call_id();
    engine
        .make_call_with_id(
            id.clone(),
            "1002".into(),
            registration().sip,
            vec![AudioCodec::Pcmu],
        )
        .expect("the call connects");
    id
}

fn local_port_of(engine: &AriaMobileEngine, call_id: &str) -> u16 {
    engine.calls.lock().unwrap()[call_id]
        .media
        .as_ref()
        .unwrap()
        .local_port()
}

// ── Tests ─────────────────────────────────────────────────────────────────

/// The phone moves from Wi-Fi to cellular mid-call: a new local socket (new
/// address), a re-INVITE through the gateway, and the relay follows. Audio
/// keeps flowing both ways and the call never ends.
#[test]
fn a_network_switch_mid_call_keeps_audio_flowing_both_ways() {
    let gw = Instance::start("gw1");
    let relay = Relay::start();
    gw.with_relay(&relay);
    let (engine, app, speaker) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();
    let call_id = call(&engine);

    let wifi_port = local_port_of(&engine, &call_id);
    wait_until("audio both ways on Wi-Fi", Duration::from_secs(3), || {
        relay.heard_from(wifi_port) >= 10 && speaker.loud_frames.load(Ordering::Relaxed) >= 10
    });

    // The network changes. The Wi-Fi socket is now on a dead path: what
    // the relay gets from it (stray in-flight packets) no longer counts.
    engine.notify_network_change();
    wait_until(
        "media moved to a new socket",
        Duration::from_secs(3),
        || local_port_of(&engine, &call_id) != wifi_port,
    );
    let cell_port = local_port_of(&engine, &call_id);
    wait_until(
        "the gateway re-INVITEd with the new address",
        Duration::from_secs(3),
        || {
            gw.0.seen.lock().unwrap().iter().any(|s| {
                s.path.ends_with("/media") && s.body.contains(&format!("m=audio {cell_port} "))
            })
        },
    );

    let heard_before = speaker.loud_frames.load(Ordering::Relaxed);
    wait_until(
        "audio both ways on cellular",
        Duration::from_secs(3),
        || {
            relay.heard_from(cell_port) >= 10
                && speaker.loud_frames.load(Ordering::Relaxed) >= heard_before + 10
        },
    );
    let old_after = relay.heard_from(wifi_port);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        relay.heard_from(wifi_port),
        old_after,
        "nothing is sent from the old socket any more"
    );

    flush(&engine);
    assert!(app.ended(&call_id).is_empty(), "the call must not end");
    assert_eq!(
        engine.get_active_call().unwrap().state,
        CallState::Connected
    );
    assert_eq!(
        engine.get_active_call().unwrap().codec.as_deref(),
        Some("PCMU")
    );
    assert!(
        app.statuses()
            .ends_with(&["recovering".into(), "registered".into()]),
        "{:?}",
        app.statuses()
    );
    engine.hangup(call_id).unwrap();
}

/// A network change that kept the call's path (same default-route address,
/// audio still arriving: an app's repeated callback, a return to the
/// foreground) leaves the media alone: same socket, no re-offer.
#[test]
fn a_network_change_that_kept_the_path_leaves_the_media_alone() {
    let gw = Instance::start("gw1");
    let relay = Relay::start();
    gw.with_relay(&relay);
    let (mut engine, _app, speaker) = engine(&[&gw]);
    engine.keep_unchanged_path = true;
    engine.register_device(registration()).unwrap();
    let call_id = call(&engine);
    let port = local_port_of(&engine, &call_id);
    wait_until("audio both ways", Duration::from_secs(3), || {
        relay.heard_from(port) >= 10 && speaker.loud_frames.load(Ordering::Relaxed) >= 10
    });

    engine.notify_network_change();
    engine.notify_network_change();
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(local_port_of(&engine, &call_id), port, "same socket");
    assert!(
        !gw.0
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.path.ends_with("/media")),
        "no re-offer"
    );
    engine.hangup(call_id).unwrap();
}

/// gw1 (preferred) goes away: a new call moves the registration to gw2 and
/// is placed there. gw1 comes back: nothing moves while the call is live,
/// and the device fails back once it has ended.
#[test]
fn registration_and_new_calls_move_to_the_other_instance_and_fail_back_later() {
    let gw1 = Instance::start("gw1");
    let gw2 = Instance::start("gw2");
    let relay = Relay::start();
    gw1.with_relay(&relay);
    gw2.with_relay(&relay);
    let (engine, app, _) = engine(&[&gw1, &gw2]);

    engine.register_device(registration()).unwrap();
    assert_eq!(engine.current_gateway(), Some(gw1.authority()));
    assert_eq!(gw2.count("POST", "/v1/devices"), 0, "gw2 is the backup");

    gw1.kill();
    let call_id = call(&engine);
    assert_eq!(engine.current_gateway(), Some(gw2.authority()));
    assert_eq!(
        gw2.count("POST", "/v1/devices"),
        1,
        "registered on gw2 first"
    );
    assert_eq!(
        gw2.count("POST", "/v1/calls"),
        1,
        "then the call is placed there"
    );

    // gw1 is back, but a live call never moves, and neither does the
    // registration while it is up.
    gw1.revive();
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(
        gw1.count("POST", "/v1/devices"),
        1,
        "no failback during a call"
    );
    assert_eq!(engine.current_gateway(), Some(gw2.authority()));

    engine.hangup(call_id.clone()).unwrap();
    wait_until("failed back to gw1", Duration::from_secs(5), || {
        engine.current_gateway() == Some(gw1.authority())
    });
    assert_eq!(gw1.count("POST", "/v1/devices"), 2);
    wait_until("gw2's registration removed", Duration::from_secs(2), || {
        gw2.count("DELETE", "/v1/devices/gw2-dev") == 1
    });
    flush(&engine);
    let reg = app.registration.lock().unwrap().clone();
    let last = reg.last().unwrap();
    assert_eq!(last.1, "registered");
    assert!(last.0.starts_with("gw1-dev"), "the new device_id: {last:?}");
    assert_eq!(app.ended(&call_id).len(), 1);
}

/// A network change after the registered instance died moves the
/// registration, reporting `recovering` then `registered`.
#[test]
fn a_network_change_moves_the_registration_off_a_dead_instance() {
    let gw1 = Instance::start("gw1");
    let gw2 = Instance::start("gw2");
    let (engine, app, _) = engine(&[&gw1, &gw2]);
    engine.register_device(registration()).unwrap();
    gw1.kill();
    engine.notify_network_change();
    wait_until("moved to gw2", Duration::from_secs(3), || {
        engine.current_gateway() == Some(gw2.authority())
    });
    flush(&engine);
    let statuses = app.statuses();
    assert_eq!(
        statuses,
        ["registered", "recovering", "registered"],
        "{statuses:?}"
    );
}

/// A live call on an instance that dies, its audio with it, ends once,
/// `Failed`, when another instance shows the gateway side is what went away.
#[test]
fn a_live_call_on_a_dead_instance_ends_cleanly_exactly_once() {
    let gw1 = Instance::start("gw1");
    let gw2 = Instance::start("gw2");
    let relay = Relay::start();
    gw1.with_relay(&relay);
    let (engine, app, _) = engine(&[&gw1, &gw2]);
    engine.register_device(registration()).unwrap();
    let call_id = call(&engine);
    assert_eq!(gw1.count("POST", "/v1/calls"), 1);

    gw1.kill();
    relay.quiet.store(true, Ordering::Relaxed);
    wait_until("the call ended", Duration::from_secs(5), || {
        flush(&engine);
        !app.ended(&call_id).is_empty()
    });
    std::thread::sleep(Duration::from_millis(500));
    flush(&engine);
    let ended = app.ended(&call_id);
    assert_eq!(ended.len(), 1, "exactly one Ended");
    assert_eq!(ended[0].end_reason, Some(EndReason::Failed));
    assert!(engine.get_active_call().is_none());
    // A hangup afterwards finds nothing and reports nothing more.
    let _ = engine.hangup(call_id.clone());
    flush(&engine);
    assert_eq!(app.ended(&call_id).len(), 1);
}

/// A failed heartbeat with no instance reachable reports `failed`.
#[test]
fn recovery_with_no_reachable_instance_reports_failed() {
    let gw1 = Instance::start("gw1");
    let (engine, app, _) = engine(&[&gw1]);
    engine.register_device(registration()).unwrap();
    gw1.kill();
    engine.notify_network_change();
    wait_until("failed reported", Duration::from_secs(3), || {
        flush(&engine);
        app.statuses().last().map(String::as_str) == Some("failed")
    });
    let reg = app.registration.lock().unwrap().clone();
    assert!(reg.last().unwrap().2.is_some(), "with a reason");
}

/// A 401 during recovery asks the app for a token (once) and reports
/// `auth_required`; the new token resumes recovery by itself.
#[test]
fn a_refused_token_during_recovery_resumes_after_set_gateway_token() {
    let gw1 = Instance::start("gw1");
    let (engine, app, _) = engine(&[&gw1]);
    engine.register_device(registration()).unwrap();
    gw1.0.reject_tokens.store(true, Ordering::SeqCst);
    engine.notify_network_change();
    wait_until("auth_required", Duration::from_secs(3), || {
        flush(&engine);
        app.statuses().last().map(String::as_str) == Some("auth_required")
    });
    assert_eq!(app.auth_required.load(Ordering::SeqCst), 1);

    gw1.0.reject_tokens.store(false, Ordering::SeqCst);
    engine.set_gateway_token("jwt-2".into());
    wait_until("registered again", Duration::from_secs(3), || {
        flush(&engine);
        app.statuses().last().map(String::as_str) == Some("registered")
    });
    assert_eq!(
        app.statuses(),
        [
            "registered",
            "recovering",
            "auth_required",
            "recovering",
            "registered"
        ]
    );
}

/// A push for a call offered by the other instance (the registration moved
/// after it was sent) still finds the call.
#[test]
fn an_offer_held_by_the_other_instance_is_found() {
    let gw1 = Instance::start("gw1");
    let gw2 = Instance::start("gw2");
    let (engine, _app, _) = engine(&[&gw1, &gw2]);
    engine.register_device(registration()).unwrap();
    let offer = engine
        .handle_push_notification(PushCallPayload {
            call_token: "gw2-call9".into(),
            caller_uri: "2000@pbx".into(),
            caller_name: None,
            gateway_url: String::new(),
        })
        .expect("the offer is found on gw2");
    assert_eq!(offer.call_token, "gw2-call9");
    assert_eq!(
        gw1.count("GET", "/v1/calls/gw2-call9"),
        1,
        "asked gw1 first"
    );
    assert_eq!(gw2.count("GET", "/v1/calls/gw2-call9"), 1);
    let _ = engine.reject_incoming_call("gw2-call9".into());
}

/// A recovery that fails (the gateway is down) is retried by itself, with
/// no further network change, until the gateway answers: the device ends
/// `registered`, having reported `failed` on the way.
#[test]
fn a_failed_recovery_is_retried_until_the_gateway_is_back() {
    let gw1 = Instance::start("gw1");
    let (engine, app, _) = engine(&[&gw1]);
    engine.register_device(registration()).unwrap();
    fast_supervisor(&engine, 3_600_000);
    gw1.kill();
    engine.notify_network_change();
    wait_until("failed reported", Duration::from_secs(3), || {
        flush(&engine);
        app.statuses().iter().any(|s| s == "failed")
    });
    let tries = gw1.count("POST", "/v1/devices/");
    gw1.revive();
    wait_until("registered again", Duration::from_secs(5), || {
        flush(&engine);
        app.statuses().last().map(String::as_str) == Some("registered")
    });
    assert!(gw1.count("POST", "/v1/devices/") > tries);
}

/// With nothing wrong, the core heartbeats on its own, silently.
#[test]
fn the_core_heartbeats_by_itself_without_noise() {
    let gw1 = Instance::start("gw1");
    let (engine, app, _) = engine(&[&gw1]);
    engine.register_device(registration()).unwrap();
    fast_supervisor(&engine, 80);
    // The supervisor sleeps the old (long) interval once; a failure wakes it.
    gw1.kill();
    engine.notify_network_change();
    gw1.revive();
    wait_until("several heartbeats", Duration::from_secs(5), || {
        gw1.count("POST", "/v1/devices/") >= 4
    });
    wait_until("settled registered", Duration::from_secs(3), || {
        flush(&engine);
        app.statuses().last().map(String::as_str) == Some("registered")
    });
    let n = app.statuses().len();
    std::thread::sleep(Duration::from_millis(400));
    flush(&engine);
    assert_eq!(app.statuses().len(), n, "keepalives report nothing");
}

/// The supervisor holds the registrar weakly: dropping the engine frees it.
#[test]
fn dropping_the_engine_ends_the_supervisor() {
    let gw1 = Instance::start("gw1");
    let (engine, _app, _) = engine(&[&gw1]);
    engine.register_device(registration()).unwrap();
    let weak = Arc::downgrade(&engine.registrar);
    drop(engine);
    wait_until("registrar freed", Duration::from_secs(3), || {
        weak.upgrade().is_none()
    });
}

// ── Media encryption ──────────────────────────────────────────────────────

fn tone(speaker: &Speaker) -> u64 {
    speaker.tone_frames.load(Ordering::Relaxed)
}

fn last_event(app: &App, call_id: &str) -> CallInfo {
    app.calls
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|c| c.call_id == call_id)
        .cloned()
        .expect("an event for the call")
}

fn bodies(gw: &Instance, suffix: &str) -> Vec<String> {
    gw.0.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.method == "POST" && s.path.ends_with(suffix))
        .map(|s| s.body.clone())
        .collect()
}

fn sdp_of(body: &str, field: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    v[field].as_str().unwrap().to_string()
}

/// An outgoing call to a PBX that answers RTP/SAVP: audio is SRTP both ways
/// (the relay authenticates every packet with the phone's key, the phone
/// plays the relay's tone only after opening it), and the call is reported
/// encrypted from `Connected` on.
#[test]
fn an_outgoing_call_is_srtp_both_ways_when_the_pbx_answers_savp() {
    let gw = Instance::start("gw1");
    let relay = Relay::start();
    relay.use_srtp(true);
    gw.with_relay(&relay);
    let (engine, app, speaker) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();
    let call_id = call(&engine);

    let offer = sdp_of(&bodies(&gw, "/v1/calls")[0], "sdp_offer");
    assert!(offer.contains(" RTP/SAVP "), "{offer}");
    assert!(
        offer.contains("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"),
        "{offer}"
    );
    assert!(
        !offer.contains("\r\n\r\n"),
        "no empty line in the SDP:\n{offer}"
    );

    let port = local_port_of(&engine, &call_id);
    wait_until("SRTP both ways", Duration::from_secs(3), || {
        relay.heard_from(port) >= 10 && tone(&speaker) >= 10
    });
    assert_eq!(relay.undecryptable.load(Ordering::Relaxed), 0);
    flush(&engine);
    let connected = app
        .calls
        .lock()
        .unwrap()
        .iter()
        .find(|c| c.call_id == call_id && c.state == CallState::Connected)
        .cloned()
        .unwrap();
    assert!(connected.encrypted, "Connected must say encrypted");
    assert!(engine.call_is_encrypted(call_id.clone()));
    assert!(engine.get_active_call().unwrap().encrypted);
    engine.set_mute(call_id.clone(), true).unwrap();
    flush(&engine);
    assert!(
        last_event(&app, &call_id).encrypted,
        "carried on later events"
    );
    engine.hangup(call_id).unwrap();
}

/// A PBX that answers without a crypto line: the call works in plain RTP
/// and is reported unencrypted.
#[test]
fn an_outgoing_call_answered_without_crypto_is_plain_and_says_so() {
    let gw = Instance::start("gw1");
    let relay = Relay::start();
    gw.with_relay(&relay);
    let (engine, app, speaker) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();
    let call_id = call(&engine);

    let port = local_port_of(&engine, &call_id);
    wait_until("plain audio both ways", Duration::from_secs(3), || {
        relay.heard_from(port) >= 10 && tone(&speaker) >= 10
    });
    flush(&engine);
    assert!(!last_event(&app, &call_id).encrypted);
    assert!(!engine.call_is_encrypted(call_id.clone()));
    engine.hangup(call_id).unwrap();
}

/// A PBX that refuses SRTP outright (488, reported by the gateway as 502
/// `media_not_acceptable`): the call is placed once more with plain RTP,
/// connects, and is reported unencrypted.
#[test]
fn a_488_to_the_srtp_offer_is_retried_once_with_plain_rtp() {
    let gw = Instance::start("gw1");
    let relay = Relay::start();
    gw.with_relay(&relay);
    *gw.0.refuse_savp.lock().unwrap() =
        Some(r#"{"error":"media_not_acceptable","sip_status":488}"#.into());
    let (engine, app, speaker) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();
    let call_id = call(&engine);

    let offers: Vec<String> = bodies(&gw, "/v1/calls")
        .iter()
        .map(|b| sdp_of(b, "sdp_offer"))
        .collect();
    assert_eq!(offers.len(), 2, "one retry");
    assert!(offers[0].contains(" RTP/SAVP "));
    assert!(offers[1].contains(" RTP/AVP "), "{}", offers[1]);
    assert!(!offers[1].contains("a=crypto"), "{}", offers[1]);
    let port = local_port_of(&engine, &call_id);
    wait_until("plain audio both ways", Duration::from_secs(3), || {
        relay.heard_from(port) >= 10 && tone(&speaker) >= 10
    });
    flush(&engine);
    assert!(!last_event(&app, &call_id).encrypted);
    engine.hangup(call_id).unwrap();
}

/// A bare 502 says nothing about why: no retry, the call fails.
#[test]
fn a_failure_that_does_not_say_488_is_not_retried() {
    let gw = Instance::start("gw1");
    let relay = Relay::start();
    gw.with_relay(&relay);
    *gw.0.refuse_savp.lock().unwrap() = Some(String::new());
    let (engine, _app, _) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();

    let r = engine.make_call_with_id(
        new_outgoing_call_id(),
        "1002".into(),
        registration().sip,
        vec![AudioCodec::Pcmu],
    );

    assert!(r.is_err());
    assert_eq!(bodies(&gw, "/v1/calls").len(), 1);
}

/// A network switch on an SRTP call: the re-INVITE offers RTP/SAVP with the
/// same key, the relay keeps its key, and audio stays SRTP both ways on the
/// new socket with no change reported.
#[test]
fn a_network_switch_keeps_srtp_with_the_same_key() {
    let gw = Instance::start("gw1");
    let relay = Relay::start();
    relay.use_srtp(true);
    gw.with_relay(&relay);
    let (engine, app, speaker) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();
    let call_id = call(&engine);
    let first_offer = sdp_of(&bodies(&gw, "/v1/calls")[0], "sdp_offer");
    let key = rtp_engine::srtp::parse_sdp_crypto(&first_offer).unwrap();
    let wifi_port = local_port_of(&engine, &call_id);
    wait_until("SRTP on Wi-Fi", Duration::from_secs(3), || {
        relay.heard_from(wifi_port) >= 10 && tone(&speaker) >= 10
    });

    engine.notify_network_change();
    wait_until("re-INVITE sent", Duration::from_secs(3), || {
        !bodies(&gw, "/media").is_empty()
    });
    let reoffer = sdp_of(&bodies(&gw, "/media")[0], "sdp");
    assert!(reoffer.contains(" RTP/SAVP "), "{reoffer}");
    assert_eq!(
        rtp_engine::srtp::parse_sdp_crypto(&reoffer).as_deref(),
        Some(key.as_str()),
        "the same key is offered again"
    );
    let cell_port = local_port_of(&engine, &call_id);
    assert_ne!(cell_port, wifi_port);
    let before = tone(&speaker);
    wait_until("SRTP on cellular", Duration::from_secs(3), || {
        relay.heard_from(cell_port) >= 10 && tone(&speaker) >= before + 10
    });
    assert_eq!(relay.undecryptable.load(Ordering::Relaxed), 0);
    flush(&engine);
    assert!(app
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.call_id == call_id
            && !matches!(
                c.state,
                CallState::Dialing | CallState::EarlyMedia | CallState::Ringing
            ))
        .all(|c| c.encrypted));
    assert!(engine.call_is_encrypted(call_id.clone()));
    engine.hangup(call_id).unwrap();
}

/// The PBX answers the re-INVITE without crypto: media goes plain (so the
/// call is not silent), and the call is re-reported `encrypted = false`.
#[test]
fn a_reoffer_answered_without_crypto_is_reported_unencrypted() {
    let gw = Instance::start("gw1");
    let relay = Relay::start();
    relay.use_srtp(true);
    gw.with_relay(&relay);
    let (engine, app, speaker) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();
    let call_id = call(&engine);
    wait_until("SRTP", Duration::from_secs(3), || tone(&speaker) >= 10);
    flush(&engine);
    assert!(last_event(&app, &call_id).encrypted);
    let events_before = app.calls.lock().unwrap().len();

    relay.use_srtp(false);
    engine.notify_network_change();
    wait_until("re-reported unencrypted", Duration::from_secs(3), || {
        flush(&engine);
        !last_event(&app, &call_id).encrypted
    });
    let after = app.calls.lock().unwrap()[events_before..].to_vec();
    assert_eq!(after.len(), 1, "one re-report: {after:?}");
    assert_eq!(after[0].state, CallState::Connected);
    assert!(!engine.call_is_encrypted(call_id.clone()));
    let cell_port = local_port_of(&engine, &call_id);
    let before = tone(&speaker);
    wait_until("plain audio both ways", Duration::from_secs(3), || {
        relay.heard_from(cell_port) >= 10 && tone(&speaker) >= before + 10
    });
    // The next move asks for SRTP again.
    engine.notify_network_change();
    wait_until("second re-INVITE", Duration::from_secs(3), || {
        bodies(&gw, "/media").len() >= 2
    });
    assert!(sdp_of(&bodies(&gw, "/media")[1], "sdp").contains(" RTP/SAVP "));
    engine.hangup(call_id).unwrap();
}

fn accept(engine: &AriaMobileEngine) -> CallInfo {
    engine
        .accept_incoming_call("gw1-in1".into(), vec![AudioCodec::Pcmu])
        .expect("the call is answered")
}

/// An incoming RTP/SAVP offer is answered RTP/SAVP with our own key under
/// the offer's tag; SRTP is on before the first frame, both ways.
#[test]
fn an_incoming_srtp_offer_is_answered_savp_and_media_is_srtp() {
    let gw = Instance::start("gw1");
    let relay = Relay::start();
    relay.use_srtp(true);
    gw.with_relay(&relay);
    let (engine, app, speaker) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();

    let info = accept(&engine);

    assert!(info.encrypted, "{info:?}");
    let answer = sdp_of(&bodies(&gw, "/accept")[0], "sdp_answer");
    assert!(answer.contains(" RTP/SAVP 0 101"), "{answer}");
    assert!(
        answer.contains("a=crypto:7 AES_CM_128_HMAC_SHA1_80 inline:"),
        "{answer}"
    );
    assert!(!answer.contains("\r\n\r\n"), "{answer}");
    let ours = rtp_engine::srtp::parse_sdp_crypto(&answer).unwrap();
    assert_ne!(ours, relay.relay_key(), "our own key, not the offer's");
    let port = local_port_of(&engine, &info.call_id);
    wait_until("SRTP both ways", Duration::from_secs(3), || {
        relay.heard_from(port) >= 10 && tone(&speaker) >= 10
    });
    assert_eq!(
        relay.undecryptable.load(Ordering::Relaxed),
        0,
        "no frame was sent in the clear"
    );
    flush(&engine);
    assert!(last_event(&app, &info.call_id).encrypted);
    assert!(engine.call_is_encrypted(info.call_id.clone()));

    // And its network-change re-offer keeps our key.
    engine.notify_network_change();
    wait_until("re-INVITE sent", Duration::from_secs(3), || {
        !bodies(&gw, "/media").is_empty()
    });
    let reoffer = sdp_of(&bodies(&gw, "/media")[0], "sdp");
    assert_eq!(
        rtp_engine::srtp::parse_sdp_crypto(&reoffer).as_deref(),
        Some(ours.as_str())
    );
    engine.hangup(info.call_id).unwrap();
}

/// A plain incoming offer is answered RTP/AVP and reported unencrypted.
#[test]
fn an_incoming_plain_offer_is_answered_plain_and_says_so() {
    let gw = Instance::start("gw1");
    let relay = Relay::start();
    gw.with_relay(&relay);
    let (engine, _app, speaker) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();

    let info = accept(&engine);

    assert!(!info.encrypted);
    let answer = sdp_of(&bodies(&gw, "/accept")[0], "sdp_answer");
    assert!(answer.contains(" RTP/AVP "), "{answer}");
    assert!(!answer.contains("a=crypto"), "{answer}");
    wait_until("plain audio", Duration::from_secs(3), || {
        tone(&speaker) >= 10
    });
    assert!(!engine.call_is_encrypted(info.call_id.clone()));
    engine.hangup(info.call_id).unwrap();
}

#[test]
fn video_488_retries_secure_audio_before_changing_the_media_profile() {
    let gw = Instance::start("video");
    let relay = Relay::start();
    relay.use_srtp(true);
    gw.with_relay(&relay);
    gw.0.refuse_video.store(true, Ordering::Relaxed);
    let (engine, _, speaker) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();
    let id = new_outgoing_call_id();
    let call = engine
        .make_video_call_with_id(
            id.clone(),
            "1002".into(),
            registration().sip,
            vec![AudioCodec::Pcmu],
            vec![VideoCodec::H264],
        )
        .unwrap();
    assert!(call.encrypted);
    assert!(engine.video_session(id.clone()).is_none());
    let offers: Vec<_> = bodies(&gw, "/v1/calls")
        .iter()
        .map(|b| sdp_of(b, "sdp_offer"))
        .collect();
    assert_eq!(offers.len(), 2);
    assert!(offers[0].contains("m=video "));
    assert_eq!(offers[0].split_once("m=video ").unwrap().0, offers[1]);
    assert!(offers[1].contains(" RTP/SAVP "));
    let port = local_port_of(&engine, &id);
    wait_until(
        "audio survives rejected video",
        Duration::from_secs(3),
        || relay.heard_from(port) >= 4 && tone(&speaker) >= 4,
    );
    engine.hangup(id).unwrap();
}

#[test]
fn encrypted_video_and_audio_flow_on_the_same_mobile_call_until_hangup() {
    let gw = Instance::start("video");
    let relay = Relay::start();
    relay.use_srtp(true);
    gw.with_relay(&relay);
    let (engine, _, speaker) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();
    let id = new_outgoing_call_id();
    let call = engine
        .make_video_call_with_id(
            id.clone(),
            "1002".into(),
            registration().sip,
            vec![AudioCodec::Pcmu],
            vec![VideoCodec::Vp8, VideoCodec::H264],
        )
        .unwrap();
    assert!(call.encrypted);
    let tx = engine.video_session(id.clone()).unwrap();
    let rx = gw.0.video.active().unwrap();
    assert!(tx.info().encrypted && rx.info().encrypted);
    assert_eq!(tx.info().codec, VideoCodec::H264);
    assert!(!tx.info().sending);
    let mut key = vec![0, 0, 0, 1, 0x65];
    key.resize(2800, 0x55);
    assert!(tx.set_sending(true) && rx.set_sending(true));
    assert!(tx.send_frame(key.clone(), 1) && rx.send_frame(key.clone(), 1));
    wait_until("both video tracks", Duration::from_secs(2), || {
        tx.info().received_packets == 3 && rx.info().received_packets == 3
    });
    assert_eq!(tx.receive_frame().unwrap().data, key);
    assert_eq!(rx.receive_frame().unwrap().data, key);
    let port = local_port_of(&engine, &id);
    wait_until("voice during video", Duration::from_secs(3), || {
        relay.heard_from(port) >= 5 && tone(&speaker) >= 5
    });
    engine.set_hold(id.clone(), true).unwrap();
    assert!(tx.info().paused);
    engine.set_hold(id.clone(), false).unwrap();
    assert!(!tx.info().sending);
    engine.hangup(id.clone()).unwrap();
    assert!(engine.video_session(id).is_none());
    assert!(tx.info().ended);
    assert!(!tx.send_frame(key, 50_000));
    gw.0.video.stop();
}

#[test]
fn call_audio_filters_are_optional_and_bound_to_one_encrypted_session() {
    struct Silence(Arc<AtomicUsize>);
    impl PcmFilter for Silence {
        fn reset(&mut self) {}
        fn process(&mut self, pcm: &mut [i16], rate: u32) {
            assert_eq!(rate, 8000);
            assert_eq!(pcm.len(), 160);
            self.0.fetch_add(1, Ordering::Release);
            pcm.fill(0);
        }
    }
    let gw = Instance::start("filter");
    let relay = Relay::start();
    relay.use_srtp(true);
    gw.with_relay(&relay);
    let (engine, _, speaker) = engine(&[&gw]);
    engine.register_device(registration()).unwrap();
    assert!(engine.audio_filter_target("missing").is_none());
    let id = call(&engine);
    let target = engine.audio_filter_target(&id).unwrap();
    let deadline = Duration::from_secs(3);
    wait_until("normal unfiltered call", deadline, || tone(&speaker) >= 3);
    let tx = Arc::new(AtomicUsize::new(0));
    let rx = Arc::new(AtomicUsize::new(0));
    let handle = target
        .attach(
            Some(Box::new(Silence(tx.clone()))),
            Some(Box::new(Silence(rx.clone()))),
        )
        .unwrap();
    wait_until("both filters", deadline, || {
        tx.load(Ordering::Acquire) >= 3 && rx.load(Ordering::Acquire) >= 3
    });
    let audible = tone(&speaker);
    engine.set_mute(id.clone(), true).unwrap();
    let before = rx.load(Ordering::Acquire);
    wait_until("playback during mute", deadline, || {
        rx.load(Ordering::Acquire) >= before + 3
    });
    let muted = tx.load(Ordering::Acquire);
    wait_until("continued playout", deadline, || {
        rx.load(Ordering::Acquire) >= before + 6
    });
    assert_eq!(muted, tx.load(Ordering::Acquire));
    assert_eq!(tone(&speaker), audible);
    engine.set_mute(id.clone(), false).unwrap();
    wait_until("capture resumes", deadline, || {
        tx.load(Ordering::Acquire) > muted
    });
    drop(handle);
    wait_until("restored audio", deadline, || tone(&speaker) >= audible + 3);
    let handle = target.attach(None, Some(Box::new(Silence(rx)))).unwrap();
    engine.hangup(id.clone()).unwrap();
    assert!(handle.ended());
    drop(handle);
    assert!(target.attach(Some(Box::new(Silence(tx))), None).is_none());
    assert!(engine.audio_filter_target(&id).is_none());
    assert_eq!(relay.undecryptable.load(Ordering::Relaxed), 0);
}

// ── A call whose gateway cannot speak for it ──────────────────────────────

/// The media silence limits of the test engines.
const ACTIVE_SILENCE: Duration = Duration::from_millis(800);
const HELD_SILENCE: Duration = Duration::from_millis(2500);

/// A connected call on the first of two instances, with audio arriving.
struct LiveCall {
    gw1: Instance,
    gw2: Instance,
    relay: Arc<Relay>,
    engine: AriaMobileEngine,
    app: App,
    speaker: Arc<Speaker>,
    id: String,
}

fn live_call(srtp: bool) -> LiveCall {
    let gw1 = Instance::start("gw1");
    let gw2 = Instance::start("gw2");
    let relay = Relay::start();
    relay.use_srtp(srtp);
    gw1.with_relay(&relay);
    let (engine, app, speaker) = engine(&[&gw1, &gw2]);
    engine.register_device(registration()).unwrap();
    let id = call(&engine);
    wait_until("audio from the far end", Duration::from_secs(3), || {
        speaker.loud_frames.load(Ordering::Relaxed) >= 10
    });
    LiveCall {
        gw1,
        gw2,
        relay,
        engine,
        app,
        speaker,
        id,
    }
}

impl LiveCall {
    /// The call is up, and nothing has said it ended.
    fn assert_up(&self, why: &str) {
        flush(&self.engine);
        assert!(self.app.ended(&self.id).is_empty(), "{why}");
        assert!(
            self.engine.calls.lock().unwrap().contains_key(&self.id),
            "{why}"
        );
    }

    /// The call ends, is reported once, and stays reported once.
    fn assert_ends_once(&self, limit: Duration, reason: EndReason) {
        wait_until("the call ends", limit, || {
            flush(&self.engine);
            !self.app.ended(&self.id).is_empty()
        });
        std::thread::sleep(Duration::from_millis(300));
        flush(&self.engine);
        let ended = self.app.ended(&self.id);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].end_reason, Some(reason));
    }

    fn quiet(&self) {
        self.relay.quiet.store(true, Ordering::Relaxed);
    }

    fn token(&self) -> String {
        self.engine.calls.lock().unwrap()[&self.id]
            .call_token
            .clone()
            .unwrap()
    }
}

/// Past both instance-lost thresholds of the test engines.
const PAST_BOTH_LIMITS: Duration = Duration::from_millis(3800);

#[test]
fn a_lost_instance_does_not_end_a_call_whose_audio_still_arrives() {
    let c = live_call(false);
    c.gw1.kill();
    std::thread::sleep(PAST_BOTH_LIMITS);
    c.assert_up("audio is arriving");
    let played = c.speaker.loud_frames.load(Ordering::Relaxed);
    wait_until("audio still plays", Duration::from_secs(2), || {
        c.speaker.loud_frames.load(Ordering::Relaxed) > played + 10
    });

    // The far end hangs up: only the media stopping says so.
    c.quiet();
    c.assert_ends_once(Duration::from_secs(4), EndReason::Failed);
}

#[test]
fn a_lost_instance_ends_a_call_with_no_audio() {
    let c = live_call(false);
    c.quiet();
    c.gw1.kill();
    c.assert_ends_once(Duration::from_secs(4), EndReason::Failed);
}

#[test]
fn a_gateway_that_forgot_the_call_does_not_end_it_while_audio_arrives() {
    let c = live_call(false);
    c.gw1.says("unknown");
    c.gw1.wait_for_polls(8);
    c.assert_up("audio is arriving");
    c.quiet();
    c.assert_ends_once(Duration::from_secs(4), EndReason::RemoteHangup);
}

#[test]
fn an_instance_that_comes_back_ends_the_call_when_it_says_so() {
    let c = live_call(false);
    c.gw1.kill();
    std::thread::sleep(PAST_BOTH_LIMITS);
    c.gw1.revive();
    c.gw1.wait_for_polls(3);
    c.assert_up("the gateway answers for the call again");
    // A short silence is nothing while the gateway speaks for the call.
    c.quiet();
    std::thread::sleep(ACTIVE_SILENCE * 2);
    c.assert_up("the gateway says it is active");
    c.relay.quiet.store(false, Ordering::Relaxed);
    c.gw1.says("ended");
    c.assert_ends_once(Duration::from_secs(3), EndReason::RemoteHangup);
}

/// Audio still arrives on a held call, encrypted, and counts although it is
/// not played; a silent far end is given longer.
#[test]
fn a_held_call_is_judged_by_what_still_arrives_and_given_longer() {
    let c = live_call(true);
    c.engine.set_hold(c.id.clone(), true).unwrap();
    c.gw1.kill();
    std::thread::sleep(PAST_BOTH_LIMITS);
    c.assert_up("audio is arriving on the held call");
    c.quiet();
    std::thread::sleep(ACTIVE_SILENCE * 2);
    c.assert_up("a held call is given longer");
    c.assert_ends_once(Duration::from_secs(5), EndReason::Failed);
}

#[test]
fn resuming_a_silent_held_call_gives_the_far_end_its_time_again() {
    let c = live_call(false);
    c.engine.set_hold(c.id.clone(), true).unwrap();
    c.quiet();
    c.gw1.kill();
    std::thread::sleep(ACTIVE_SILENCE * 2);
    c.engine.set_hold(c.id.clone(), false).unwrap();
    std::thread::sleep(ACTIVE_SILENCE / 2);
    c.assert_up("just resumed");
    c.assert_ends_once(Duration::from_secs(3), EndReason::Failed);
}

#[test]
fn packets_that_do_not_authenticate_do_not_keep_a_call() {
    let c = live_call(true);
    c.relay.unsealed.store(true, Ordering::Relaxed);
    c.gw1.kill();
    c.assert_ends_once(Duration::from_secs(5), EndReason::Failed);
}

#[test]
fn a_hangup_while_the_gateway_is_unreachable_reaches_it_when_it_returns() {
    let c = live_call(false);
    let hangup = format!("/v1/calls/{}/hangup", c.token());
    c.gw1.kill();
    let started = Instant::now();
    c.engine.hangup(c.id.clone()).unwrap();
    assert!(started.elapsed() < Duration::from_millis(500));
    c.assert_ends_once(Duration::from_secs(1), EndReason::LocalHangup);
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(c.gw1.count("POST", &hangup), 0);

    c.gw1.revive();
    wait_until("the hangup arrives", Duration::from_secs(3), || {
        c.gw1.count("POST", &hangup) == 1
    });
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(c.gw1.count("POST", &hangup), 1, "and is not repeated");
    assert_eq!(c.gw2.count("POST", &hangup), 0);
}

/// Everything that needs the gateway fails and leaves the call up; what does
/// not need it works.
#[test]
fn mid_call_controls_with_the_gateway_gone_leave_the_call_up() {
    let c = live_call(false);
    c.gw1.kill();

    assert!(matches!(
        c.engine.transfer_call(c.id.clone(), "1003".into()),
        Err(MobileError::NetworkError)
    ));
    c.assert_up("a transfer that could not be sent");
    c.engine.set_hold(c.id.clone(), true).unwrap();
    c.engine.set_hold(c.id.clone(), false).unwrap();
    c.engine.set_mute(c.id.clone(), true).unwrap();
    c.engine.send_dtmf(c.id.clone(), "5".into()).unwrap();

    // A network change: the media update fails, and the call goes on.
    let before = local_port_of(&c.engine, &c.id);
    c.engine.notify_network_change();
    wait_until("the media moved", Duration::from_secs(5), || {
        local_port_of(&c.engine, &c.id) != before
    });
    // The PBX relay follows an authenticated packet from the new address
    // without being told.
    let after = local_port_of(&c.engine, &c.id);
    *c.relay.signaled.lock().unwrap() = Some(SocketAddr::from(([127, 0, 0, 1], after)));
    std::thread::sleep(PAST_BOTH_LIMITS);
    c.assert_up("after a network change");
}

#[test]
fn a_transfer_of_a_call_the_gateway_forgot_times_out_and_leaves_it_up() {
    let gw = Instance::start("gw1");
    let relay = Relay::start();
    gw.with_relay(&relay);
    let (mut engine, app, speaker) = engine(&[&gw]);
    engine.transfer_poll_interval = Duration::from_millis(20);
    engine.transfer_timeout = Duration::from_millis(600);
    engine.register_device(registration()).unwrap();
    let id = call(&engine);
    wait_until("audio from the far end", Duration::from_secs(3), || {
        speaker.loud_frames.load(Ordering::Relaxed) >= 10
    });
    gw.says("unknown");
    let token = engine.calls.lock().unwrap()[&id]
        .call_token
        .clone()
        .unwrap();
    let route = engine.calls.lock().unwrap()[&id].route.clone();
    let leg = TransferLeg {
        call_id: &id,
        call_token: &token,
        route: &route,
    };
    let outcome = runtime().block_on(engine.await_transfer_outcome(&[leg]));
    assert!(matches!(outcome, Err(MobileError::Timeout)), "{outcome:?}");
    flush(&engine);
    assert!(app.ended(&id).is_empty());
}

/// The edge in front of a dead gateway answers 502.
#[test]
fn a_5xx_on_the_status_poll_is_an_unreachable_instance() {
    let c = live_call(false);
    c.gw1.says("http502");
    std::thread::sleep(PAST_BOTH_LIMITS);
    c.assert_up("audio is arriving");
    c.quiet();
    c.assert_ends_once(Duration::from_secs(4), EndReason::Failed);
}

#[test]
fn a_token_that_stays_rejected_does_not_keep_a_dead_call_up() {
    let c = live_call(false);
    c.gw1.says("http401");
    std::thread::sleep(PAST_BOTH_LIMITS);
    c.assert_up("audio is arriving");
    c.quiet();
    c.assert_ends_once(Duration::from_secs(4), EndReason::Failed);
}

#[test]
fn a_rejected_token_is_given_the_longer_limit() {
    let c = live_call(false);
    c.quiet();
    c.gw1.says("http401");
    std::thread::sleep(Duration::from_millis(2000));
    c.assert_up("the token may yet be replaced");
    c.assert_ends_once(Duration::from_secs(4), EndReason::Failed);
}

/// Another instance answering is only believed once our own has failed again
/// since.
#[test]
fn an_instance_that_answers_again_after_the_other_did_keeps_the_call() {
    let c = live_call(false);
    c.quiet();
    std::thread::sleep(ACTIVE_SILENCE + Duration::from_millis(200));
    let healed = Arc::clone(&c.gw1.0);
    let asked = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&asked);
    *c.gw2.0.on_health.lock().unwrap() = Some(Box::new(move || {
        *healed.status.lock().unwrap() = None;
        seen.store(true, Ordering::SeqCst);
    }));
    c.gw1.says("drop");
    wait_until(
        "the other instance is asked",
        Duration::from_secs(3),
        || asked.load(Ordering::SeqCst),
    );
    c.gw1.wait_for_polls(4);
    c.assert_up("our own instance answered the next poll");
}

#[test]
fn a_call_the_core_gives_up_on_is_hung_up_when_the_gateway_returns() {
    let c = live_call(false);
    let token = c.token();
    c.quiet();
    c.gw1.kill();
    c.assert_ends_once(Duration::from_secs(4), EndReason::Failed);
    c.gw1.revive();
    wait_until("the hangup arrives", Duration::from_secs(3), || {
        c.gw1.hangups(&token) == 1
    });
    flush(&c.engine);
    assert!(c.app.errors.lock().unwrap().is_empty(), "quietly");
}

#[test]
fn a_call_given_up_on_as_unknown_is_hung_up() {
    let c = live_call(false);
    let token = c.token();
    c.quiet();
    c.gw1.says("unknown");
    c.assert_ends_once(Duration::from_secs(4), EndReason::RemoteHangup);
    wait_until("the hangup", Duration::from_secs(3), || {
        c.gw1.hangups(&token) == 1
    });
}

#[test]
fn a_call_the_gateway_ended_is_not_hung_up() {
    let c = live_call(false);
    let token = c.token();
    c.gw1.says("ended");
    c.assert_ends_once(Duration::from_secs(3), EndReason::RemoteHangup);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(c.gw1.hangups(&token), 0);
}

#[test]
fn a_hangup_waiting_to_be_retried_does_not_keep_a_dropped_engine_alive() {
    let c = live_call(false);
    let token = c.token();
    c.gw1.kill();
    c.engine.hangup(c.id.clone()).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let dispatcher = Arc::downgrade(&c.engine.events);
    let LiveCall { gw1, engine, .. } = c;
    drop(engine);
    wait_until("the dispatcher goes", Duration::from_secs(2), || {
        dispatcher.upgrade().is_none()
    });
    gw1.revive();
    wait_until("late hangup", Duration::from_secs(3), || {
        gw1.hangups(&token) == 1
    });
}

fn slow_retry(c: &LiveCall) {
    c.engine
        .gateway
        .set_hangup_retry(gateway_client::HangupRetry {
            first: Duration::from_secs(30),
            max: Duration::from_secs(30),
            give_up: Duration::from_secs(120),
        });
}

fn hang_up_unreachable_then_revive(c: &LiveCall) -> String {
    slow_retry(c);
    let token = c.token();
    c.gw1.kill();
    c.engine.hangup(c.id.clone()).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    c.gw1.revive();
    token
}

#[test]
fn a_network_change_retries_a_waiting_hangup_at_once() {
    let c = live_call(false);
    let token = hang_up_unreachable_then_revive(&c);
    c.engine.notify_network_change();
    wait_until("the hangup", Duration::from_secs(3), || {
        c.gw1.hangups(&token) == 1
    });
}

#[test]
fn a_new_token_retries_a_waiting_hangup_at_once() {
    let c = live_call(false);
    let token = hang_up_unreachable_then_revive(&c);
    c.engine.set_gateway_token("fresh".into());
    wait_until("the hangup", Duration::from_secs(3), || {
        c.gw1.hangups(&token) == 1
    });
}

/// A second call, on its own relay; the first is held by it.
fn second_call(c: &LiveCall) -> (String, Arc<Relay>) {
    let relay = Relay::start();
    c.gw1.with_relay(&relay);
    let id = call(&c.engine);
    let heard = c.speaker.loud_frames.load(Ordering::Relaxed);
    wait_until("audio on the second call", Duration::from_secs(3), || {
        c.speaker.loud_frames.load(Ordering::Relaxed) > heard + 10
    });
    (id, relay)
}

#[test]
fn of_two_calls_only_the_silent_one_ends() {
    let c = live_call(false);
    let (second, relay) = second_call(&c);
    c.gw1.kill();
    relay.quiet.store(true, Ordering::Relaxed);
    wait_until("the silent call ends", Duration::from_secs(4), || {
        flush(&c.engine);
        !c.app.ended(&second).is_empty()
    });
    std::thread::sleep(PAST_BOTH_LIMITS);
    c.assert_up("its audio still arrives");
    assert_eq!(c.app.ended(&second).len(), 1);
}

#[test]
fn an_attended_transfer_with_the_gateway_gone_leaves_both_calls_up() {
    let c = live_call(false);
    let (second, _relay) = second_call(&c);
    c.gw1.kill();
    assert!(matches!(
        c.engine.transfer_attended(c.id.clone(), second.clone()),
        Err(MobileError::NetworkError)
    ));
    std::thread::sleep(PAST_BOTH_LIMITS);
    c.assert_up("the first call");
    assert!(c.app.ended(&second).is_empty());
    assert_eq!(c.engine.get_calls().len(), 2);
}

fn short_status_timeouts(engine: &AriaMobileEngine) {
    engine
        .gateway
        .set_status_timeouts(gateway_client::StatusTimeouts {
            connected: Duration::from_millis(200),
            other: Duration::from_secs(3),
        });
}

#[test]
fn a_status_poll_nothing_answers_times_out_and_counts_as_unreachable() {
    let c = live_call(false);
    short_status_timeouts(&c.engine);
    c.quiet();
    c.gw1.says("hang");
    c.assert_ends_once(Duration::from_secs(4), EndReason::Failed);
}

/// The ringing watch has no media to go by, and waits longer for an answer.
#[test]
fn the_ringing_watch_is_not_held_to_the_connected_timeout() {
    let gw = Instance::start("gw1");
    let (engine, app, _) = engine(&[&gw]);
    short_status_timeouts(&engine);
    gw.says("slow_ended");
    let offer = CallOffer {
        call_token: "gw1-in".into(),
        caller_uri: "2000@pbx".into(),
        caller_name: None,
        sdp_offer: String::new(),
        move_id: None,
        hold_return_id: None,
        hold_return_name: None,
        originate: None,
        returning: None,
    };
    engine.watch_incoming(&offer, engine.gateway.primary_route(), false);
    wait_until("the caller gave up", Duration::from_secs(3), || {
        flush(&engine);
        !app.ended("incoming-gw1-in").is_empty()
    });
}

#[test]
fn status_polls_are_given_five_and_twelve_seconds() {
    let timeouts = gateway_client::StatusTimeouts::default();
    assert_eq!(timeouts.connected, Duration::from_secs(5));
    assert_eq!(timeouts.other, Duration::from_secs(12));
}

/// A 401 is the instance answering: what it did not answer before it no
/// longer counts towards losing it.
#[test]
fn a_401_restarts_the_unreachable_clock() {
    let c = live_call(false);
    c.gw2.kill();
    c.quiet();
    c.gw1.says("drop");
    std::thread::sleep(Duration::from_millis(2000));
    c.gw1.says("http401");
    c.gw1.wait_for_polls(2);
    c.gw1.says("drop");
    std::thread::sleep(Duration::from_millis(2000));
    c.assert_up("unreachable for less than the limit since it answered");
}
