//! Exercise the actual POST, response parser, call state machine, SRTP and
//! platform bridge, with both sides on loopback and no external STUN.
use super::*;
use rtp_engine::{rtp::RtpHeader, srtp::SrtpContext};
use serde_json::json;
use std::io::Write;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::mpsc::Receiver;

const WAIT: Duration = Duration::from_secs(5);

struct Call {
    gw: MockGateway,
    id: String,
    engine: Arc<AriaMobileEngine>,
    events: Recorder,
    bridge: Arc<Speaker>,
    stream: TcpStream,
    result: Receiver<Result<CallInfo, MobileError>>,
    local: SocketAddr,
    offer: String,
}

impl Call {
    fn dial() -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        let gw = MockGateway::start_with_stream(Some(tx), |req| match req.path.as_str() {
            // The final 200 has already won. The caller must use its token to end it.
            "/v1/calls/cancel" => (404, "{}".into()),
            p if p.ends_with("/status") => (200, r#"{"status":"active"}"#.into()),
            _ => (200, "{}".into()),
        });
        let (engine, events) = engine(&gw.base_url);
        let bridge = Arc::<Speaker>::default();
        engine.set_audio_bridge(Box::new(ArcBridge(bridge.clone())));
        let engine = Arc::new(engine);
        let id = new_outgoing_call_id();
        let (result_tx, result) = std::sync::mpsc::channel();
        let (caller, call_id) = (engine.clone(), id.clone());
        std::thread::spawn(move || {
            let offer = async {
                let (media, offer) = media::create_offer_session_at(
                    &[AudioCodec::Pcmu, AudioCodec::Pcma],
                    Some("127.0.0.1".into()),
                )
                .await?;
                Ok((Some(media), offer))
            };
            let res =
                runtime().block_on(caller.dial(call_id, "1002".into(), registration().sip, offer));
            let _ = result_tx.send(res);
        });
        let mut stream = rx.recv_timeout(WAIT).unwrap();
        let request = gw.requests().remove(0);
        assert!(request.accept.unwrap().contains("application/x-ndjson"));
        let body: serde_json::Value = serde_json::from_str(&request.body).unwrap();
        let offer = body["sdp_offer"].as_str().unwrap().to_owned();
        let local = media::parse_sdp_remote(&offer).unwrap().0;
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson; charset=utf-8\r\nConnection: close\r\n\r\n").unwrap();
        Self {
            gw,
            id,
            engine,
            events,
            bridge,
            stream,
            result,
            local,
            offer,
        }
    }

    fn write(&mut self, line: serde_json::Value) {
        writeln!(&mut self.stream, "{line}").unwrap();
    }

    fn provisional(&mut self, status: u16, sdp: Option<&str>) {
        self.write(json!({"event":"progress","sip_status":status,"sdp":sdp}));
    }

    fn answer(&mut self, sdp: &str) -> Result<CallInfo, MobileError> {
        self.write(json!({"event":"answered","call_token":"call-1","sdp_answer":sdp}));
        self.result.recv_timeout(WAIT).unwrap()
    }

    fn states(&self) -> Vec<CallState> {
        self.events.states().iter().map(|info| info.state).collect()
    }

    fn wait_for(&self, state: CallState) {
        assert!(
            eventually(|| self.states().last() == Some(&state)),
            "{:?}",
            self.states()
        );
        assert_eq!(self.engine.get_calls()[0].state, state);
    }

    fn silent(&self, peer: &UdpSocket) {
        assert_eq!(
            drain(peer, Duration::from_millis(70)),
            0,
            "sent RTP before answer"
        );
        assert_eq!(
            self.bridge.captured.load(Ordering::SeqCst),
            0,
            "read microphone before answer"
        );
    }

    fn hangup(&self) {
        self.engine.hangup(self.id.clone()).unwrap();
    }

    fn posts(&self) -> usize {
        self.gw
            .requests()
            .iter()
            .filter(|req| req.path == "/v1/calls")
            .count()
    }
}

fn peer() -> UdpSocket {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(WAIT)).unwrap();
    sock
}

fn audio(peer: &UdpSocket, pt: u8, key: Option<&str>) -> String {
    let port = peer.local_addr().unwrap().port();
    let profile = if key.is_some() { "RTP/SAVP" } else { "RTP/AVP" };
    let crypto = key
        .map(rtp_engine::srtp::build_sdp_crypto_line)
        .unwrap_or_default();
    format!("v=0\r\nc=IN IP4 192.0.2.2\r\nm=audio {port} {profile} {pt}\r\nc=IN IP4 127.0.0.1\r\n{crypto}")
}

fn packet(pt: u8, seq: u16) -> Vec<u8> {
    let mut rtp = RtpHeader::new(pt, seq, u32::from(seq) * 160, 42).to_bytes();
    rtp.extend([0x00; 160]);
    rtp
}

#[test]
fn trying_is_silent_and_only_bodyless_180_or_183_rings_once() {
    for code in [180, 183] {
        let mut call = Call::dial();
        call.wait_for(CallState::Dialing);
        call.stream
            .write_all(b"{\"event\":\"progress\",\"sip_stat")
            .unwrap();
        call.stream
            .write_all(b"us\":100}\n{\"event\":\"progress\",\"sip_status\":181}\n")
            .unwrap();
        call.provisional(code, None);
        call.provisional(180, Some(" "));
        call.wait_for(CallState::Ringing);
        call.write(json!({"event":"failed","http_status":502,"sip_status":486}));
        assert!(matches!(
            call.result.recv_timeout(WAIT).unwrap(),
            Err(MobileError::CallFailed(_))
        ));
        assert_eq!(
            call.states(),
            [CallState::Dialing, CallState::Ringing, CallState::Ended]
        );
        assert_eq!(call.posts(), 1);
        assert_eq!(call.bridge.captured.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn encrypted_early_media_preserves_socket_and_replay_window_on_answer() {
    let mut call = Call::dial();
    let far = peer();
    let (mut send, key) = SrtpContext::generate().unwrap();
    let sdp = audio(&far, 0, Some(&key)) +
        "m=video 41000 RTP/SAVP 102\r\nc=IN IP4 192.0.2.44\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:invalid\r\n";
    call.provisional(180, None);
    call.provisional(183, Some(&sdp));
    call.wait_for(CallState::EarlyMedia);
    assert!(call.engine.call_is_encrypted(call.id.clone()));
    assert!(call.events.states().last().unwrap().encrypted);
    let protected = send.protect_rtp(&packet(0, 1)).unwrap();
    far.send_to(&packet(0, 1), call.local).unwrap();
    far.send_to(&protected, call.local).unwrap();
    assert!(eventually(|| call.bridge.loud.load(Ordering::SeqCst) == 1));
    call.provisional(180, None);
    call.provisional(183, Some(&sdp));
    call.silent(&far);
    let info = call.answer(&sdp).unwrap();
    assert!(info.encrypted);
    assert_eq!(info.codec.as_deref(), Some("PCMU"));
    assert_eq!(
        call.states(),
        [
            CallState::Dialing,
            CallState::Ringing,
            CallState::EarlyMedia,
            CallState::Connected
        ]
    );
    far.set_read_timeout(Some(WAIT)).unwrap();
    let mut buf = [0; 2048];
    let (n, from) = far.recv_from(&mut buf).unwrap();
    assert_eq!(from, call.local);
    let mut recv =
        SrtpContext::from_base64(&rtp_engine::srtp::parse_sdp_crypto(&call.offer).unwrap())
            .unwrap();
    assert!(recv.unprotect_rtp(&buf[..n]).is_ok());
    assert!(call.bridge.captured.load(Ordering::SeqCst) > 0);
    far.send_to(&protected, call.local).unwrap();
    far.send_to(&send.protect_rtp(&packet(0, 2)).unwrap(), call.local)
        .unwrap();
    assert!(eventually(|| call.bridge.loud.load(Ordering::SeqCst) >= 2));
    assert_eq!(
        call.bridge.loud.load(Ordering::SeqCst),
        2,
        "replay after answer"
    );
    call.hangup();
}

#[test]
fn forked_final_answer_redirects_both_directions_and_codec() {
    let mut call = Call::dial();
    let (first, second) = (peer(), peer());
    call.provisional(180, Some(&audio(&first, 0, None)));
    call.wait_for(CallState::EarlyMedia);
    first.send_to(&packet(0, 1), call.local).unwrap();
    assert!(eventually(|| call.bridge.loud.load(Ordering::SeqCst) == 1));
    call.silent(&first);
    let info = call.answer(&audio(&second, 8, None)).unwrap();
    assert_eq!(info.codec.as_deref(), Some("PCMA"));
    let mut buf = [0; 2048];
    let (len, from) = second.recv_from(&mut buf).unwrap();
    assert_eq!(from, call.local);
    assert_eq!(RtpHeader::parse(&buf[..len]).unwrap().payload_type, 8);
    first.send_to(&packet(0, 2), call.local).unwrap();
    second.send_to(&packet(8, 3), call.local).unwrap();
    assert!(eventually(|| call.bridge.loud.load(Ordering::SeqCst) >= 2));
    assert_eq!(drain(&first, Duration::from_millis(70)), 0);
    assert_eq!(call.bridge.loud.load(Ordering::SeqCst), 2);
    call.hangup();
}

#[test]
fn hangup_during_early_media_ends_once_even_if_answer_crosses_it() {
    let mut call = Call::dial();
    let far = peer();
    let sdp = audio(&far, 0, None);
    call.provisional(183, Some(&sdp));
    call.wait_for(CallState::EarlyMedia);
    call.hangup();
    assert!(matches!(call.answer(&sdp), Err(MobileError::Cancelled)));
    far.send_to(&packet(0, 1), call.local).unwrap();
    call.silent(&far);
    assert_eq!(call.bridge.loud.load(Ordering::SeqCst), 0);
    assert_eq!(
        call.states(),
        [CallState::Dialing, CallState::EarlyMedia, CallState::Ended]
    );
    assert!(call.engine.get_calls().is_empty());
    assert!(eventually(|| call
        .gw
        .requests()
        .iter()
        .any(
            |r| r.path.contains("call-1") && !r.path.ends_with("status")
        )));
}

#[test]
fn invalid_savp_answer_never_opens_mic_to_early_peer() {
    let mut call = Call::dial();
    let far = peer();
    let sdp = audio(&far, 0, None);
    let bad = sdp.replace("RTP/AVP", "RTP/SAVP")
        + "m=video 9000 RTP/SAVP 102\r\n"
        + &rtp_engine::srtp::build_sdp_crypto_line(&SrtpContext::generate().unwrap().1);
    call.provisional(183, Some(&bad));
    call.provisional(180, Some(&sdp));
    call.wait_for(CallState::EarlyMedia);
    assert!(matches!(call.answer(&bad), Err(MobileError::MediaError)));
    call.silent(&far);
    assert_eq!(
        call.states(),
        [CallState::Dialing, CallState::EarlyMedia, CallState::Ended]
    );
    assert!(call.engine.get_calls().is_empty());
}

#[test]
fn incomplete_and_oversize_streams_do_not_trigger_another_invite() {
    for bytes in [
        b"{".to_vec(),
        vec![b'a'; 128 * 1024 + 1],
        b"not-json\n".to_vec(),
    ] {
        let mut call = Call::dial();
        call.provisional(100, None);
        call.stream.write_all(&bytes).unwrap();
        let _ = call.stream.shutdown(std::net::Shutdown::Write);
        assert!(call.result.recv_timeout(WAIT).unwrap().is_err());
        assert_eq!(call.states(), [CallState::Dialing, CallState::Ended]);
        assert_eq!(call.posts(), 1);
    }
}
