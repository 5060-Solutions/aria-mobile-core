use super::*;
use rtp_engine::{rtp::RtpView, SrtpContext};
use std::time::Duration;
use tokio::time::timeout;

#[derive(Default)]
struct Tone {
    played: Mutex<Vec<(u32, Vec<i16>)>>,
    captured: Mutex<Vec<(u32, u32)>>,
}

impl PlatformAudioBridge for Tone {
    fn on_capture_audio(&self, rate: u32, size: u32) -> Vec<i16> {
        locked(&self.captured).push((rate, size));
        (0..size)
            .map(|i| if i % 32 < 16 { 3500 } else { -3500 })
            .collect()
    }
    fn on_playback_audio(&self, samples: Vec<i16>, rate: u32) {
        locked(&self.played).push((rate, samples));
    }
}

#[tokio::test]
async fn g722_calls_use_16khz_samples_and_an_8khz_timestamp_clock() {
    let (phone, offer) = create_offer_session_at(
        &[AudioCodec::Opus, AudioCodec::G722, AudioCodec::Pcmu],
        Some("127.0.0.1".into()),
    )
    .await
    .unwrap();
    assert!(offer.contains("RTP/SAVP 111 9 0 101\r\n"));
    assert!(offer.contains("a=rtpmap:9 G722/8000\r\n"));
    let (peer, answer) = create_answer_session(
        &offer,
        &[AudioCodec::G722, AudioCodec::Pcmu],
        Some("127.0.0.1".into()),
    )
    .await
    .unwrap();
    assert!(answer.contains("RTP/SAVP 9 101\r\n"));
    assert!(answer.contains("a=rtpmap:9 G722/8000\r\n"));
    phone.select_peer(&answer).unwrap();
    let bridge = Arc::new(Tone::default());
    phone.start_with_bridge(bridge.clone());

    let mut rx = SrtpContext::from_base64(&audio_crypto(&offer).unwrap()).unwrap();
    let mut tx = SrtpContext::from_base64(&audio_crypto(&answer).unwrap()).unwrap();
    let mut prior: Option<u32> = None;
    let socket = peer.rtp_socket();
    let mut buf = vec![0u8; 1800];
    for _ in 0..5 {
        let (len, sender) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let plain = rx.unprotect_rtp(&buf[..len]).unwrap();
        let frame = RtpView::parse(&plain).unwrap();
        assert_eq!(frame.payload_type, 9);
        assert_eq!(frame.payload.len(), 160);
        if let Some(prev) = prior {
            assert_eq!(frame.timestamp.wrapping_sub(prev), 160);
        }
        prior = Some(frame.timestamp);
        socket
            .send_to(&tx.protect_rtp(&plain).unwrap(), sender)
            .await
            .unwrap();
    }
    timeout(Duration::from_secs(2), async {
        while locked(&bridge.played).len() < 5 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let stats = phone.call_stats("test".to_owned());
    phone.stop();
    peer.stop();
    assert_eq!(phone.sample_rate(), 16000);
    assert_eq!(stats.clock_rate, 8000);
    assert_eq!(stats.codec, "G722");
    assert!(stats.encrypted);
    assert!(locked(&bridge.captured).iter().all(|&f| f == (16000, 320)));
    assert!(locked(&bridge.played).iter().all(|(rate, pcm)| {
        *rate == 16000 && pcm.len() == 320 && pcm.iter().any(|v| v.unsigned_abs() > 1000)
    }));
}

#[tokio::test]
async fn g722_is_opt_in_and_an_unoffered_codec_cannot_take_over() {
    let only = "v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 15000 RTP/AVP 9\r\n";
    assert_eq!(parse_sdp_remote(only).unwrap().1, AudioCodec::G722);
    let invalid = format!("{only}a=rtpmap:9 G722/16000\r\n");
    assert!(parse_sdp_remote(&invalid).is_none());
    assert!(negotiate_codec(&invalid, &[AudioCodec::G722]).is_none());
    assert!(create_answer_session(only, &[AudioCodec::Pcmu], None)
        .await
        .is_err());
    let (session, _) = create_offer_session_at(
        &[AudioCodec::Opus, AudioCodec::Pcmu],
        Some("127.0.0.1".into()),
    )
    .await
    .unwrap();
    assert!(session.select_peer(only).is_err());
    assert_eq!(session.codec(), AudioCodec::Opus);
}
