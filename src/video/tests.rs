use super::*;
use tokio::time::{sleep, timeout, Duration};

fn audio(secure: bool) -> String {
    let transport = if secure { "RTP/SAVP" } else { "RTP/AVP" };
    let mut sdp = format!("v=0\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4200 {transport} 0\r\na=rtpmap:0 PCMU/8000\r\n");
    if secure {
        let (_, key) = SrtpContext::generate().unwrap();
        sdp.push_str(&format!(
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{key}\r\n"
        ));
    }
    sdp
}

fn picture(codec: VideoCodec) -> Vec<u8> {
    let mut v = match codec {
        VideoCodec::H264 => vec![0, 0, 0, 1, 0x65],
        VideoCodec::Vp8 => vec![0x30, 0, 0, 0x9d, 1, 0x2a, 0x80, 2, 0x68, 1],
    };
    v.resize(4000, 0x55);
    v
}

async fn pair(codec: VideoCodec, secure: bool) -> (VideoSlot, VideoSlot, String) {
    let a = VideoSlot::default();
    let b = VideoSlot::default();
    let mut offer = audio(secure);
    a.offer(&mut offer, &[codec, codec]).await;
    assert_eq!(offered_video_codecs(offer.clone()), [codec]);
    assert!(a.active().is_none());
    let answer = b.answer(&offer, audio(secure), &[codec]).await;
    assert_eq!(offered_video_codecs(answer.clone()), [codec]);
    a.confirm(&answer);
    (a, b, answer)
}

async fn frame(s: &VideoSession) -> VideoFrame {
    timeout(Duration::from_secs(3), async {
        loop {
            if let Some(p) = s.receive_frame() {
                return p;
            }
            sleep(Duration::from_millis(3)).await;
        }
    })
    .await
    .expect("missing video frame")
}

#[tokio::test]
async fn two_way_h264_and_vp8_over_rtp_and_srtp_with_feedback() {
    for codec in [VideoCodec::H264, VideoCodec::Vp8] {
        for secure in [true, false] {
            let (a, b, _) = pair(codec, secure).await;
            let tx = a.active().unwrap();
            let rx = b.active().unwrap();
            let picture = picture(codec);
            assert!(!tx.send_frame(picture.clone(), 0));
            assert!(tx.set_sending(true) && rx.set_sending(true));
            assert!(tx.take_keyframe_request() && rx.take_keyframe_request());
            assert_eq!(tx.info().encrypted, secure);
            assert!(tx.send_frame(picture.clone(), 50_000));
            assert!(rx.send_frame(picture.clone(), 0));
            let first = frame(&rx).await;
            assert_eq!(first.data, picture);
            assert!(first.keyframe);
            assert_eq!(frame(&tx).await.data, picture);
            assert!(tx.send_frame(picture.clone(), 100_000));
            let second = frame(&rx).await;
            assert_eq!(second.timestamp.wrapping_sub(first.timestamp), 4500);
            assert_eq!(tx.info().sent_packets, 8);
            assert_eq!(rx.info().received_packets, 8);

            rx.request_keyframe();
            timeout(Duration::from_secs(3), async {
                while !tx.take_keyframe_request() {
                    sleep(Duration::from_millis(4)).await;
                }
            })
            .await
            .expect("negotiated compound (S)RTCP PLI was lost");
            assert!(!tx.take_keyframe_request());
            assert!(tx.set_sending(false));
            assert!(!tx.send_frame(picture.clone(), 150_000));
            a.stop();
            assert!(tx.info().ended);
            assert!(!tx.set_sending(true));
            assert!(a.active().is_none());
        }
    }
}

#[tokio::test]
async fn camera_consent_is_revoked_on_hold_conference_move_and_hangup() {
    let codec = VideoCodec::H264;
    let (a, b, answer) = pair(codec, true).await;
    let tx = a.active().unwrap();
    let rx = b.active().unwrap();
    assert!(tx.set_sending(true));
    // No await between capture and hold. A queued picture must not escape.
    assert!(tx.send_frame(picture(codec), 1));
    a.hold(true);
    a.conference(true);
    a.hold(false);
    assert!(!tx.set_sending(true));
    assert!(tx.info().paused);
    a.conference(false);
    assert!(!tx.info().sending);
    assert!(!tx.send_frame(picture(codec), 2));
    sleep(Duration::from_millis(20)).await;
    assert_eq!(tx.info().sent_packets, 0);
    assert!(rx.receive_frame().is_none());
    assert!(tx.set_sending(true));
    assert!(tx.send_frame(picture(codec), 3));
    assert!(frame(&rx).await.keyframe);
    a.retarget(&answer);
    assert!(tx.info().sending);
    let third = VideoSlot::default();
    let changed = third
        .answer(&a.reoffer(audio(true)), audio(true), &[codec])
        .await;
    a.retarget(&changed);
    assert!(!tx.info().sending);
    assert!(tx.set_sending(true));
    assert!(tx.send_frame(picture(codec), 60_000));
    assert!(frame(&third.active().unwrap()).await.keyframe);
    a.retarget(&audio(true));
    assert!(tx.info().ended);
    assert!(!tx.set_sending(true));
    assert!(a.reoffer(audio(true)).contains("m=video 0 RTP/SAVP"));
}

#[tokio::test]
async fn rejected_video_preserves_audio_order_and_mids_and_never_copies_other_keys() {
    let a = VideoSlot::default();
    let mut offer = audio(true);
    a.offer(&mut offer, &[VideoCodec::H264, VideoCodec::Vp8])
        .await;
    let (session, body) = offer.split_once("m=audio ").unwrap();
    let (voice, video) = body.split_once("m=video ").unwrap();
    let reordered=format!("{session}m=video {video}a=mid:camera\r\nm=audio {voice}a=mid:voice\r\nm=text 9050 RTP/AVP 104\r\na=mid:captions\r\n");
    let b = VideoSlot::default();
    let answer = b.answer(&reordered, audio(true), &[]).await;
    assert!(answer.contains("m=video 0 RTP/SAVP 102\r\na=mid:camera\r\nm=audio "));
    assert!(answer.contains("a=mid:voice\r\nm=text 0 RTP/AVP 104\r\na=mid:captions\r\n"));
    assert_eq!(answer.matches("a=crypto:").count(), 1);
    assert!(b.active().is_none());
    let c = VideoSlot::default();
    let answer = c
        .answer(
            &reordered,
            audio(true),
            &[VideoCodec::Vp8, VideoCodec::H264],
        )
        .await;
    assert_eq!(offered_video_codecs(answer.clone()), [VideoCodec::Vp8]);
    assert_eq!(answer.matches("a=crypto:").count(), 2);
    assert_eq!(c.active().unwrap().info().codec, VideoCodec::Vp8);
    a.confirm(&answer);
    assert!(a.active().is_none(), "different order and MID");
}

#[tokio::test]
async fn video_profile_payload_direction_and_key_must_be_negotiated() {
    let v = VideoSlot::default();
    let mut offer = audio(true);
    v.offer(&mut offer, &[VideoCodec::H264]).await;
    let keys: Vec<_> = offer
        .lines()
        .filter_map(|l| l.split_once("inline:").map(|(_, k)| k))
        .collect();
    assert_eq!(keys.len(), 2);
    for invalid in [
        offer.replace(keys[1], keys[0]),
        offer.replace(keys[1], "bad"),
        offer.replace("42e01f", "64001f"),
        offer.replace("mode=1", "mode=0"),
        offer.replace("mode=1", "mode=1;max-fs=80"),
        offer.replace("H264/90000", "H264/8000"),
        offer
            .replace("m=video ", "a=sendonly\r\nm=video ")
            .replace("a=sendrecv\r\na=crypto:1", "a=inactive\r\na=crypto:1"),
        format!("{offer}a=rtcp-mux\r\n"),
        format!("{offer}a=rtcp:1\r\n"),
        format!("{offer}a=rtpmap:102 VP8/90000\r\n"),
        format!("{offer}c=IN IP4 239.1.1.9\r\n"),
        format!("{offer}c=IN IP4 127.0.0.2\r\n"),
        offer.replace("m=audio 4200 RTP/SAVP", "m=audio 4200 RTP/AVP"),
    ] {
        assert!(offered_video_codecs(invalid).is_empty());
    }
    let b = VideoSlot::default();
    let answer = b
        .answer(
            &offer.replace("a=sendrecv", "a=sendonly"),
            audio(true),
            &[VideoCodec::H264],
        )
        .await;
    let handle = b.active().unwrap();
    assert!(!handle.info().can_send && handle.info().can_receive);
    assert!(!handle.set_sending(true));
    v.confirm(&answer.replace("102", "115"));
    assert!(v.active().is_none());
}

#[tokio::test]
async fn video_rejects_reflection_between_audio_and_camera_keys() {
    let codec = VideoCodec::H264;
    for (ours, theirs) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        let phone = VideoSlot::default();
        let mut offer = audio(true);
        phone.offer(&mut offer, &[codec]).await;
        let answer = VideoSlot::default()
            .answer(&offer, audio(true), &[codec])
            .await;
        let keys = |sdp: &str| -> Vec<_> {
            sdp.lines()
                .filter_map(|l| l.split_once("inline:").map(|(_, k)| k.to_owned()))
                .collect()
        };
        let reflected = answer.replace(&keys(&answer)[theirs], &keys(&offer)[ours]);
        phone.confirm(&reflected);
        assert!(
            phone.active().is_none(),
            "reflected key {ours} on stream {theirs}"
        );
    }
}

fn test_idr(key: &mut SrtpContext, seq: u16, ssrc: u32, marker: u8) -> Vec<u8> {
    let mut packet = vec![0x80, 0x80 | 102];
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(&(u32::from(seq) * 4500).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0x65, 0x88, marker]);
    key.protect_rtp(&packet).unwrap()
}

#[tokio::test]
async fn authenticated_camera_discards_wrong_peer_forgery_and_replay_across_hold_move_and_rekey() {
    let codec = VideoCodec::H264;
    let phone = VideoSlot::default();
    let mut offer = audio(true);
    phone.offer(&mut offer, &[codec]).await;
    let mut destination = sdp::peers(&offer)[0].address;
    destination.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    let remote = RtpSockets::allocate().await.unwrap();
    let other = RtpSockets::allocate().await.unwrap();
    let (mut sender, key) = SrtpContext::generate().unwrap();
    let answer = |port, secret: &str| {
        let mut body = audio(true);
        body.push_str(&sdp::local_section(
            port,
            &[codec],
            Some(&Key::new(secret.to_owned())),
            None,
        ));
        body
    };
    phone.confirm(&answer(remote.port(), &key));
    let track = phone.active().unwrap();

    let first = test_idr(&mut sender, 100, 25, 1);
    let mut forged = first.clone();
    *forged.last_mut().unwrap() ^= 1;
    remote.rtp().send_to(&forged, destination).await.unwrap();
    other.rtp().send_to(&first, destination).await.unwrap();
    sleep(Duration::from_millis(25)).await;
    assert_eq!(track.info().received_packets, 0);
    remote.rtp().send_to(&first, destination).await.unwrap();
    assert_eq!(frame(&track).await.data.last(), Some(&1));

    phone.hold(true);
    let on_hold = test_idr(&mut sender, 101, 25, 2);
    remote.rtp().send_to(&on_hold, destination).await.unwrap();
    sleep(Duration::from_millis(25)).await;
    assert!(track.receive_frame().is_none());
    phone.hold(false);
    phone.retarget(&answer(other.port(), &key));
    let next = test_idr(&mut sender, 102, 25, 3);
    remote.rtp().send_to(&next, destination).await.unwrap();
    for packet in [&first, &on_hold, &next] {
        other.rtp().send_to(packet, destination).await.unwrap();
    }
    assert_eq!(frame(&track).await.data.last(), Some(&3));
    assert_eq!(track.info().received_packets, 2);

    let (mut new_sender, new_key) = SrtpContext::generate().unwrap();
    phone.retarget(&answer(other.port(), &new_key));
    let stale = test_idr(&mut sender, 103, 25, 4);
    let fresh = test_idr(&mut new_sender, 100, 678, 5);
    for packet in [&stale, &fresh, &fresh] {
        other.rtp().send_to(packet, destination).await.unwrap();
    }
    assert_eq!(frame(&track).await.data.last(), Some(&5));
    assert_eq!(track.info().received_packets, 3);
    assert!(track.receive_frame().is_none());
}

/// Exercise the very first fragmented picture while the socket tasks are
/// starting on separate workers. Useful on phones and in congested emulators.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "stress test with 200 independent SRTP calls"]
async fn first_encrypted_picture_both_directions_under_load() {
    let mut refreshed = 0;
    for attempt in 0..100 {
        for codec in [VideoCodec::H264, VideoCodec::Vp8] {
            let (a, b, _) = pair(codec, true).await;
            let local = a.active().unwrap();
            let remote = b.active().unwrap();
            let picture = picture(codec);
            for side in [&local, &remote] {
                assert!(side.set_sending(true));
                assert!(side.take_keyframe_request());
            }
            assert!(local.send_frame(picture.clone(), 0));
            assert!(remote.send_frame(picture.clone(), 0));
            let (mut l, mut r) = (None, None);
            let mut sent = [false; 2];
            let start = std::time::Instant::now();
            let ok = timeout(Duration::from_millis(500), async {
                while l.is_none() || r.is_none() {
                    if l.is_none() {
                        l = local.receive_frame();
                    }
                    if r.is_none() {
                        r = remote.receive_frame();
                    }
                    // Concurrent first writes on Android loopback can lose
                    // one datagram. As in the phone encoder, only a fresh
                    // local keyframe request permits another capture.
                    if start.elapsed() >= Duration::from_millis(42) {
                        for (i, side) in [&local, &remote].into_iter().enumerate() {
                            if !sent[i] && side.info().dropped_frames == 1 {
                                assert_eq!(side.info().sent_packets, 0);
                                assert!(side.take_keyframe_request());
                                let mut next = picture.clone();
                                next[24] = 0x42;
                                assert!(side.send_frame(next, 42_000));
                                sent[i] = true;
                                refreshed += 1;
                            }
                        }
                    }
                    sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .is_ok();
            assert!(
                ok,
                "{codec:?} {attempt}: received {}/{} local {:?}, peer {:?}",
                l.is_some(),
                r.is_some(),
                local.info(),
                remote.info()
            );
            for (frame, replacement) in [(l.unwrap(), sent[1]), (r.unwrap(), sent[0])] {
                let mut expected = picture.clone();
                if replacement {
                    expected[24] = 0x42;
                }
                assert!(frame.keyframe);
                assert_eq!(frame.data, expected);
            }
            for side in [&local, &remote] {
                assert_eq!(side.info().sent_packets, 4);
                assert_eq!(side.info().received_packets, 4);
            }
            a.stop();
            b.stop();
        }
    }
    eprintln!("200 encrypted starts, 400 pictures, {refreshed} requested replacements");
}
