//! The inactive SDP answer for a PBX request to place a call.

/// An SDP answer that accepts the PBX's inactive INVITE and exchanges no
/// media: `a=inactive`, a null connection address and no RTP socket. The
/// audio line is always plain `RTP/AVP` (no crypto is negotiated for a leg
/// that carries no media, so a `RTP/SAVP` offer is not echoed) and keeps the
/// offer's first payload type.
pub(crate) fn inactive_answer(offer_sdp: &str) -> String {
    let payload = offer_sdp
        .lines()
        .find_map(|l| {
            let mut parts = l.trim().strip_prefix("m=audio ")?.split_whitespace();
            let (_port, _proto) = (parts.next()?, parts.next()?);
            Some(parts.next()?.to_string())
        })
        .unwrap_or_else(|| "0".into());
    let rtpmap = offer_sdp.lines().map(str::trim).find(|l| {
        l.strip_prefix("a=rtpmap:")
            .and_then(|r| r.split_whitespace().next())
            == Some(payload.as_str())
    });
    let mut sdp = format!(
        "v=0\r\no=aria 0 0 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\nm=audio 9 RTP/AVP {payload}\r\n"
    );
    if let Some(map) = rtpmap {
        sdp.push_str(map);
        sdp.push_str("\r\n");
    }
    sdp.push_str("a=inactive\r\n");
    sdp
}

#[cfg(test)]
mod tests {
    use super::inactive_answer;

    #[test]
    fn answer_is_inactive_with_no_media_address() {
        let offer = "v=0\r\nc=IN IP4 203.0.113.9\r\nm=audio 40000 RTP/AVP 8 0\r\na=rtpmap:8 PCMA/8000\r\na=inactive\r\n";
        let sdp = inactive_answer(offer);
        assert!(sdp.contains("m=audio 9 RTP/AVP 8\r\n"), "{sdp}");
        assert!(sdp.contains("a=rtpmap:8 PCMA/8000\r\n"), "{sdp}");
        assert!(sdp.contains("c=IN IP4 0.0.0.0\r\n"), "{sdp}");
        assert!(sdp.ends_with("a=inactive\r\n"), "{sdp}");
        assert!(!sdp.contains("203.0.113.9"));
    }

    #[test]
    fn a_secure_profile_is_answered_as_plain_rtp() {
        let offer = "v=0\r\nc=IN IP4 203.0.113.9\r\nm=audio 40000 RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:abc\r\n";
        let sdp = inactive_answer(offer);
        assert!(sdp.contains("m=audio 9 RTP/AVP 0\r\n"), "{sdp}");
        assert!(!sdp.contains("SAVP") && !sdp.contains("crypto"), "{sdp}");
    }

    #[test]
    fn an_offer_without_audio_gets_a_default_line() {
        assert!(inactive_answer("").contains("m=audio 9 RTP/AVP 0\r\n"));
    }
}
