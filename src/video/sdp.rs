//! The phone supports one camera track on a separate RTP/RTCP pair.
//! A rejected video line stays at its offered index. Never import another
//! media section's address, payload map, direction or SDES material.

use super::VideoCodec;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rtp_engine::srtp::SrtpContext;
use std::net::{Ipv4Addr, SocketAddr};
use zeroize::Zeroizing;

pub(super) type Key = Zeroizing<String>;
const SUITE: &str = "AES_CM_128_HMAC_SHA1_80";
const MAX_SDP: usize = 128 * 1024;

// Deliberately not Debug. Keys are never given to the native video pipeline.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Peer {
    pub address: SocketAddr,
    pub codec: VideoCodec,
    pub pt: u8,
    pub send: bool,
    pub receive: bool,
    pub pli: bool,
    pub asymmetry: bool,
    pub tag: u32,
    pub key: Option<Key>,
    pub sets: Vec<u8>,
    pub index: usize,
    pub mid: Option<String>,
}

struct Description<'a> {
    session: Vec<&'a str>,
    media: Vec<Vec<&'a str>>,
}

impl<'a> Description<'a> {
    fn parse(text: &'a str) -> Option<Self> {
        if text.len() > MAX_SDP {
            return None;
        }
        let mut s = Self {
            session: vec![],
            media: vec![],
        };
        for raw in text.lines() {
            if raw.bytes().any(|c| c < 32 && c != b'\t') {
                return None;
            }
            let line = raw.trim();
            if line.starts_with("m=") {
                if s.media.len() >= 16 || line.split_whitespace().count() < 4 {
                    return None;
                }
                s.media.push(vec![line]);
            } else if !line.is_empty() {
                s.media.last_mut().unwrap_or(&mut s.session).push(line);
            }
        }
        let mut mids = std::collections::HashSet::new();
        for m in &s.media {
            if let Some(mid) = single(m, "a=mid:")? {
                if mid.is_empty()
                    || mid.len() > 64
                    || !mid.bytes().all(|c| c.is_ascii_graphic())
                    || !mids.insert(mid)
                {
                    return None;
                }
            }
        }
        Some(s)
    }

    fn video(&self) -> Option<(usize, &[&str])> {
        self.media
            .iter()
            .enumerate()
            .find(|(_, m)| m[0].starts_with("m=video "))
            .map(|(i, m)| (i, m.as_slice()))
    }

    fn endpoint(&self, media: &[&str]) -> Option<SocketAddr> {
        let port: u16 = media[0].split_whitespace().nth(1)?.parse().ok()?;
        let ip: Ipv4Addr = single(media, "c=")?
            .or(single(&self.session, "c=")?)?
            .strip_prefix("IN IP4 ")?
            .parse()
            .ok()?;
        if port == 0
            || port == u16::MAX
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_broadcast()
        {
            return None;
        }
        Some(SocketAddr::from((ip, port)))
    }
}

fn single<'a>(lines: &[&'a str], prefix: &str) -> Option<Option<&'a str>> {
    let mut values = lines.iter().filter_map(|v| v.strip_prefix(prefix));
    let first = values.next();
    values.next().is_none().then_some(first)
}

fn direction<'a>(lines: &[&'a str]) -> Option<Option<&'a str>> {
    let mut values = lines.iter().copied().filter(|l| {
        matches!(
            *l,
            "a=sendrecv" | "a=sendonly" | "a=recvonly" | "a=inactive"
        )
    });
    let first = values.next();
    values.next().is_none().then_some(first)
}

impl VideoCodec {
    pub(super) fn payload(self) -> u8 {
        match self {
            Self::H264 => 102,
            Self::Vp8 => 96,
        }
    }
    fn map(self) -> &'static str {
        match self {
            Self::H264 => "H264/90000",
            Self::Vp8 => "VP8/90000",
        }
    }
}

/// Accept constrained baseline, packetization mode 1 and a 3.1 decoder.
/// Prepend any out-of-band SPS/PPS on receive, never echo them to the sender.
fn h264(params: &str) -> Option<(bool, Vec<u8>)> {
    let mut map = std::collections::BTreeMap::new();
    for item in params.split(';').filter(|part| !part.trim().is_empty()) {
        let (name, value) = item.split_once('=')?;
        if map
            .insert(name.trim().to_ascii_lowercase(), value.trim())
            .is_some()
        {
            return None;
        }
    }
    let value = |name: &str| map.get(name).copied();
    let profile = value("profile-level-id").unwrap_or("42e01f");
    if value("packetization-mode") != Some("1")
        || profile.len() != 6
        || !profile.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let profile = u32::from_str_radix(profile, 16).ok()?;
    if profile & 0xff4fff != 0x42401f {
        return None;
    }
    let asymmetry = match value("level-asymmetry-allowed").unwrap_or("0") {
        "1" => true,
        "0" => false,
        _ => return None,
    };
    for (name, required) in [("max-fs", 920), ("max-mbps", 22080)] {
        if let Some(v) = value(name) {
            if v.parse::<u32>().ok()? < required {
                return None;
            }
        }
    }
    let mut sets = Vec::new();
    if let Some(encoded) = value("sprop-parameter-sets") {
        if encoded.len() > 4096 {
            return None;
        }
        let mut kinds = 0;
        for part in encoded.split(',') {
            let nal = STANDARD.decode(part).ok()?;
            if nal.len() < 2 || nal[0] & 0x80 != 0 {
                return None;
            }
            kinds |= match nal[0] & 31 {
                7 => 1,
                8 => 2,
                _ => return None,
            };
            sets.extend_from_slice(&[0, 0, 0, 1]);
            sets.extend_from_slice(&nal);
        }
        if kinds != 3 {
            return None;
        }
    }
    Some((asymmetry, sets))
}

fn key(lines: &[&str], secure: bool) -> Option<(u32, Option<Key>)> {
    let crypto = single(lines, "a=crypto:")?;
    if !secure {
        return crypto.is_none().then_some((1, None));
    }
    let mut fields = crypto?.split_whitespace();
    let tag = fields.next()?.parse::<u32>().ok()?;
    if tag == 0 || fields.next()? != SUITE {
        return None;
    }
    let inline = fields.next()?.strip_prefix("inline:")?;
    if fields.next().is_some() || inline.len() != 40 || inline.contains('|') {
        return None;
    }
    SrtpContext::from_base64(inline).ok()?;
    Some((tag, Some(Zeroizing::new(inline.to_owned()))))
}

pub(super) fn peers(text: &str) -> Vec<Peer> {
    candidates(text).unwrap_or_default()
}

fn candidates(text: &str) -> Option<Vec<Peer>> {
    let desc = Description::parse(text)?;
    let audio = desc.media.iter().find(|m| m[0].starts_with("m=audio "))?;
    let (index, video) = desc.video()?;
    let address = desc.endpoint(video)?;
    let voice = desc.endpoint(audio)?;
    // Keep the camera on the negotiated voice host, on a disjoint port pair.
    if address.ip() != voice.ip() || voice.port().abs_diff(address.port()) < 2 {
        return None;
    }
    let mut fields = video[0].split_whitespace().skip(2);
    let profile = fields.next()?;
    if audio[0].split_whitespace().nth(2)? != profile {
        return None;
    }
    let secure = match profile {
        "RTP/SAVP" => true,
        "RTP/AVP" => false,
        _ => return None,
    };
    if desc.session.iter().any(|v| v.starts_with("a=crypto:")) {
        return None;
    }
    if desc.session.iter().chain(video).any(|v| {
        [
            "a=group:BUNDLE",
            "a=rtcp-mux",
            "a=bundle-only",
            "a=fingerprint:",
            "a=ice-",
            "a=candidate:",
        ]
        .iter()
        .any(|x| v.starts_with(x))
    }) {
        return None;
    }
    if let Some(rtcp) = single(video, "a=rtcp:")?.or(single(&desc.session, "a=rtcp:")?) {
        let odd = address.port() + 1;
        if rtcp != odd.to_string() && rtcp != format!("{odd} IN IP4 {}", address.ip()) {
            return None;
        }
    }
    let (tag, secret) = key(video, secure)?;
    let (_, voice_key) = key(audio, secure)?;
    if secure && secret == voice_key {
        return None;
    }
    let (send, receive) = match direction(video)?
        .or(direction(&desc.session)?)
        .unwrap_or("a=sendrecv")
    {
        "a=sendonly" => (false, true),
        "a=recvonly" => (true, false),
        "a=sendrecv" => (true, true),
        _ => return None,
    };
    let mid = single(video, "a=mid:")?.map(str::to_owned);
    let mut result = Vec::new();
    let mut seen = [false; 128];
    for token in fields {
        let pt = token.parse::<u8>().ok()?;
        if pt > 127 || std::mem::replace(&mut seen[pt as usize], true) {
            return None;
        }
        if pt < 96 {
            continue;
        }
        let Some(mapping) = single(video, &format!("a=rtpmap:{pt} "))? else {
            continue;
        };
        let (codec, asymmetry, sets) = if mapping.eq_ignore_ascii_case(VideoCodec::H264.map()) {
            let Some((asym, sets)) = single(video, &format!("a=fmtp:{pt} "))?.and_then(h264) else {
                continue;
            };
            (VideoCodec::H264, asym, sets)
        } else if mapping.eq_ignore_ascii_case(VideoCodec::Vp8.map()) {
            (VideoCodec::Vp8, false, vec![])
        } else {
            continue;
        };
        let feedback = format!("a=rtcp-fb:{pt} nack pli");
        let pli = video
            .iter()
            .any(|v| *v == feedback || *v == "a=rtcp-fb:* nack pli");
        result.push(Peer {
            address,
            codec,
            pt,
            send,
            receive,
            pli,
            asymmetry,
            tag,
            key: secret.clone(),
            sets,
            index,
            mid: mid.clone(),
        });
    }
    Some(result)
}

pub(super) fn local_section(
    port: u16,
    codecs: &[VideoCodec],
    local: Option<&Key>,
    peer: Option<&Peer>,
) -> String {
    let profile = if local.is_some() {
        "RTP/SAVP"
    } else {
        "RTP/AVP"
    };
    let mut section = format!("m=video {port} {profile}");
    let mut attrs = String::new();
    for &codec in codecs {
        let pt = peer.map_or_else(|| codec.payload(), |p| p.pt);
        section.push_str(&format!(" {pt}"));
        attrs.push_str(&format!("a=rtpmap:{pt} {}\r\n", codec.map()));
        if codec == VideoCodec::H264 {
            let asymmetric = u8::from(peer.is_none_or(|p| p.asymmetry));
            attrs.push_str(&format!("a=fmtp:{pt} packetization-mode=1;profile-level-id=42e01f;level-asymmetry-allowed={asymmetric}\r\n"));
        }
        if peer.is_none_or(|p| p.pli) {
            attrs.push_str(&format!("a=rtcp-fb:{pt} nack pli\r\n"));
        }
    }
    if let Some(mid) = peer.and_then(|p| p.mid.as_ref()) {
        attrs.push_str(&format!("a=mid:{mid}\r\n"));
    }
    let dir = match peer.map(|p| (p.send, p.receive)) {
        Some((true, false)) => "sendonly",
        Some((false, true)) => "recvonly",
        _ => "sendrecv",
    };
    attrs.push_str(&format!("a={dir}\r\n"));
    if let Some(material) = local {
        let tag = peer.map_or(1, |p| p.tag);
        attrs.push_str(&format!(
            "a=crypto:{tag} {SUITE} inline:{}\r\n",
            material.as_str()
        ));
    }
    format!("{section}\r\n{attrs}")
}

/// Keep the offered order, including a rejected camera or extra stream.
/// Only copy validated media tokens and an optional MID from rejected lines.
pub(super) fn answer_layout(offer: &str, audio: &str, video: Option<&str>) -> Option<String> {
    let desc = Description::parse(offer)?;
    let (session, body) = audio.split_once("m=audio ")?;
    let mut result = session.to_owned();
    let mut voice = true;
    let mut camera = video;
    for m in &desc.media {
        let mut fields = m[0].split_whitespace();
        let kind = fields.next()?;
        if kind == "m=audio" && voice {
            result.push_str("m=audio ");
            result.push_str(body);
            if let Some(mid) = single(m, "a=mid:")? {
                result.push_str(&format!("a=mid:{mid}\r\n"));
            }
            voice = false;
        } else if kind == "m=video" && camera.is_some() {
            result.push_str(camera.take()?);
        } else {
            let profile = fields.nth(1)?;
            let fmt = fields.next()?;
            result.push_str(&format!("{kind} 0 {profile} {fmt}\r\n"));
            if let Some(mid) = single(m, "a=mid:")? {
                result.push_str(&format!("a=mid:{mid}\r\n"));
            }
        }
    }
    (!voice).then_some(result)
}

pub(super) fn layout(offer: &str) -> Option<String> {
    let desc = Description::parse(offer)?;
    if desc.media.len() < 2 {
        return None;
    }
    let mut lines = String::new();
    for m in desc.media {
        lines.push_str(m[0]);
        lines.push_str("\r\n");
        if let Some(mid) = single(&m, "a=mid:")? {
            lines.push_str(&format!("a=mid:{mid}\r\n"));
        }
    }
    Some(lines)
}

pub(super) fn matches_layout(original: Option<&str>, answer: &str) -> bool {
    fn kinds(text: &str) -> Option<Vec<(&str, Option<&str>)>> {
        Description::parse(text)?
            .media
            .iter()
            .map(|m| Some((m[0].split_whitespace().next()?, single(m, "a=mid:")?)))
            .collect()
    }
    original
        .and_then(kinds)
        .is_some_and(|expected| kinds(answer).as_ref() == Some(&expected))
}
