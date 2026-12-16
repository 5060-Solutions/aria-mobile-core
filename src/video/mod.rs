//! One optional, consent-gated video track. The platform owns the camera
//! and codecs. Audio never waits for frame processing or camera permission.

mod sdp;
mod transport;

use rtp_engine::{srtp::SrtpContext, RtpSockets};
use sdp::{Key, Peer};
use std::sync::{Arc, Mutex, MutexGuard};
pub use transport::VideoSession;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoCodec {
    H264,
    Vp8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoInfo {
    pub codec: VideoCodec,
    pub encrypted: bool,
    pub can_send: bool,
    pub can_receive: bool,
    pub sending: bool,
    pub paused: bool,
    pub ended: bool,
    pub sent_packets: u64,
    pub received_packets: u64,
    pub dropped_frames: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct VideoFrame {
    pub data: Vec<u8>,
    pub timestamp: u32,
    pub keyframe: bool,
}

pub fn offered_video_codecs(sdp: String) -> Vec<VideoCodec> {
    unique(sdp::peers(&sdp).iter().map(|p| p.codec))
}

fn unique(values: impl IntoIterator<Item = VideoCodec>) -> Vec<VideoCodec> {
    let mut result = Vec::new();
    for codec in values {
        if !result.contains(&codec) {
            result.push(codec);
        }
    }
    result
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// Neither the slot nor its key-bearing signaling state implement Debug.
#[derive(Default, Clone)]
pub(crate) struct VideoSlot(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    pending: Option<Pending>,
    active: Option<Track>,
    held: bool,
    conference: bool,
    stopped: bool,
    // Only m-lines and MIDs are kept to reproduce their order on a move.
    layout: Option<String>,
}

// Retain only for the lifetime of the track. Reject SDP where the
// remote peer reflects either of our keys on either media stream.
struct LocalKeys {
    audio: Key,
    video: Key,
}

impl LocalKeys {
    fn unique(&self, peer: &Peer, remote_sdp: &str) -> bool {
        let Some(audio) = crate::media::audio_crypto(remote_sdp).map(Key::new) else {
            return false;
        };
        let Some(video) = &peer.key else {
            return false;
        };
        audio != self.audio && audio != self.video && video != &self.audio && video != &self.video
    }
}

struct Pending {
    sockets: RtpSockets,
    codecs: Vec<VideoCodec>,
    local: Option<LocalKeys>,
}

struct Track {
    session: Arc<VideoSession>,
    port: u16,
    local: Option<LocalKeys>,
    peer: Peer,
}

impl Drop for Track {
    fn drop(&mut self) {
        self.session.close();
    }
}

impl State {
    fn start(
        &mut self,
        sockets: RtpSockets,
        local: Option<LocalKeys>,
        peer: Peer,
        remote_sdp: &str,
    ) -> Option<()> {
        let port = sockets.port();
        if self.stopped
            || local.is_some() != peer.key.is_some()
            || local.as_ref().is_some_and(|k| !k.unique(&peer, remote_sdp))
        {
            return None;
        }
        let session = VideoSession::start(sockets, local.as_ref().map(|k| &k.video), peer.clone())?;
        session.pause(self.held || self.conference);
        self.active = Some(Track {
            session,
            port,
            local,
            peer,
        });
        Some(())
    }

    fn update_pause(&self) {
        if let Some(track) = &self.active {
            track.session.pause(self.held || self.conference);
        }
    }
}

impl Pending {
    async fn allocate(audio: &str, codecs: Vec<VideoCodec>) -> Option<Self> {
        if codecs.is_empty() {
            return None;
        }
        let local = match crate::media::audio_profile(audio)? {
            "RTP/SAVP" => {
                let audio = Key::new(crate::media::audio_crypto(audio)?);
                let video = Key::new(SrtpContext::generate().ok()?.1);
                if audio == video {
                    return None;
                }
                Some(LocalKeys { audio, video })
            }
            "RTP/AVP" => None,
            _ => return None,
        };
        let sockets = RtpSockets::allocate().await.ok()?;
        Some(Self {
            sockets,
            codecs,
            local,
        })
    }
}

impl VideoSlot {
    pub(crate) async fn offer(&self, audio: &mut String, codecs: &[VideoCodec]) {
        let Some(pending) = Pending::allocate(audio, unique(codecs.iter().copied())).await else {
            return;
        };
        let mut state = lock(&self.0);
        if state.stopped {
            return;
        }
        audio.push_str(&sdp::local_section(
            pending.sockets.port(),
            &pending.codecs,
            pending.local.as_ref().map(|k| &k.video),
            None,
        ));
        state.layout = sdp::layout(audio);
        state.pending = Some(pending);
    }

    pub(crate) async fn answer(&self, offer: &str, audio: String, codecs: &[VideoCodec]) -> String {
        let Some(layout) = sdp::layout(offer) else {
            return audio;
        };
        let answer = sdp::answer_layout(&layout, &audio, None).unwrap_or_else(|| audio.clone());
        lock(&self.0).layout = Some(layout.clone());
        if codecs.is_empty() {
            return answer;
        }
        let peers = sdp::peers(offer);
        let Some(peer) = codecs
            .iter()
            .find_map(|codec| peers.iter().find(|p| p.codec == *codec))
            .cloned()
        else {
            return answer;
        };
        let Some(pending) = Pending::allocate(&audio, vec![peer.codec]).await else {
            return answer;
        };
        let section = sdp::local_section(
            pending.sockets.port(),
            &pending.codecs,
            pending.local.as_ref().map(|k| &k.video),
            Some(&peer),
        );
        let Some(full) = sdp::answer_layout(&layout, &audio, Some(&section)) else {
            return answer;
        };
        if lock(&self.0)
            .start(pending.sockets, pending.local, peer, offer)
            .is_some()
        {
            full
        } else {
            answer
        }
    }

    // Provisional SDP may never enable a camera or retarget this track.
    pub(crate) fn confirm(&self, answer: &str) {
        let mut state = lock(&self.0);
        let Some(pending) = state.pending.take() else {
            return;
        };
        let candidates = sdp::peers(answer);
        // An answer containing all offered codecs chooses the first
        // compatible payload. Reject remapped or unoffered payloads.
        if !sdp::matches_layout(state.layout.as_deref(), answer)
            || candidates.iter().any(|p| {
                p.index != 1
                    || p.tag != 1
                    || p.mid.is_some()
                    || !pending.codecs.contains(&p.codec)
                    || p.pt != p.codec.payload()
            })
        {
            return;
        }
        if let Some(peer) = candidates.into_iter().next() {
            state.start(pending.sockets, pending.local, peer, answer);
        }
    }

    pub(crate) fn cancel_offer(&self) {
        let mut state = lock(&self.0);
        state.pending = None;
        state.layout = None;
    }

    pub(crate) fn reoffer(&self, audio: String) -> String {
        let state = lock(&self.0);
        let Some(layout) = &state.layout else {
            return audio;
        };
        let section = state.active.as_ref().map(|t| {
            sdp::local_section(
                t.port,
                &[t.peer.codec],
                t.local.as_ref().map(|k| &k.video),
                Some(&t.peer),
            )
        });
        sdp::answer_layout(layout, &audio, section.as_deref()).unwrap_or(audio)
    }

    pub(crate) fn retarget(&self, answer: &str) {
        let mut state = lock(&self.0);
        if state.active.is_none() {
            return;
        }
        if !sdp::matches_layout(state.layout.as_deref(), answer) {
            state.active = None;
            return;
        }
        let Some(track) = state.active.as_mut() else {
            return;
        };
        let next = sdp::peers(answer).into_iter().find(|p| {
            let old = &track.peer;
            p.index == old.index
                && p.codec == old.codec
                && p.pt == old.pt
                && p.mid == old.mid
                && p.tag == old.tag
                && p.key.is_some() == old.key.is_some()
                && track.local.as_ref().is_none_or(|k| k.unique(p, answer))
                && (!p.send || old.send)
                && (!p.receive || old.receive)
                && (!p.pli || old.pli)
        });
        match next {
            Some(next) if track.session.retarget(&next) => track.peer = next,
            _ => state.active = None,
        }
    }

    pub(crate) fn active(&self) -> Option<Arc<VideoSession>> {
        lock(&self.0).active.as_ref().map(|t| t.session.clone())
    }
    pub(crate) fn hold(&self, held: bool) {
        let mut state = lock(&self.0);
        state.held = held;
        state.update_pause();
    }
    pub(crate) fn conference(&self, joined: bool) {
        let mut state = lock(&self.0);
        state.conference = joined;
        state.update_pause();
    }
    pub(crate) fn stop(&self) {
        let mut state = lock(&self.0);
        state.stopped = true;
        state.pending = None;
        state.active = None;
        state.layout = None;
    }
}

#[cfg(test)]
mod tests;
