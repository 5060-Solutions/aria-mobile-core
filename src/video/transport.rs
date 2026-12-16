use super::{lock, Key, Peer, VideoCodec, VideoFrame, VideoInfo};
use rtp_engine::{
    rtp::{
        build_rtcp_sr,
        video::{
            contains_pli, video_timestamp, H264Frame, H264Packetizer, H264Receiver, SenderClock,
            VideoBatch, Vp8Frame, Vp8Packetizer, Vp8Receiver, MAX_FRAME_BYTES,
        },
        RtpView,
    },
    RtpSockets, SrtpContext,
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, watch},
    task::AbortHandle,
    time::MissedTickBehavior,
};

const DEPTH: usize = 2;
const BUDGET: usize = 1150;
const MAX_AGE: Duration = Duration::from_millis(180);

struct Capture {
    generation: u64,
    data: Vec<u8>,
    capture_time_us: u64,
    queued: Instant,
}

struct Shared {
    info: VideoInfo,
    generation: u64,
    capture_generation: u64,
    request_remote: bool,
    request_local: bool,
    decoded: VecDeque<(Instant, VideoFrame)>,
}

impl Shared {
    fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.capture_generation = self.capture_generation.wrapping_add(1);
        self.info.sending = false;
        self.request_local = false;
        self.request_remote = self.info.can_receive;
        self.decoded.clear();
    }

    fn active(&self, generation: u64) -> bool {
        self.generation == generation && !self.info.ended && !self.info.paused
    }

    fn lost_capture(&mut self) {
        self.info.dropped_frames += 1;
        self.request_local = self.info.sending;
    }

    fn enqueue(&mut self, frame: VideoFrame) {
        if self.decoded.len() == DEPTH {
            // Never hand off dependent frames after discarding their reference.
            self.info.dropped_frames += self.decoded.len() as u64;
            self.decoded.clear();
            self.request_remote = true;
        }
        if frame.keyframe {
            self.request_remote = false;
        } else if self.request_remote {
            self.info.dropped_frames += 1;
            return;
        }
        self.decoded.push_back((Instant::now(), frame));
    }
}

pub struct VideoSession {
    state: Arc<Mutex<Shared>>,
    tx: mpsc::Sender<Capture>,
    config: watch::Sender<(u64, Peer)>,
    task: AbortHandle,
}

impl VideoSession {
    pub(super) fn start(sockets: RtpSockets, local: Option<&Key>, peer: Peer) -> Option<Arc<Self>> {
        let (tx, rx) = mpsc::channel(DEPTH);
        let (config, updates) = watch::channel((0, peer.clone()));
        let state = Arc::new(Mutex::new(Shared {
            info: VideoInfo {
                codec: peer.codec,
                encrypted: local.is_some(),
                can_send: peer.send,
                can_receive: peer.receive,
                sending: false,
                paused: false,
                ended: false,
                sent_packets: 0,
                received_packets: 0,
                dropped_frames: 0,
            },
            generation: 0,
            capture_generation: 0,
            request_remote: peer.receive,
            request_local: false,
            decoded: VecDeque::with_capacity(DEPTH),
        }));
        let channel = Channel::new(sockets, peer, local, state.clone())?;
        let task = tokio::spawn(channel.run(rx, updates)).abort_handle();
        Some(Arc::new(Self {
            state,
            tx,
            config,
            task,
        }))
    }

    pub fn info(&self) -> VideoInfo {
        lock(&self.state).info
    }

    pub fn set_sending(&self, enabled: bool) -> bool {
        let mut state = lock(&self.state);
        if state.info.ended || (enabled && (state.info.paused || !state.info.can_send)) {
            return false;
        }
        if state.info.sending != enabled {
            state.info.sending = enabled;
            state.capture_generation = state.capture_generation.wrapping_add(1);
            state.request_local = enabled;
        }
        true
    }

    pub fn send_frame(&self, data: Vec<u8>, capture_time_us: u64) -> bool {
        let mut state = lock(&self.state);
        if !state.info.sending || self.tx.is_closed() {
            return false;
        }
        let generation = state.capture_generation;
        if data.is_empty()
            || data.len() > MAX_FRAME_BYTES
            || self
                .tx
                .try_send(Capture {
                    generation,
                    data,
                    capture_time_us,
                    queued: Instant::now(),
                })
                .is_err()
        {
            state.lost_capture();
            return false;
        }
        true
    }

    pub fn receive_frame(&self) -> Option<VideoFrame> {
        let mut state = lock(&self.state);
        let (arrived, frame) = state.decoded.pop_front()?;
        if arrived.elapsed() > MAX_AGE {
            state.info.dropped_frames += 1 + state.decoded.len() as u64;
            state.decoded.clear();
            state.request_remote = true;
            return None;
        }
        Some(frame)
    }

    pub fn request_keyframe(&self) {
        let mut state = lock(&self.state);
        if state.info.can_receive && !state.info.ended && !state.info.paused {
            state.request_remote = true;
            state.decoded.clear();
        }
    }

    pub fn take_keyframe_request(&self) -> bool {
        std::mem::take(&mut lock(&self.state).request_local)
    }

    pub(super) fn pause(&self, paused: bool) {
        let mut state = lock(&self.state);
        if !state.info.ended && paused != state.info.paused {
            state.info.paused = paused;
            state.invalidate();
            let generation = state.generation;
            self.config.send_modify(|cfg| cfg.0 = generation);
        }
    }

    pub(super) fn retarget(&self, peer: &Peer) -> bool {
        let mut state = lock(&self.state);
        if state.info.ended {
            return false;
        }
        if &self.config.borrow().1 == peer {
            return true;
        }
        state.info.can_send = peer.send;
        state.info.can_receive = peer.receive;
        state.invalidate();
        self.config.send((state.generation, peer.clone())).is_ok()
    }

    pub(super) fn close(&self) {
        let mut state = lock(&self.state);
        if !state.info.ended {
            state.info.ended = true;
            state.info.can_send = false;
            state.info.can_receive = false;
            state.invalidate();
            self.task.abort();
            // Native handles can survive hangup. Forget key material now.
            self.config.send_modify(|cfg| cfg.1.key = None);
        }
    }
}

impl Drop for VideoSession {
    fn drop(&mut self) {
        self.close();
    }
}

impl From<H264Frame> for VideoFrame {
    fn from(frame: H264Frame) -> Self {
        Self {
            data: frame.annex_b,
            timestamp: frame.timestamp,
            keyframe: frame.is_idr,
        }
    }
}
impl From<Vp8Frame> for VideoFrame {
    fn from(frame: Vp8Frame) -> Self {
        Self {
            data: frame.data,
            timestamp: frame.timestamp,
            keyframe: frame.is_keyframe,
        }
    }
}

enum Receiver {
    H264(H264Receiver),
    Vp8(Vp8Receiver),
}
impl Receiver {
    fn new(codec: VideoCodec, pt: u8, ssrc: u32) -> Option<Self> {
        Some(match codec {
            VideoCodec::H264 => Self::H264(H264Receiver::new(pt, ssrc).ok()?),
            VideoCodec::Vp8 => Self::Vp8(Vp8Receiver::new(pt, ssrc).ok()?),
        })
    }
    fn frames(&mut self, data: Option<&[u8]>, now: Duration) -> Vec<VideoFrame> {
        match self {
            Self::H264(rx) => match data {
                Some(p) => rx.push_rtp(p, now),
                None => rx.poll(now),
            }
            .into_iter()
            .map(Into::into)
            .collect(),
            Self::Vp8(rx) => match data {
                Some(p) => rx.push_rtp(p, now),
                None => rx.poll(now),
            }
            .into_iter()
            .map(Into::into)
            .collect(),
        }
    }
    fn pli(&mut self, request: bool, ssrc: u32, now: Duration) -> Option<[u8; 12]> {
        match self {
            Self::H264(rx) => {
                if request && !rx.needs_keyframe() {
                    rx.request_keyframe();
                }
                rx.take_pli(ssrc, now)
            }
            Self::Vp8(rx) => {
                if request && !rx.needs_keyframe() {
                    rx.request_keyframe();
                }
                rx.take_pli(ssrc, now)
            }
        }
    }
}

enum Sender {
    H264(H264Packetizer),
    Vp8(Vp8Packetizer),
}

struct Channel {
    sockets: RtpSockets,
    state: Arc<Mutex<Shared>>,
    generation: u64,
    peer: Peer,
    local_ssrc: u32,
    remote_ssrc: Option<u32>,
    inbound: Option<SrtpContext>,
    outbound: Option<SrtpContext>,
    receiver: Option<Receiver>,
    sender: Sender,
    seed: u32,
    last_capture: Option<(u64, u32, Instant)>,
    last_report: Option<Instant>,
    last_pli: Option<Instant>,
    packets: u32,
    octets: u32,
    clock: Option<SenderClock>,
    batch: VideoBatch,
    wire: Vec<u8>,
}

impl Channel {
    fn new(
        sockets: RtpSockets,
        peer: Peer,
        local: Option<&Key>,
        state: Arc<Mutex<Shared>>,
    ) -> Option<Self> {
        let ssrc = rand::random();
        let seq = rand::random();
        let sender = match peer.codec {
            VideoCodec::H264 => Sender::H264(H264Packetizer::new(peer.pt, ssrc, seq, BUDGET).ok()?),
            VideoCodec::Vp8 => Sender::Vp8(Vp8Packetizer::new(peer.pt, ssrc, seq, BUDGET).ok()?),
        };
        Some(Self {
            sockets,
            state,
            generation: 0,
            local_ssrc: ssrc,
            remote_ssrc: None,
            receiver: None,
            sender,
            inbound: peer
                .key
                .as_ref()
                .map(|k| SrtpContext::from_base64(k))
                .transpose()
                .ok()?,
            outbound: local
                .map(|k| SrtpContext::from_base64(k))
                .transpose()
                .ok()?,
            seed: rand::random(),
            last_capture: None,
            last_report: None,
            last_pli: None,
            packets: 0,
            octets: 0,
            clock: None,
            batch: VideoBatch::default(),
            wire: Vec::with_capacity(1200),
            peer,
        })
    }

    async fn run(
        mut self,
        mut frames: mpsc::Receiver<Capture>,
        mut updates: watch::Receiver<(u64, Peer)>,
    ) {
        let start = Instant::now();
        let mut timer = tokio::time::interval(Duration::from_millis(10));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut data = vec![0; 65_536];
        let mut control = vec![0; 65_536];
        enum Event {
            Update,
            Capture(Capture),
            Media(usize, std::net::SocketAddr),
            Control(usize, std::net::SocketAddr),
            Tick,
        }
        loop {
            // Preserve fairness between RTCP, incoming RTP and capture. A
            // config change may already be ready when the first sync frame
            // for the new peer arrives. Apply it before consuming that frame.
            let event = tokio::select! {
                result = updates.changed() => {
                    if result.is_err() { break; }
                    Event::Update
                }
                frame = frames.recv() => {
                    let Some(frame) = frame else { break; };
                    Event::Capture(frame)
                }
                packet = self.sockets.rtp().recv_from(&mut data) => {
                    let Ok((n, from)) = packet else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    };
                    Event::Media(n, from)
                }
                packet = self.sockets.rtcp().recv_from(&mut control) => {
                    let Ok((n, from)) = packet else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    };
                    Event::Control(n, from)
                }
                _ = timer.tick() => Event::Tick,
            };
            if matches!(event, Event::Update) || updates.has_changed().unwrap_or(true) {
                let (generation, peer) = updates.borrow_and_update().clone();
                if self.peer.key != peer.key {
                    let Some(ctx) = peer
                        .key
                        .as_ref()
                        .and_then(|k| SrtpContext::from_base64(k).ok())
                    else {
                        break;
                    };
                    self.inbound = Some(ctx);
                }
                // Keep both rollover counters and replay windows on
                // moves with unchanged keys. Restart frame assembly only.
                self.generation = generation;
                self.peer = peer;
                self.remote_ssrc = None;
                self.receiver = None;
                self.clock = None;
                self.last_report = None;
                self.last_pli = None;
            }
            match event {
                Event::Capture(frame) => self.transmit(frame).await,
                Event::Media(n, from) if self.peer.receive && from == self.peer.address => {
                    self.receive(&mut data[..n], start.elapsed());
                }
                Event::Control(n, from) if from == self.control_address() => {
                    self.feedback(&control[..n]);
                }
                Event::Tick => self.tick(start.elapsed()).await,
                _ => {}
            }
        }
    }

    async fn transmit(&mut self, frame: Capture) {
        {
            let state = lock(&self.state);
            if !state.active(self.generation)
                || !state.info.sending
                || state.capture_generation != frame.generation
            {
                return;
            }
        }
        let mut timestamp =
            video_timestamp(self.seed, Duration::from_micros(frame.capture_time_us));
        if let Some((prior, ts, when)) = self.last_capture {
            if frame.capture_time_us <= prior {
                // Camera clocks can restart on resume. Keep this SSRC's
                // timeline increasing, without accepting old queued pictures.
                timestamp = video_timestamp(ts, when.elapsed().max(Duration::from_millis(1)));
                self.seed = timestamp.wrapping_sub(video_timestamp(
                    0,
                    Duration::from_micros(frame.capture_time_us),
                ));
            }
        }
        let packets = match &mut self.sender {
            Sender::H264(sender) => {
                sender.packetize_annex_b_into(timestamp, &frame.data, &mut self.batch)
            }
            Sender::Vp8(sender) => sender.packetize_into(timestamp, &frame.data, &mut self.batch),
        };
        let Ok(packets) = packets else {
            lock(&self.state).lost_capture();
            return;
        };
        for packet in packets {
            self.wire.resize(packet.payload.len() + 12, 0);
            if packet.write_to(&mut self.wire).is_none()
                || self
                    .outbound
                    .as_mut()
                    .is_some_and(|ctx| ctx.protect_rtp_in_place(&mut self.wire).is_err())
            {
                lock(&self.state).lost_capture();
                return;
            }
            // Writable readiness can be a false positive. Bound the whole
            // picture, never hold a consent lock while waiting, and never
            // seal a packet a second time after WouldBlock.
            let socket = self.sockets.rtp();
            let deadline = tokio::time::Instant::from_std(frame.queued + MAX_AGE);
            loop {
                let ready = tokio::time::timeout_at(deadline, socket.writable()).await;
                let mut state = lock(&self.state);
                // Keep the last consent check and nonblocking write atomic
                // with respect to hold, hangup, and a camera-off action.
                if !state.active(self.generation)
                    || !state.info.sending
                    || state.capture_generation != frame.generation
                {
                    return;
                }
                if !matches!(ready, Ok(Ok(()))) || frame.queued.elapsed() > MAX_AGE {
                    state.lost_capture();
                    return;
                }
                match socket.try_send_to(&self.wire, self.peer.address) {
                    Ok(n) if n == self.wire.len() => {
                        state.info.sent_packets += 1;
                        break;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                    // Treat a failed write like a dropped capture. The next
                    // camera frame must be independent of this picture.
                    _ => {
                        state.lost_capture();
                        return;
                    }
                }
            }
            self.packets = self.packets.wrapping_add(1);
            self.octets = self.octets.wrapping_add(packet.payload.len() as u32);
        }
        self.last_capture = Some((frame.capture_time_us, timestamp, frame.queued));
    }

    fn receive(&mut self, data: &mut [u8], now: Duration) {
        // Authenticate even while paused, so ciphertext received during
        // hold cannot be replayed as the first picture after resume.
        let packet = match &mut self.inbound {
            Some(ctx) => match ctx.unprotect_rtp_in_place(data) {
                Ok(plain) => plain,
                Err(_) => return,
            },
            None => &*data,
        };
        if !lock(&self.state).active(self.generation) {
            return;
        }
        let Some(header) = RtpView::parse(packet) else {
            return;
        };
        if header.payload_type != self.peer.pt
            || header.payload.is_empty()
            || self.remote_ssrc.is_some_and(|ssrc| ssrc != header.ssrc)
        {
            return;
        }
        if self.receiver.is_none() {
            self.receiver = Receiver::new(self.peer.codec, self.peer.pt, header.ssrc);
            self.remote_ssrc = Some(header.ssrc);
        }
        let Some(rx) = self.receiver.as_mut() else {
            return;
        };
        let ready = rx.frames(Some(packet), now);
        let mut state = lock(&self.state);
        if !state.active(self.generation) {
            return;
        }
        state.info.received_packets += 1;
        Self::deliver(&mut state, ready, &self.peer);
    }

    fn deliver(state: &mut Shared, frames: Vec<VideoFrame>, peer: &Peer) {
        for mut frame in frames {
            if frame.keyframe && !peer.sets.is_empty() {
                if frame.data.len() + peer.sets.len() > MAX_FRAME_BYTES {
                    state.info.dropped_frames += 1;
                    state.request_remote = true;
                    continue;
                }
                let mut picture = peer.sets.clone();
                picture.append(&mut frame.data);
                frame.data = picture;
            }
            state.enqueue(frame);
        }
    }

    fn control_address(&self) -> std::net::SocketAddr {
        let mut endpoint = self.peer.address;
        endpoint.set_port(endpoint.port() + 1);
        endpoint
    }

    fn feedback(&mut self, packet: &[u8]) {
        let decrypted;
        let bytes = if let Some(ctx) = self.inbound.as_mut() {
            let Ok(clear) = ctx.unprotect_rtcp(packet) else {
                return;
            };
            decrypted = clear;
            decrypted.as_slice()
        } else {
            packet
        };
        if let Some(ssrc) = self.remote_ssrc {
            if let Some(clock) = SenderClock::from_rtcp(bytes, ssrc) {
                self.clock = Some(clock);
            }
        }
        if self.peer.pli
            && contains_pli(bytes, self.local_ssrc)
            && self
                .last_pli
                .is_none_or(|t| t.elapsed() >= Duration::from_millis(300))
        {
            let mut state = lock(&self.state);
            if state.active(self.generation) && state.info.sending {
                state.request_local = true;
                self.last_pli = Some(Instant::now());
            }
        }
    }

    async fn tick(&mut self, now: Duration) {
        let mut pli = None;
        let sending = {
            let mut state = lock(&self.state);
            if !state.active(self.generation) {
                return;
            }
            if let Some(rx) = &mut self.receiver {
                Self::deliver(&mut state, rx.frames(None, now), &self.peer);
                if self.peer.pli {
                    pli = rx.pli(state.request_remote, self.local_ssrc, now);
                }
            }
            state.info.sending
        };
        let report = sending
            && self.last_capture.is_some()
            && self
                .last_report
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
        if !report && pli.is_none() {
            return;
        }
        let mut compound = if let Some((_, ts, when)) = self.last_capture.filter(|_| report) {
            self.last_report = Some(Instant::now());
            build_rtcp_sr(
                self.local_ssrc,
                self.packets,
                self.octets,
                video_timestamp(ts, when.elapsed()),
            )
        } else {
            let mut rr = vec![0x80, 201, 0, 1];
            rr.extend_from_slice(&self.local_ssrc.to_be_bytes());
            rr
        };
        // One SDES chunk, anonymous per-call CNAME, END and alignment.
        compound.extend_from_slice(&[0x81, 202, 0, 4]);
        compound.extend_from_slice(&self.local_ssrc.to_be_bytes());
        compound.extend_from_slice(&[1, 8]);
        compound.extend_from_slice(format!("{:08x}", self.local_ssrc).as_bytes());
        compound.extend_from_slice(&[0, 0]);
        if let Some(pli) = pli {
            compound.extend_from_slice(&pli);
        }
        if let Some(ctx) = self.outbound.as_mut() {
            let Ok(protected) = ctx.protect_rtcp(&compound) else {
                return;
            };
            compound = protected;
        }
        if self.sockets.rtcp().writable().await.is_err() {
            return;
        }
        let state = lock(&self.state);
        if state.active(self.generation) {
            let _ = self
                .sockets
                .rtcp()
                .try_send_to(&compound, self.control_address());
        }
    }
}
