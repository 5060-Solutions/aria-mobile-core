# One-to-one video

The usual audio methods keep the camera off. A video call carries audio on
the existing path and adds one independently negotiated video track. A PBX
that anchors media needs video relay support. The HTTP gateway carries SDP
and call control. Camera frames never pass through the gateway API.

## Connect

1. Enumerate codecs the device can **encode and decode**. Offer H.264
   constrained baseline level 3.1, packetization mode 1, VP8 or both in
   preference order.
2. For a new video call, use `make_video_call_with_id` with the usual
   cancellable call ID and codec lists. An audio-only answer is valid. On a
   SIP 488, the core retries without video before the normal audio fallback.
3. For an incoming call, `offered_video_codecs` inspects the SDP without
   opening a socket. Use `accept_video_call` only for an explicit video
   answer to **that** invitation. A normal answer keeps the original media
   order and rejects the video line with port zero.
4. After connection, read `video_session(call_id)`. If absent, continue
   with audio. Inspect `info()` for the negotiated codec, directions, pause
   state and whether the video hop uses SRTP. Show the actual encryption
   state. The relay can decrypt media on its two separate legs.

## Share and display

Preview locally after camera permission. A separate Share action should call
`set_sending(true)`. On a media worker, check `take_keyframe_request()`,
force a sync frame when requested and submit a complete Annex B H.264 access
unit or raw VP8 frame via `send_frame`. Supply the monotonic capture time
in microseconds. Include SPS and PPS with each H.264 sync frame.

Poll `receive_frame()` off the UI thread and decode complete pictures in
order. The timestamp wraps at 32 bits on the remote 90 kHz clock. Ask for
a keyframe after a decoder failure. Both queues are bounded to two frames.
Frames older than 180 ms are discarded, and missing references cause a new
sync frame request. A slow display never blocks the audio path.

Call `set_sending(false)` before stopping capture on camera-off, background
or dismissal. Hold, a conference, a peer change and hangup invalidate queued
pictures and sending permission. Stop the native camera when the track loses
permission. Returning to an active call requires a new Share action. A
retained session cannot send after hangup.

## Wire format and checks

The initial offer uses IPv4, a separate RTP/RTCP port pair on the audio host
and dynamic video payloads at 90 kHz. Audio and video use the same transport
profile, with independent SDES keys for each direction on secure calls.
Unsupported layouts, BUNDLE, ICE, RTCP multiplexing and incompatible profiles
remain audio-only. The core sends RTCP sender reports and supports negotiated
picture loss indications. A camera track can follow a media address change.
Starting video mid-call or mixing a video conference is outside this API.

```sh
cargo test video -- --test-threads=1
cargo test encrypted_video_and_audio_flow_on_the_same_mobile_call_until_hangup
cargo test first_encrypted_picture_both_directions_under_load -- --ignored --nocapture
```

The tests use local UDP sockets, synthetic encoded frames, a test gateway
and a test relay. They cover SRTP replay, authentication, rekeying, hold,
camera consent, SDP fallback and simultaneous audio. Test real encoding,
camera orientation, permissions, heat and battery in the host apps.


The last test starts 200 encrypted calls with both cameras sending at once.
On Android loopback the first UDP write sometimes fails. A failed capture
asks the encoder for a new keyframe. Poll `take_keyframe_request` before
encoding each picture, including the first. The stress test counts any
requested replacements and checks the next picture arrived in both
directions. It fails if a sender silently drops a picture or needs more
than one replacement. Outbound writes share a 180 ms deadline per picture.
