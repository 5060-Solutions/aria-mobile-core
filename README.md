![5060 Solutions · Aria Mobile Core · One Rust core for iOS and Android](assets/aria-mobile-core.svg)

[![Rust](https://img.shields.io/badge/Rust-core-0b0b0f?logo=rust)](Cargo.toml) [![Swift and Kotlin](https://img.shields.io/badge/UniFFI-Swift%20%2B%20Kotlin-0284c7)](src/aria_mobile.udl) [![Media](https://img.shields.io/badge/rtp--engine-0.2.4-087f72)](https://crates.io/crates/rtp-engine/0.2.4) [![License](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-475569)](#license)

**Aria Mobile Core** runs calls for [Aria on iPhone][ios] and [Aria on Android][android]. Both apps share call state, codec negotiation, encryption and recovery when a phone changes networks. Swift and Kotlin handle the system call screen, audio routes and device permissions.

[Quick start](#quick-start) · [Call progress](#call-progress) · [Swift and Kotlin](#swift-and-kotlin) · [Media](#media) · [Video](docs/video.md) · [Build for phones](#build-for-phones) · [Integration guide](docs/integration.md)

## Quick start

Try an encrypted call on loopback. The test plays synthetic audio before answer, checks that the microphone stays closed, then verifies that the same socket carries two-way audio. It needs no SIP account, phone or audio device.

Install stable Rust, a C/C++ toolchain and CMake. Clone these three repositories side by side. Cargo resolves the optional AI dependency and its native patches even when AI is off.

```sh
git clone --depth 1 https://github.com/5060-Solutions/aria-mobile-core.git
git clone --depth 1 https://github.com/5060-Solutions/aria-ai-core.git
git clone --depth 1 https://github.com/5060-Solutions/aria-vendor.git vendor
cd aria-mobile-core
cargo test --lib encrypted_early_media_preserves_socket_and_replay_window_on_answer
```

Try [a forked answer, a busy line or a hangup that crosses an answer](src/tests/progress.rs) with `cargo test --lib tests::progress`. Run `cargo test` for the full host suite.

## Call progress

A phone can hear a carrier announcement before the person on the other end picks up. The app follows the gateway’s SIP responses to decide what to play. Here is one possible call.

![100 Trying stays silent. A 180 without SDP starts local ringback. A 183 with SDP plays remote audio. The microphone starts only after a valid 200 OK.](assets/call-progress.svg)

| State | What the caller hears | What triggers it |
| --- | --- | --- |
| `Dialing` | Silence | Setup and 100 Trying |
| `Ringing` | Local ringback | 180 or 183 without SDP |
| `EarlyMedia` | Remote ringback or an announcement | 180 or 183 with usable audio SDP |
| `Connected` | Two-way audio | An accepted final answer |
| `Ended` | Audio stops | Cancellation, failure or hangup |

A call can skip any provisional state. Busy calls can end silently. With an older [gateway][gateway], the core accepts the original JSON response and stays in `Dialing` until it arrives. [See the streaming protocol and cancellation rules](docs/integration.md#outgoing-progress).

## Swift and Kotlin

The [UniFFI definition](src/aria_mobile.udl) generates both APIs. Initialize the runtime, install the event handler and platform audio bridge, then [register the device](docs/integration.md#gateway-authentication). Keep the returned call ID in the UI so a hangup can cancel setup immediately.

**Swift** · Run placement off the main actor. The method waits for an answer.

```swift
let id = newOutgoingCallId()
let call = try engine.makeCallWithId(
    callId: id, uri: "1002", credentials: credentials,
    preferredCodecs: [.opus, .pcmu, .pcma]
)
```

**Kotlin** · Run the same operation on an I/O dispatcher.

```kotlin
val id = newOutgoingCallId()
val call = withContext(Dispatchers.IO) {
    engine.makeCallWithId(
        id, "1002", credentials,
        listOf(AudioCodec.OPUS, AudioCodec.PCMU, AudioCodec.PCMA)
    )
}
```

Allocate the ID before scheduling the worker. Call `engine.hangup` with that ID on cancel. Forward state changes from the core’s event thread to the UI thread. [The event contract](docs/integration.md#event-contract) covers incoming pushes, hold, transfer and moving a call between devices.

## Media

| Component | Responsibility |
| --- | --- |
| [iOS][ios] and [Android][android] | CallKit or Telecom, audio routing, playback, capture and permissions |
| [Mobile core](src/lib.rs) | Device registration, one shared call state machine and [SDP negotiation](src/media.rs) |
| [Push gateway][gateway] | Authenticated signaling, SIP transactions and incoming push notifications |
| [rtp-engine with Rust Opus][rtp] | Codecs, RTP packets, STUN and SRTP used by the Rust media session |

Rust 1.98 or newer is required. Both platforms use the pinned engine revision with the Rust `kodecs-opus` codec. Include [the Opus notices](OPUS-NOTICES.txt) with distributed binaries.

Audio flows between the phone and the negotiated endpoint, often a PBX relay. The HTTP gateway carries signaling. The core offers Opus, PCMU, PCMA, G.722 and G.729, and negotiates telephone events for DTMF. The mobile build uses platform audio devices. For [one-to-one video](docs/video.md), the core negotiates H.264 or VP8 and moves compressed pictures over a separate RTP/RTCP pair. The phone app owns camera permission, explicit sharing, the encoder and the display.

- **Encryption** — Use `CallInfo.encrypted` for the negotiated audio state. Plain RTP is possible. [Show it clearly](docs/integration.md#media-encryption).
- **Audio processing** — Attach an optional [per-call PCM filter](docs/integration.md#optional-pcm-filters) to either direction in a Rust host. The platform retains control of the audio devices.\n- **Network changes** — Move the call from Wi-Fi to cellular with a new media address. [Follow the rebind sequence](docs/integration.md#network-changes).
- **Call quality** — Read jitter, loss, recent packet timing and audio gaps with [`call_stats`](docs/integration.md#call-stats).
- **Call control** — [Pull a call onto this phone](docs/integration.md#move-a-call-between-devices), [transfer it](docs/integration.md#attended-transfer) or [accept an incoming push](docs/integration.md#incoming-via-push).

## Build for phones

Put the app checkout beside `aria-mobile-core`. Generate the native library and its bindings from the **same revision** whenever the interface changes.

| Target | From the app checkout | Output |
| --- | --- | --- |
| [iOS][ios] | `AI=0 ./build-rust.sh debug` | Swift bindings and an XCFramework for device and simulator |
| [Android][android] | `AI=0 ./build-rust.sh debug` | Kotlin bindings and JNI libraries for arm64, armv7 and x86-64 |

See [build prerequisites](docs/integration.md#building), [TLS and the NDK](docs/integration.md#tls-and-build-tools), [setup links](docs/integration.md#one-click-setup-links) and [gateway failover](docs/integration.md#gateway-failover). The default build leaves on-device transcription and summaries off.

[ios]: https://github.com/5060-Solutions/aria-ios
[android]: https://github.com/5060-Solutions/aria-android
[gateway]: https://github.com/5060-Solutions/aria-push-gateway
[rtp]: https://github.com/5060-Solutions/rtp-engine

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
