# Mobile integration guide

[Overview and quick start](../README.md) · [Binding contract](../src/aria_mobile.udl) · [Outgoing progress](#outgoing-progress) · [Event contract](#event-contract)

The Swift and Kotlin clients share one Rust engine. The [push gateway](https://github.com/5060-Solutions/aria-push-gateway) handles SIP transactions. Audio travels between the app and the negotiated peer or PBX relay over RTP or SRTP.

## Building

### For host (development/testing)

Start with the [three sibling checkouts](../README.md#quick-start). Cargo resolves local optional dependencies even in the default build.

```sh
cargo build
cargo test
```

### For iOS

Prerequisites:

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim \
    aarch64-apple-watchos aarch64-apple-watchos-sim
```

```bash
./build-ios.sh debug
# Produces AriaMobileCore.xcframework in ../aria-ios (override with IOS_DIR=...)
```

The XCFramework holds four slices: `ios-arm64`, `ios-arm64-simulator`,
`watchos-arm64` and `watchos-arm64-simulator`. The watchOS slices are groundwork
for on-watch calling and are built without the `ai` features. Deployment targets
default to 26.0 and can be overridden with `IPHONEOS_DEPLOYMENT_TARGET`,
`IPHONESIMULATOR_DEPLOYMENT_TARGET`, `WATCHOS_DEPLOYMENT_TARGET` and
`WATCHOS_SIMULATOR_DEPLOYMENT_TARGET`.

### For Android

```bash
cd ../aria-android
./build-rust.sh debug
# Produces .so libraries for aarch64, armv7, x86_64
```

Requires Android NDK. Set `ANDROID_NDK_HOME` environment variable.

### TLS and build tools

HTTPS (the gateway and setup-server clients, `src/tls.rs`) runs on rustls with
the **aws-lc-rs** provider, which offers the hybrid post-quantum key exchange
X25519MLKEM768 in TLS 1.3 and falls back to classical groups (and TLS 1.2) for
servers that do not know it. `aws-lc-sys` compiles C, so a build needs a C
toolchain and CMake; CMake was already required for Opus. Nothing else is
needed on macOS, iOS or the NDK targets.

For `armv7-linux-androideabi` the `cc` crate guesses the compiler name
`arm-linux-androideabi-clang`, which the NDK does not ship. Point it at the
right one:

```bash
export CC_armv7_linux_androideabi=armv7a-linux-androideabi24-clang
export AR_armv7_linux_androideabi=llvm-ar
```

## UniFFI Interface

The API is defined in `src/aria_mobile.udl`. Key types:

- `AriaMobileEngine` -- main engine (create with gateway config, set event handler)
- `MobileEventHandler` -- callback interface for registration/call/media events
- `DeviceRegistration` / `SipCredentials` -- device + SIP account setup
- `CallInfo` / `CallState` -- active call state
- `AudioCodec` -- codec selection (PCMU, PCMA, Opus, G.729, G.722)

## Gateway authentication

The core never mints gateway tokens and never calls the gateway's `/v1/auth/token`. Only the PBX holds the issuer key, so the app obtains every gateway token from the PBX and hands it to the core:

1. At PBX device registration (`POST /api/v1/devices`) the response carries `gateway_token`. Pass it as `GatewayConfig.api_key` when constructing `AriaMobileEngine`, then call `register_device`.
2. When the token expires or is revoked (an engine method throws `AuthenticationError`, or `on_auth_required` fires), fetch a new one with `POST /api/v1/devices/{id}/gateway-token` and pass it to `set_gateway_token(token)`. Every later gateway request uses it, including the background call-status polls. `set_gateway_token` does not re-register, so it is safe mid-call.

An engine constructed with an empty `api_key` has no token: methods that need the gateway throw `AuthenticationError` without sending a request until `set_gateway_token` is called.

## Version 0.2.0

- The reliability work below ("Gateway failover", "Network changes") and the
  `current_gateway()` and `CallInfo.codec` APIs.
- Hardening from the 2026-07-27 audit (status per finding in
  [audit record](reviews/audit-2026-07-27.md)):
  - gateway requests never follow redirects, so the SIP password is never
    re-sent elsewhere;
  - no engine lock panics across the FFI boundary when poisoned;
  - the runtime starts on first use even without `init_runtime()`;
  - Android logs at Info in release builds;
  - the STUN fallback address is the interface towards the media peer.

## Device model and app version

`DeviceRegistration.device_model` (for example "Pixel 8 Pro") and `app_version` (for example "1.4.2") are optional and shown in the gateway's device list. The core sanitizes both before sending, so the gateway never answers 400 `invalid_field`: every character outside printable ASCII (0x20-0x7E), and each of `( ) ; , \ "`, becomes a space, runs of spaces collapse, the result is trimmed and cut to 64 characters. A field with nothing left is not sent, and the gateway keeps what it has stored for the device. Token refreshes and re-registrations send the stored values again. If a gateway still answers `invalid_field`, the core registers once more without the two fields and does not retry further.

## Gateway failover

**Which name.** For an `https://` base URL the core looks up the SRV record `_sips._tcp.<gateway host>` (for `http://`, `_sip._tcp.<host>`) through `register_device`. For production that is `_sips._tcp.push.ariaroute.com`. With no SRV records, it uses the base URL's own A/AAAA records on its port (443). Each SRV target becomes one gateway *instance*. Requests to it keep the gateway's domain in the URL, so TLS is checked against `push.ariaroute.com`, while the connection goes to the target's address. So every instance must serve a certificate for the gateway domain. Targets are ordered by priority, and the first one is the *preferred* instance.

**One instance holds the device.** An instance pushes, and places calls for, only devices registered on it, and instances share no state. So the device is registered on exactly one instance at a time. `current_gateway()` returns that instance as `host:port`.

- New calls, incoming-call offers (`handle_push_notification`) and network-change heartbeats go to that instance first. An offer the instance does not know (404) is looked up on the other instances in turn. The registration may have moved after the push was sent.
- **Failover.** When that instance cannot be connected to, the device is registered on the next instance in SRV order, and `on_registration_changed` reports `registered` with the new `device_id`. This happens when a new call is placed, where the call then goes to the new instance, or on a network-change heartbeat. Connect failures are the only trigger, so a request that may have been delivered is never sent twice.
- **Failback.** While the device is on a lower-priority instance, the preferred one is probed with `GET /health`: after 30 s, then 60 s, and so on up to 5 min, each ±20 %. Once it answers and no call is live (connected, ringing or being answered), the device registers there again. The registration on the instance it leaves is then removed (`DELETE /v1/devices/{id}`), and `registered` is reported with the new `device_id`.
- **A live call never moves.** A call lives on one instance. Everything after it is placed or offered (accept, reject, cancel, status polls, hangup, transfer, media updates) goes to that instance, never to whichever is first. A call dialed while another is live is pinned to that call's instance with no failover. The PBX joins two calls in an attended transfer only when both reach it from the same gateway. Losing that instance does not by itself end a connected call: its audio runs directly between the phone and the PBX's media relay. The instance is taken to be lost when it has not answered for 15 s while another instance does (and then fails once more itself), or for 60 s in any case; no answer and a 5xx both count. A phone that is itself offline reaches no instance, so a handover or a short outage is not a lost instance. The call is then ended only if nothing has arrived from the far end for 15 s (120 s for a call held on this phone), and stays up while audio arrives, polling the same instance. The same applies when the instance answers `unknown` three times, and, after 60 s, while it keeps rejecting the token. A call ended this way is reported `Ended` once (reason `Failed` for a lost instance), and hung up at the gateway in the background, without `on_error`, so that a gateway that comes back ends it at the PBX. `ended` from the gateway still ends the call at once.

**Hang-ups that do not get through.** `hangup` ends the call on the phone at once. If the gateway cannot be reached, the request is tried again with backoff for up to 10 minutes, and at once after `notify_network_change()` or `set_gateway_token()`. A rejected token is reported through `on_auth_required` and the next try waits for a new one. Retries stop when the gateway answers that it does not know the call, or the token is cleared; they do not survive the app's process.

Meanwhile, what needs the gateway (transfer, media update) fails and leaves the call up; local hold, mute and DTMF work.

`POST /v1/calls` may take up to 45 s, longer than the gateway's 30 s INVITE timeout, so the gateway rather than the client decides that an unanswered call has failed.

## Network changes

Call `notify_network_change()` on every network path change: Wi-Fi to cellular or back, a new IP address, connectivity regained, and when the app returns to the foreground. Call it on the first sign of a change, without debouncing: the core coalesces. It returns at once and recovers in the background. A burst of changes is coalesced: one registration pass runs, then one more if changes arrived meanwhile.

Pooled gateway connections are dropped first: one opened over the old network can be dead without having been closed, and a request sent on it would wait out its whole timeout.

1. **Live calls move first, at once.** For each connected call, held or not:
   - A new RTP socket is bound on the interface that now routes and swapped in at once. Audio goes out from it from the next 20 ms frame.
   - The core sends the new SDP offer, with the interface address, straight away (`POST /v1/calls/{token}/media`) to the call's gateway instance, which re-INVITEs the PBX. The PBX's media relay then sends to and accepts from the new address. The PBX relay does this only from the release with the re-point on re-INVITE; with an older PBX, audio does not resume after a mid-call address change.
   - The request fails fast: a fresh connection each attempt (2 s to connect, 12 s in all, longer than the gateway's own re-INVITE window), and a timeout or a transport error is retried, three attempts in all, 250 ms then 500 ms apart. The gateway queues concurrent updates of a call and sends only the newest. Any gateway answer is final: a 409 means it relays the call's media itself, or (`{"error":"superseded"}`) that a newer update of the call replaced this one, which only an abandoned older pass ever sees.
   - A call whose default-route address is unchanged and whose audio arrived within the last 300 ms is left where it is (no new socket, no re-offer, no cue), and each move waits 150 ms for a burst of changes to settle, so repeated platform callbacks or a return to the foreground cost nothing.
   - STUN runs in parallel (up to 3 s), from a socket of its own. If the public address it finds differs from the interface address (NAT, CGNAT), a second re-offer carries it, on the same port. The public address is also kept for answering calls on this network.
   - Each call's moves run one at a time, and a newer change supersedes a move still in progress: its request is abandoned and its answer never applied, so sockets are never swapped in out of order.
   - An unheld call reports `on_media_recovering(call_id, true)` and plays the reconnecting beep until audio is back (see "Reconnecting cue" below).

   The call is never ended by this, whatever the outcome. A gateway without the route (404) or a PBX refusal is logged, and the call stays up.
2. **The gateway SRV name is looked up again.**
3. **The registration is checked.** The core sends a heartbeat to the instance holding the device, and the gateway re-registers SIP with a fresh flow:
   - If the instance no longer knows the device (404/410), the device registers again.
   - If the instance cannot be reached, the registration fails over (see above).
   - If the token is refused (401), `on_auth_required` fires, and recovery resumes by itself when `set_gateway_token` is called.

Progress is reported through `on_registration_changed(device_id, status, error)`. Apps no longer need to re-register to verify the link.

| `status` | Meaning | Suggested UI |
|---|---|---|
| `recovering` | A network change is being recovered from | "Reconnecting..." (amber), calls continue |
| `registered` | Registered (again). `device_id` is current, and may be new after a move | normal |
| `failed` | Recovery failed; `error` says why. Incoming calls may not arrive until the next network change or `register_device` | "Offline" (red), retry on the next path change |
| `auth_required` | The gateway refused the token. Fetch a new one and call `set_gateway_token` | as `recovering` while the token is fetched |
| `unregistered` | After `unregister_device` | |

Push stays the incoming path in every case. The gateway keeps the SIP registration and wakes the phone through APNs/FCM, so an incoming call reaches a phone whose own sockets are dead or suspended.

### Reconnecting cue

A live call whose audio stops arriving is *recovering*: after `notify_network_change` moves an unheld call's media, or when an unheld connected call has heard nothing for 3 s (longer than the status poll, so a call that ended is reported ended rather than reconnecting) (counting starts at its first packet, and afresh when it comes off hold). `on_media_recovering(call_id, true)` fires once; show "Reconnecting..." on the call. Meanwhile the core plays a soft beep on the speaker only (440 Hz, 120 ms, once a second, about -24 dBFS): it is never sent to the far end and never in a recording, and it does not play while the call is held or in a conference. The first authenticated packet ends it with `on_media_recovering(call_id, false)`, and, when a network change started it, plays the handoff chirp once (two short rising tones, about 300 ms, speaker only); putting the call on hold ends it too, without the chirp. A call that ends while recovering gets no `false`: its `Ended` closes it.

`CallInfo.codec` carries the negotiated codec's SDP name (`PCMU`, `PCMA`, `opus`, `G729`, `G722`) once the call has media. Add `G722` to the preferred codecs to enable wideband G.722. Its static payload type is 9. Timestamps, telephone events and jitter use 8 kHz while audio callbacks and recordings use 16 kHz (320 samples per 20 ms frame).

## Optional PCM filters

A Rust host can attach one microphone processor, one speaker processor, or
both to a connected one-to-one call. The interface lives entirely inside
the native library. A standard Swift or Kotlin build adds no filter,
model files, network requests or extra buffering.

```rust
use aria_mobile_core::{AriaMobileEngine, AudioFilterHandle, PcmFilter};

fn install(
    engine: &AriaMobileEngine,
    call: &str,
    prepare: impl FnOnce() -> Box<dyn PcmFilter>,
) -> Option<AudioFilterHandle> {
    let target = engine.audio_filter_target(call)?;
    let capture = prepare();
    target.attach(Some(capture), None)
}
```

1. Obtain the target before doing slow setup. It belongs to this media
   session and becomes unusable when the call ends. Audio flows normally
   while the host prepares the processors. A second owner is refused.
2. Keep the returned handle on a control thread. Drop it there to detach
   and destroy both processors. `ended()` tells the owner when the core
   has stopped the session. Release the handle even after hangup.
3. Implement `process` and `reset` without waiting, allocating, loading
   models, logging, or calling back into the engine. Busy slots pass the
   original frame through. Expensive DSP should use bounded queues and a
   time-aligned fallback. The host owns the processing delay.

The microphone receives mono `i16` PCM after platform capture, before
encoding. The speaker receives decoded PCM before playback. The rates
are 8 kHz for G.711 and G.729, 16 kHz for G.722 and 48 kHz for Opus.
Check the actual slice length. G.722 has a separate 8 kHz RTP clock.
Recording and transcription, when separately enabled, see the processed
signal. The recording consent tone is mixed afterwards on the transmit path.

Early media and conference mixes bypass the filters. Mute resets capture.
Hold, resume, conference transitions and media changes invalidate delayed
audio. After a discontinuity or a gap over 120 ms, `reset` runs before the
next input. A microphone read begun before enabling cannot feed the new
processor. In-flight output is discarded when its generation changes.

## Call stats

`call_stats(call_id)` returns live quality figures for a call with media, for an in-call stats view; read it about once a second while the view is open. Everything is measured on the phone, from the RTP it sends and receives:

- codec and RTP clock rate, SRTP on or off, hold, the media address (`remote_address`, the PBX relay from the SDP answer) and the local RTP port;
- packets and bytes sent and received, and packets sent and received per second over the last few seconds (50 is real time for 20 ms frames; null until two reads a second apart);
- incoming loss from the far end's sequence numbers (RFC 3550 A.1/A.3), over the whole call and over about the last 10 s, not counting time on hold or a restarted stream (new SSRC);
- incoming interarrival jitter (RFC 3550 A.8), and the time since the last incoming packet;
- mic gaps: 20 ms frames sent as silence because the microphone had no frame ready in time;
- device load: send slots the phone woke up for 10 ms or more late (`late_sends`; only the system running the send thread late after it slept, not a loop held back by a blocking microphone read), the app's own CPU use (`cpu_percent`, of one core), and `heavy_load` when at least one slot a second was late over the last few seconds: the phone is too busy, hot or throttled for clean audio, whatever the network does;
- an estimated MOS from the simplified ITU-T G.107 E-model (codec impairment and loss robustness from G.113, recent loss, jitter, 20 ms packetization), with a `quality` of `Good` (MOS 4.0 and up), `Fair` (3.6 and up), `Poor`, or `Unknown` (on hold, or under a second of audio). A live, unheld call that has had no incoming audio at all 3 s in is `Poor`; one whose audio stopped for 3 s or more is `Unknown` (the far end may have paused sending: its hold, silence suppression), and `ms_since_last_packet` tells the app how long. A forward sequence jump larger than the elapsed time allows is a restarted stream, not loss. Every codec is rated with G.113's no-PLC loss robustness, since this path conceals nothing.

Not available: the mobile media path neither sends nor reads RTCP, so there is no round-trip time (`rtt_ms` is always null, and the MOS counts network delay as zero) and nothing about how the far end received our audio. There is no jitter buffer or packet-loss concealment on this path, so there are no buffer or concealment figures either.

## Media encryption

Call audio is SDES-SRTP (RFC 4568, `AES_CM_128_HMAC_SHA1_80`, the one suite rtp-engine implements) between the phone and the PBX's media relay. The keys travel in the SDP: phone to gateway over HTTPS, and gateway to PBX in SIP. They are protected on that SIP hop only when the gateway reaches the PBX over TLS (`sip_transport = tls`). The gateway carries the SDP and the RTP unchanged.

`CallInfo.encrypted` is `true` when the call's audio is encrypted, **as negotiated**, not as configured. It is `false` during `Dialing` and `Ringing`. It reflects provisional audio during `EarlyMedia` and is recalculated for `Connected` and carried on every later event (mute, hold, conference, recording, `Ended`). When it changes during a call, the call is re-reported with the new value. `call_is_encrypted(call_id)` returns the same value. **Apps must say so plainly when a connected call is not encrypted**: plain RTP is a fallback, never silent.

| Case | What the core does | `encrypted` |
|---|---|---|
| Outgoing call | Offers `RTP/SAVP` with a fresh per-call key (`a=crypto:1`). | |
| ... answered with a crypto line | SRTP both ways, installed before the first RTP frame is sent. | `true` |
| ... answered without crypto (`RTP/AVP`) | Continues in plain RTP. | `false` |
| ... refused with SIP 488 / 606 | The gateway reports `502 {"error":"media_not_acceptable","sip_status":488}`. The core places the call **once more** with the same offer as `RTP/AVP` with no crypto line, and the call connects in plain RTP. Older gateways send a bare 502, which cannot be told apart from busy or no route, so it is not retried: the call fails with `CallFailed`. | `false` |
| Incoming offer `RTP/SAVP` with a supported crypto line | Answers `RTP/SAVP` with our own fresh key, under the tag of the offer's line it accepted. Both SRTP contexts are installed before the answer is sent and before any frame, so nothing is sent or played in the clear. | `true` |
| Incoming offer `RTP/AVP` | Answers `RTP/AVP`. | `false` |
| Incoming `RTP/SAVP` with no usable crypto line | Answers `RTP/AVP` and logs a warning; the PBX may refuse the answer. This covers other suites, an MKI, session parameters, or an unusable key. | `false` |
| Network change (media re-offer) on an encrypted call | Re-offers `RTP/SAVP` with the **same** key. Same key in the answer: SRTP carries on (rollover counter and replay window kept). New key: the inbound context is replaced. | `true` |
| ... the re-offer's answer has no crypto | Media goes plain so the call is not silent, a warning is logged, and the call is re-reported. The next re-offer asks for SRTP again; if it is agreed, `true` is reported again. | `false` |
| Network change on a plain call | Re-offers plain `RTP/AVP` (asking a peer that declined SRTP again could get the move refused). | `false` |

A packet that fails SRTP authentication is dropped, never played. A frame that cannot be protected is dropped, never sent in the clear.

Out of scope: media beyond the PBX (PBX to carrier/PSTN) is whatever the PBX and the carrier agree, usually plain RTP; `encrypted` describes the phone to PBX leg only.

## One-click setup links

`provision_preview(link)` and `provision_redeem(link)` implement the desktop softphone's setup-link contract, so the same link works on every platform. They are namespace functions: no engine is needed, and they block (call them off the UI thread).

A link is `aria://provision?v=1&url=<percent-encoded https://HOST/provision/softphone/<token>>`. The prefix is matched case-insensitively with an optional `/`; there must be exactly one `v`, equal to `1`, and exactly one non-empty `url`. A legacy QR link (`aria://provision?server=...&user=...`, no `v`) throws `InvalidLink`, so the app falls back to its own parser for it.

1. `provision_preview(link)` sends `GET` to the URL and returns `ProvisionPreview` (tenant, extension, display name, domain, optional expiry, and `server_host`, the `host[:port]` of the setup server). It does not use the link up. Show it, including `server_host`, and ask the user to confirm.
2. Only after the user confirms, `provision_redeem(link)` sends `POST` to the same URL, which uses the link up, and returns `ProvisionedAccount` (username, optional auth username, password, domain, transport, port, optional outbound proxy, voicemail and SRTP mode, tenant and display name, `server_host`). The returned username and domain must equal the previewed extension and domain (domain case-insensitively), or it throws `Mismatch` and nothing should be saved. If the link was not previewed in this process, a preview is fetched first and the redeem is held to that.
3. The app then logs in with `POST /api/v1/auth/extension-login` using `username`, `password` and `domain`, as after a QR scan. Keep the password in the Keychain / Keystore.

Rules, refused before any request with `InvalidLink`: the URL must be `https` (never plain http, not even to localhost), carry no userinfo, and have the path `/provision/softphone/` followed by a non-empty token. While fetching: redirects are not followed (a 3xx is `Server`), each request times out after 10 s (`Network`), replies over 16 KB are refused (`Server`), a 404 means the link expired or was already used (`Expired`), and any other non-200, non-JSON reply, `v` other than 1, or unusable field is `Server`. Fields that end up in SIP headers are checked (extension and username: SIP user characters, at most 64; domain and proxy: host names; password: no control characters); display text has quotes, backslashes, angle brackets and control characters removed. `transport` defaults to `tls`; a `port` of 0 or none means DNS SRV; `outbound_proxy` is normalised to `host` or `host:port` (its own port, else the top-level one). Error messages are written for the user and never contain the link or token; the core never logs them either.

## Call Flows

### Incoming (via push)

1. Push notification wakes app
2. App calls `handle_push_notification(payload)` to fetch SDP offer. The core keeps the offer (about a minute) and starts a STUN lookup in the background.
3. Platform reports call to CallKit/ConnectionService
4. User answers -> `accept_incoming_call(token, codecs)` -> SDP answer sent to gateway. It reuses the offer from step 2, and waits at most about 300 ms for STUN: without a public address the answer carries the interface address (the PBX relay latches onto the first authenticated packet either way). RTP starts as soon as the answer is built, before the gateway confirms the accept (held, sending silence, if another call has the speaker), and is stopped if the accept fails.
5. RTP flows directly between app and PBX

### Move a call between devices

A user's call can move to another of their devices. Two ways in:

- **Move here (pull).** On the device that should take the call, `pull_call(call_id, pull_call_id, credentials, codecs)`, with `pull_call_id` the id the apps use with `POST /me/calls/{id}/move` and `call_id` from `new_outgoing_call_id()`. It is an outgoing call to `*11` with `pull` in `POST /v1/calls` (the gateway sends `X-Aria-Pull`), so it reports `Dialing` then `Connected` when answered immediately and can be hung up at any point like `make_call_with_id`; the PBX answers it at once, swaps the legs and ends the other device's leg. `remote_uri` is `*11`, so keep showing the party of the pulled call. The offer does not wait for STUN (a known public address, or the interface address). From `Connected` until the first audio arrives, the core plays a soft connecting tick on the speaker (660 Hz, 40 ms, every 600 ms), and when it arrives, the handoff chirp once (below): the call has landed. `pull_call_id` must be 1-128 characters of `[A-Za-z0-9_.:-]`; otherwise it throws `InvalidState` and sends nothing. A refused pull ends the call (`Ended`, `Failed`) and throws:
  - `NothingToPull` (SIP 404 "No Call To Pull"): no such call on the PBX node the INVITE reached. In a cluster the call may be held by the other node, which only the move API reaches, so if `GET /api/v1/me/calls/active` still lists the call, fall back to `POST /api/v1/me/calls/{id}/move` with this device's `registration_id`.
  - `PullBusy` (SIP 491): a transfer or another move of the call is under way; nothing changed, try again in a moment.
  - `CallFailed` for anything else (403: another extension's call; 400: not a call id; a 488 is first retried with plain RTP, as for any call).
- **Move there (push).** The other device receives an ordinary incoming call carrying `CallOffer.move_id` and answers it; the fast answer path above applies.

On the device the call leaves, the gateway reports the call ended with reason `moved`. The core plays a handoff chirp on the speaker (two short rising tones, 660 then 990 Hz, about 300 ms, about -20 dBFS) and only then stops the call's media and delivers `Ended` with `end_reason` `Moved`: show "Moved to another device". The call is out of `get_calls` from the start of the chirp.

After a network change the same chirp plays once when the call's audio comes back on the new path (the end of the reconnecting beep, see "Reconnecting cue"), so both a network handover and a move sound the same when they land. A call that went quiet for a second without a network change only stops beeping.

`CallOffer.move_id` (X-Aria-Move), `hold_return_id` and `hold_return_name` (X-Aria-Hold-Return, X-Aria-Hold-Return-Name) are informational; the core never answers on them.

**A call coming back.** When a move fails and the device the call was on has already let go, the PBX rings the call back to all the person's devices as an ordinary incoming call carrying `X-Aria-Returning: move`. Its offer has `CallOffer.returning` (`Move`, or `Other` for a value this core does not know); the caller is the far party. Show "Your call is coming back"; the core does nothing else with it (it is incoming, so no ringback). An emergency call is rung again every 30 seconds until answered, each round a new offer. The gateway puts the same value in the VoIP push as `returning`, which `PushCallPayload` does not carry: an app that reports the call before the offer arrives reads the push key itself. A value that is not a string is ignored rather than failing the offer.

### Place a call from the app (originate)

Needs aria-push-gateway #32. Register with `DeviceRegistration.originate = true`
(sent on every registration, including token refreshes). An offer with
`CallOffer.originate` (`OriginateMarker { id, to }`, from `x_aria_originate`) is
the PBX asking this device to place a call. `accept_incoming_call` on it
answers with `a=inactive` and starts no media. Then poll
`fetch_originate_refer(call_token)` (about every 500 ms, with your own deadline
of about 15 s). It returns `OriginateRefer { id, to }` once the gateway reports
`originate_refer` and it equals the offer's marker, and only then may the app
place an ordinary outgoing call to `to`, once per id. `InvalidState` (unknown
token or a mismatching refer) and `CallFailed` (call ended with no refer) are
final; `AuthenticationError`, `NetworkError` and `Timeout` are transient. The
core does not dedupe ids, refuse emergency numbers or write history: the app
does.


### Outgoing (via gateway B2BUA)

1. App picks an id with `new_outgoing_call_id()` and calls `make_call_with_id(id, uri, credentials, codecs)`
2. Engine generates SDP offer, sends to gateway `POST /v1/calls`
3. Gateway sends SIP INVITE to destination
4. The same HTTP response may carry 180 and 183 while the INVITE is in flight.
5. A final answer supplies `call_token` and SDP. The core validates the peer before it starts sending.
6. Media flows between the app and the negotiated endpoint.

### Outgoing progress

The app can stop a pending call using `hangup(id)` from the moment it allocates the id. A successful placement delivers these events in signaling order. Some calls go straight from `Dialing` to `Connected`. A busy or unreachable destination can go straight to `Ended`.

| Signal | Core state | App behavior |
| --- | --- | --- |
| Local reservation, INVITE or 100 Trying | `Dialing` | Show setup. Stay silent. |
| 180 or 183 without SDP | `Ringing` | Play local ringback immediately if the user is listening to this call. |
| 180 or 183 with negotiated audio | `EarlyMedia` | Stop ringback and play decoded samples from `on_playback_audio`. Leave the microphone closed. |
| Valid final answer | `Connected` | Stop ringback. Enable the microphone for the connected call. |
| Failure or local cancel | `Ended` | Stop the tone and release playback for this call. |

A retransmission does not restart the tone. A bodyless response after early audio cannot replace a carrier announcement with a local tone. The same final SDP keeps the socket, decoder and SRTP replay window. A different answer changes the destination, codec and applicable keys before the sender starts. A malformed final audio description ends the call. The core never sends microphone samples to a peer known only from a provisional response.

The core sends `Accept: application/x-ndjson, application/json` with the existing authenticated `POST /v1/calls`. The [gateway protocol](https://github.com/5060-Solutions/aria-push-gateway#readme) uses newline-delimited `progress` records followed by one `answered` or `failed` record. Disable response buffering on this route. An older gateway returns only the final JSON result so callers stay in `Dialing` until that arrives. A broken response after delivery never triggers a second INVITE. An explicit SIP 488 can trigger the existing plain-audio retry and a return to `Dialing`.

SDP can contain inline secrets. Keep the signaling channel protected and keep the message bodies out of logs.

### Hanging up an outgoing call before it is answered

The app picks the call's id before dialing: `id = new_outgoing_call_id()`, then `make_call_with_id(id, uri, credentials, codecs)` on a background thread. The id is `outgoing-` followed by 1-64 characters from `[A-Za-z0-9_-]`. A malformed id, or one that is in use or was used recently, throws `InvalidState`. Because the id is known up front, `hangup(id)` works at any point, and in every case the app sees exactly one `Ended` for the id:

| When `hangup(id)` is called | What happens |
|------|--------|
| Before `make_call_with_id(id, ...)` | `Ended` is reported at once. The later `make_call_with_id` throws `Cancelled` without reporting anything or sending any request. |
| While `make_call_with_id` sets up media or the `POST /v1/calls` is in flight | `Ended` is reported, `make_call_with_id` throws `Cancelled` at once, and if the call was sent, it is cancelled at the gateway in the background, as described below. |
| After the far end answered | An ordinary hangup of an active call. |

Media setup includes STUN discovery of the public address. It is bounded to 4 s in all. Past that, the SDP carries the local interface address, so setup never holds a call up for long. A hangup during setup does not wait for it.

`make_call(uri, ...)` is kept and works as before, with a core-chosen id. With it, the app learns the id only from the `Dialing` event, which is delivered asynchronously on the event thread, so it cannot reliably hang up before then. Prefer `make_call_with_id`.

The gateway assigns a call token only when the far end answers, so a ringing call is cancelled by the call's own reference:

1. `make_call_with_id` sends `"client_ref"` with `POST /v1/calls`: the part of the call's id after `outgoing-`.
2. `hangup` sends `POST /v1/calls/cancel` with `{"client_ref": "..."}`, in the background, to the gateway instance that `POST /v1/calls` went to.
3. `202`: the gateway has sent a SIP CANCEL. The blocked `POST /v1/calls` fails with `409 {"error":"cancelled"}`, and there is nothing more to do. If the far end's 200 OK crossed the CANCEL, the gateway sends the BYE itself, so the core does not hang up again.
4. `404`: the gateway has no ringing call with that ref. It may not have registered the ref yet, because the cancel overtook `POST /v1/calls`. So while that request is still in flight the cancel is retried after 100, 200, 400 and 800 ms. If no retry lands, the call was answered meanwhile or the gateway predates the route. Once `POST /v1/calls` returns a call token, the core immediately sends `POST /v1/calls/{token}/hangup`. The same happens when the cancel fails for any other reason.
5. `401`: `on_auth_required` fires. Step 4's fallback still applies.

A hangup that lands just after the answer works through the same fallback. In every case the gateway gets exactly one accepted cancel or one hangup, and the app sees exactly one `Ended`.

### Blind transfer

1. App calls `transfer_call(call_id, target)`; `target` is a dial string (`"1002"`) or a `sip:` URI
2. Engine rejects an empty target or one containing CR, LF, `<` or `>` with `InvalidTarget`, before any network request
3. Engine sends `POST /v1/calls/{token}/transfer` with `{"target": "..."}`; the gateway sends the REFER to the PBX
4. If the REFER is refused, the call stays up and the method throws: `400` -> `InvalidTarget`, `404` -> `InvalidState` (unknown call, a call not answered yet, or a gateway without the transfer route), `502` -> `CallFailed` (PBX refused), `504` -> `Timeout` (PBX did not answer the REFER within 8 s), anything else -> `GatewayError`
5. A `202` only means the PBX accepted the REFER, and the transfer can still fail. The core polls `GET /v1/calls/{token}/status` every 300 ms for up to 35 s:
   - `{"status":"ended","reason":"transferred"}`: success. The local call and media are torn down, `Ended` is reported, and the method returns.
   - `{"status":"active","transfer":"failed","transfer_code":486}`: the PBX's NOTIFY reported a failure. The method throws `CallFailed`, whose message carries the SIP status, and the call stays fully up with media running, so the caller is not left in dead air.
   - `"transfer":"failed"` with `"transfer_code":408`: no outcome. Either the gateway's 30 s NOTIFY watchdog gave up, or the PBX itself answered 408. The method throws `Timeout`, and the call stays up.
   - No answer from the gateway for 35 s, longer than its watchdog, so this only happens when the gateway stops answering: `Timeout`, with the call still up.
   - Ended for any other reason meanwhile: `Ended` is reported, as for a remote hangup, and the method throws `InvalidState`.
   - An active call with no `transfer` field: a gateway that does not report outcomes. The call is ended on the `202`, as before.

`transfer_call` can block for up to about 45 s (the REFER, then the outcome), so call it off the UI thread. The gateway accepts a bare target of letters, digits and `+*#.-_`, or a `sip:`/`sips:` URI. The core's local check is deliberately looser, so the gateway remains the authority and its refusal surfaces as `InvalidTarget`.

### Attended transfer

1. With a call on hold, the user places a consultation call to the target (`make_call`; the first call is held automatically and the new call goes to the same gateway instance, see above), talks to them, then the app calls `transfer_attended(call_id, consult_call_id)`
2. Engine checks, before any request, that both are distinct connected calls (`InvalidState` otherwise). Each call may be incoming or outgoing, in any combination, and either may be on hold
3. Engine sends `POST /v1/calls/{call_token}/transfer` with `{"replaces": "<consult call_token>"}`; the gateway sends the REFER on `call_id`'s call with `Replaces` naming the consultation call
4. If it is refused, both calls stay up and the method throws: `400 same_call`, `404` and `409 call_not_established` -> `InvalidState`, `409 unsupported_by_pbx` (a gateway or PBX that cannot join these two calls; older PBX releases join only a call the phone received with one it placed) -> `TransferUnsupported`, `409` without a body (a transfer of either call is in progress) -> `GatewayError`, `502` -> `CallFailed`, `504` -> `Timeout`
5. After the `202`, both calls' `/status` is polled as for a blind transfer, and the first verdict on either decides:
   - Both `ended`/`transferred`: each call is reported `Ended` once with reason `Transferred`. If one is reported transferred and the other is still up 5 s later, the other is ended here too (and hung up at the gateway).
   - `"transfer":"failed"`: `CallFailed` with the SIP status (`Timeout` for 408). Both calls stay up as they were.
   - Either call ended for another reason (say the caller hung up mid-transfer): that call is reported `Ended`, the other stays up, and the method throws `InvalidState`.

## Event contract

Apps can be fully event-driven: install a `MobileEventHandler` with `set_event_handler` and drive the call UI from it instead of polling `get_active_call` or `check_remote_hangup`.

**Threading.** Every callback is delivered on one dedicated core thread (`aria-events`), one at a time, never on the thread that called an engine method and never inside the core's async runtime. Hop to the main thread before touching UI. A callback may call any engine method, including the blocking ones (`hangup`, `transfer_call`, `accept_incoming_call`, `make_call_with_id`, ...). While it does, later callbacks wait, so a callback should not block for long. A callback that throws is contained and does not affect the core.

**Call IDs.** Every `CallInfo` carries a `call_id`. Outgoing calls are `outgoing-<id>`, chosen by the app with `new_outgoing_call_id()` and passed to `make_call_with_id`, so the ID is known before dialing. Incoming calls are `incoming-<call_token>`, so the ID of an offered call is known from the `CallOffer` before it is answered. Match events to calls by `call_id`; do not treat any `Ended` as ending whichever call is on screen.

**`on_call_state_changed` sequences**

| Flow | Events | `end_reason` on `Ended` |
|------|--------|------|
| Outgoing | `Dialing` before media setup, optional `Ringing` or `EarlyMedia`, then `Connected` on answer. A failure emits `Ended` and throws. | `Failed` |
| Outgoing, hung up before it is answered | The current setup state then `Ended`, or only `Ended` if `hangup(id)` came before `make_call_with_id(id, ...)`. The method throws `Cancelled`. | `Cancelled` |
| Incoming | `on_incoming_call(offer)` from `handle_push_notification`, then `Connected` from `accept_incoming_call`. | |
| Rejected | `Ended` for `incoming-<call_token>` once `reject_incoming_call` succeeds, for a call offered through `handle_push_notification`. Nothing is reported if the caller had already hung up and that was reported. | `Rejected` |
| Caller cancels before answer | `Ended` for `incoming-<call_token>`, detected within about 2 s while the call is unanswered (watched for up to 10 minutes). | `CallerCancelled` |
| Answered on another device | `Ended` for `incoming-<call_token>`, once the gateway reports the call active while this handset is not accepting it. `cancel_reason` is null on this path: key "not missed" off `end_reason == AnsweredElsewhere`, not `cancel_reason`. | `AnsweredElsewhere` |
| Canceled because it was answered elsewhere | `Ended` for `incoming-<call_token>` when `/status` reads `"reason": "cancelled"` with `"cancel_reason": "answered_elsewhere"` (the PBX's CANCEL said `Reason: SIP;cause=200`: another device, ring-group member or queue agent answered). `cancel_reason` is `AnsweredElsewhere`. Not a missed call: no missed notification; history, if it keeps a row, says "Answered elsewhere". | `AnsweredElsewhere` |
| A round of a call coming back timed out | `Ended` for `incoming-<call_token>` with `cancel_reason` `RoundEnded` (`"cancel_reason": "round_ended"`, the PBX's `SIP;cause=480`). The PBX rings the call again in a new round, so file at most one missed call per far party for the rounds (the apps use 10 minutes) and notify once. | `CallerCancelled` |
| Accept with an unknown outcome | `accept_incoming_call` throws `Timeout` or `NetworkError`, and `Ended` is reported for `incoming-<call_token>`. The gateway may have accepted the call anyway, so the core keeps watching it. If it shows up active, the core hangs it up. If it is still ringing, the core rejects it. It is never left connected with nobody on this end. If the gateway refused the accept (an HTTP error), nothing is reported, and the call stays offered. The one `Ended` is this `Failed`: a later CANCEL, answered elsewhere or not, is not reported again, so the app may show the call as failed rather than missed. | `Failed` |
| Mute / hold | `set_mute` re-emits the current state with `muted` updated; `set_hold` emits `OnHold` or `Connected`. | |
| Call waiting | When a call connects, or is resumed with `set_hold(id, false)`, every other connected call is put on hold first and reported `OnHold`, just ahead of the new call's `Connected`. `swap_calls(active, held)` reports `OnHold` for the first, then `Connected` for the second. | |
| Conference merge | `conference_merge(a, b)` reports `a` then `b`, each `Connected` with `in_conference` true (a held call is resumed). | |
| Conference split | `conference_split()` reports the older call `OnHold`, then the newer call `Connected`, both with `in_conference` false. | |
| Conference party ends | The surviving call is reported with `in_conference` false and its hold state unchanged (`Connected`, or `OnHold` if the conference was held), just ahead of the other call's `Ended`. | As for that call's flow |
| Recording | `start_recording` re-emits the call with `recording` true, `stop_recording` with `recording` false. A call that ends while recorded carries `recording` false on its `Ended`; the file is already finished. | |
| Local hangup | `Ended` from `hangup`. | `LocalHangup` |
| Remote hangup (BYE) | `Ended`, emitted by the core within about 2 s of the gateway seeing the BYE. No app polling is needed. | From the gateway's `/status` `reason` (see below); `RemoteHangup` by default |
| Blind transfer | `Ended` once the gateway reports the call transferred. A failed or timed-out transfer emits nothing; the call stays up. | `Transferred` |
| Attended transfer | `Ended` for each of the two calls once the gateway reports them transferred. A failed or timed-out transfer emits nothing; both calls stay up. | `Transferred` |
| Pull (`pull_call`) | As outgoing: `Dialing`, then `Connected` once the PBX has answered the pull. | `Failed` |
| Moved to another device | `Ended` about 300 ms after the gateway reports the call moved, once the handoff chirp has played. | `Moved` |

**End reasons.** `CallInfo.end_reason` is set only on the `Ended` event, and is null on every other event. When a call ends at the gateway, the core maps the `reason` from `GET /v1/calls/{token}/status` as follows: `bye_from_remote` -> `RemoteHangup`, `transferred` -> `Transferred`, `cancelled` -> `CallerCancelled` (but with `"cancel_reason": "answered_elsewhere"` -> `AnsweredElsewhere`; with `round_ended` it stays `CallerCancelled` and `CallInfo.cancel_reason` is `RoundEnded`; `cancel_reason` is null on every other event), `rejected` -> `Rejected`, `no_ack` (the PBX never acknowledged the answer) -> `Failed`, `held_for_you` -> `HeldForYou`, and `moved` -> `Moved`, `no_media` (the PBX hung up a call moved or pulled to this device because it sent no RTP within about 4 s of the ACK; the call went back to the other device) -> `NoMedia`: show "The other device didn't connect audio, so the call stayed here". The core sends RTP (silence if the microphone or audio bridge is not ready) from the moment a call is answered or a pull connects A missing or unrecognized reason, or a call that just disappeared (`unknown` three times in a row), falls back to `RemoteHangup` for an active call and `CallerCancelled` for an offered one. For CallKit: `RemoteHangup`, `Transferred`, `CallerCancelled` and `HeldForYou` -> `.remoteEnded`; `AnsweredElsewhere` -> `.answeredElsewhere`; `Failed` -> `.failed`; `LocalHangup`, `Cancelled` and `Rejected` follow the app's own `hangup` or `reject_incoming_call`, so the app has already reported the end itself. `Moved` maps to `.remoteEnded` (`REMOTE` on Android) too, shown as "Moved to another device". `HeldForYou` also maps to `.remoteEnded` (`REMOTE` on Android's `DisconnectCause`), but the app shows 'Holding for you' rather than a dropped call: the PBX released this handset into a Hold for me wait (gateway reason `held_for_you`); the far party is still on the line, and the app shows the call as 'Holding for you', not as dropped. The gateway does not send `rejected` today. The mapping is there so that a decline elsewhere would arrive as `Rejected`. Android's `DisconnectCause` values map the same way (`REMOTE`, `ANSWERED_ELSEWHERE`, `ERROR`, `LOCAL`, `REJECTED`, `CANCELED`).

**Guarantees.** Each `call_id` that has been reported receives exactly one `Ended`, and nothing after it, whichever of the causes above wins a race. A call's events are delivered in the order its state changed, even when the changes come from different threads (for example concurrent `set_hold` and `set_mute`). Delivery is asynchronous: an engine method queues its events before it returns, but the callback may run before or after the method returns, so do not rely on either. Treat the events as the source of truth for call state and the method's return value as the outcome of that request.

**Not carried by events.** `duration_secs` is not maintained by the core, so time calls from the `Connected` event.

**Other callbacks.** `on_registration_changed` reports `"registered"` after `register_device` or `update_push_token` succeeds and `"unregistered"` after `unregister_device`, and the network-change statuses described under "Network changes". `on_auth_required` is described below. `on_error` fires with context `"hangup"` when a call has ended locally but the gateway did not confirm hanging it up, even after one retry on the call's own gateway instance. A 404 is the usual cause: the gateway does not know the call, because it lost it or was asked with the wrong token. The message names the call_id, and the other party may still be connected. `on_media_stats` is not currently emitted; read `get_media_stats` or `call_stats` when stats are needed.

**Reconnecting.** `on_media_recovering(call_id, recovering)` is described under "Reconnecting cue"; it has a no-op default in Rust.

**Hangup never blocks.** `hangup` tears the call down locally, queues `Ended` and returns. The gateway hangup, bounded by a 5 s timeout, or the cancel for a ringing call runs in the background. `hangup` throws `AuthenticationError` only when there is no gateway token at all, after ending the call locally and without sending anything.

**Token expiry (`on_auth_required`).** A gateway 401 means the gateway token is missing, expired or revoked. Engine methods that wait on the gateway report it by throwing `AuthenticationError`. Background work cannot throw, so it calls `on_auth_required()` instead. That covers the call-status polls, the caller-cancel watch on an offered incoming call, the network-change heartbeat and media update, `hangup`'s gateway hangup or cancel, and hanging up an outgoing call that was answered after it was cancelled. `on_auth_required` fires at most once per token. It fires again only after `set_gateway_token` has been called and the new token is rejected as well, and a 401 for a token that has already been replaced is ignored. The app should fetch a new token from the PBX (`POST /api/v1/devices/{id}/gateway-token`) and call `set_gateway_token`. A rejected poll never ends a call: the call stays up, polling continues, and it uses the new token once one is set. Until then a remote hangup cannot be detected.

**Call waiting.** Up to two calls can be live at once: connected (held or not), outgoing and ringing, or incoming and being accepted. Outside a conference (below), at most one connected call is off hold; only that call plays to the speaker, reads the microphone and feeds the AI tap, while a held call's RTP keeps flowing (silence out, inbound dropped). Hold is local: no re-INVITE is sent. A third `make_call`, `make_call_with_id` or `accept_incoming_call` throws `InvalidState` without sending or reporting anything, and a refused `make_call_with_id` does not use up its id. Incoming offers are not limited: `handle_push_notification` still returns a third call so the app can show it and `reject_incoming_call` it. When the active call ends, a held call stays held until the app resumes it. `get_calls` lists the live calls, oldest first.

**Conference.** `conference_merge(call_a, call_b)` mixes the two live calls into a local three-way call; there is no PBX conference bridge. Both calls must be connected (held or not) and distinct, and neither may already be in a conference, or it throws `InvalidState` without reporting anything. Both come off hold and get `in_conference` true. The mixing happens in the core, in 20 ms frames: each far end hears the microphone plus the other far end (never itself), and the speaker plays the sum of both far ends. Sums are clamped to the 16-bit range, never wrapped. `call_a` drives the mixer: it reads the microphone and plays the speaker once per frame at its codec rate, and `call_b`'s audio is resampled to and from that rate when the codecs differ (Opus and G.711). Each far end's queued audio is capped at 80 ms, so a leg whose clock runs ahead drops its oldest audio rather than building up delay. While conferenced:
- `set_hold` on either call holds or resumes both (the named call reported first), and they stay a conference. While held, both get silence, and their inbound audio is dropped, as for any held call.
- `set_mute` on either call mutes the shared microphone for both, and both are reported.
- `swap_calls` throws `InvalidState`. Split first.
- `send_dtmf` goes to the named call only.
- `hangup` of either call, a remote BYE, or a blind `transfer_call` of either call ends the conference. The other call leaves the mixer, keeps playing and capturing on its own, and stays `Connected` (or `OnHold` if the conference was held). It is reported with `in_conference` false just before the ended call's `Ended`.
- `transfer_attended(a, b)` of the conferenced pair works as for any two calls: the PBX joins the far ends, and both calls end `Transferred`. The conference ends with the first of them, so the second may first be reported with `in_conference` false and then `Ended`.
- `get_active_call` returns the newer of the two.

`conference_split()` ends the mixing and keeps both calls. The most recently created call stays (or becomes) `Connected`, and the other goes `OnHold`. Both are reported with `in_conference` false, the held one first. It throws `InvalidState` when there is no conference. Mixing a conference into the AI tap works per call: each call's tap gets its own far end, and the microphone goes to `call_a`'s.

**Recording.** `start_recording(call_id, path)` records a connected call (held or not) to a new WAV file at `path`, replacing any file there: 16-bit PCM, mono, at the call's codec rate (8000 Hz for G.711 and G.729, 16000 Hz for G.722, 48000 Hz for Opus). Each 20 ms frame is what was sent to the far end (the microphone, plus the other far end in a conference) mixed with what the far end said, clamped, so a recording of either conferenced call holds all three parties. Held time is silence, and muted time has only the far end, as on the wire. It throws `InvalidState` for an unknown or ringing call or one already being recorded, and `MediaError` if the file cannot be created. `stop_recording(call_id)` finishes the file (final RIFF and data sizes in the header) and returns its path. It throws `InvalidState` if the call is not being recorded, and `MediaError` if a write failed (the file holds what was written before the failure). `is_recording(call_id)` says whether a call is being recorded. A recording stops by itself when its call ends, for any reason, and the file is finished before `Ended` is delivered. Telling the other parties that the call is recorded, where the law requires it, is up to the app. `start_recording_with_consent_tone(call_id, path, repeat_secs)` helps with that: it records the same way and also plays a short beep to the far end (1400 Hz, 200 ms, about -15 dBFS, as the desktop's), once when the recording starts if `repeat_secs` is 0, or that often (at least every 5 s) until `stop_recording` or the end of the call. The beep is mixed into the audio that is sent, so it is in the recording, plays through mute and hold, and is not played on the local speaker.

**Emergency numbers.** `is_emergency_number(dial)` is true for 911, 112, 999 and 000 (the desktop list) after trimming, removing a `sip:`, `sips:` or `tel:` prefix and anything from `@` or `;` on, and removing spaces and dashes. `"9-1-1"` and `"sip:911@pbx"` match. `"+1911"` and `"9111"` do not. Apps must never place these through the gateway: hand them to the native dialer (`tel:`), which can reach the local emergency service with location.

**Polling APIs.** `get_active_call` remains a valid snapshot: the connected call that is off hold, or else the most recently created live call. `check_remote_hangup` still works for apps that poll it, but the `Ended` event has already been delivered by the time an ID appears there, and only the most recent 16 IDs are kept.

## Dependencies

| Crate | Role |
|-------|------|
| `rtp-engine` | RTP codecs, STUN, SRTP and video packet handling. The host owns audio devices. |
| `uniffi` | Cross-language binding generation |
| `reqwest` | HTTP client for gateway API |
| `tokio` | Async runtime |

## Ecosystem

| Component | Repository |
|-----------|-----------|
| Desktop softphone | [aria](https://github.com/5060-Solutions/aria) |
| RTP media engine | [rtp-engine](https://github.com/5060-Solutions/rtp-engine) |
| SIP protocol library | [aria-sip-core](https://github.com/5060-Solutions/aria-sip-core) |
| Push gateway | [aria-push-gateway](https://github.com/5060-Solutions/aria-push-gateway) |
| **Mobile core** | **aria-mobile-core** |
| iOS app | [aria-ios](https://github.com/5060-Solutions/aria-ios) |
| Android app | [aria-android](https://github.com/5060-Solutions/aria-android) |
