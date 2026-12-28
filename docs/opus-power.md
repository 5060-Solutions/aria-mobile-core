# Opus CPU and battery checks

The mobile sender uses complexity 5 with 20 ms frames and a 32 kb/s target.
The receive loop can recover an isolated loss from the following packet.
Mobile audio has no peer RTCP feedback loop yet. The sender keeps the 10%
loss estimate. Inbound losses describe the other direction.

## Reproduce the CPU comparison

From rtp-engine at e9a11c1, run the following in benchmarks/opus. Use the
same signed little-endian mono 48 kHz speech recording for every run.

```sh
for level in 10 5 7; do
  OPUS_COMPLEXITY=$level cargo run --release --locked --features native,count -- voice.pcm
done
```

On an M4 Max, one run per level gave these results over 1,000 frames at
32 kb/s. All three produced 874 packets with redundancy and zero measured
codec allocations. This excludes platform audio, the bridge and transport.

| Complexity | Median encode µs | p95 encode µs | SI-SDR dB |
| --- | ---: | ---: | ---: |
| 10 | 169.6 | 185.8 | 7.05 |
| 7 | 151.5 | 169.3 | 7.07 |
| 5 | 124.7 | 140.2 | 7.06 |

This measures one speech clip on a Mac. It cannot establish perceptual
equivalence or battery savings. The sender also reuses one silence buffer
during mute, hold and capture starvation. At 50 frames/s this removes
3,000 allocations per minute spent in these states.

## Comparing the upstream generator, December 28, 2026

The engine at [dc3c10e](https://github.com/5060-Solutions/rtp-engine/commit/dc3c10efbe3d0a26e1922daf84badfe2b6fd8637)
uses [our safe Rust branch](https://github.com/5060-Solutions/kodecs/tree/4c05ef74b99bcf33efda8a9a8131beadabf8b0b1/kodecs-opus).
That branch includes upstream FEC and the SILK recovery fix, plus complexity,
bandwidth and packet duration controls. The released 0.4.0 codec uses unsafe
generated internals and does not expose a complexity setter.

For a direct codec comparison, a separate release harness called encode and
decode on 960-sample mono speech frames at 48 kHz with VoIP, voice signal,
32 kb/s, FEC on and 10% expected loss. Six runs alternated the two default
encoders and then measured complexity 5. Each run discarded 100 warmup frames
and timed 1,000 frames. Times are medians of the per-run statistics in µs on
an Apple M4 Max.

| Codec | Median encode | p95 encode | Median decode |
| --- | ---: | ---: | ---: |
| Safe fork, default complexity 10 | 168.5 | 185.0 | 17.5 |
| Upstream 0.4.0, default | 150.7 | 165.8 | 16.0 |
| Safe fork, mobile complexity 5 | 125.5 | 141.4 | 17.6 |

The two default encoders produced identical bytes for every measured packet.
This comparison did not establish byte parity for complexity 5. All three
settings produced 864 packets with redundant audio per run. Results cover
one speech clip and exclude transport, device I/O and audio processing.

## Physical phone validation before rollout

Compare release builds of ca8e9bb and the candidate on the same phone and OS.
For an isolated complexity comparison, also build the candidate with only
the complexity changed back to 10. Keep the audio route, screen state,
network, signal level, thermal starting condition and voice filtering fixed.
Use a controlled loopback peer with repeatable speech in both directions.
Verify the negotiated codec and clock before recording results.

Alternate build order for three paired 20-minute calls per device after warmup.
Test Wi-Fi and cellular separately, then repeat with mute and with packet loss.
Collect battery energy from supported Android power rails or an external
power monitor. Use Instruments Energy Log and CPU traces on iPhone for
relative comparisons. Report measured units and tooling, subtract an equal
idle interval and retain the paired differences. Never convert CPU timings
or relative scores into battery percentages.

Record process CPU, wakeups, thermal state, audio underruns, capture fallbacks,
late sends, loss and conversational quality alongside power. Check speaker,
Bluetooth, hold/resume and double talk on hardware. Keep this check separate
from simulator QA.
