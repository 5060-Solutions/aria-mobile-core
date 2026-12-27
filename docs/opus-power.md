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
