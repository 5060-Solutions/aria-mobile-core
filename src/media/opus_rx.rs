//! The mobile bridge plays packets as they arrive. Recover one missing 20 ms
//! frame from the packet already in hand, without waiting for another packet.
use rtp_engine::{codec::AudioDecoder, rtp::RtpView};

const FRAME: usize = 960;

#[derive(Default)]
pub(super) struct OpusRx {
    last: Option<(u32, u16, u32, usize)>,
}

impl OpusRx {
    pub(super) fn decode(
        &mut self,
        decoder: &mut dyn AudioDecoder,
        packet: &RtpView<'_>,
    ) -> [Option<Vec<i16>>; 2] {
        let mut recovered = None;
        if let Some((_, seq, time, len)) = self.last.filter(|(ssrc, ..)| *ssrc == packet.ssrc) {
            // Ignore duplicates and nearby late arrivals, including the frame
            // just recovered. Allow sender restarts with a large clock jump.
            if seq.wrapping_sub(packet.sequence) <= 64
                && time.wrapping_sub(packet.timestamp) <= 64 * FRAME as u32
            {
                return [None, None];
            }
            // Sequence alone also counts keypad events. Require the matching
            // sample clock gap and avoid crossing a talkspurt boundary.
            if !packet.marker
                && len == FRAME
                && packet.sequence.wrapping_sub(seq) == 2
                && packet.timestamp.wrapping_sub(time) == 2 * FRAME as u32
            {
                let mut prior = Vec::with_capacity(FRAME);
                decoder.conceal_loss(FRAME, Some(packet.payload), &mut prior);
                recovered = Some(prior);
            }
        }
        let mut current = Vec::with_capacity(FRAME);
        decoder.decode(packet.payload, &mut current);
        self.last = Some((
            packet.ssrc,
            packet.sequence,
            packet.timestamp,
            current.len(),
        ));
        [recovered, Some(current)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtp_engine::codec::{AudioEncoder, OpusDecoder, OpusEncoder};

    #[test]
    fn recovers_speech_across_wrap_then_ignores_late_original() {
        let mut enc = OpusEncoder::new().unwrap();
        let mut dec = OpusDecoder::new().unwrap();
        let mut plc = OpusDecoder::new().unwrap();
        let mut rx = OpusRx::default();
        let mut packets = Vec::new();
        for n in 0..36 {
            let input: Vec<_> = (n * FRAME..(n + 1) * FRAME)
                .map(|i| {
                    let t = i as f64 / 48000.;
                    let p = std::f64::consts::TAU * 173. * t + 0.5 * (40. * t).sin();
                    (10000. * p.sin() + 4800. * (3. * p).sin() + 3100. * (7. * p).sin()) as i16
                })
                .collect();
            let mut data = vec![];
            assert_eq!(enc.encode(&input, &mut data), FRAME);
            packets.push(data);
        }
        // Find a mono SILK/hybrid packet carrying redundancy.
        let next = (5..packets.len() - 1)
            .find(|&i| {
                let p = &packets[i];
                p.len() > 1 && p[0] >> 3 < 16 && p[0] & 7 == 0 && p[1] & 64 != 0
            })
            .unwrap();
        let packet = |i: usize| {
            let seq = (i as u16).wrapping_sub(next as u16);
            let mut bytes = vec![0x80, 111];
            bytes.extend(seq.to_be_bytes());
            bytes.extend(
                (i as u32)
                    .wrapping_sub(next as u32)
                    .wrapping_mul(FRAME as u32)
                    .to_be_bytes(),
            );
            bytes.extend(42_u32.to_be_bytes());
            bytes.extend(&packets[i]);
            bytes
        };
        for i in 0..next - 1 {
            let bytes = packet(i);
            assert!(rx.decode(&mut dec, &RtpView::parse(&bytes).unwrap())[0].is_none());
            plc.decode(&packets[i], &mut vec![]);
        }
        let mut extrapolated = vec![];
        plc.conceal_loss(FRAME, None, &mut extrapolated);
        let play = |rx: &mut OpusRx, dec: &mut OpusDecoder, i| {
            rx.decode(dec, &RtpView::parse(&packet(i)).unwrap())
        };
        let [prior, primary] = play(&mut rx, &mut dec, next);
        let prior = prior.unwrap();
        assert_eq!(prior.len(), FRAME);
        assert_ne!(prior, extrapolated);
        assert_eq!(primary.unwrap().len(), FRAME);
        assert_eq!(play(&mut rx, &mut dec, next - 1), [None, None]);
        assert_eq!(play(&mut rx, &mut dec, next), [None, None]);
        assert_eq!(
            play(&mut rx, &mut dec, next + 1)[1].as_ref().unwrap().len(),
            FRAME
        );
    }
}
