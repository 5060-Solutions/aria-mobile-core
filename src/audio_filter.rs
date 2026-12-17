//! Optional Rust audio processing for one connected call. Hardware stays
//! with the platform bridge. No PCM is sent to a UI or event handler here.

use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

/// One direction of a call. Both methods run on a media thread. Implement
/// them without blocking or allocating. Hand expensive work to a worker
/// and return a time-aligned fallback if its deadline passes.
pub trait PcmFilter: Send + 'static {
    /// Forget delayed PCM and any state carried across a discontinuity.
    fn reset(&mut self);
    /// In-place mono PCM at the codec's audio rate (8, 16 or 48 kHz).
    fn process(&mut self, samples: &mut [i16], rate_hz: u32);
}

struct Installed {
    filter: Box<dyn PcmFilter>,
    generation: u64,
    last: Option<Instant>,
}

#[derive(Default)]
struct Lane {
    generation: AtomicU64,
    filter: Mutex<Option<Installed>>,
}

impl Lane {
    fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    fn replace(&self, next: Option<Box<dyn PcmFilter>>) -> Option<Installed> {
        let mut guard = self
            .filter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::replace(
            &mut *guard,
            next.map(|filter| Installed {
                filter,
                generation: self.generation.load(Ordering::Acquire),
                last: None,
            }),
        )
    }

    fn block<'a>(&'a self, target: &'a AudioFilterTarget) -> AudioBlock<'a> {
        AudioBlock {
            lane: self,
            target,
            generation: self.generation.load(Ordering::Acquire),
            enabled: target.enabled(),
        }
    }
}

/// Snapshot the generation before calling the platform or decoding a packet.
/// A guard must never be held across an audio bridge call.
pub(crate) struct AudioBlock<'a> {
    lane: &'a Lane,
    target: &'a AudioFilterTarget,
    generation: u64,
    enabled: bool,
}

impl AudioBlock<'_> {
    pub(crate) fn changed(&self) -> bool {
        self.generation != self.lane.generation.load(Ordering::Acquire)
    }

    pub(crate) fn process(&self, samples: &mut [i16], rate_hz: u32) {
        if !self.enabled || !self.target.enabled() {
            return;
        }
        let lane = self.lane;
        let Ok(mut guard) = lane.filter.try_lock() else {
            lane.invalidate();
            return;
        };
        let Some(installed) = guard.as_mut() else {
            return;
        };
        // A rapid mute/unmute, an account change, or a new filter owner
        // can arrive while a 20 ms capture is in flight.
        let generation = lane.generation.load(Ordering::Acquire);
        if generation != self.generation || !self.target.enabled() {
            samples.fill(0);
            return;
        }
        let now = Instant::now();
        if installed.generation != generation
            || installed
                .last
                .is_some_and(|last| now.duration_since(last) > Duration::from_millis(120))
        {
            installed.filter.reset();
            installed.generation = generation;
        }
        installed.last = Some(now);
        installed.filter.process(samples, rate_hz);
        // A control action may have raced the processing of this block.
        if lane.generation.load(Ordering::Acquire) != generation || !self.target.enabled() {
            samples.fill(0);
        }
    }
}

/// An opaque target belonging to exactly one negotiated media session.
/// Retaining this across model loading cannot attach to a later call.
#[derive(Default)]
pub struct AudioFilterTarget {
    control: Mutex<()>,
    attached: AtomicBool,
    ended: AtomicBool,
    capture: Lane,
    playback: Lane,
}

/// Keep this on the control thread. Dropping it detaches both directions
/// and destroys their workers on that thread, even after hangup.
#[must_use = "dropping the handle turns off audio processing"]
pub struct AudioFilterHandle(Arc<AudioFilterTarget>);

impl AudioFilterTarget {
    /// An ended target can never process another call. Useful for canceling
    /// work still in progress on the control thread.
    pub fn ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    /// Install either or both processors on a control thread. A second
    /// owner, a stopped call or two empty directions are refused. Audio
    /// continues unchanged while the host prepares the filters.
    pub fn attach(
        self: &Arc<Self>,
        capture: Option<Box<dyn PcmFilter>>,
        playback: Option<Box<dyn PcmFilter>>,
    ) -> Option<AudioFilterHandle> {
        let _control = self
            .control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.ended()
            || self.attached.load(Ordering::Acquire)
            || (capture.is_none() && playback.is_none())
        {
            return None;
        }
        self.capture.replace(capture);
        self.playback.replace(playback);
        self.attached.store(true, Ordering::Release);
        if self.ended() {
            self.attached.store(false, Ordering::Release);
            let retired = (self.capture.replace(None), self.playback.replace(None));
            drop(_control);
            drop(retired);
            return None;
        }
        Some(AudioFilterHandle(self.clone()))
    }

    pub(crate) fn stop(&self) {
        self.ended.store(true, Ordering::Release);
        self.reset();
    }

    pub(crate) fn reset(&self) {
        self.reset_mic();
        self.playback.invalidate();
    }

    pub(crate) fn reset_mic(&self) {
        self.capture.invalidate();
    }

    fn enabled(&self) -> bool {
        self.attached.load(Ordering::Acquire) && !self.ended()
    }

    pub(crate) fn capture(&self) -> AudioBlock<'_> {
        self.capture.block(self)
    }

    pub(crate) fn playback(&self) -> AudioBlock<'_> {
        self.playback.block(self)
    }
}

impl AudioFilterHandle {
    /// Hangup immediately disables both lanes. The owner can then finish
    /// any asynchronous processing off the media threads.
    pub fn ended(&self) -> bool {
        self.0.ended()
    }
}

impl Drop for AudioFilterHandle {
    fn drop(&mut self) {
        let target = &self.0;
        let (capture, playback) = {
            let _control = target
                .control
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            target.attached.store(false, Ordering::Release);
            target.reset();
            (target.capture.replace(None), target.playback.replace(None))
        };
        drop((capture, playback));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Previous(i16);
    impl PcmFilter for Previous {
        fn reset(&mut self) {
            self.0 = 0;
        }
        fn process(&mut self, samples: &mut [i16], _: u32) {
            let next = samples[0];
            samples.fill(self.0);
            self.0 = next;
        }
    }

    fn previous() -> Option<Box<dyn PcmFilter>> {
        Some(Box::new(Previous::default()))
    }

    #[test]
    fn a_busy_slot_passes_through_and_forgets_delayed_audio() {
        let target = Arc::new(AudioFilterTarget::default());
        let handle = target.attach(previous(), None).unwrap();
        let mut block = [1; 160];
        target.capture().process(&mut block, 8000);
        assert_eq!(block, [0; 160]);
        block.fill(2);
        let guard = target.capture.filter.lock().unwrap();
        target.capture().process(&mut block, 8000);
        assert_eq!(block, [2; 160]);
        drop(guard);
        target.capture().process(&mut block, 8000);
        assert_eq!(block, [0; 160]);
        block.fill(3);
        target.playback().process(&mut block, 8000);
        assert_eq!(block, [3; 160]);
        drop(handle);
        target.capture().process(&mut block, 8000);
        assert_eq!(block, [3; 160]);
    }

    #[test]
    fn a_pending_capture_cannot_cross_enable_mute_or_a_new_owner() {
        let target = Arc::new(AudioFilterTarget::default());
        let before_consent = target.capture();
        let owner = target.attach(previous(), None).unwrap();
        let mut samples = [72; 160];
        before_consent.process(&mut samples, 8000);
        assert_eq!(samples, [72; 160]);
        target.capture().process(&mut samples, 8000);
        assert_eq!(samples, [0; 160]);

        let before_mute = target.capture();
        target.reset_mic();
        target.reset_mic();
        samples.fill(30);
        before_mute.process(&mut samples, 8000);
        assert_eq!(samples, [0; 160]);

        let before_switch = target.capture();
        drop(owner);
        let next = target.attach(previous(), None).unwrap();
        samples.fill(45);
        before_switch.process(&mut samples, 8000);
        assert_eq!(samples, [0; 160]);
        samples.fill(60);
        target.capture().process(&mut samples, 8000);
        assert_eq!(samples, [0; 160]);
        drop(next);
    }

    #[test]
    fn hangup_cuts_off_a_block_already_in_processing() {
        use std::sync::Barrier;
        struct Paused(Arc<Barrier>);
        impl PcmFilter for Paused {
            fn reset(&mut self) {}
            fn process(&mut self, pcm: &mut [i16], _: u32) {
                self.0.wait();
                self.0.wait();
                pcm.fill(97);
            }
        }
        let target = Arc::new(AudioFilterTarget::default());
        let barrier = Arc::new(Barrier::new(2));
        let owner = target
            .attach(None, Some(Box::new(Paused(barrier.clone()))))
            .unwrap();
        let media = target.clone();
        let thread = std::thread::spawn(move || {
            let mut samples = [12; 160];
            media.playback().process(&mut samples, 8000);
            samples
        });
        barrier.wait();
        target.stop();
        barrier.wait();
        assert_eq!(thread.join().unwrap(), [0; 160]);
        assert!(owner.ended());
    }

    #[test]
    fn mute_resets_only_capture_and_hold_resets_both() {
        let target = Arc::new(AudioFilterTarget::default());
        assert!(target.attach(None, None).is_none());
        let handle = target.attach(previous(), previous()).unwrap();
        assert!(target.attach(previous(), None).is_none());
        let process = || {
            let mut mic = [11; 960];
            let mut speaker = [22; 960];
            target.capture().process(&mut mic, 48000);
            target.playback().process(&mut speaker, 48000);
            (mic[0], speaker[0])
        };
        assert_eq!(process(), (0, 0));
        assert_eq!(process(), (11, 22));
        target.reset_mic();
        assert_eq!(process(), (0, 22));
        target.reset();
        assert_eq!(process(), (0, 0));
        target.stop();
        assert!(handle.ended());
        assert_eq!(process(), (11, 22));
        drop(handle);
        assert!(target.attach(previous(), None).is_none());
    }
}
