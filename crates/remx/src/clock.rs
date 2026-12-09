//! Timing that also compiles for the browser, where `std::time::Instant`
//! panics (wasm32-unknown-unknown has no clock); there, durations read as
//! zero and the page measures time itself.

use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy)]
pub struct Instant(std::time::Instant);

#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
pub struct Instant;

impl Instant {
    pub fn now() -> Instant {
        #[cfg(not(target_arch = "wasm32"))]
        return Instant(std::time::Instant::now());
        #[cfg(target_arch = "wasm32")]
        return Instant;
    }

    pub fn elapsed(&self) -> Duration {
        #[cfg(not(target_arch = "wasm32"))]
        return self.0.elapsed();
        #[cfg(target_arch = "wasm32")]
        return Duration::ZERO;
    }

    pub fn since(&self, earlier: Instant) -> Duration {
        #[cfg(not(target_arch = "wasm32"))]
        return self.0.duration_since(earlier.0);
        #[cfg(target_arch = "wasm32")]
        {
            let _ = earlier;
            Duration::ZERO
        }
    }
}

/// A seed from the wall clock (fixed in the browser; pass one from JS).
pub fn seed() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    return std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0x2545_f491_4f6c_dd1d, |d| d.as_nanos() as u64);
    #[cfg(target_arch = "wasm32")]
    return 0x2545_f491_4f6c_dd1d;
}
