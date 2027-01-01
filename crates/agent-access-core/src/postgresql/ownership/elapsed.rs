//! Measure validity from before a database exchange. Tokio timers supply
//! the normal deadline. On Linux CLOCK_BOOTTIME also advances across OS
//! suspend. A forward wall adjustment can shorten validity on any host.

use std::time::{Duration, SystemTime};

use tokio::time::Instant;

/// A local observation, never persisted or compared between machines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Elapsed {
    pub(super) monotonic: Instant,
    #[cfg(target_os = "linux")]
    boot: Option<Duration>,
    wall: SystemTime,
}

impl Elapsed {
    pub fn now() -> Self {
        Self {
            monotonic: Instant::now(),
            #[cfg(target_os = "linux")]
            boot: rustix::time::clock_gettime(rustix::time::ClockId::Boottime)
                .try_into()
                .ok(),
            wall: SystemTime::now(),
        }
    }

    pub fn elapsed(self) -> Duration {
        self.until(Self::now())
    }

    fn until(self, now: Self) -> Duration {
        // Ignore a negative wall delta. It is neither elapsed time nor
        // evidence that a live transfer has lost its lease.
        let age = now
            .monotonic
            .saturating_duration_since(self.monotonic)
            .max(now.wall.duration_since(self.wall).unwrap_or_default());
        #[cfg(target_os = "linux")]
        let age = age.max(
            now.boot
                .zip(self.boot)
                .and_then(|(end, start)| end.checked_sub(start))
                .unwrap_or(Duration::MAX),
        );
        age
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_clock_can_shorten_but_never_replace_monotonic_age() {
        let start = Elapsed::now();
        let mut later = start;
        later.monotonic += Duration::from_secs(4);
        later.wall -= Duration::from_secs(100);
        assert_eq!(start.until(later), Duration::from_secs(4));
        later.wall = start.wall + Duration::from_secs(29);
        assert_eq!(start.until(later), Duration::from_secs(29));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn suspend_counts_even_with_a_stopped_timer_and_a_backward_wall_step() {
        let start = Elapsed::now();
        let mut later = start;
        later.wall -= Duration::from_secs(900);
        later.boot = Some(start.boot.unwrap() + Duration::from_secs(301));
        assert_eq!(start.until(later), Duration::from_secs(301));
        later.boot = None;
        assert_eq!(start.until(later), Duration::MAX);
    }
}
