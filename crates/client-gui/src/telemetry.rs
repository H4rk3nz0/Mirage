//! Application bytes per measured interval. The daemon's monotonic counter
//! clock excludes variable delivery delay. Legacy samples use local arrival.
use std::time::{Duration, Instant};

const HISTORY: usize = 32;

#[derive(Clone, Copy)]
enum Clock {
    Daemon(u64),
    Local(Instant),
}

impl Clock {
    fn since(self, previous: Self) -> Option<Duration> {
        match (self, previous) {
            (Self::Daemon(now), Self::Daemon(old)) => {
                now.checked_sub(old).map(Duration::from_micros)
            }
            (Self::Local(now), Self::Local(old)) => now.checked_duration_since(old),
            _ => None,
        }
    }
}

#[derive(Default)]
pub(super) struct Meter {
    last: Option<(Clock, [u64; 2])>,
    rates: Option<[f64; 2]>,
    interval: Option<Duration>,
    history: [[f64; HISTORY]; 2],
}

#[derive(Default)]
pub(super) struct Transfer {
    pub interval: Option<Duration>,
    pub rate: String,
    pub bits: String,
    pub total: String,
    pub history: Vec<f32>,
}

impl Meter {
    pub fn sample(
        &mut self,
        now: Instant,
        elapsed_us: Option<u64>,
        totals: [u64; 2],
    ) -> [Transfer; 2] {
        let clock = elapsed_us.map_or(Clock::Local(now), Clock::Daemon);
        if let Some((previous, bytes)) = self.last {
            match clock.since(previous) {
                Some(interval) if interval.is_zero() => return self.transfers(bytes),
                Some(interval) if totals[0] >= bytes[0] && totals[1] >= bytes[1] => {
                    let rates = std::array::from_fn(|i| {
                        // Subtract before converting so a small delta survives
                        // even when the cumulative counter exceeds 2^53.
                        (totals[i] - bytes[i]) as f64 / interval.as_secs_f64()
                    });
                    self.rates = Some(rates);
                    self.interval = Some(interval);
                    for (history, rate) in self.history.iter_mut().zip(rates) {
                        history.rotate_left(1);
                        history[HISTORY - 1] = rate;
                    }
                }
                _ => *self = Self::default(),
            }
        }
        self.last = Some((clock, totals));
        self.transfers(totals)
    }

    fn transfers(&self, totals: [u64; 2]) -> [Transfer; 2] {
        let scale = self
            .history
            .iter()
            .flatten()
            .copied()
            .fold(f64::MIN_POSITIVE, f64::max);
        std::array::from_fn(|i| {
            let (rate, bits) = self.rates.map_or_else(
                || ("—".to_owned(), "—".to_owned()),
                |rates| format_rate(rates[i]),
            );
            Transfer {
                interval: self.interval,
                rate,
                bits,
                total: format_bytes(totals[i] as f64),
                history: self.history[i]
                    .iter()
                    .map(|rate| (rate / scale) as f32)
                    .collect(),
            }
        })
    }
}

fn format_rate(rate: f64) -> (String, String) {
    let bytes = if rate == 0.0 {
        "0 B/s".to_owned()
    } else if rate < 0.01 {
        "<0.01 B/s".to_owned()
    } else {
        let mut value = rate;
        let mut unit = "B";
        for next in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
            if value < 1024.0 {
                break;
            }
            value /= 1024.0;
            unit = next;
        }
        format!("{value:.2} {unit}/s")
    };
    let mbps = rate * 8.0 / 1_000_000.0;
    let bits = if rate > 0.0 && mbps < 0.001 {
        "<0.001 Mbps".to_owned()
    } else {
        format!("{mbps:.3} Mbps")
    };
    (bytes, bits)
}

pub(super) fn format_bytes(bytes: f64) -> String {
    let mut value = bytes.max(0.0);
    for unit in ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if value < 1024.0 || unit == "EiB" {
            return if unit == "B" {
                format!("{value:.0} B")
            } else {
                format!("{value:.1} {unit}")
            };
        }
        value /= 1024.0;
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn missed_ticks_use_the_actual_interval_with_a_shared_graph_scale() {
        let t = Instant::now();
        let mut meter = Meter::default();
        let [up, down] = meter.sample(t, None, [100, 200]);
        assert_eq!(up.rate, "—");
        assert_eq!(down.total, "200 B");
        let [up, down] = meter.sample(t + Duration::from_secs(2), None, [2_000_100, 4_000_200]);
        assert_eq!(up.bits, "8.000 Mbps");
        assert_eq!(down.bits, "16.000 Mbps");
        assert_eq!(up.history.last(), Some(&0.5));
        assert_eq!(down.history.last(), Some(&1.0));
        assert_eq!(down.history.len(), HISTORY);
    }

    #[test]
    fn counter_reset_or_duplicate_time_does_not_create_a_spike() {
        let t = Instant::now();
        let mut meter = Meter::default();
        meter.sample(t, None, [100, 200]);
        let [up, _] = meter.sample(t, None, [1_000_000, 200]);
        assert_eq!(up.rate, "—");
        meter.sample(t + Duration::from_secs(1), None, [1024, 1024]);
        let [up, down] = meter.sample(t + Duration::from_secs(2), None, [8, 100_000]);
        for direction in [up, down] {
            assert_eq!(direction.rate, "—");
            assert!(direction.history.iter().all(|rate| *rate == 0.0));
        }
    }

    #[test]
    fn byte_units_and_zero_floor() {
        assert_eq!(format_bytes(0.), "0 B");
        assert_eq!(format_bytes(-5.), "0 B");
        assert_eq!(format_bytes(512.), "512 B");
        assert_eq!(format_bytes(2048.), "2.0 KiB");
        assert_eq!(format_bytes(3.0 * 1024. * 1024.), "3.0 MiB");
        assert_eq!(format_bytes(4_294_967_296.), "4.0 GiB");
    }

    #[test]
    fn jitter_cannot_distort_a_known_burst_or_leave_an_idle_tail() {
        let t = Instant::now();
        let mut m = Meter::default();
        let base = u64::MAX - 5_000_000;
        m.sample(t, Some(0), [base, 0]);
        let [up, down] = m.sample(
            t + Duration::from_secs(3),
            Some(250_000),
            [base + 250_000, 524_288],
        );
        assert_eq!(up.bits, "8.000 Mbps");
        assert_eq!(down.rate, "2.00 MiB/s");
        let [up, down] = m.sample(
            t + Duration::from_secs(4),
            Some(750_000),
            [base + 250_000, 524_289],
        );
        assert_eq!(up.rate, "0 B/s");
        assert_eq!(down.rate, "2.00 B/s");
        assert_eq!(down.bits, "<0.001 Mbps");
    }

    #[test]
    fn high_resolution_and_clock_discontinuities() {
        let t = Instant::now();
        let mut m = Meter::default();
        m.sample(t, Some(1000), [0, 0]);
        m.sample(t, Some(1250), [250, 500]);
        assert_eq!(m.rates, Some([1_000_000., 2_000_000.]));
        m.sample(t, Some(1250), [9000, 9000]);
        m.sample(t, Some(1500), [500, 1000]);
        assert_eq!(m.rates, Some([1_000_000., 2_000_000.]));
        for time in [Some(1), None, Some(999)] {
            assert_eq!(m.sample(t, time, [9000, 9000])[0].rate, "—");
        }
    }

    #[test]
    fn irregular_intervals_reconcile_to_actual_transfers() {
        let mut m = Meter::default();
        let t = Instant::now();
        let mut elapsed = 0;
        let mut totals = [0_u64; 2];
        let mut integrated = [0.0; 2];
        m.sample(t, Some(0), totals);
        for i in 1..=10_000 {
            let dt = 1 + (i * 7919) % 2_000_000;
            elapsed += dt;
            totals[0] += (i * 3) % 17777;
            totals[1] += (i * 23) % 22333;
            m.sample(t, Some(elapsed), totals);
            for (acc, rate) in integrated.iter_mut().zip(m.rates.unwrap()) {
                *acc += rate * dt as f64 / 1_000_000.;
            }
        }
        for (acc, total) in integrated.into_iter().zip(totals) {
            assert!((acc - total as f64).abs() < 0.001);
        }
    }
}
