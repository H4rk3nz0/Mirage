//! Only cache the aggregate report. A preview is fixed for review, never
//! replaced by a later poll between the preview and copy actions.

use std::time::{Duration, Instant};

use mirage_common::management::{support_snapshot, Status};

const SAMPLE_LIMIT: Duration = Duration::from_secs(5);
const PREVIEW_LIMIT: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct Snapshot {
    generation: u64,
    sampled: Instant,
    verified: bool,
    text: String,
}

#[derive(Default)]
pub(super) struct Snapshots {
    latest: Option<Snapshot>,
    preview: Option<Snapshot>,
}

impl Snapshots {
    pub fn record(&mut self, generation: u64, status: Option<&Status>, now: Instant) {
        let Some(status) = status else {
            *self = Self::default();
            return;
        };
        if self.latest.as_ref().is_some_and(|last| {
            generation != last.generation
                || status.egress_verified != last.verified
                || now.saturating_duration_since(last.sampled) >= SAMPLE_LIMIT
        }) {
            self.preview = None;
        }
        self.latest = serde_json::to_string_pretty(&support_snapshot(status))
            .ok()
            .map(|text| Snapshot {
                generation,
                sampled: now,
                verified: status.egress_verified,
                text,
            });
    }

    fn current(&self, generation: u64, now: Instant) -> Option<&Snapshot> {
        self.latest.as_ref().filter(|sample| {
            sample.generation == generation
                && now.saturating_duration_since(sample.sampled) < SAMPLE_LIMIT
        })
    }

    pub fn matches_display(&self, generation: u64, verified: bool) -> bool {
        self.latest
            .as_ref()
            .is_some_and(|sample| sample.generation == generation && sample.verified == verified)
    }

    pub fn preview(&mut self, generation: u64, now: Instant) -> Option<String> {
        self.preview = self.current(generation, now).cloned();
        self.preview.as_ref().map(|snapshot| snapshot.text.clone())
    }

    // Use the UI text only to check that the user saw these exact bytes.
    // Only the Rust-side, allowlisted aggregate can reach the clipboard.
    pub fn reviewed(&self, generation: u64, now: Instant, visible: &str) -> Option<&str> {
        let latest = self.current(generation, now)?;
        self.preview
            .as_ref()
            .filter(|preview| {
                preview.generation == generation
                    && preview.verified == latest.verified
                    && now.saturating_duration_since(preview.sampled) < PREVIEW_LIMIT
                    && visible == preview.text
            })
            .map(|preview| preview.text.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirage_common::management::parse_status;

    fn sample() -> Status {
        let mut status =
            parse_status(include_str!("../../../.github/fixtures/status-v1.json")).unwrap();
        status.local_bind = "private-host.example:8080".into();
        status.discovery_channels = vec!["private-channel".into()];
        status.version = "private-version".into();
        status
    }

    #[test]
    fn only_the_reviewed_aggregate_can_be_copied() {
        let mut cache = Snapshots::default();
        let mut status = sample();
        let now = Instant::now();
        cache.record(3, Some(&status), now);
        assert!(cache.reviewed(3, now, "").is_none());
        let preview = cache.preview(3, now).unwrap();
        assert!(!preview.contains("private"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&preview).unwrap(),
            support_snapshot(&status)
        );
        status.total_bytes_down += 1;
        cache.record(3, Some(&status), now);
        assert_eq!(cache.reviewed(3, now, &preview), Some(preview.as_str()));
        assert!(cache.reviewed(3, now, "private").is_none());
        assert_ne!(cache.preview(3, now).unwrap(), preview);
        assert!(cache.reviewed(3, now, &preview).is_none());
    }

    #[test]
    fn invalidation_requires_a_new_review_even_if_values_match() {
        let mut cache = Snapshots::default();
        let mut status = sample();
        let now = Instant::now();
        cache.record(1, Some(&status), now);
        let preview = cache.preview(1, now).unwrap();
        assert!(cache.reviewed(2, now, &preview).is_none());
        cache.record(2, Some(&status), now);
        assert!(cache.reviewed(2, now, &preview).is_none());
        cache.preview(2, now).unwrap();
        cache.record(2, None, now);
        assert!(cache.preview(2, now).is_none());
        cache.record(2, Some(&status), now);
        assert!(cache.reviewed(2, now, &preview).is_none());
        cache.preview(2, now).unwrap();
        status.egress_verified = !status.egress_verified;
        cache.record(2, Some(&status), now);
        assert!(cache.reviewed(2, now, &preview).is_none());
    }

    #[test]
    fn stale_samples_and_expired_previews_cannot_be_copied() {
        let mut cache = Snapshots::default();
        let status = sample();
        let now = Instant::now();
        cache.record(1, Some(&status), now);
        let preview = cache.preview(1, now).unwrap();
        assert!(cache.reviewed(1, now + SAMPLE_LIMIT, &preview).is_none());
        for t in 1..=PREVIEW_LIMIT.as_secs() {
            cache.record(1, Some(&status), now + Duration::from_secs(t));
        }
        assert!(cache.reviewed(1, now + PREVIEW_LIMIT, &preview).is_none());
        assert!(cache.preview(1, now + PREVIEW_LIMIT).is_some());
    }
}
