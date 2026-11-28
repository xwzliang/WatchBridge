//! Local time when the owner has made both devices available for Watch renewal.
use chrono::{Local, TimeZone, Timelike};
use serde::{Deserialize, Serialize};

const DAY_MINUTES: u16 = 24 * 60;
// Preparing, discovery, authentication, signing and both installs have
// bounded operations. Reserve 20 minutes plus time for durable checkpoints.
const ATTEMPT_MINUTES: i64 = 21;
const UPLOAD_MINUTES: i64 = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaintenanceWindow {
    start_minute: u16,
    end_minute: u16,
}

impl MaintenanceWindow {
    pub(crate) fn valid(self) -> bool {
        self.start_minute < DAY_MINUTES
            && self.end_minute < DAY_MINUTES
            && self.duration() > ATTEMPT_MINUTES as u16
    }

    fn duration(self) -> u16 {
        (self.end_minute + DAY_MINUTES - self.start_minute) % DAY_MINUTES
    }

    fn covers(self, when: i64, minutes: i64, zone: &impl TimeZone) -> bool {
        self.valid()
            && (0..=minutes).all(|offset| {
                zone.timestamp_opt(when.saturating_add(offset * 60), 0)
                    .single()
                    .is_some_and(|local| {
                        let minute = (local.hour() * 60 + local.minute()) as u16;
                        (minute + DAY_MINUTES - self.start_minute) % DAY_MINUTES < self.duration()
                    })
            })
    }

    pub(crate) fn next_attempt(self, now: i64) -> i64 {
        self.next_attempt_in(now, &Local)
    }

    pub(crate) fn permits_uploads(self, now: i64) -> bool {
        self.covers(now, UPLOAD_MINUTES, &Local)
    }

    fn next_attempt_in(self, now: i64, zone: &impl TimeZone) -> i64 {
        if self.covers(now, ATTEMPT_MINUTES, zone) {
            return now;
        }
        // Testing actual instants handles nonexistent or repeated local hours.
        let first = now.saturating_sub(now.rem_euclid(60)).saturating_add(60);
        if self.valid() {
            for minute in 0..=(2 * i64::from(DAY_MINUTES)) {
                let candidate = first.saturating_add(minute * 60);
                if self.covers(candidate, ATTEMPT_MINUTES, zone) {
                    return candidate;
                }
            }
        }
        now.saturating_add(super::DAY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn window_leaves_enough_time_for_a_complete_paired_attempt() {
        let window = MaintenanceWindow { start_minute: 600, end_minute: 660 };
        assert_eq!(window.next_attempt_in(590 * 60 + 31, &Utc), 600 * 60);
        assert_eq!(window.next_attempt_in(638 * 60 + 59, &Utc), 638 * 60 + 59);
        assert_eq!(window.next_attempt_in(639 * 60, &Utc), (1440 + 600) * 60);
    }

    #[test]
    fn an_overnight_interval_wraps_and_does_not_allow_a_midnight_overrun() {
        let window = MaintenanceWindow { start_minute: 1430, end_minute: 50 };
        assert_eq!(window.next_attempt_in(5 * 60, &Utc), 5 * 60);
        assert_eq!(window.next_attempt_in(40 * 60, &Utc), 1430 * 60);
        assert!(!MaintenanceWindow { start_minute: 500, end_minute: 501 }.valid());
        assert!(!MaintenanceWindow { start_minute: 1600, end_minute: 0 }.valid());
    }
}
