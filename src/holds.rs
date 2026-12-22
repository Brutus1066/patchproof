//! Why a computer may be behind: the Windows Update settings that keep updates away. They
//! are read from the registry like everything else; PatchProof changes none of them.

use serde::{Deserialize, Serialize};

/// Windows Update settings. A facts file made before 1.0.0 has none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Updates {
    /// Someone pressed "Pause updates" in Settings: the time it ends (RFC 3339).
    pub paused_until: Option<String>,
    /// The Windows Update service cannot start. `None` if that could not be read.
    pub service_disabled: Option<bool>,
    /// A policy turns automatic updates off.
    pub automatic_off: bool,
    /// A policy sends the computer to an update server of its organisation (WSUS). Its
    /// address is not kept.
    pub own_server: bool,
    /// A policy delays monthly updates by this many days.
    pub delay_days: Option<u32>,
    /// A policy keeps the computer on this Windows version, like "23H2".
    pub held_at: Option<String>,
}

/// Something that keeps updates away.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hold {
    pub reason: String,
    /// It stops every new update, so a computer that is up to date now will fall behind.
    pub stops_all: bool,
}

impl Updates {
    /// What holds updates back at `now`. `newest` is the KB and release day of the newest
    /// update for this computer.
    pub fn holds(&self, now: jiff::Timestamp, newest: Option<(&str, &str)>) -> Vec<Hold> {
        let mut out = Vec::new();
        let mut add = |reason: String, stops_all: bool| out.push(Hold { reason, stops_all });
        if let Some(until) = &self.paused_until {
            match until.parse::<jiff::Timestamp>() {
                Ok(t) if t <= now => {}
                Ok(t) => add(
                    format!(
                        "updates are paused in Settings until {}",
                        crate::data::utc_date(t)
                    ),
                    true,
                ),
                Err(_) => add(
                    "updates were paused in Settings, until a time that cannot be read".into(),
                    false,
                ),
            }
        }
        if self.service_disabled == Some(true) {
            add(
                "the Windows Update service (wuauserv) is disabled".into(),
                true,
            );
        }
        if self.automatic_off {
            add("a policy turns automatic updates off".into(), true);
        }
        if self.own_server {
            add(
                "a policy makes this computer ask its organisation's update server (WSUS), which must approve the update first".into(),
                false,
            );
        }
        if let (Some(days), Some((kb, released))) = (self.delay_days, newest)
            && let Some(due) = released.parse::<jiff::civil::Date>().ok().and_then(|d| {
                d.checked_add(jiff::Span::new().days(i64::from(days.min(3650))))
                    .ok()
            })
            && due > crate::data::utc_date(now)
        {
            add(
                format!(
                    "a policy delays monthly updates by {days} days: {kb} is not offered before {due}"
                ),
                false,
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reasons(u: Updates) -> Vec<String> {
        let now = "2026-12-22T10:00:00Z".parse().unwrap();
        u.holds(now, Some(("KB5135566", "2026-12-08")))
            .into_iter()
            .map(|h| h.reason)
            .collect()
    }

    #[test]
    fn only_what_holds_now_is_named() {
        assert!(reasons(Updates::default()).is_empty());
        let paused = |t: &str| {
            reasons(Updates {
                paused_until: Some(t.into()),
                ..Updates::default()
            })
        };
        assert!(
            paused("2026-12-20T10:00:00Z").is_empty(),
            "a pause that is over"
        );
        assert!(paused("2027-01-05T10:00:00Z")[0].ends_with("until 2027-01-05"));
        assert!(paused("soon")[0].contains("cannot be read"));

        let delay = |d| {
            reasons(Updates {
                delay_days: Some(d),
                ..Updates::default()
            })
        };
        assert!(delay(7).is_empty(), "offered since 15 December");
        assert!(delay(30)[0].contains("KB5135566 is not offered before 2027-01-07"));
        assert!(!delay(u32::MAX).is_empty(), "a silly number does not panic");
    }

    #[test]
    fn a_policy_and_a_disabled_service_are_named() {
        let r = reasons(Updates {
            service_disabled: Some(true),
            automatic_off: true,
            own_server: true,
            held_at: Some("23H2".into()),
            ..Updates::default()
        });
        assert_eq!(r.len(), 3, "{r:?}");
        assert!(
            reasons(Updates {
                service_disabled: None,
                ..Updates::default()
            })
            .is_empty()
        );
    }
}
