//! Whether Microsoft still makes security updates for this Windows version and edition.
//!
//! Dates come from endoflife.date's public API (`/api/v1/products/windows/` and
//! `/windows-server/`), which mirrors Microsoft's lifecycle pages; they were checked against
//! learn.microsoft.com/lifecycle (Windows 11 Home and Pro 26H2: last day 2028-10-10;
//! Windows Server 2022: 2031-10-14). Microsoft gives each Windows 11 version two lifecycles:
//! Home and Pro (marked W), and Enterprise and Education (marked E), plus LTSC and IoT LTSC
//! for some. PatchProof picks the one for this computer's edition and never borrows another
//! edition's dates: if the edition is not known, the answer is "unknown".

use crate::facts::{Facts, Kind};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    /// endoflife.date's id, like "11-24h2-w" or "2022".
    pub name: String,
    /// Like "11 24H2 (W)" or "Windows Server 2022 (LTSC)".
    pub label: String,
    /// The last day of security updates (YYYY-MM-DD). `None` if not announced.
    pub eol: Option<String>,
    /// The last day of Extended Security Updates, for those enrolled. `None` if there are none.
    pub esu: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lifecycle {
    pub source: String,
    /// Every release with this computer's build number.
    pub releases: Vec<Release>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Support {
    /// Security updates continue; `until` is the last day, if announced.
    Supported {
        release: String,
        until: Option<String>,
    },
    /// Free security updates have ended; only computers enrolled in Extended Security
    /// Updates (ESU) get them, until `esu_until`.
    EsuOnly {
        release: String,
        ended: String,
        esu_until: String,
    },
    /// No more security updates of any kind.
    Ended {
        release: String,
        ended: String,
    },
    Unknown {
        reason: String,
    },
}

/// Which of Microsoft's lifecycles an edition follows, by the registry's EditionID.
fn edition_group(edition: &str) -> Option<&'static str> {
    let e = edition.trim();
    let lower = e.to_ascii_lowercase();
    if lower.starts_with("iotenterprises") {
        Some("-iot-lts")
    } else if lower.starts_with("enterprises") {
        Some("-e-lts")
    } else if lower.starts_with("enterprise")
        || lower.starts_with("education")
        || lower.starts_with("iotenterprise")
        || lower == "serverrdsh"
    {
        Some("-e")
    } else if lower.starts_with("core") || lower.starts_with("professional") {
        Some("-w")
    } else {
        None
    }
}

/// Picks the lifecycle for this computer, or says why it cannot.
pub fn choose<'a>(lc: &'a Lifecycle, facts: &Facts) -> Result<&'a Release, String> {
    let rs = &lc.releases;
    if rs.is_empty() {
        return Err(format!(
            "Microsoft's lifecycle data has no Windows version with build {}",
            facts.build.0[2]
        ));
    }
    match facts.kind {
        Kind::Server | Kind::ServerCore => {
            let lts: Vec<&Release> = rs.iter().filter(|r| r.label.contains("LTSC")).collect();
            match (lts.as_slice(), rs.as_slice()) {
                ([one], _) => Ok(one),
                ([], [one]) => Ok(one),
                _ => Err(format!(
                    "more than one Windows Server lifecycle has build {}",
                    facts.build.0[2]
                )),
            }
        }
        Kind::Client => {
            let edition = facts.edition.as_deref().unwrap_or("");
            let group = edition_group(edition);
            if let Some(g) = group
                && let Some(r) = rs.iter().find(|r| r.name.ends_with(g))
            {
                return Ok(r);
            }
            // One lifecycle for every edition (Windows 10 22H2 and some older versions).
            let plain: Vec<&Release> = rs
                .iter()
                .filter(|r| {
                    !["-w", "-e", "-lts", "-iot"]
                        .iter()
                        .any(|s| r.name.ends_with(s))
                })
                .collect();
            let long_term = matches!(group, Some("-e-lts" | "-iot-lts"));
            match plain.as_slice() {
                [one] if !long_term => Ok(one),
                _ if edition.is_empty() => Err("the Windows edition could not be read".into()),
                _ => Err(format!(
                    "Microsoft's lifecycle data has no entry for edition '{edition}' of this Windows version"
                )),
            }
        }
    }
}

/// Microsoft's short marks spelled out.
pub fn describe(label: &str) -> String {
    let l = label
        .replace("IoT (LTS)", "IoT Enterprise LTSC")
        .replace("(E) (LTS)", "Enterprise LTSC")
        .replace("(E)", "Enterprise and Education")
        .replace("(W)", "Home and Pro");
    if l.starts_with("10 ") || l.starts_with("11 ") {
        format!("Windows {l}")
    } else {
        l
    }
}

/// The support state on `today` (YYYY-MM-DD). The end dates are last days: support ends
/// after them.
pub fn support(lc: Option<&Lifecycle>, facts: &Facts, today: &str) -> Support {
    let Some(lc) = lc else {
        return Support::Unknown {
            reason: "the lifecycle dates could not be loaded".into(),
        };
    };
    let r = match choose(lc, facts) {
        Ok(r) => r,
        Err(reason) => return Support::Unknown { reason },
    };
    let release = describe(&r.label);
    match (&r.eol, &r.esu) {
        (Some(end), _) if today <= end.as_str() => Support::Supported {
            release,
            until: Some(end.clone()),
        },
        (None, _) => Support::Supported {
            release,
            until: None,
        },
        (Some(end), Some(esu)) if today <= esu.as_str() => Support::EsuOnly {
            release,
            ended: end.clone(),
            esu_until: esu.clone(),
        },
        (Some(end), _) => Support::Ended {
            release,
            ended: end.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::{Arch, Reboot};
    use crate::version::Build;

    fn r(name: &str, label: &str, eol: &str, esu: Option<&str>) -> Release {
        Release {
            name: name.into(),
            label: label.into(),
            eol: Some(eol.into()),
            esu: esu.map(Into::into),
        }
    }

    fn facts(kind: Kind, build: u32, edition: Option<&str>) -> Facts {
        Facts {
            schema: 1,
            product_name: None,
            edition: edition.map(Into::into),
            display_version: None,
            kind,
            arch: Arch::X64,
            build: Build([10, 0, build, 1]),
            reboot: Reboot::default(),
            updates: None,
            collected_at: String::new(),
        }
    }

    /// Real dates for build 26100 (Windows 11 24H2).
    fn w24h2() -> Lifecycle {
        Lifecycle {
            source: "test".into(),
            releases: vec![
                r("11-24h2-iot-lts", "11 24H2 IoT (LTS)", "2034-10-10", None),
                r("11-24h2-e-lts", "11 24H2 (E) (LTS)", "2029-10-09", None),
                r("11-24h2-e", "11 24H2 (E)", "2027-10-12", None),
                r("11-24h2-w", "11 24H2 (W)", "2026-10-13", None),
            ],
        }
    }

    #[test]
    fn each_edition_gets_its_own_dates() {
        let lc = w24h2();
        let pick = |e: &str| {
            choose(&lc, &facts(Kind::Client, 26100, Some(e)))
                .unwrap()
                .name
                .clone()
        };
        assert_eq!(pick("Professional"), "11-24h2-w");
        assert_eq!(pick("Core"), "11-24h2-w");
        assert_eq!(pick("CoreSingleLanguage"), "11-24h2-w");
        assert_eq!(pick("ProfessionalWorkstation"), "11-24h2-w");
        assert_eq!(pick("Enterprise"), "11-24h2-e");
        assert_eq!(pick("Education"), "11-24h2-e");
        assert_eq!(pick("EnterpriseS"), "11-24h2-e-lts");
        assert_eq!(pick("IoTEnterpriseS"), "11-24h2-iot-lts");
        // never borrowed from another edition
        assert!(choose(&lc, &facts(Kind::Client, 26100, Some("SomethingNew"))).is_err());
        assert!(choose(&lc, &facts(Kind::Client, 26100, None)).is_err());
    }

    #[test]
    fn home_and_pro_24h2_has_ended_enterprise_has_not() {
        let lc = w24h2();
        let pro = support(
            Some(&lc),
            &facts(Kind::Client, 26100, Some("Professional")),
            "2026-12-12",
        );
        assert_eq!(
            pro,
            Support::Ended {
                release: "Windows 11 24H2 Home and Pro".into(),
                ended: "2026-10-13".into()
            }
        );
        let ent = support(
            Some(&lc),
            &facts(Kind::Client, 26100, Some("Enterprise")),
            "2026-12-12",
        );
        assert!(matches!(ent, Support::Supported { until: Some(ref d), .. } if d == "2027-10-12"));
        // the last day itself is still supported
        let last = support(
            Some(&lc),
            &facts(Kind::Client, 26100, Some("Core")),
            "2026-10-13",
        );
        assert!(matches!(last, Support::Supported { .. }));
    }

    #[test]
    fn windows_10_22h2_is_esu_only() {
        let lc = Lifecycle {
            source: "test".into(),
            releases: vec![r("10-22h2", "10 22H2", "2025-10-14", Some("2028-10-10"))],
        };
        let s = support(
            Some(&lc),
            &facts(Kind::Client, 19045, Some("Professional")),
            "2026-12-12",
        );
        assert!(matches!(s, Support::EsuOnly { ref esu_until, .. } if esu_until == "2028-10-10"));
        // no LTSC of 22H2 exists: the shared entry is not used for it
        assert!(choose(&lc, &facts(Kind::Client, 19045, Some("EnterpriseS"))).is_err());
        let after = support(
            Some(&lc),
            &facts(Kind::Client, 19045, Some("Core")),
            "2028-10-11",
        );
        assert!(matches!(after, Support::Ended { .. }));
    }

    #[test]
    fn servers_use_the_ltsc_entry() {
        let lc = Lifecycle {
            source: "test".into(),
            releases: vec![
                r("1809-sac", "Windows Server 1809 SAC", "2020-11-10", None),
                r("2019", "Windows Server 2019 (LTSC)", "2029-01-09", None),
            ],
        };
        let s = support(
            Some(&lc),
            &facts(Kind::ServerCore, 17763, Some("ServerStandard")),
            "2026-12-12",
        );
        assert!(
            matches!(s, Support::Supported { ref release, .. } if release == "Windows Server 2019 (LTSC)")
        );
    }

    #[test]
    fn nothing_loaded_or_matched_is_unknown() {
        let f = facts(Kind::Client, 26100, Some("Professional"));
        assert!(matches!(
            support(None, &f, "2026-12-12"),
            Support::Unknown { .. }
        ));
        let empty = Lifecycle {
            source: "t".into(),
            releases: vec![],
        };
        assert!(matches!(
            support(Some(&empty), &f, "2026-12-12"),
            Support::Unknown { .. }
        ));
    }
}
