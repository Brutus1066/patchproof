//! Compares a computer's exact build with the builds Microsoft lists as fixing each CVE.
//!
//! A CVE is fixed on this computer when its build is at or above a normal update that
//! fixes it, or exactly on a hotpatch build that fixes it. Hotpatch builds are lower than
//! the same month's normal update (24H2, November 2026: hotpatch 26100.9911, normal
//! 26100.9974), so a hotpatched computer is only judged by the hotpatch build itself.
//! Cumulative updates contain every earlier fix, so when Microsoft lists only a hotpatch
//! for a CVE, a normal update released the same day or later with a higher build also has
//! it (Microsoft's November 2026 data lists CVE-2026-95895 for 26H2 with only hotpatch
//! KB5132043, build 9911; November's normal update is 9974).
//! A CVE is missing only when Microsoft lists a fix with a build number for this Windows
//! version and the computer has none of them. Anything else is reported as unknown,
//! never guessed.

use crate::data::{Data, Fix, Row};
use crate::facts::Facts;
use crate::lifecycle::{self, Support};
use crate::version::Build;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// Every CVE in the data that needs an update is fixed by this build.
    UpToDate,
    /// At least one CVE has a fix this computer does not have.
    Behind,
    /// PatchProof cannot say: see the reasons.
    Unknown,
}

impl Verdict {
    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::UpToDate => 0,
            Verdict::Behind => 2,
            Verdict::Unknown => 3,
        }
    }
}

/// The newest normal cumulative update in the data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Update {
    pub kb: String,
    pub build: Build,
    pub month: String,
    pub released: String,
    pub reboot: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Missing {
    pub cve: String,
    pub severity: Option<String>,
    pub impact: Option<String>,
    pub score: Option<String>,
    /// The lowest build that fixes it, and its KB.
    pub fixed_in: Build,
    pub kb: String,
    pub exploited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Month {
    pub month: String,
    pub released: String,
    pub missing: Vec<Missing>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// CVEs in the data for this product.
    pub cves: usize,
    pub fixed: usize,
    pub missing: usize,
    pub critical: usize,
    pub exploited: usize,
    /// Listed with updates, but none with a build number for this Windows version.
    pub unchecked: usize,
    /// Advisories and fixes made on Microsoft's side: nothing to install.
    pub nothing_to_install: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Assessment {
    pub verdict: Verdict,
    /// Why the verdict is unknown, or what limits it.
    pub reasons: Vec<String>,
    pub notes: Vec<String>,
    pub product: Option<String>,
    pub build: Build,
    /// True when the build is exactly a hotpatch build.
    pub hotpatch: bool,
    pub latest: Option<Update>,
    pub counts: Counts,
    /// Newest month first.
    pub months: Vec<Month>,
    pub unchecked: Vec<String>,
    pub data_since: String,
    pub data_fetched: String,
    pub data_age_days: Option<i64>,
    pub kev: Option<String>,
    pub reboot_pending: Option<bool>,
    /// Whether Microsoft still makes security updates for this version and edition.
    pub support: Support,
}

/// Data older than this cannot prove a computer is up to date: a new month may be out.
pub const STALE_DAYS: i64 = 35;

fn fixes_here<'a>(row: &'a Row, build: &Build) -> impl Iterator<Item = (&'a Fix, Build)> {
    row.fixes
        .iter()
        .filter_map(move |f| Some((f, Build::parse(f.build.as_deref()?)?)))
        .filter(move |(_, b)| b.same_branch(build))
}

/// Normal updates in the data for this Windows version: release date and build.
type Normal = Vec<(String, Build)>;

fn normal_updates(data: &Data, build: &Build) -> Normal {
    let mut out: Normal = Vec::new();
    for row in &data.rows {
        for (f, b) in fixes_here(row, build) {
            if !f.is_hotpatch() && !out.iter().any(|(d, x)| *x == b && *d <= row.released) {
                out.retain(|(_, x)| *x != b);
                out.push((row.released.clone(), b));
            }
        }
    }
    out
}

enum State {
    Fixed,
    Missing(Build, String),
    Unchecked,
    NothingToInstall,
}

fn judge(row: &Row, build: &Build, normal: &Normal) -> State {
    if !row.action || row.fixes.is_empty() {
        return State::NothingToInstall;
    }
    let fixes: Vec<(&Fix, Build)> = fixes_here(row, build).collect();
    if fixes.is_empty() {
        return State::Unchecked;
    }
    let fixed = fixes.iter().any(|(f, b)| {
        if !f.is_hotpatch() {
            return b <= build;
        }
        // exactly this hotpatch, or a later cumulative update that this build has
        b == build
            || normal
                .iter()
                .any(|(day, n)| day.as_str() >= row.released.as_str() && n > b && n <= build)
    });
    if fixed {
        return State::Fixed;
    }
    // Point to the normal update if there is one: anyone can install it.
    let best = fixes
        .iter()
        .filter(|(f, _)| !f.is_hotpatch())
        .min_by_key(|(_, b)| *b)
        .or_else(|| fixes.iter().min_by_key(|(_, b)| *b))
        .expect("fixes is not empty");
    State::Missing(best.1, best.0.kb.clone())
}

fn month_order(month: &str, released: &str) -> (String, String) {
    (released.to_string(), month.to_string())
}

pub fn assess(facts: &Facts, data: &Data, now: jiff::Timestamp) -> Assessment {
    let build = facts.build;
    let mut reasons = Vec::new();
    let mut notes = Vec::new();
    let age = data.age_days(now);
    let today = crate::data::utc_date(now);
    let kev: std::collections::HashSet<&str> = data
        .kev
        .iter()
        .flat_map(|k| k.cves.iter().map(String::as_str))
        .collect();

    let mut a = Assessment {
        verdict: Verdict::Unknown,
        reasons: Vec::new(),
        notes: Vec::new(),
        product: None,
        build,
        hotpatch: false,
        latest: None,
        counts: Counts::default(),
        months: Vec::new(),
        unchecked: Vec::new(),
        data_since: data.since.clone(),
        data_fetched: data.fetched_at.clone(),
        data_age_days: age,
        kev: data.kev.as_ref().map(|k| {
            format!(
                "CISA KEV {} ({})",
                k.version,
                k.released.get(..10).unwrap_or(&k.released)
            )
        }),
        reboot_pending: facts.reboot.pending(),
        support: lifecycle::support(data.lifecycle.as_ref(), facts, &today.to_string()),
    };

    if data.base != build.base() || data.arch != facts.arch.msrc() || data.kind != facts.kind {
        a.reasons.push(format!(
            "the saved data is for {} {} {:?}, not this computer; run `patchproof update`",
            data.base, data.arch, data.kind
        ));
        return a;
    }
    match data.products.as_slice() {
        [] => {
            a.reasons.push(format!(
                "Microsoft lists no security updates for Windows {} ({}) since {}: it may be out of support, \
                 or too new to be listed",
                build.base(),
                facts.arch.label(),
                data.since
            ));
            return a;
        }
        [one] => a.product = Some(one.clone()),
        many => {
            a.reasons.push(format!(
                "this computer matches more than one product ({}); PatchProof will not guess",
                many.join("; ")
            ));
            return a;
        }
    }

    // The newest normal update, and whether this build is exactly a hotpatch build.
    for row in &data.rows {
        for (fix, b) in fixes_here(row, &build) {
            if fix.is_hotpatch() {
                a.hotpatch |= b == build;
                continue;
            }
            let newer = a.latest.as_ref().is_none_or(|l| b > l.build);
            if newer {
                a.latest = Some(Update {
                    kb: fix.kb.clone(),
                    build: b,
                    month: row.month.clone(),
                    released: row.released.clone(),
                    reboot: fix.reboot.clone(),
                });
            }
        }
    }

    let normal = normal_updates(data, &build);
    let mut no_hotpatch = 0usize;
    let mut months: Vec<Month> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for row in &data.rows {
        if !seen.insert(row.cve.as_str()) {
            continue;
        }
        a.counts.cves += 1;
        match judge(row, &build, &normal) {
            State::Fixed => a.counts.fixed += 1,
            State::NothingToInstall => a.counts.nothing_to_install += 1,
            State::Unchecked => {
                a.counts.unchecked += 1;
                a.unchecked.push(row.cve.clone());
            }
            State::Missing(fixed_in, kb) => {
                no_hotpatch += usize::from(!row.fixes.iter().any(Fix::is_hotpatch));
                let exploited = kev.contains(row.cve.as_str());
                a.counts.missing += 1;
                a.counts.exploited += usize::from(exploited);
                a.counts.critical += usize::from(row.severity.as_deref() == Some("Critical"));
                let m = Missing {
                    cve: row.cve.clone(),
                    severity: row.severity.clone(),
                    impact: row.impact.clone(),
                    score: row.score.clone(),
                    fixed_in,
                    kb,
                    exploited,
                };
                match months.iter_mut().find(|x| x.month == row.month) {
                    Some(x) => {
                        if row.released < x.released {
                            x.released = row.released.clone();
                        }
                        x.missing.push(m)
                    }
                    None => months.push(Month {
                        month: row.month.clone(),
                        released: row.released.clone(),
                        missing: vec![m],
                    }),
                }
            }
        }
    }
    months.sort_by_key(|m| std::cmp::Reverse(month_order(&m.month, &m.released)));
    let rank = |s: &Option<String>| match s.as_deref() {
        Some("Critical") => 0,
        Some("Important") => 1,
        Some("Moderate") => 2,
        Some("Low") => 3,
        _ => 4,
    };
    for m in &mut months {
        m.missing.sort_by(|x, y| {
            (!x.exploited, rank(&x.severity), &x.cve).cmp(&(
                !y.exploited,
                rank(&y.severity),
                &y.cve,
            ))
        });
    }
    a.months = months;
    a.unchecked.sort();

    if a.counts.missing > 0 {
        a.verdict = Verdict::Behind;
    } else if a.counts.unchecked > 0 {
        reasons.push(format!(
            "{} CVE(s) list updates without a build number for this Windows version, so they cannot be checked",
            a.counts.unchecked
        ));
    } else if a.counts.fixed == 0 {
        reasons.push("the data has no CVE with an update to compare against".into());
    } else if let Some(d) = age.filter(|d| *d > STALE_DAYS) {
        reasons.push(format!(
            "the data is {d} days old, so newer updates may exist; run `patchproof update`"
        ));
    } else if age.is_none() {
        reasons.push("the data has no readable download time; run `patchproof update`".into());
    } else {
        a.verdict = Verdict::UpToDate;
    }
    match &a.support {
        Support::Ended { release, ended } if a.verdict == Verdict::UpToDate => {
            a.verdict = Verdict::Unknown;
            reasons.push(format!(
                "{release} reached the end of support on {ended}: Microsoft no longer fixes or lists new \
                 vulnerabilities for it, so finding nothing missing proves nothing. Upgrade to a supported version"
            ));
        }
        Support::Ended { release, ended } => notes.push(format!(
            "{release} reached the end of support on {ended}: even with every update, new vulnerabilities \
             stay unfixed. Upgrade to a supported version"
        )),
        Support::EsuOnly { release, ended, esu_until } => notes.push(format!(
            "free security updates for {release} ended on {ended}. Until {esu_until} Microsoft makes them only \
             for PCs enrolled in Extended Security Updates (ESU); PatchProof cannot see enrolment, and without \
             it Windows Update does not offer them"
        )),
        Support::Supported { release, until: Some(end) } => {
            let left = end
                .parse::<jiff::civil::Date>()
                .ok()
                .and_then(|e| today.until(e).ok())
                .map(|s| s.get_days());
            if let Some(days) = left.filter(|d| *d <= 90) {
                notes.push(format!(
                    "support for {release} ends on {end}, in {days} days: plan the upgrade"
                ));
            }
        }
        Support::Supported { until: None, .. } => {}
        Support::Unknown { reason } => notes.push(format!(
            "whether Microsoft still supports this Windows version is unknown: {reason}"
        )),
    }
    if a.verdict == Verdict::Behind && a.counts.unchecked > 0 {
        notes.push(format!(
            "{} more CVE(s) could not be checked (no build number listed)",
            a.counts.unchecked
        ));
    }
    if a.verdict != Verdict::Unknown
        && let Some(d) = age.filter(|d| *d > 7)
    {
        notes.push(format!(
            "the data is {d} days old; `patchproof update` gets the newest"
        ));
    }
    if a.hotpatch {
        notes.push(
            "this build is a hotpatch build: hotpatch updates install without a restart".into(),
        );
        if no_hotpatch > 0 {
            notes.push(format!(
                "Microsoft lists no hotpatch for {no_hotpatch} of the missing CVEs: only a normal update fixes them"
            ));
        }
    }
    if data.kev.is_none() {
        notes.push(
            "CISA's list of exploited vulnerabilities could not be loaded, so none are marked"
                .into(),
        );
    }
    match a.reboot_pending {
        Some(true) => notes.push(
            "a restart is pending: updates already installed may finish only after it, so restart and check again".into(),
        ),
        None => notes.push("whether a restart is pending could not be read".into()),
        Some(false) => {}
    }
    a.reasons.extend(reasons);
    a.notes = notes;
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::{DATA_SCHEMA, Kev};
    use crate::facts::{Arch, Kind, Reboot};
    use crate::lifecycle::{Lifecycle, Release};

    fn facts(ubr: u32) -> Facts {
        Facts {
            schema: 1,
            product_name: Some("Windows 10 Pro".into()),
            edition: Some("Enterprise".into()),
            display_version: Some("24H2".into()),
            kind: Kind::Client,
            arch: Arch::X64,
            build: Build([10, 0, 26100, ubr]),
            reboot: Reboot {
                servicing: Some(false),
                windows_update: Some(false),
                file_renames: Some(false),
            },
            collected_at: "2026-12-12T10:00:00Z".into(),
        }
    }

    fn fix(kb: &str, kind: &str, build: &str) -> Fix {
        Fix {
            kb: kb.into(),
            kind: kind.into(),
            build: Some(build.into()),
            reboot: Some("Yes".into()),
            supersedes: None,
        }
    }

    fn row(cve: &str, month: &str, released: &str, sev: &str, fixes: Vec<Fix>) -> Row {
        Row {
            cve: cve.into(),
            month: month.into(),
            released: released.into(),
            severity: Some(sev.into()),
            impact: Some("Remote Code Execution".into()),
            score: Some("8.8".into()),
            action: true,
            fixes,
        }
    }

    /// Real 24H2 builds from Microsoft's October and November 2026 data.
    fn data() -> Data {
        let oct = || fix("5127648", "Security Update", "10.0.26100.9711");
        let nov = || fix("5132061", "Security Update", "10.0.26100.9974");
        let nov_hot = || fix("5132043", "Security Hotpatch Update", "10.0.26100.9911");
        Data {
            schema: DATA_SCHEMA,
            source: "test".into(),
            fetched_at: "2026-12-11T00:00:00Z".into(),
            since: "2026-10-01".into(),
            base: "10.0.26100.0".into(),
            arch: "x64".into(),
            kind: Kind::Client,
            products: vec!["Windows 11 Version 24H2 for x64-based Systems".into()],
            rows: vec![
                row("CVE-1", "2026-Oct", "2026-10-13", "Important", vec![oct()]),
                row(
                    "CVE-2",
                    "2026-Nov",
                    "2026-11-10",
                    "Critical",
                    vec![nov(), nov_hot()],
                ),
                row(
                    "CVE-3",
                    "2026-Nov",
                    "2026-11-10",
                    "Important",
                    vec![nov(), nov_hot()],
                ),
                // listed in November, fixed by October's update already
                row("CVE-4", "2026-Nov", "2026-11-10", "Important", vec![oct()]),
            ],
            kev: Some(Kev {
                version: "2026.12.11".into(),
                released: "2026-12-11T20:18:40Z".into(),
                cves: vec!["CVE-3".into()],
            }),
            lifecycle: Some(Lifecycle {
                source: "test".into(),
                releases: vec![
                    Release {
                        name: "11-24h2-e".into(),
                        label: "11 24H2 (E)".into(),
                        eol: Some("2027-10-12".into()),
                        esu: None,
                    },
                    Release {
                        name: "11-24h2-w".into(),
                        label: "11 24H2 (W)".into(),
                        eol: Some("2026-10-13".into()),
                        esu: None,
                    },
                ],
            }),
        }
    }

    fn now() -> jiff::Timestamp {
        "2026-12-12T12:00:00Z".parse().unwrap()
    }

    #[test]
    fn newest_build_is_up_to_date() {
        let a = assess(&facts(9974), &data(), now());
        assert_eq!(a.verdict, Verdict::UpToDate, "{:?}", a.reasons);
        assert_eq!(a.counts.fixed, 4);
        assert_eq!(a.latest.as_ref().unwrap().kb, "5132061");
        assert!(!a.hotpatch);
        assert!(a.notes.is_empty(), "{:?}", a.notes);
    }

    #[test]
    fn a_month_behind_lists_what_is_missing() {
        let a = assess(&facts(9711), &data(), now());
        assert_eq!(a.verdict, Verdict::Behind);
        assert_eq!(
            (
                a.counts.missing,
                a.counts.fixed,
                a.counts.critical,
                a.counts.exploited
            ),
            (2, 2, 1, 1)
        );
        assert_eq!(a.months.len(), 1);
        let m = &a.months[0];
        assert_eq!(m.month, "2026-Nov");
        // exploited first, then by severity
        assert_eq!(
            m.missing.iter().map(|x| x.cve.as_str()).collect::<Vec<_>>(),
            ["CVE-3", "CVE-2"]
        );
        // the normal update is named, not the hotpatch
        assert_eq!(m.missing[0].kb, "5132061");
        assert_eq!(m.missing[0].fixed_in.to_string(), "10.0.26100.9974");
    }

    #[test]
    fn exact_hotpatch_build_counts_as_fixed() {
        let a = assess(&facts(9911), &data(), now());
        assert_eq!(a.verdict, Verdict::UpToDate, "{:?}", a.reasons);
        assert!(a.hotpatch);
    }

    #[test]
    fn a_build_between_hotpatch_and_normal_is_not_fixed() {
        // 9950 is above the hotpatch 9911 but is not it: only the normal 9974 counts
        let a = assess(&facts(9950), &data(), now());
        assert_eq!(a.verdict, Verdict::Behind);
        assert_eq!(a.counts.missing, 2);
        assert!(!a.hotpatch);
    }

    #[test]
    fn a_hotpatch_only_fix_is_in_later_cumulative_updates() {
        // real case: CVE-2026-95895 lists only the November hotpatch
        let mut d = data();
        d.rows.push(row(
            "CVE-H",
            "2026-Nov",
            "2026-11-10",
            "Important",
            vec![fix(
                "5132043",
                "Security Hotpatch Update",
                "10.0.26100.9911",
            )],
        ));
        // November's normal update 9974 has it
        assert_eq!(assess(&facts(9974), &d, now()).verdict, Verdict::UpToDate);
        // the hotpatch itself has it
        assert_eq!(assess(&facts(9911), &d, now()).verdict, Verdict::UpToDate);
        // October's update does not
        let a = assess(&facts(9711), &d, now());
        assert!(
            a.months[0]
                .missing
                .iter()
                .any(|m| m.cve == "CVE-H" && m.kb == "5132043")
        );
        // a build above the hotpatch that is not a later cumulative update proves nothing
        let a = assess(&facts(9950), &d, now());
        assert!(a.months[0].missing.iter().any(|m| m.cve == "CVE-H"));
        // an update from before the hotpatch's month does not count, even with a higher build
        let mut e = data();
        e.rows = vec![
            row(
                "CVE-H",
                "2026-Nov",
                "2026-11-10",
                "Important",
                vec![fix(
                    "5132043",
                    "Security Hotpatch Update",
                    "10.0.26100.9911",
                )],
            ),
            row(
                "CVE-O",
                "2026-Oct",
                "2026-10-13",
                "Important",
                vec![fix("9", "Security Update", "10.0.26100.9950")],
            ),
        ];
        assert_eq!(assess(&facts(9950), &e, now()).verdict, Verdict::Behind);
    }

    #[test]
    fn two_months_behind() {
        let a = assess(&facts(9000), &data(), now());
        assert_eq!(a.counts.missing, 4);
        assert_eq!(
            a.months
                .iter()
                .map(|m| m.month.as_str())
                .collect::<Vec<_>>(),
            ["2026-Nov", "2026-Oct"]
        );
    }

    #[test]
    fn unreadable_builds_make_the_answer_unknown() {
        let mut d = data();
        d.rows.push(row(
            "CVE-9",
            "2026-Nov",
            "2026-11-10",
            "Important",
            vec![fix("1", "Security Update", "Patch 9")],
        ));
        let a = assess(&facts(9974), &d, now());
        assert_eq!(a.verdict, Verdict::Unknown);
        assert_eq!(a.unchecked, ["CVE-9"]);
        // but a proven gap is still reported as behind
        let b = assess(&facts(9711), &d, now());
        assert_eq!(b.verdict, Verdict::Behind);
        assert!(b.notes.iter().any(|n| n.contains("1 more CVE")));
    }

    #[test]
    fn fixes_for_other_windows_versions_are_ignored() {
        let mut d = data();
        d.rows.push(row(
            "CVE-8",
            "2026-Nov",
            "2026-11-10",
            "Important",
            vec![fix("2", "Security Update", "10.0.26200.9974")],
        ));
        let a = assess(&facts(9974), &d, now());
        assert_eq!(a.unchecked, ["CVE-8"]);
    }

    #[test]
    fn advisories_and_cloud_fixes_need_nothing() {
        let mut d = data();
        d.rows
            .push(row("ADV1", "2026-Nov", "2026-11-10", "Important", vec![]));
        let mut cloud = row(
            "CVE-7",
            "2026-Nov",
            "2026-11-10",
            "Critical",
            vec![fix("3", "Security Update", "10.0.26100.99999")],
        );
        cloud.action = false;
        d.rows.push(cloud);
        let a = assess(&facts(9974), &d, now());
        assert_eq!(a.verdict, Verdict::UpToDate);
        assert_eq!(a.counts.nothing_to_install, 2);
    }

    #[test]
    fn stale_data_cannot_prove_up_to_date() {
        let mut d = data();
        d.fetched_at = "2026-10-01T00:00:00Z".into();
        let a = assess(&facts(9974), &d, now());
        assert_eq!(a.verdict, Verdict::Unknown);
        assert!(a.reasons[0].contains("72 days old"));
        // a proven gap does not need fresh data
        assert_eq!(assess(&facts(9711), &d, now()).verdict, Verdict::Behind);
    }

    #[test]
    fn no_product_or_many_products_is_unknown() {
        let mut d = data();
        d.products.clear();
        assert!(assess(&facts(9974), &d, now()).reasons[0].contains("no security updates"));
        d.products = vec!["A".into(), "B".into()];
        assert!(assess(&facts(9974), &d, now()).reasons[0].contains("more than one product"));
    }

    #[test]
    fn data_for_another_computer_is_refused() {
        let mut f = facts(9974);
        f.arch = Arch::Arm64;
        assert!(assess(&f, &data(), now()).reasons[0].contains("not this computer"));
    }

    #[test]
    fn end_of_support_changes_what_up_to_date_means() {
        let mut pro = facts(9974);
        pro.edition = Some("Professional".into());
        // Home and Pro 24H2 ended on 2026-10-13
        let a = assess(&pro, &data(), now());
        assert_eq!(a.verdict, Verdict::Unknown);
        assert!(
            a.reasons[0]
                .contains("Windows 11 24H2 Home and Pro reached the end of support on 2026-10-13")
        );
        // behind stays behind, with a note
        pro.build = Build([10, 0, 26100, 9711]);
        let a = assess(&pro, &data(), now());
        assert_eq!(a.verdict, Verdict::Behind);
        assert!(a.notes.iter().any(|n| n.contains("end of support")));
        // Enterprise is supported until 2027-10-12: more than 90 days, no note
        let a = assess(&facts(9974), &data(), now());
        assert!(matches!(a.support, Support::Supported { .. }));
        assert!(a.notes.is_empty(), "{:?}", a.notes);
        // close to the end, a note
        let soon: jiff::Timestamp = "2027-08-01T00:00:00Z".parse().unwrap();
        let mut d = data();
        d.fetched_at = "2027-07-31T00:00:00Z".into();
        let a = assess(&facts(9974), &d, soon);
        assert!(
            a.notes
                .iter()
                .any(|n| n.contains("ends on 2027-10-12, in 72 days")),
            "{:?}",
            a.notes
        );
        // no lifecycle data: noted, verdict unchanged
        let mut d = data();
        d.lifecycle = None;
        let a = assess(&facts(9974), &d, now());
        assert_eq!(a.verdict, Verdict::UpToDate);
        assert!(
            a.notes
                .iter()
                .any(|n| n.contains("still supports this Windows version is unknown"))
        );
    }

    #[test]
    fn restart_and_missing_kev_are_noted() {
        let mut f = facts(9974);
        f.reboot.windows_update = Some(true);
        let mut d = data();
        d.kev = None;
        let a = assess(&f, &d, now());
        assert_eq!(a.verdict, Verdict::UpToDate);
        assert!(a.notes.iter().any(|n| n.contains("restart is pending")));
        assert!(a.notes.iter().any(|n| n.contains("CISA")));
    }
}
