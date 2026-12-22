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
use crate::holds::Hold;
use crate::lifecycle::{self, Support};
use crate::version::Build;
use kindware_core::exit;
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
    /// The Kindware exit-code contract: 1 is a finding, 2 is "could not check".
    pub fn exit_code(self) -> u8 {
        match self {
            Verdict::UpToDate => exit::CLEAN,
            Verdict::Behind => exit::FINDINGS,
            Verdict::Unknown => exit::COULD_NOT_RUN,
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
    /// CISA knows ransomware uses it.
    pub ransomware: bool,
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
    pub ransomware: usize,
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
    /// The day the oldest missing fix came out, and how many days ago that is.
    pub gap_since: Option<String>,
    pub gap_days: Option<i64>,
    /// Settings that keep updates away from this computer.
    pub holds: Vec<Hold>,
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

/// Normal updates in the data for this Windows version: release date and build. Rows
/// without a release date are left out, so they can never cover anything.
type Normal = Vec<(String, Build)>;

fn normal_updates(data: &Data, build: &Build) -> Normal {
    let mut out: Normal = Vec::new();
    for row in data.rows.iter().filter(|r| !r.released.is_empty()) {
        for (f, b) in fixes_here(row, build) {
            if !f.is_hotpatch() && !out.iter().any(|(d, x)| *x == b && *d <= row.released) {
                out.retain(|(_, x)| *x != b);
                out.push((row.released.clone(), b));
            }
        }
    }
    out
}

/// The KB numbers in a "supersedes" value (it may list several).
fn kb_numbers(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
}

/// A hotpatch build sits on a baseline: a normal update, followed by hotpatches that each
/// supersede the one before. Only fixes in that baseline or in the chain are on the
/// computer, whatever their build numbers say.
#[derive(Debug, Default)]
struct Chain {
    /// The hotpatch KBs from this build back to the baseline.
    kbs: std::collections::HashSet<String>,
    /// The baseline's build, if the chain could be followed to it.
    baseline: Option<Build>,
}

fn hotpatch_chain(data: &Data, build: &Build) -> Option<Chain> {
    use std::collections::{HashMap, HashSet};
    let mut kind: HashMap<&str, bool> = HashMap::new(); // KB -> is hotpatch
    let mut builds: HashMap<&str, HashSet<Build>> = HashMap::new();
    let mut supersedes: HashMap<&str, HashSet<&str>> = HashMap::new();
    for row in &data.rows {
        for (f, b) in fixes_here(row, build) {
            kind.insert(f.kb.as_str(), f.is_hotpatch());
            builds.entry(f.kb.as_str()).or_default().insert(b);
            let set = supersedes.entry(f.kb.as_str()).or_default();
            set.extend(
                f.supersedes
                    .as_deref()
                    .map(kb_numbers)
                    .into_iter()
                    .flatten(),
            );
        }
    }
    let own: HashSet<&str> = kind
        .iter()
        .filter(|(kb, hot)| **hot && builds[*kb].contains(build))
        .map(|(kb, _)| *kb)
        .collect();
    if own.is_empty() {
        return None;
    }
    let mut chain = Chain {
        kbs: own
            .iter()
            .filter(|k| !k.is_empty())
            .map(|k| k.to_string())
            .collect(),
        baseline: None,
    };
    let [mut cur] = own.into_iter().collect::<Vec<_>>()[..] else {
        return Some(chain); // two hotpatch KBs with this build: the baseline stays unknown
    };
    if cur.is_empty() {
        return Some(chain); // a hotpatch without a KB number cannot be followed
    }
    for _ in 0..36 {
        let next: Vec<&str> = supersedes.get(cur).into_iter().flatten().copied().collect();
        let [next] = next[..] else { break };
        match kind.get(next) {
            Some(true) => {
                if !chain.kbs.insert(next.to_string()) {
                    break; // a loop
                }
                cur = next;
            }
            Some(false) => {
                if let [b] = builds[next].iter().collect::<Vec<_>>()[..] {
                    chain.baseline = Some(*b);
                }
                break;
            }
            None => break, // older than the data
        }
    }
    Some(chain)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    NothingToInstall,
    Fixed,
    Unchecked,
    Missing,
}

enum State {
    Fixed,
    Missing(Build, String),
    Unchecked,
    NothingToInstall,
}

impl State {
    fn rank(&self) -> Rank {
        match self {
            State::NothingToInstall => Rank::NothingToInstall,
            State::Fixed => Rank::Fixed,
            State::Unchecked => Rank::Unchecked,
            State::Missing(..) => Rank::Missing,
        }
    }
}

/// Whether a fix is on this computer: yes, no, or cannot tell.
fn has_fix(
    fix: &Fix,
    b: Build,
    row: &Row,
    build: Build,
    normal: &Normal,
    chain: Option<&Chain>,
) -> Option<bool> {
    // A later normal update at or below `upto` that came out no earlier than the row.
    let later_normal = |upto: Build| {
        !row.released.is_empty()
            && normal
                .iter()
                .any(|(day, n)| day.as_str() >= row.released.as_str() && *n > b && *n <= upto)
    };
    match (fix.is_hotpatch(), chain) {
        (false, _) if b > build => Some(false),
        (false, None) => Some(true),
        (false, Some(c)) => c.baseline.map(|base| b <= base),
        (true, None) => Some(later_normal(build)),
        (true, Some(c)) if b == build || c.kbs.contains(&fix.kb) => Some(true),
        (true, Some(c)) => match c.baseline {
            Some(base) if later_normal(base) => Some(true),
            Some(_) => Some(false),
            None if b < build => None,
            None => Some(false),
        },
    }
}

/// What a computer's build says about each CVE.
struct Judge {
    build: Build,
    normal: Normal,
    chain: Option<Chain>,
}

impl Judge {
    fn new(data: &Data, build: Build) -> Judge {
        Judge {
            build,
            normal: normal_updates(data, &build),
            chain: hotpatch_chain(data, &build),
        }
    }

    /// Every row of a CVE is judged and the worst answer counts; among missing ones, the
    /// newest row. `rows` is not empty.
    fn worst<'a>(&self, rows: &[&'a Row]) -> (&'a Row, State) {
        let mut judged: Vec<(&Row, State)> = rows
            .iter()
            .map(|r| (*r, judge(r, &self.build, &self.normal, self.chain.as_ref())))
            .collect();
        judged.sort_by(|(ra, sa), (rb, sb)| {
            sb.rank()
                .cmp(&sa.rank())
                .then(rb.released.cmp(&ra.released))
        });
        judged.swap_remove(0)
    }

    /// What is known about a CVE that cannot be checked.
    fn why_unchecked(&self, row: &Row) -> String {
        if fixes_here(row, &self.build).next().is_some() {
            return "The hotpatches on this computer cannot be followed back to their normal update".into();
        }
        let kbs: Vec<String> = row
            .fixes
            .iter()
            .filter(|f| !f.kb.is_empty())
            .map(|f| format!("KB{}", f.kb))
            .collect();
        if kbs.is_empty() {
            return "Microsoft lists no update for it".into();
        }
        let mut s = format!(
            "Microsoft lists {} for it without a build number, as for most updates before mid-2021",
            kbs.join(" and ")
        );
        let has = match &self.chain {
            Some(c) => c.baseline,
            None => Some(self.build),
        };
        let later = !row.released.is_empty()
            && self
                .normal
                .iter()
                .any(|(day, b)| *day > row.released && has.is_some_and(|has| *b <= has));
        if later {
            s.push_str(". This computer has a later monthly update. Those include all earlier ones, so it is very likely fixed, unless that update was a separate one");
        }
        s
    }
}

/// The one product the data is for, or why it cannot be used for this computer.
fn product(facts: &Facts, data: &Data) -> Result<String, String> {
    let build = facts.build;
    if data.base != build.base() || data.arch != facts.arch.msrc() || data.kind != facts.kind {
        return Err(format!(
            "the saved data is for {} {} {:?}, not this computer; run `patchproof update`",
            data.base, data.arch, data.kind
        ));
    }
    match data.products.as_slice() {
        [] => Err(format!(
            "Microsoft lists no security updates for Windows {} ({}) since {}: it may be out of support, \
             or too new to be listed",
            build.base(),
            facts.arch.label(),
            data.since
        )),
        [one] => Ok(one.clone()),
        many => Err(format!(
            "this computer matches more than one product ({}); PatchProof will not guess",
            many.join("; ")
        )),
    }
}

/// Whether one CVE is fixed on a computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Answer {
    Fixed,
    Missing,
    /// Fixed on Microsoft's side.
    NothingToInstall,
    /// Microsoft does not list this Windows version for it: not affected, or out of support
    /// when it was found.
    NotListed,
    CannotTell,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CveAnswer {
    pub cve: String,
    pub answer: Answer,
    /// More about an answer that is not simply yes or no.
    pub reason: Option<String>,
    pub severity: Option<String>,
    pub score: Option<String>,
    pub impact: Option<String>,
    pub released: Option<String>,
    /// The update that fixes it, when it is missing.
    pub kb: Option<String>,
    pub fixed_in: Option<Build>,
    /// `None` when CISA's list could not be loaded.
    pub exploited: Option<bool>,
    pub ransomware: Option<bool>,
}

impl CveAnswer {
    pub fn cannot_tell(cve: &str, reason: String) -> CveAnswer {
        CveAnswer::open(cve, Answer::CannotTell, reason)
    }

    pub fn open(cve: &str, answer: Answer, reason: String) -> CveAnswer {
        CveAnswer {
            cve: cve.into(),
            answer,
            reason: Some(reason),
            severity: None,
            score: None,
            impact: None,
            released: None,
            kb: None,
            fixed_in: None,
            exploited: None,
            ransomware: None,
        }
    }
}

/// Answers for one CVE. `None` if the data has nothing about it.
pub fn check_cve(facts: &Facts, data: &Data, cve: &str) -> Option<CveAnswer> {
    let rows: Vec<&Row> = data.rows.iter().filter(|r| r.cve == cve).collect();
    if rows.is_empty() {
        return None;
    }
    if let Err(reason) = product(facts, data) {
        return Some(CveAnswer::cannot_tell(cve, reason));
    }
    let judge = Judge::new(data, facts.build);
    let (row, state) = judge.worst(&rows);
    let listed = |pick: fn(&crate::data::Kev) -> &Vec<String>| {
        data.kev.as_ref().map(|k| pick(k).iter().any(|c| c == cve))
    };
    let mut a = CveAnswer {
        answer: Answer::Fixed,
        reason: None,
        severity: row.severity.clone(),
        score: row.score.clone(),
        impact: row.impact.clone(),
        released: Some(row.released.clone()).filter(|r| !r.is_empty()),
        exploited: listed(|k| &k.cves),
        ransomware: listed(|k| &k.ransomware),
        ..CveAnswer::cannot_tell(cve, String::new())
    };
    match state {
        State::Fixed => {}
        State::NothingToInstall => a.answer = Answer::NothingToInstall,
        State::Unchecked => {
            a.answer = Answer::CannotTell;
            a.reason = Some(judge.why_unchecked(row));
        }
        State::Missing(build, kb) => {
            a.answer = Answer::Missing;
            a.kb = Some(kb).filter(|k| !k.is_empty());
            a.fixed_in = Some(build);
        }
    }
    Some(a)
}

fn judge(row: &Row, build: &Build, normal: &Normal, chain: Option<&Chain>) -> State {
    if !row.action || (row.fixes.is_empty() && row.cve.starts_with("ADV")) {
        return State::NothingToInstall;
    }
    let fixes: Vec<(&Fix, Build)> = fixes_here(row, build).collect();
    if fixes.is_empty() {
        return State::Unchecked;
    }
    let answers: Vec<Option<bool>> = fixes
        .iter()
        .map(|(f, b)| has_fix(f, *b, row, *build, normal, chain))
        .collect();
    if answers.contains(&Some(true)) {
        return State::Fixed;
    }
    if answers.contains(&None) {
        return State::Unchecked;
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

/// The second Tuesday of a month, when Microsoft releases security updates (around 17:00 UTC).
fn patch_tuesday(year: i16, month: i8) -> jiff::Timestamp {
    let first = jiff::civil::date(year, month, 1);
    let offset = (9 - first.weekday().to_monday_one_offset()) % 7; // days to the first Tuesday
    let day = first
        .checked_add(jiff::Span::new().days(i64::from(offset) + 7))
        .expect("valid date");
    jiff::tz::TimeZone::UTC
        .to_timestamp(day.at(18, 0, 0, 0))
        .expect("valid time")
}

/// The most recent Patch Tuesday at or before `now`.
pub fn latest_patch_tuesday(now: jiff::Timestamp) -> jiff::Timestamp {
    let today = crate::data::utc_date(now);
    let this = patch_tuesday(today.year(), today.month());
    if this <= now {
        return this;
    }
    let prev = today.first_of_month().yesterday().expect("valid date");
    patch_tuesday(prev.year(), prev.month())
}

/// Whole days from a date (YYYY-MM-DD) to `today`.
fn days_since(date: &str, today: jiff::civil::Date) -> Option<i64> {
    let d: jiff::civil::Date = date.parse().ok()?;
    Some(i64::from(d.until(today).ok()?.get_days()))
}

/// Updates "released tomorrow", or data downloaded tomorrow, mean a clock that is wrong. A
/// day is allowed for time zones.
fn clock_is_behind(data: &Data, now: jiff::Timestamp) -> bool {
    let tomorrow = now + jiff::SignedDuration::from_hours(24);
    let day = crate::data::utc_date(tomorrow).to_string();
    data.rows.iter().any(|r| r.released > day)
        || data
            .fetched_at
            .parse::<jiff::Timestamp>()
            .is_ok_and(|t| t > tomorrow)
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
    let ransomware: std::collections::HashSet<&str> = data
        .kev
        .iter()
        .flat_map(|k| k.ransomware.iter().map(String::as_str))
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
        gap_since: None,
        gap_days: None,
        holds: Vec::new(),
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

    match product(facts, data) {
        Ok(p) => a.product = Some(p),
        Err(reason) => {
            a.reasons.push(reason);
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

    let judge = Judge::new(data, build);
    let mut no_hotpatch = 0usize;
    let mut months: Vec<Month> = Vec::new();
    let mut order: Vec<&str> = Vec::new();
    let mut by_cve: std::collections::HashMap<&str, Vec<&Row>> = std::collections::HashMap::new();
    for row in &data.rows {
        let rows = by_cve.entry(row.cve.as_str()).or_default();
        if rows.is_empty() {
            order.push(row.cve.as_str());
        }
        rows.push(row);
    }
    for cve in order {
        let (row, state) = judge.worst(&by_cve[cve]);
        a.counts.cves += 1;
        match state {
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
                let used_by_ransomware = ransomware.contains(row.cve.as_str());
                a.counts.ransomware += usize::from(used_by_ransomware);
                a.counts.critical += usize::from(row.severity.as_deref() == Some("Critical"));
                let m = Missing {
                    cve: row.cve.clone(),
                    severity: row.severity.clone(),
                    impact: row.impact.clone(),
                    score: row.score.clone(),
                    fixed_in,
                    kb,
                    exploited,
                    ransomware: used_by_ransomware,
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
    a.gap_since = months
        .iter()
        .map(|m| m.released.clone())
        .filter(|d| !d.is_empty())
        .min();
    a.gap_days = a.gap_since.as_deref().and_then(|d| days_since(d, today));
    a.months = months;
    a.unchecked.sort();

    if a.counts.missing > 0 {
        a.verdict = Verdict::Behind;
    } else if a.counts.unchecked > 0 {
        reasons.push(format!(
            "{} CVE(s) have no fix with a build number for this Windows version, so they cannot be checked",
            a.counts.unchecked
        ));
    } else if a.counts.fixed == 0 {
        reasons.push("the data has no CVE with an update to compare against".into());
    } else if clock_is_behind(data, now) {
        reasons.push(
            "this computer's clock is behind the dates in the data, so whether newer updates exist cannot be told; set the clock".into(),
        );
    } else if let Some(pt) = data
        .fetched_at
        .parse::<jiff::Timestamp>()
        .ok()
        .filter(|f| *f < latest_patch_tuesday(now))
        .map(|_| latest_patch_tuesday(now))
    {
        reasons.push(format!(
            "Microsoft released updates on {} after this data was downloaded, so newer fixes may be missing; run `patchproof update`",
            crate::data::utc_date(pt)
        ));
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
        Support::Unknown { reason } if a.verdict == Verdict::UpToDate => {
            a.verdict = Verdict::Unknown;
            reasons.push(format!(
                "every listed fix is installed, but whether Microsoft still makes updates for this Windows version is unknown ({reason}); an out-of-support version would also look like this"
            ));
        }
        Support::Unknown { reason } => notes.push(format!(
            "whether Microsoft still supports this Windows version is unknown: {reason}"
        )),
    }
    let newest = a.latest.as_ref().map(|l| (format!("KB{}", l.kb), l));
    a.holds = facts
        .updates
        .iter()
        .flat_map(|u| {
            u.holds(
                now,
                newest
                    .as_ref()
                    .map(|(kb, l)| (kb.as_str(), l.released.as_str())),
            )
        })
        .collect();
    if a.verdict != Verdict::Behind {
        a.holds.retain(|h| h.stops_all);
        notes.extend(a.holds.iter().map(|h| {
            format!(
                "{}: this computer will not get the next updates by itself",
                h.reason
            )
        }));
    }
    if let (Support::Ended { .. }, Some(v)) = (
        &a.support,
        facts.updates.as_ref().and_then(|u| u.held_at.as_ref()),
    ) {
        notes.push(format!(
            "a policy keeps this computer on Windows version {v}"
        ));
    }
    if let Some(d) =
        days_since(facts.collected_at.get(..10).unwrap_or(""), today).filter(|d| *d > 7)
    {
        notes.push(format!(
            "the facts are {d} days old: this is how the computer was then"
        ));
    }
    if a.verdict == Verdict::Behind && a.counts.unchecked > 0 {
        notes.push(format!(
            "{} more CVE(s) could not be checked (no fix with a build number for this Windows version)",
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
        None => notes.push("whether a restart is pending is not known".into()),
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
            updates: None,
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
        // the real link: November's hotpatch sits on October's update
        let nov_hot = || Fix {
            supersedes: Some("5127648".into()),
            ..fix("5132043", "Security Hotpatch Update", "10.0.26100.9911")
        };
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
                ransomware: vec!["CVE-3".into()],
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
        assert!(
            a.reasons[0].contains(
                "Microsoft released updates on 2026-12-08 after this data was downloaded"
            ),
            "{:?}",
            a.reasons
        );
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
        // no lifecycle data: cannot be called up to date
        let mut d = data();
        d.lifecycle = None;
        let a = assess(&facts(9974), &d, now());
        assert_eq!(a.verdict, Verdict::Unknown);
        assert!(a.reasons[0].contains("an out-of-support version would also look like this"));
        // but behind is still behind, with a note
        let a = assess(&facts(9711), &d, now());
        assert_eq!(a.verdict, Verdict::Behind);
        assert!(
            a.notes
                .iter()
                .any(|n| n.contains("still supports this Windows version is unknown"))
        );
    }

    #[test]
    fn a_later_hotpatch_does_not_have_normal_only_fixes_from_after_its_baseline() {
        // December hotpatch 10185 supersedes November's hotpatch, which sits on October's 9711
        let mut d = data();
        let dec_hot = Fix {
            supersedes: Some("5132043".into()),
            ..fix("5135659", "Security Hotpatch Update", "10.0.26100.10185")
        };
        d.rows.push(row(
            "CVE-D",
            "2026-Dec",
            "2026-12-08",
            "Important",
            vec![
                fix("5135566", "Security Update", "10.0.26100.10248"),
                dec_hot,
            ],
        ));
        // November, fixed only by the normal update 9974: not in the chain
        d.rows.push(row(
            "CVE-N",
            "2026-Nov",
            "2026-11-10",
            "Important",
            vec![fix("5132061", "Security Update", "10.0.26100.9974")],
        ));
        let a = assess(&facts(10185), &d, now());
        assert!(a.hotpatch);
        assert_eq!(a.verdict, Verdict::Behind, "{:?}", a.reasons);
        let missing: Vec<&str> = a
            .months
            .iter()
            .flat_map(|m| &m.missing)
            .map(|m| m.cve.as_str())
            .collect();
        // 9974 <= 10185 as numbers, but the hotpatched PC does not have it
        assert_eq!(missing, ["CVE-N"]);
        // October's fixes (the baseline) and November's hotpatch (in the chain) are there
        assert_eq!(a.counts.fixed, 5);
    }

    #[test]
    fn a_hotpatch_chain_that_cannot_be_followed_is_unknown() {
        let mut d = data();
        for r in &mut d.rows {
            for f in &mut r.fixes {
                f.supersedes = None;
            }
        }
        let a = assess(&facts(9911), &d, now());
        assert!(a.hotpatch);
        assert_eq!(a.verdict, Verdict::Unknown);
        // the October fixes cannot be placed: below the build, baseline unknown
        assert_eq!(a.unchecked, ["CVE-1", "CVE-4"]);
    }

    #[test]
    fn a_hotpatch_without_a_kb_number_is_not_taken_for_a_normal_update() {
        let mut d = data();
        d.rows = vec![
            row(
                "CVE-1",
                "2026-Nov",
                "2026-11-10",
                "Important",
                vec![fix("", "Security Hotpatch Update", "10.0.26100.9911")],
            ),
            row(
                "CVE-2",
                "2026-Nov",
                "2026-11-10",
                "Important",
                vec![fix("5132000", "Security Update", "10.0.26100.9900")],
            ),
        ];
        let a = assess(&facts(9911), &d, now());
        assert_eq!(a.verdict, Verdict::Unknown, "{a:?}");
    }

    #[test]
    fn every_row_of_a_cve_counts_in_either_order() {
        let fixed_row = || {
            row(
                "CVE-X",
                "2026-Oct",
                "2026-10-13",
                "Important",
                vec![fix("5127648", "Security Update", "10.0.26100.9711")],
            )
        };
        let missing_row = || {
            row(
                "CVE-X",
                "2026-Nov",
                "2026-11-10",
                "Critical",
                vec![fix("5132061", "Security Update", "10.0.26100.9974")],
            )
        };
        for order in [[fixed_row(), missing_row()], [missing_row(), fixed_row()]] {
            let mut d = data();
            d.rows.extend(order);
            let a = assess(&facts(9711), &d, now());
            let x: Vec<&Missing> = a
                .months
                .iter()
                .flat_map(|m| &m.missing)
                .filter(|m| m.cve == "CVE-X")
                .collect();
            assert_eq!(x.len(), 1, "counted once");
            assert_eq!(x[0].kb, "5132061");
            assert_eq!(x[0].severity.as_deref(), Some("Critical"));
        }
        // a row with nothing to install does not hide a row with a fix
        for order in [
            [
                row("CVE-Y", "2026-Oct", "2026-10-13", "Important", vec![]),
                missing_row(),
            ],
            [
                missing_row(),
                row("CVE-Y", "2026-Oct", "2026-10-13", "Important", vec![]),
            ],
        ] {
            let mut d = data();
            let mut order = order;
            order[0].cve = "CVE-Y".into();
            order[1].cve = "CVE-Y".into();
            d.rows.extend(order);
            let a = assess(&facts(9711), &d, now());
            assert!(
                a.months
                    .iter()
                    .flat_map(|m| &m.missing)
                    .any(|m| m.cve == "CVE-Y")
            );
        }
    }

    #[test]
    fn a_cve_without_any_fix_cannot_be_checked() {
        let mut d = data();
        d.rows
            .push(row("CVE-Z", "2026-Nov", "2026-11-10", "Critical", vec![]));
        let a = assess(&facts(9974), &d, now());
        assert_eq!(a.verdict, Verdict::Unknown);
        assert_eq!(a.unchecked, ["CVE-Z"]);
    }

    #[test]
    fn rows_without_a_date_never_cover_a_hotpatch_fix() {
        let mut d = data();
        let mut r = row(
            "CVE-H",
            "2026-Nov",
            "",
            "Important",
            vec![fix(
                "5132043",
                "Security Hotpatch Update",
                "10.0.26100.9911",
            )],
        );
        r.released.clear();
        d.rows.push(r);
        // without a date, "a normal update released the same day or later" cannot be shown
        let a = assess(&facts(9974), &d, now());
        assert!(
            a.months
                .iter()
                .flat_map(|m| &m.missing)
                .any(|m| m.cve == "CVE-H")
        );
    }

    #[test]
    fn data_from_before_the_latest_patch_tuesday_is_not_enough() {
        // fetched 2026-11-12, checked 2026-12-12: only 30 days, but December 8 came out between
        let mut d = data();
        d.fetched_at = "2026-11-12T00:00:00Z".into();
        let a = assess(&facts(9974), &d, now());
        assert_eq!(a.verdict, Verdict::Unknown);
        assert!(a.reasons[0].contains("2026-12-08"));
    }

    #[test]
    fn patch_tuesday_is_the_second_tuesday_after_release_time() {
        let at = |s: &str| latest_patch_tuesday(s.parse().unwrap()).to_string();
        assert_eq!(at("2026-12-12T00:00:00Z"), "2026-12-08T18:00:00Z");
        assert_eq!(at("2026-12-08T17:59:00Z"), "2026-11-10T18:00:00Z");
        assert_eq!(at("2026-12-08T18:00:00Z"), "2026-12-08T18:00:00Z");
        assert_eq!(at("2026-10-31T00:00:00Z"), "2026-10-13T18:00:00Z");
        assert_eq!(at("2027-01-05T00:00:00Z"), "2026-12-08T18:00:00Z");
        // a month that starts on a Tuesday: September 2026 starts on Tuesday the 1st
        assert_eq!(at("2026-09-30T00:00:00Z"), "2026-09-08T18:00:00Z");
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

    #[test]
    fn one_cve_gets_one_answer() {
        let d = data();
        let on = |ubr, cve| check_cve(&facts(ubr), &d, cve);
        let a = on(9711, "CVE-3").unwrap();
        assert_eq!(a.answer, Answer::Missing);
        assert_eq!(a.kb.as_deref(), Some("5132061"));
        assert_eq!((a.exploited, a.ransomware), (Some(true), Some(true)));
        assert_eq!(on(9711, "CVE-1").unwrap().answer, Answer::Fixed);
        assert_eq!(on(9974, "CVE-3").unwrap().answer, Answer::Fixed);
        assert_eq!(on(9911, "CVE-3").unwrap().answer, Answer::Fixed, "hotpatch");
        assert!(on(9974, "CVE-9").is_none());

        // the worst row counts here too
        let mut two = data();
        let mut r = two.rows[1].clone();
        r.fixes = vec![fix("5135566", "Security Update", "10.0.26100.10248")];
        two.rows.push(r);
        let a = check_cve(&facts(9974), &two, "CVE-2").unwrap();
        assert_eq!(
            (a.answer, a.kb.as_deref()),
            (Answer::Missing, Some("5135566"))
        );

        let mut other = data();
        other.arch = "ARM".into();
        assert_eq!(
            check_cve(&facts(9974), &other, "CVE-1").unwrap().answer,
            Answer::CannotTell
        );
    }

    #[test]
    fn the_gap_is_as_old_as_the_oldest_missing_fix() {
        let a = assess(&facts(9000), &data(), now());
        assert_eq!(a.gap_since.as_deref(), Some("2026-10-13"));
        assert_eq!(a.gap_days, Some(60));
        assert_eq!(a.counts.ransomware, 1);
        let a = assess(&facts(9974), &data(), now());
        assert_eq!((a.gap_since, a.gap_days), (None, None));
    }

    #[test]
    fn a_pause_explains_a_gap_and_warns_without_one() {
        let mut f = facts(9711);
        f.updates = Some(crate::holds::Updates {
            paused_until: Some("2027-01-05T10:00:00Z".into()),
            own_server: true,
            ..Default::default()
        });
        assert_eq!(assess(&f, &data(), now()).holds.len(), 2);
        f.build = Build([10, 0, 26100, 9974]);
        let a = assess(&f, &data(), now());
        assert_eq!(a.verdict, Verdict::UpToDate);
        assert_eq!(a.holds.len(), 1, "an update server alone stops nothing");
        assert!(
            a.notes
                .iter()
                .any(|n| n.contains("paused in Settings until 2027-01-05"))
        );
    }

    #[test]
    fn a_clock_that_is_behind_cannot_prove_up_to_date() {
        let early = "2026-10-20T12:00:00Z".parse().unwrap();
        let mut d = data();
        d.fetched_at = "2026-10-20T11:00:00Z".into();
        let a = assess(&facts(9974), &d, early);
        assert_eq!(a.verdict, Verdict::Unknown);
        assert!(a.reasons[0].contains("clock"), "{:?}", a.reasons);
        // a gap is still a gap
        assert_eq!(assess(&facts(9711), &d, early).verdict, Verdict::Behind);
    }
}
