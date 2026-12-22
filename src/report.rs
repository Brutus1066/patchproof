//! Prints facts and assessments for people (colours when the terminal supports them;
//! NO_COLOR and redirected output are respected by anstream) or as JSON.

use crate::assess::{Answer, Assessment, CveAnswer, Verdict};
use crate::facts::Facts;
use crate::fleet::{Pc, State};
use crate::lifecycle::Support;
use anstream::{print, println};
use anstyle::{AnsiColor, Style};
use serde::Serialize;

const BOLD: Style = Style::new().bold();
const DIM: Style = Style::new().dimmed();
const GREEN: Style = AnsiColor::BrightGreen.on_default().bold();
const RED: Style = AnsiColor::BrightRed.on_default().bold();
const YELLOW: Style = AnsiColor::BrightYellow.on_default().bold();
const CYAN: Style = AnsiColor::BrightCyan.on_default();

/// How many missing CVEs to show per month unless `--all` is given.
pub const SHOWN_PER_MONTH: usize = 8;

fn yes_no(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "could not read",
    }
}

fn label(name: &str) {
    print!("  {DIM}{name:<10}{DIM:#} ");
}

const LOGO: [&str; 5] = [
    r" ____       _       _     ____                   __ ",
    r"|  _ \ __ _| |_ ___| |__ |  _ \ _ __ ___   ___  / _|",
    r"| |_) / _` | __/ __| '_ \| |_) | '__/ _ \ / _ \| |_ ",
    r"|  __/ (_| | || (__| | | |  __/| | | (_) | (_) |  _|",
    r"|_|   \__,_|\__\___|_| |_|_|   |_|  \___/ \___/|_|  ",
];
const GRADIENT: [AnsiColor; 5] = [
    AnsiColor::BrightCyan,
    AnsiColor::Cyan,
    AnsiColor::BrightBlue,
    AnsiColor::Magenta,
    AnsiColor::BrightMagenta,
];

pub fn banner(subtitle: &str) {
    println!();
    for (line, colour) in LOGO.iter().zip(GRADIENT) {
        let style = colour.on_default().bold();
        println!("  {style}{}{style:#}", line.trim_end());
    }
    println!(
        "  {DIM}v{}  |  {subtitle}  |  kindware.dev{DIM:#}",
        env!("CARGO_PKG_VERSION")
    );
    println!();
}

/// A bar chart of the missing CVEs by severity, longest bar 30 characters.
fn severity_bars(a: &Assessment) {
    const NAMES: [(&str, Style); 4] = [
        ("Critical", RED),
        ("Important", YELLOW),
        ("Moderate", CYAN),
        ("other", DIM),
    ];
    let mut n = [0usize; 4];
    for x in a.months.iter().flat_map(|m| &m.missing) {
        let i = match x.severity.as_deref() {
            Some("Critical") => 0,
            Some("Important") => 1,
            Some("Moderate") => 2,
            _ => 3,
        };
        n[i] += 1;
    }
    let most = n.iter().copied().max().unwrap_or(0).max(1);
    for ((name, style), count) in NAMES.into_iter().zip(n) {
        if count > 0 {
            let width = (count * 30).div_ceil(most);
            println!(
                "     {name:<10} {style}{}{style:#} {count}",
                "#".repeat(width)
            );
        }
    }
    println!();
}

pub fn facts(f: &Facts) {
    banner("this computer, read-only");
    let rows: [(&str, String); 7] = [
        ("Windows", f.describe()),
        ("Build", f.build.to_string()),
        (
            "Edition",
            f.edition.clone().unwrap_or_else(|| "could not read".into()),
        ),
        (
            "Registry",
            f.product_name
                .clone()
                .unwrap_or_else(|| "could not read".into()),
        ),
        (
            "Restart",
            format!("pending: {}", yes_no(f.reboot.pending())),
        ),
        (
            "",
            format!(
                "servicing: {}, Windows Update: {}",
                yes_no(f.reboot.servicing),
                yes_no(f.reboot.windows_update)
            ),
        ),
        (
            "",
            format!(
                "files waiting to be replaced: {}",
                yes_no(f.reboot.file_renames)
            ),
        ),
    ];
    for (k, v) in rows {
        label(k);
        println!("{v}");
    }
    if let Some(u) = &f.updates {
        let holds = u.holds(jiff::Timestamp::now(), None);
        label("Updates");
        if holds.is_empty() {
            println!("no setting found that keeps them away");
        }
        for (i, h) in holds.iter().enumerate() {
            if i > 0 {
                label("");
            }
            println!("{}", h.reason);
        }
        if let Some(d) = u.delay_days {
            label("");
            println!(
                "a policy delays monthly updates by {}",
                plural(d as usize, "day")
            );
        }
        if let Some(v) = &u.held_at {
            label("");
            println!("a policy keeps this computer on Windows version {v}");
        }
    }
    if f.is_windows_11()
        && f.product_name
            .as_deref()
            .is_some_and(|p| p.starts_with("Windows 10"))
    {
        println!();
        println!(
            "  {DIM}The registry's product name says Windows 10 on many Windows 11 computers;"
        );
        println!(
            "  the build number ({}) shows it is Windows 11.{DIM:#}",
            f.build.0[2]
        );
    }
    println!();
}

/// "KB5132061", or a plain note when Microsoft gave a build but no KB number.
fn kb(number: &str) -> String {
    if number.is_empty() {
        "(no KB number listed)".into()
    } else {
        format!("KB{number}")
    }
}

fn day(ts: &str) -> &str {
    ts.get(..10).unwrap_or(ts)
}

fn age(days: Option<i64>) -> String {
    match days {
        Some(0) => "today".into(),
        Some(1) => "1 day ago".into(),
        Some(d) => format!("{d} days ago"),
        None => "at an unknown time".into(),
    }
}

fn plural(n: usize, one: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {one}s")
    }
}

pub fn assessment(f: &Facts, a: &Assessment, all: bool, demo: bool) {
    banner(if demo {
        "DEMO: made-up computer and data"
    } else {
        "read-only Windows update check"
    });
    label("Computer");
    println!(
        "{}{}",
        f.describe(),
        f.edition
            .as_ref()
            .map(|e| format!(", {e}"))
            .unwrap_or_default()
    );
    label("Product");
    println!("{}", a.product.as_deref().unwrap_or("not matched"));
    label("Data");
    println!(
        "Microsoft Security Update Guide, updates since {}, fetched {} ({})",
        a.data_since,
        day(&a.data_fetched),
        age(a.data_age_days)
    );
    if let Some(k) = &a.kev {
        label("");
        println!("{k}");
    }
    label("Support");
    println!("{}", support_line(&a.support, true));
    println!();

    let c = &a.counts;
    match a.verdict {
        Verdict::UpToDate => {
            println!(
                "  {GREEN}[OK] UP TO DATE{GREEN:#}  every fix in the data is on this computer"
            );
        }
        Verdict::Behind => {
            let mut extra = Vec::new();
            if c.critical > 0 {
                extra.push(format!("{} critical", c.critical));
            }
            if c.exploited > 0 {
                extra.push(format!("{} known to be exploited", c.exploited));
            }
            if c.ransomware > 0 {
                extra.push(format!("{} used by ransomware", c.ransomware));
            }
            let extra = if extra.is_empty() {
                String::new()
            } else {
                format!(" ({})", extra.join(", "))
            };
            println!(
                "  {RED}[!!] BEHIND{RED:#}  missing the fixes for {}{extra}",
                plural(c.missing, "CVE")
            );
            if let Some(gap) = gap(a) {
                println!("     {gap}");
            }
        }
        Verdict::Unknown => {
            println!("  {YELLOW}[??] UNKNOWN{YELLOW:#}  PatchProof cannot prove the answer");
        }
    }
    for r in &a.reasons {
        println!("     {YELLOW}why:{YELLOW:#} {r}");
    }
    println!();
    if c.missing > 0 {
        severity_bars(a);
    }

    if let Some(l) = &a.latest {
        match a.verdict {
            Verdict::Behind => {
                label("Install");
                let restart = if l.reboot.as_deref() == Some("Yes") {
                    " It needs a restart."
                } else {
                    ""
                };
                println!(
                    "{BOLD}{}{BOLD:#} (build {}, {}) with Windows Update.{restart}",
                    kb(&l.kb),
                    l.build,
                    l.month
                );
                label("");
                println!("{DIM}It is cumulative: it includes every older fix below.{DIM:#}");
                for (i, h) in a.holds.iter().enumerate() {
                    label(if i == 0 { "Held back" } else { "" });
                    println!("{YELLOW}{}{YELLOW:#}", h.reason);
                }
                println!();
            }
            _ => {
                label("Newest");
                println!(
                    "{} (build {}, {}); this computer has build {}",
                    kb(&l.kb),
                    l.build,
                    l.month,
                    a.build
                );
                println!();
            }
        }
    }

    for m in &a.months {
        println!(
            "  {CYAN}{}{CYAN:#} {DIM}released {}, {} missing{DIM:#}",
            m.month,
            m.released,
            m.missing.len()
        );
        let shown = if all {
            m.missing.len()
        } else {
            m.missing.len().min(SHOWN_PER_MONTH)
        };
        for x in &m.missing[..shown] {
            let sev = x.severity.as_deref().unwrap_or("?");
            let sev_style = match sev {
                "Critical" => RED,
                "Important" => YELLOW,
                _ => DIM,
            };
            let kev = if x.ransomware {
                format!(" {RED}RANSOMWARE{RED:#}")
            } else if x.exploited {
                format!(" {RED}EXPLOITED{RED:#}")
            } else {
                String::new()
            };
            println!(
                "    {:<16} {sev_style}{sev:<9}{sev_style:#} {:>4}  {:<24} {DIM}{}{DIM:#}{kev}",
                x.cve,
                x.score.as_deref().unwrap_or(""),
                x.impact.as_deref().unwrap_or(""),
                kb(&x.kb)
            );
        }
        if shown < m.missing.len() {
            println!(
                "    {DIM}... and {} more (--all shows every one){DIM:#}",
                m.missing.len() - shown
            );
        }
        println!();
    }

    let mut parts = vec![format!("{} fixed", c.fixed)];
    if c.missing > 0 {
        parts.push(format!("{} missing", c.missing));
    }
    if c.unchecked > 0 {
        parts.push(format!("{} could not be checked", c.unchecked));
    }
    if c.nothing_to_install > 0 {
        parts.push(format!("{} with nothing to install", c.nothing_to_install));
    }
    println!(
        "  {DIM}Checked {}: {}.{DIM:#}",
        plural(c.cves, "CVE"),
        parts.join(", ")
    );
    if !a.unchecked.is_empty() {
        let list: Vec<&str> = a.unchecked.iter().take(10).map(String::as_str).collect();
        let more = if a.unchecked.len() > 10 {
            format!(" and {} more", a.unchecked.len() - 10)
        } else {
            String::new()
        };
        println!("  {DIM}Not checkable: {}{more}{DIM:#}", list.join(", "));
    }
    for n in &a.notes {
        println!("  {YELLOW}note:{YELLOW:#} {n}");
    }
    println!();
}

/// How long the oldest missing fix has been out.
fn gap(a: &Assessment) -> Option<String> {
    let (since, days) = (a.gap_since.as_deref()?, a.gap_days?);
    let days = usize::try_from(days).ok()?;
    Some(format!(
        "The oldest missing fix came out on {since}, {} ago.",
        plural(days, "day")
    ))
}

/// The answer for one or more CVEs.
pub fn cves(f: &Facts, answers: &[CveAnswer]) {
    println!();
    label("Computer");
    println!("{}", f.describe());
    println!();
    for a in answers {
        let (style, mark, word) = match a.answer {
            Answer::Fixed => (GREEN, "[OK]", "FIXED"),
            Answer::Missing => (RED, "[!!]", "MISSING"),
            Answer::NothingToInstall => (GREEN, "[OK]", "NOTHING TO INSTALL"),
            Answer::NotListed => (YELLOW, "[--]", "NOT LISTED"),
            Answer::CannotTell => (YELLOW, "[??]", "CANNOT TELL"),
        };
        println!("  {style}{mark} {word}{style:#}  {BOLD}{}{BOLD:#}", a.cve);
        let facts: Vec<String> = [
            a.severity.clone(),
            a.score.as_ref().map(|s| format!("score {s}")),
            a.impact.clone(),
            a.released.as_ref().map(|d| format!("released {d}")),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !facts.is_empty() {
            println!("       {}", facts.join(", "));
        }
        match (a.exploited, a.ransomware) {
            (_, Some(true)) => {
                println!("       {RED}Known to be exploited, also by ransomware (CISA){RED:#}")
            }
            (Some(true), _) => println!("       {RED}Known to be exploited (CISA){RED:#}"),
            _ => {}
        }
        if let Some(b) = &a.fixed_in {
            println!(
                "       Install {BOLD}{}{BOLD:#} (build {b}) or any later monthly update with Windows Update.",
                kb(a.kb.as_deref().unwrap_or(""))
            );
        }
        if let Some(r) = &a.reason {
            println!("       {r}.");
        }
        println!();
    }
}

fn state_word(s: State) -> (&'static str, Style) {
    match s {
        State::Behind => ("BEHIND", RED),
        State::Failed => ("NOT READ", YELLOW),
        State::Unknown => ("UNKNOWN", YELLOW),
        State::UpToDate => ("up to date", GREEN),
    }
}

fn totals(pcs: &[Pc]) -> String {
    let n = |s: State| pcs.iter().filter(|p| p.state == s).count();
    let mut parts = Vec::new();
    for (s, word) in [
        (State::Behind, "behind"),
        (State::Failed, "not read"),
        (State::Unknown, "unknown"),
        (State::UpToDate, "up to date"),
    ] {
        if n(s) > 0 {
            parts.push(format!("{} {word}", n(s)));
        }
    }
    format!("{}: {}", plural(pcs.len(), "computer"), parts.join(", "))
}

/// At most `max` characters, with dots where it was cut.
fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(3)).collect();
    t.push_str("...");
    t
}

/// The table of several computers.
pub fn fleet(pcs: &[Pc]) {
    banner("several computers, from their facts files");
    let width = pcs
        .iter()
        .map(|p| p.name.chars().count())
        .max()
        .unwrap_or(0)
        .clamp(8, 28);
    println!(
        "  {DIM}{:<width$}  {:<10} {:>7} {:>8} {:>9} {:>8}  WINDOWS{DIM:#}",
        "COMPUTER", "ANSWER", "MISSING", "CRITICAL", "EXPLOITED", "GAP"
    );
    for p in pcs {
        let (word, style) = state_word(p.state);
        let count = |n: usize| {
            if n == 0 {
                "-".to_string()
            } else {
                n.to_string()
            }
        };
        println!(
            "  {:<width$}  {style}{word:<10}{style:#} {:>7} {:>8} {:>9} {:>8}  {}",
            cut(&p.name, width),
            count(p.missing),
            count(p.critical),
            count(p.exploited),
            p.gap_days.map_or("-".into(), |d| format!("{d} d")),
            p.windows.as_deref().unwrap_or("-"),
        );
    }
    println!();
    for p in pcs {
        let why: Vec<&String> = p
            .reason
            .iter()
            .chain(p.holds.iter().filter(|_| p.state == State::Behind))
            .collect();
        for w in why {
            println!("  {YELLOW}{}:{YELLOW:#} {w}", cut(&p.name, width));
        }
    }
    if pcs
        .iter()
        .any(|p| p.reason.is_some() || !p.holds.is_empty())
    {
        println!();
    }
    println!("  {}.", totals(pcs));
    println!();
}

pub fn fleet_markdown(pcs: &[Pc]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let _ = writeln!(s, "# PatchProof: {}\n", totals(pcs));
    let _ = writeln!(
        s,
        "| Computer | Answer | Missing | Critical | Exploited | Oldest gap | Install | Windows | Facts read | Why |\n|---|---|---|---|---|---|---|---|---|---|"
    );
    for p in pcs {
        let why: Vec<&str> = p
            .reason
            .iter()
            .chain(&p.holds)
            .map(String::as_str)
            .collect();
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            cell(&p.name),
            state_word(p.state).0.to_lowercase(),
            p.missing,
            p.critical,
            p.exploited,
            p.gap_days
                .and_then(|d| usize::try_from(d).ok())
                .map(|d| plural(d, "day"))
                .unwrap_or_default(),
            p.install.as_deref().unwrap_or(""),
            cell(p.windows.as_deref().unwrap_or("")),
            cell(day(p.facts_collected.as_deref().unwrap_or(""))),
            cell(&why.join("; ")),
        );
    }
    s
}

/// Text from a facts file or a service, safe inside a Markdown table.
fn cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '|' | '<' | '[' | '\\' | '`') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// One line about Microsoft's support for this Windows version.
fn support_line(s: &Support, colour: bool) -> String {
    let (style, text) = match s {
        Support::Supported {
            release,
            until: Some(d),
        } => (GREEN, format!("{release}: security updates until {d}")),
        Support::Supported {
            release,
            until: None,
        } => (
            GREEN,
            format!("{release}: supported, no end date announced"),
        ),
        Support::EsuOnly {
            release,
            ended,
            esu_until,
        } => (
            YELLOW,
            format!("{release}: free updates ended {ended}; ESU only, until {esu_until}"),
        ),
        Support::Ended { release, ended } => {
            (RED, format!("{release}: OUT OF SUPPORT since {ended}"))
        }
        Support::Unknown { reason } => (YELLOW, format!("unknown ({reason})")),
    };
    if colour {
        let plain = Style::new().fg_color(style.get_fg_color());
        format!("{plain}{text}{plain:#}")
    } else {
        text
    }
}

/// The whole report as Markdown, every missing CVE included, for saving or sending.
pub fn markdown(f: &Facts, a: &Assessment) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let verdict = match a.verdict {
        Verdict::UpToDate => "Up to date",
        Verdict::Behind => "Behind",
        Verdict::Unknown => "Unknown",
    };
    let _ = writeln!(s, "# PatchProof report: {verdict}\n");
    let _ = writeln!(s, "| | |\n|---|---|");
    let _ = writeln!(s, "| Computer | {} |", cell(&f.describe()));
    let _ = writeln!(
        s,
        "| Edition | {} |",
        cell(f.edition.as_deref().unwrap_or("could not read"))
    );
    let _ = writeln!(s, "| Build | {} |", a.build);
    let _ = writeln!(
        s,
        "| Product | {} |",
        a.product.as_deref().unwrap_or("not matched")
    );
    let _ = writeln!(s, "| Support | {} |", support_line(&a.support, false));
    let _ = writeln!(s, "| Facts collected | {} |", cell(&f.collected_at));
    let _ = writeln!(
        s,
        "| Data | Microsoft Security Update Guide since {}, fetched {} |",
        a.data_since, a.data_fetched
    );
    if let Some(k) = &a.kev {
        let _ = writeln!(s, "| Exploited list | {k} |");
    }
    let _ = writeln!(s, "| PatchProof | {} |\n", env!("CARGO_PKG_VERSION"));
    let c = &a.counts;
    let _ = writeln!(
        s,
        "Checked {} CVEs: {} fixed, {} missing ({} critical, {} known to be exploited, {} used by ransomware), {} could not be checked, {} with nothing to install.\n",
        c.cves,
        c.fixed,
        c.missing,
        c.critical,
        c.exploited,
        c.ransomware,
        c.unchecked,
        c.nothing_to_install
    );
    if let Some(g) = gap(a) {
        let _ = writeln!(s, "{g}\n");
    }
    for r in &a.reasons {
        let _ = writeln!(s, "- **Why unknown:** {r}");
    }
    if let (Verdict::Behind, Some(l)) = (a.verdict, &a.latest) {
        let _ = writeln!(
            s,
            "\n**Install {}** (build {}, {}) with Windows Update. It is cumulative: it includes every fix below.\n",
            kb(&l.kb),
            l.build,
            l.month
        );
        for h in &a.holds {
            let _ = writeln!(s, "- **Held back:** {}", h.reason);
        }
    }
    for m in &a.months {
        let _ = writeln!(
            s,
            "\n## {} (released {}): {} missing\n",
            m.month,
            m.released,
            m.missing.len()
        );
        let _ = writeln!(
            s,
            "| CVE | Severity | Score | Impact | Fixed in | Exploited |\n|---|---|---|---|---|---|"
        );
        for x in &m.missing {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} ({}) | {} |",
                x.cve,
                x.severity.as_deref().unwrap_or(""),
                x.score.as_deref().unwrap_or(""),
                cell(x.impact.as_deref().unwrap_or("")),
                kb(&x.kb),
                x.fixed_in,
                match (x.exploited, x.ransomware) {
                    (_, true) => "yes, by ransomware",
                    (true, _) => "yes",
                    _ => "",
                }
            );
        }
    }
    if !a.unchecked.is_empty() {
        let _ = writeln!(s, "\n## Could not be checked\n\n{}", a.unchecked.join(", "));
    }
    if !a.notes.is_empty() {
        let _ = writeln!(s, "\n## Notes\n");
        for n in &a.notes {
            let _ = writeln!(s, "- {n}");
        }
    }
    s
}

/// JSON for commands whose answer is a list.
pub fn json_list(what: &str, facts: Option<&Facts>, list: &impl Serialize) -> String {
    let mut v = serde_json::json!({
        "tool": "patchproof",
        "version": env!("CARGO_PKG_VERSION"),
    });
    if let Some(f) = facts {
        v["facts"] = serde_json::to_value(f).expect("facts serialize");
    }
    v[what] = serde_json::to_value(list).expect("the list serializes");
    serde_json::to_string_pretty(&v).expect("JSON prints")
}

#[derive(Serialize)]
pub struct Json<'a> {
    pub tool: &'static str,
    pub version: &'static str,
    pub demo: bool,
    pub facts: &'a Facts,
    pub assessment: &'a Assessment,
}

pub fn json(f: &Facts, a: &Assessment, demo: bool) -> String {
    serde_json::to_string_pretty(&Json {
        tool: "patchproof",
        version: env!("CARGO_PKG_VERSION"),
        demo,
        facts: f,
        assessment: a,
    })
    .expect("assessment serializes")
}
