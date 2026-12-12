use clap::{Args, Parser, Subcommand, ValueEnum};
use patchproof::assess::{Verdict, assess};
use patchproof::data::{self, Data, Fetcher};
use patchproof::facts::{self, Facts};
use patchproof::{demo, report};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod menu;

/// Is this Windows computer missing security updates? PatchProof compares its exact build
/// with Microsoft's own fix data, CVE by CVE. Read-only: it never installs or changes
/// anything.
#[derive(Parser)]
#[command(
    name = "patchproof",
    version,
    after_help = EXIT_HELP,
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    audit: AuditArgs,
}

const EXIT_HELP: &str = "Exit codes: 0 up to date, 2 behind, 3 unknown, 1 error.
Data is kept in %LOCALAPPDATA%\\patchproof (or ~/.cache/patchproof); PATCHPROOF_DATA changes it.";

#[derive(Subcommand)]
enum Command {
    /// The interactive menu (also shown when run in a terminal with no arguments).
    Menu(UpdateArgs),
    /// Check this computer (the default when no command is given).
    Audit(AuditArgs),
    /// Download Microsoft's newest data for this computer, without checking.
    Update(UpdateArgs),
    /// Show what PatchProof reads about this computer. `--json` saves it for checking elsewhere.
    Facts {
        #[arg(long)]
        json: bool,
    },
    /// Show an example report for a made-up computer, offline.
    Demo {
        #[arg(long)]
        json: bool,
        /// List every missing CVE.
        #[arg(long)]
        all: bool,
    },
}

#[derive(Args, Clone)]
struct DataArgs {
    /// Check the computer described in this file (made by `patchproof facts --json`).
    #[arg(long, value_name = "FILE")]
    facts: Option<PathBuf>,
    /// How many months of updates to fetch (1 to 36).
    #[arg(long, default_value_t = 12, value_parser = clap::value_parser!(u32).range(1..=36))]
    months: u32,
    /// Where data is kept.
    #[arg(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,
}

#[derive(Args, Clone)]
struct AuditArgs {
    #[command(flatten)]
    data: DataArgs,
    /// Print JSON instead of a report.
    #[arg(long)]
    json: bool,
    /// List every missing CVE.
    #[arg(long)]
    all: bool,
    /// Do not go online: use the saved data only.
    #[arg(long, conflicts_with = "refresh")]
    offline: bool,
    /// Download fresh data even if the saved data is from today.
    #[arg(long)]
    refresh: bool,
    /// Exit with 2 only for missing fixes at this level: any, critical (critical or
    /// exploited) or exploited.
    #[arg(long, value_enum, default_value_t = FailOn::Any)]
    fail_on: FailOn,
    /// Also write the report to a file: .md (Markdown) or .json.
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOn {
    Any,
    Critical,
    Exploited,
}

#[derive(Args, Clone)]
struct UpdateArgs {
    #[command(flatten)]
    data: DataArgs,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // Typed with nothing else in a terminal (or double-clicked): show the menu. Scripts,
    // pipes and any option run the check directly.
    let bare = std::env::args_os().len() == 1
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal();
    let result = match cli.command {
        None if bare => menu::run(cli.audit),
        Some(Command::Menu(m)) => menu::run(AuditArgs {
            data: m.data,
            ..cli.audit
        }),
        None => audit(cli.audit),
        Some(Command::Audit(a)) => audit(a),
        Some(Command::Update(u)) => update(u),
        Some(Command::Facts { json }) => show_facts(json),
        Some(Command::Demo { json, all }) => run_demo(json, all),
    };
    match result {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            anstream::eprintln!(
                "{}error:{} {e}",
                anstyle::AnsiColor::BrightRed.on_default().bold().render(),
                anstyle::Reset.render()
            );
            ExitCode::from(1)
        }
    }
}

fn read_facts_file(path: Option<&Path>) -> Result<Facts, String> {
    let Some(p) = path else {
        return facts::collect();
    };
    let bytes = std::fs::read(p).map_err(|e| format!("could not read {}: {e}", p.display()))?;
    let text = if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8(bytes).map_err(|_| format!("{} is not a text file", p.display()))?
    };
    Facts::from_json(text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn data_dir(args: &DataArgs) -> Result<PathBuf, String> {
    args.data_dir
        .clone()
        .or_else(data::default_dir)
        .ok_or_else(|| "no folder for data: set PATCHPROOF_DATA".into())
}

/// Downloads and saves data, telling the user on stderr how it goes.
fn download(f: &Facts, args: &DataArgs, path: &Path) -> Result<Data, String> {
    let fetcher = Fetcher::new();
    let today = data::utc_date(jiff::Timestamp::now());
    let since = data::since(today, args.months);
    let mut err = std::io::stderr();
    let live = err.is_terminal();
    let what = format!(
        "Downloading Microsoft's fix data for {} since {since}",
        f.describe()
    );
    let fetched = fetcher.fetch(f, &since, |got, total| {
        if live {
            let _ = write!(std::io::stderr(), "\r{what}: {got} of {total} rows ");
        }
    });
    match &fetched {
        Ok(d) => {
            let _ = writeln!(
                err,
                "{}{what}: {} rows",
                if live { "\r" } else { "" },
                d.rows.len()
            );
        }
        Err(_) if live => {
            let _ = writeln!(err);
        }
        Err(_) => {}
    }
    let mut data = fetched?;
    match fetcher.kev(&data) {
        Ok(k) => data.kev = Some(k),
        Err(e) => {
            let _ = writeln!(
                err,
                "note: CISA's list of exploited vulnerabilities could not be loaded ({e})"
            );
        }
    }
    match fetcher.lifecycle(f) {
        Ok(l) => data.lifecycle = Some(l),
        Err(e) => {
            let _ = writeln!(
                err,
                "note: Microsoft's support end dates could not be loaded ({e})"
            );
        }
    }
    data.save(path)?;
    Ok(data)
}

fn update(u: UpdateArgs) -> Result<i32, String> {
    let f = read_facts_file(u.data.facts.as_deref())?;
    let dir = data_dir(&u.data)?;
    let path = data::cache_path(&dir, &f);
    let d = download(&f, &u.data, &path)?;
    println!(
        "Saved {} rows for {} ({}) to {}",
        d.rows.len(),
        d.products
            .first()
            .map(String::as_str)
            .unwrap_or("no product"),
        f.describe(),
        path.display()
    );
    Ok(0)
}

/// Writes the report file named by `--report`.
fn write_report(path: &Path, f: &Facts, a: &patchproof::assess::Assessment) -> Result<(), String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let text = match ext.as_deref() {
        Some("md") => report::markdown(f, a),
        Some("json") => report::json(f, a, false),
        _ => unreachable!("checked before the audit"),
    };
    std::fs::write(path, text).map_err(|e| format!("could not write {}: {e}", path.display()))
}

fn check_report_name(path: Option<&Path>) -> Result<(), String> {
    let Some(p) = path else { return Ok(()) };
    match p
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("md" | "json") => Ok(()),
        _ => Err(format!(
            "--report needs a file ending in .md or .json, not {}",
            p.display()
        )),
    }
}

fn exit_code(a: &patchproof::assess::Assessment, fail_on: FailOn) -> i32 {
    let c = &a.counts;
    // Without CISA's list, "exploited" cannot be ruled out: any gap fails.
    let kev_missing = a.kev.is_none();
    match (a.verdict, fail_on) {
        (Verdict::Behind, _) if kev_missing => 2,
        (Verdict::Behind, FailOn::Critical) if c.critical == 0 && c.exploited == 0 => 0,
        (Verdict::Behind, FailOn::Exploited) if c.exploited == 0 => 0,
        (v, _) => v.exit_code(),
    }
}

fn audit(a: AuditArgs) -> Result<i32, String> {
    check_report_name(a.report.as_deref())?;
    let f = read_facts_file(a.data.facts.as_deref())?;
    let dir = data_dir(&a.data)?;
    let path = data::cache_path(&dir, &f);
    let now = jiff::Timestamp::now();
    let saved = if path.exists() {
        Some(Data::load(&path))
    } else {
        None
    };
    // Saved data is reused if it is from today, covers the months asked for, and was
    // downloaded after Microsoft's latest release.
    let fresh_enough = matches!(&saved, Some(Ok(d))
        if d.age_days(now) == Some(0)
            && d.since <= data::since(data::utc_date(now), a.data.months)
            && d.fetched_at.parse::<jiff::Timestamp>().is_ok_and(|t| t >= patchproof::assess::latest_patch_tuesday(now)));
    let mut note = None;
    let d = if a.offline {
        match saved {
            Some(r) => r?,
            None => {
                return Err(format!(
                    "no saved data for this computer in {}; run `patchproof update` first",
                    dir.display()
                ));
            }
        }
    } else if fresh_enough && !a.refresh {
        saved.expect("checked").expect("checked")
    } else {
        match download(&f, &a.data, &path) {
            Ok(d) => d,
            Err(e) => match saved {
                Some(Ok(d)) => {
                    note = Some(format!(
                        "could not download new data ({e}); using the saved data"
                    ));
                    d
                }
                _ => return Err(e),
            },
        }
    };
    let mut result = assess(&f, &d, now);
    if let Some(n) = note {
        result.notes.insert(0, n);
    }
    if a.json {
        println!("{}", report::json(&f, &result, false));
    } else {
        report::assessment(&f, &result, a.all, false);
    }
    if let Some(p) = &a.report {
        write_report(p, &f, &result)?;
        if !a.json {
            println!("  Report saved to {}", p.display());
            println!();
        }
    }
    Ok(exit_code(&result, a.fail_on))
}

fn show_facts(json: bool) -> Result<i32, String> {
    let f = facts::collect()?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&f).map_err(|e| e.to_string())?
        );
    } else {
        report::facts(&f);
    }
    Ok(0)
}

fn run_demo(json: bool, all: bool) -> Result<i32, String> {
    let now = jiff::Timestamp::now();
    let f = demo::facts(now);
    let a = assess(&f, &demo::data(now), now);
    if json {
        println!("{}", report::json(&f, &a, true));
    } else {
        report::assessment(&f, &a, all, true);
    }
    debug_assert_eq!(a.verdict, Verdict::Behind);
    Ok(a.verdict.exit_code())
}
