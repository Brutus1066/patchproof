use clap::{Args, Parser, Subcommand, ValueEnum};
use kindware_core::exit;
use patchproof::assess::{Answer, Assessment, CveAnswer, Verdict, assess, check_cve};
use patchproof::data::{self, Data, Fetcher};
use patchproof::facts::{self, Arch, FACTS_SCHEMA, Facts, Kind, Reboot};
use patchproof::fleet::{self, Pc, State};
use patchproof::version::Build;
use patchproof::{demo, report};
use std::collections::HashMap;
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

const EXIT_HELP: &str = "Exit codes: 0 up to date, 1 behind, 2 unknown or could not check.
Data is kept in %LOCALAPPDATA%\\patchproof (or ~/.cache/patchproof); PATCHPROOF_DATA changes it.";

#[derive(Subcommand)]
enum Command {
    /// The interactive menu (also shown when run in a terminal with no arguments).
    Menu(UpdateArgs),
    /// Check this computer (the default when no command is given).
    Audit(AuditArgs),
    /// Is this computer safe from one CVE? Looks it up at Microsoft, however old it is.
    Cve(CveArgs),
    /// Check several computers from their facts files, the ones that need attention first.
    Fleet(FleetArgs),
    /// Download Microsoft's newest data for this computer, without checking.
    Update(UpdateArgs),
    /// Show what PatchProof reads about this computer. `--json` saves it for checking elsewhere.
    Facts {
        #[arg(long)]
        json: bool,
        /// Print a PowerShell script that saves the same facts on a computer without
        /// PatchProof.
        #[arg(long, conflicts_with = "json")]
        script: bool,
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

/// Which computer: this one, unless told otherwise.
#[derive(Args, Clone, Default)]
struct Target {
    /// Check the computer described in this file (made by `patchproof facts --json`).
    #[arg(long, value_name = "FILE")]
    facts: Option<PathBuf>,
    /// Check the build you type, such as 26100.9974 (from `winver`). Needs --edition.
    #[arg(long, value_name = "BUILD", conflicts_with = "facts", requires = "edition", value_parser = typed_build)]
    build: Option<Build>,
    /// The edition for --build.
    #[arg(long, value_enum, requires = "build")]
    edition: Option<Edition>,
    /// The processor for --build [default: x64].
    #[arg(long, value_enum, requires = "build")]
    arch: Option<ArchName>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Edition {
    Home,
    Pro,
    Enterprise,
    Education,
    Ltsc,
    IotLtsc,
    Server,
    ServerCore,
}

impl Edition {
    /// As the registry would say it: EditionID and the kind of installation.
    fn registry(self) -> (&'static str, Kind) {
        match self {
            Edition::Home => ("Core", Kind::Client),
            Edition::Pro => ("Professional", Kind::Client),
            Edition::Enterprise => ("Enterprise", Kind::Client),
            Edition::Education => ("Education", Kind::Client),
            Edition::Ltsc => ("EnterpriseS", Kind::Client),
            Edition::IotLtsc => ("IoTEnterpriseS", Kind::Client),
            Edition::Server => ("ServerStandard", Kind::Server),
            Edition::ServerCore => ("ServerStandard", Kind::ServerCore),
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ArchName {
    X64,
    Arm64,
    X86,
}

/// `26100.9974`, as winver shows it, or the full `10.0.26100.9974`.
fn typed_build(s: &str) -> Result<Build, String> {
    Build::parse(s)
        .or_else(|| Build::parse(&format!("10.0.{}", s.trim())))
        .ok_or_else(|| "a build looks like 26100.9974; `winver` shows it".into())
}

impl Target {
    fn read(&self) -> Result<Facts, String> {
        if let (Some(build), Some(edition)) = (self.build, self.edition) {
            let (id, kind) = edition.registry();
            return Ok(Facts {
                schema: FACTS_SCHEMA,
                product_name: None,
                edition: Some(id.into()),
                display_version: None,
                kind,
                arch: match self.arch {
                    None | Some(ArchName::X64) => Arch::X64,
                    Some(ArchName::Arm64) => Arch::Arm64,
                    Some(ArchName::X86) => Arch::X86,
                },
                build,
                reboot: Reboot::default(),
                updates: None,
                collected_at: jiff::Timestamp::now().to_string(),
            });
        }
        match &self.facts {
            Some(path) => read_facts_file(path)?.ok_or_else(|| {
                format!(
                    "{} is a PatchProof report, not a facts file",
                    path.display()
                )
            }),
            None => facts::collect(),
        }
    }
}

#[derive(Args, Clone)]
struct DataArgs {
    /// How many months of updates to fetch (1 to 36).
    #[arg(long, default_value_t = 12, value_parser = clap::value_parser!(u32).range(1..=36))]
    months: u32,
    /// Where data is kept.
    #[arg(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,
}

/// Whether to go online for the data.
#[derive(Args, Clone, Copy)]
struct Online {
    /// Do not go online: use the saved data only.
    #[arg(long, conflicts_with = "refresh")]
    offline: bool,
    /// Download fresh data even if the saved data is from today.
    #[arg(long)]
    refresh: bool,
}

#[derive(Args, Clone)]
struct CveArgs {
    /// Such as CVE-2026-145712; several are fine.
    #[arg(required = true, value_name = "CVE", value_parser = typed_cve)]
    cves: Vec<String>,
    #[command(flatten)]
    target: Target,
    #[command(flatten)]
    data: DataArgs,
    #[command(flatten)]
    online: Online,
    /// Print JSON instead of a report.
    #[arg(long)]
    json: bool,
}

fn typed_cve(s: &str) -> Result<String, String> {
    data::cve_number(s).ok_or_else(|| "a CVE looks like CVE-2026-145712".into())
}

#[derive(Args, Clone)]
struct FleetArgs {
    /// Facts files, or folders of them. Each file's name is shown as the computer's name.
    #[arg(required = true, value_name = "PATH")]
    paths: Vec<PathBuf>,
    #[command(flatten)]
    data: DataArgs,
    #[command(flatten)]
    online: Online,
    /// Print JSON instead of a table.
    #[arg(long)]
    json: bool,
    /// Exit with 1 only for missing fixes at this level: any, critical (critical or
    /// exploited) or exploited.
    #[arg(long, value_enum, default_value_t = FailOn::Any)]
    fail_on: FailOn,
    /// Also write the table to a file: .md (Markdown) or .json.
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,
}

#[derive(Args, Clone)]
struct AuditArgs {
    #[command(flatten)]
    target: Target,
    #[command(flatten)]
    data: DataArgs,
    #[command(flatten)]
    online: Online,
    /// Print JSON instead of a report.
    #[arg(long)]
    json: bool,
    /// List every missing CVE.
    #[arg(long)]
    all: bool,
    /// Exit with 1 only for missing fixes at this level: any, critical (critical or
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
    target: Target,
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
            target: m.target,
            data: m.data,
            ..cli.audit
        }),
        None => audit(cli.audit),
        Some(Command::Audit(a)) => audit(a),
        Some(Command::Update(u)) => update(u),
        Some(Command::Cve(c)) => cve(&c),
        Some(Command::Fleet(f)) => check_fleet(&f),
        Some(Command::Facts { script: true, .. }) => {
            print!("{}", facts::COLLECT_SCRIPT);
            Ok(exit::CLEAN)
        }
        Some(Command::Facts { json, .. }) => show_facts(json),
        Some(Command::Demo { json, all }) => run_demo(json, all),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            anstream::eprintln!(
                "{}error:{} {e}",
                anstyle::AnsiColor::BrightRed.on_default().bold().render(),
                anstyle::Reset.render()
            );
            exit::could_not_run()
        }
    }
}

/// Far more than a facts file needs.
const MAX_FACTS_BYTES: u64 = 1 << 20;

/// Reads a facts file, in whichever encoding PowerShell saved it. `None` when it is a report
/// PatchProof wrote.
fn read_facts_file(p: &Path) -> Result<Option<Facts>, String> {
    use std::io::Read;
    let bad = |e: std::io::Error| format!("could not read {}: {e}", p.display());
    let mut bytes = Vec::new();
    std::fs::File::open(p)
        .map_err(bad)?
        .take(MAX_FACTS_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(bad)?;
    if bytes.len() as u64 > MAX_FACTS_BYTES {
        return Err(format!("{} is too large for a facts file", p.display()));
    }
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
    let text = text.trim_start_matches('\u{feff}');
    let is_report =
        serde_json::from_str::<serde_json::Value>(text).is_ok_and(|v| v["tool"] == "patchproof");
    if is_report {
        return Ok(None);
    }
    Facts::from_json(text)
        .map(Some)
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

fn update(u: UpdateArgs) -> Result<u8, String> {
    let f = u.target.read()?;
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
    Ok(exit::CLEAN)
}

/// Writes the report file named by `--report`.
fn write_report(
    path: &Path,
    markdown: impl FnOnce() -> String,
    json: impl FnOnce() -> String,
) -> Result<(), String> {
    let is_json = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let text = if is_json { json() } else { markdown() };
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

fn exit_code(a: &Assessment, fail_on: FailOn) -> u8 {
    let c = &a.counts;
    // Without CISA's list, "exploited" cannot be ruled out: any gap fails.
    let kev_missing = a.kev.is_none();
    match (a.verdict, fail_on) {
        (Verdict::Behind, _) if kev_missing => exit::FINDINGS,
        (Verdict::Behind, FailOn::Critical) if c.critical == 0 && c.exploited == 0 => exit::CLEAN,
        (Verdict::Behind, FailOn::Exploited) if c.exploited == 0 => exit::CLEAN,
        (v, _) => v.exit_code(),
    }
}

/// The data for a computer: saved, or downloaded if that is not from today. Also a note if
/// a download failed and the saved data had to do.
fn data_for(f: &Facts, args: &DataArgs, online: Online) -> Result<(Data, Option<String>), String> {
    let dir = data_dir(args)?;
    let path = data::cache_path(&dir, f);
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
            && d.since <= data::since(data::utc_date(now), args.months)
            && d.fetched_at.parse::<jiff::Timestamp>().is_ok_and(|t| t >= patchproof::assess::latest_patch_tuesday(now)));
    if online.offline {
        return match saved {
            Some(r) => r.map(|d| (d, None)),
            None => Err(format!(
                "no saved data for this computer in {}; run `patchproof update` first",
                dir.display()
            )),
        };
    }
    match saved {
        Some(Ok(d)) if fresh_enough && !online.refresh => Ok((d, None)),
        saved => match (download(f, args, &path), saved) {
            (Ok(d), _) => Ok((d, None)),
            (Err(e), Some(Ok(d))) => Ok((
                d,
                Some(format!(
                    "could not download new data ({e}); using the saved data"
                )),
            )),
            (Err(e), _) => Err(e),
        },
    }
}

fn audit(a: AuditArgs) -> Result<u8, String> {
    check_report_name(a.report.as_deref())?;
    let f = a.target.read()?;
    let (d, note) = data_for(&f, &a.data, a.online)?;
    let now = jiff::Timestamp::now();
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
        write_report(
            p,
            || report::markdown(&f, &result),
            || report::json(&f, &result, false),
        )?;
        if !a.json {
            println!("  Report saved to {}", p.display());
            println!();
        }
    }
    Ok(exit_code(&result, a.fail_on))
}

/// Looks a CVE up in the data, and at Microsoft if it is not there.
fn answer(f: &Facts, d: &mut Data, cve: &str, offline: bool) -> CveAnswer {
    if let Some(a) = check_cve(f, d, cve) {
        return a;
    }
    let cannot = |reason: String| CveAnswer::cannot_tell(cve, reason);
    if offline {
        return cannot(format!(
            "The saved data, which starts at {}, has nothing about it; without --offline PatchProof asks Microsoft",
            d.since
        ));
    }
    let fetcher = Fetcher::new();
    let listed = match fetcher.add_cve(f, cve, d) {
        Err(e) => return cannot(format!("It could not be looked up: {e}")),
        Ok(None) => {
            // the list was cut down to the CVEs known before
            d.kev = fetcher.kev(d).ok();
            return check_cve(f, d, cve)
                .unwrap_or_else(|| cannot("Microsoft's answer was for another CVE".into()));
        }
        Ok(Some(products)) => products,
    };
    let reason = if listed.is_empty() {
        "Microsoft's guide does not have it. It covers Microsoft's own products only".into()
    } else {
        let more = match listed.len() {
            0..=3 => String::new(),
            n => format!(" and {} more", n - 3),
        };
        format!(
            "Microsoft lists it for {}{more}, not for this Windows version: not affected, or out of support when it was found",
            listed[..listed.len().min(3)].join(", ")
        )
    };
    CveAnswer::open(cve, Answer::NotListed, reason)
}

fn cve(c: &CveArgs) -> Result<u8, String> {
    let f = c.target.read()?;
    let (mut d, note) = data_for(&f, &c.data, c.online)?;
    if let Some(n) = note {
        eprintln!("note: {n}");
    }
    let mut answers: Vec<CveAnswer> = Vec::new();
    for cve in &c.cves {
        if !answers.iter().any(|a| a.cve == *cve) {
            answers.push(answer(&f, &mut d, cve, c.online.offline));
        }
    }
    if c.json {
        println!("{}", report::json_list("cves", Some(&f), &answers));
    } else {
        report::cves(&f, &answers);
    }
    let any = |x: Answer| answers.iter().any(|a| a.answer == x);
    Ok(if any(Answer::Missing) {
        exit::FINDINGS
    } else if any(Answer::CannotTell) || any(Answer::NotListed) {
        exit::COULD_NOT_RUN
    } else {
        exit::CLEAN
    })
}

fn check_fleet(args: &FleetArgs) -> Result<u8, String> {
    check_report_name(args.report.as_deref())?;
    let dir = data_dir(&args.data)?;
    let now = jiff::Timestamp::now();
    // computers with the same Windows version share one download
    let mut loaded: HashMap<PathBuf, Result<(Data, Option<String>), String>> = HashMap::new();
    let mut pcs: Vec<Pc> = Vec::new();
    for path in fleet::files(&args.paths)? {
        let name = fleet::name_of(&path);
        let f = match read_facts_file(&path) {
            Ok(Some(f)) => f,
            Ok(None) => continue, // a report saved next to the facts
            Err(e) => {
                pcs.push(Pc::failed(name, e));
                continue;
            }
        };
        let data = loaded
            .entry(data::cache_path(&dir, &f))
            .or_insert_with(|| data_for(&f, &args.data, args.online));
        pcs.push(match data {
            Ok((d, _)) => {
                let a = assess(&f, d, now);
                let fails = exit_code(&a, args.fail_on) == exit::FINDINGS;
                Pc::new(name, &f, &a, fails)
            }
            Err(e) => Pc::failed(name, e.clone()),
        });
    }
    if pcs.is_empty() {
        return Err("only PatchProof reports there, no facts files".into());
    }
    for (_, note) in loaded.values().flatten() {
        if let Some(n) = note {
            eprintln!("note: {n}");
        }
    }
    fleet::sort(&mut pcs);
    if args.json {
        println!("{}", report::json_list("computers", None, &pcs));
    } else {
        report::fleet(&pcs);
    }
    if let Some(p) = &args.report {
        write_report(
            p,
            || report::fleet_markdown(&pcs),
            || report::json_list("computers", None, &pcs),
        )?;
        if !args.json {
            println!("  Report saved to {}", p.display());
            println!();
        }
    }
    Ok(if pcs.iter().any(|p| p.fails) {
        exit::FINDINGS
    } else if pcs
        .iter()
        .any(|p| matches!(p.state, State::Failed | State::Unknown))
    {
        exit::COULD_NOT_RUN
    } else {
        exit::CLEAN
    })
}

fn show_facts(json: bool) -> Result<u8, String> {
    let f = facts::collect()?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&f).map_err(|e| e.to_string())?
        );
    } else {
        report::facts(&f);
    }
    Ok(exit::CLEAN)
}

fn run_demo(json: bool, all: bool) -> Result<u8, String> {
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
