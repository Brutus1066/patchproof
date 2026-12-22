//! The interactive menu: numbered choices, one line of input each. It needs no special
//! terminal support, so it works the same in PowerShell, cmd and any Linux shell.

use crate::{
    AuditArgs, CveArgs, FailOn, FleetArgs, UpdateArgs, audit, check_fleet, cve, run_demo,
    show_facts, update,
};
use anstream::{print, println};
use anstyle::{AnsiColor, Style};
use patchproof::data::cve_number;
use patchproof::facts;
use patchproof::report;
use std::io::{BufRead, Write};
use std::path::PathBuf;

const KEY: Style = AnsiColor::BrightCyan.on_default().bold();
const DIM: Style = Style::new().dimmed();
const RED: Style = AnsiColor::BrightRed.on_default().bold();

/// The file option 6 writes, in the current folder.
const FACTS_FILE: &str = "patchproof-facts.json";

#[derive(Clone, Copy)]
enum Choice {
    Check,
    CheckAll,
    Cve,
    Report,
    Refresh,
    Facts,
    Save,
    File,
    Fleet,
    Demo,
}

fn items() -> Vec<(Choice, &'static str)> {
    let mut v = Vec::new();
    // Only Windows can be checked directly; elsewhere the menu offers saved facts files.
    if cfg!(windows) {
        v.extend([
            (Choice::Check, "Check this computer"),
            (Choice::CheckAll, "Check and list every missing CVE"),
            (Choice::Cve, "Is this computer safe from one CVE?"),
            (
                Choice::Report,
                "Check and save a report file to send or keep",
            ),
            (Choice::Refresh, "Download the newest data"),
            (Choice::Facts, "Show what is read about this computer"),
            (
                Choice::Save,
                "Save this computer's facts to check it elsewhere",
            ),
        ]);
    }
    v.extend([
        (Choice::File, "Check a saved facts file from a Windows PC"),
        (
            Choice::Fleet,
            "Check a folder of facts files, several PCs at once",
        ),
        (Choice::Demo, "Demo with a made-up computer (offline)"),
    ]);
    v
}

/// One line from the user; `None` at end of input.
fn ask(prompt: &str) -> Option<String> {
    print!("  {KEY}{prompt}{KEY:#} ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim().to_string()),
    }
}

fn save_facts() -> Result<(), String> {
    let f = facts::collect()?;
    let text = serde_json::to_string_pretty(&f).map_err(|e| e.to_string())?;
    // Never overwrite a file that is already there.
    let mut file = std::fs::File::create_new(FACTS_FILE)
        .map_err(|e| format!("could not create {FACTS_FILE}: {e}"))?;
    writeln!(file, "{text}").map_err(|e| format!("could not write {FACTS_FILE}: {e}"))?;
    let shown = std::path::absolute(FACTS_FILE).unwrap_or_else(|_| PathBuf::from(FACTS_FILE));
    println!("  Saved to {}", shown.display());
    Ok(())
}

pub fn run(base: AuditArgs) -> Result<u8, String> {
    let items = items();
    report::banner("read-only Windows update check");
    loop {
        for (i, (_, text)) in items.iter().enumerate() {
            println!("   {KEY}[{}]{KEY:#} {text}", i + 1);
        }
        println!("   {KEY}[q]{KEY:#} Quit");
        println!();
        let Some(answer) = ask("choose >") else { break };
        if answer.eq_ignore_ascii_case("q") {
            break;
        }
        let picked = answer
            .parse::<usize>()
            .ok()
            .and_then(|n| items.get(n.checked_sub(1)?));
        let Some(&(choice, _)) = picked else {
            println!("  {DIM}Type a number from the list, or q.{DIM:#}\n");
            continue;
        };
        let mut args = base.clone();
        let done = match choice {
            Choice::Check => audit(args).map(drop),
            Choice::CheckAll => {
                args.all = true;
                audit(args).map(drop)
            }
            Choice::Report => {
                let day = patchproof::data::utc_date(jiff::Timestamp::now());
                let name = format!("patchproof-report-{day}.md");
                args.report =
                    Some(std::path::absolute(&name).unwrap_or_else(|_| PathBuf::from(name)));
                audit(args).map(drop)
            }
            Choice::Refresh => update(UpdateArgs {
                target: args.target,
                data: args.data,
            })
            .map(drop),
            Choice::Cve => {
                let Some(typed) = ask("CVE >") else { break };
                match cve_number(&typed) {
                    Some(number) => cve(&CveArgs {
                        cves: vec![number],
                        target: args.target,
                        data: args.data,
                        online: args.online,
                        json: false,
                    })
                    .map(drop),
                    None => Err("a CVE looks like CVE-2026-145712".into()),
                }
            }
            Choice::Fleet => {
                let Some(path) = ask("folder >") else { break };
                let path = path.trim_matches('"');
                if path.is_empty() {
                    continue;
                }
                check_fleet(&FleetArgs {
                    paths: vec![PathBuf::from(path)],
                    data: args.data,
                    online: args.online,
                    json: false,
                    fail_on: FailOn::Any,
                    report: None,
                })
                .map(drop)
            }
            Choice::Facts => show_facts(false).map(drop),
            Choice::Save => save_facts(),
            Choice::File => {
                let Some(path) = ask("facts file >") else {
                    break;
                };
                // Explorer's "Copy as path" puts quotes around it.
                let path = path.trim_matches('"');
                if path.is_empty() {
                    continue;
                }
                args.target.facts = Some(PathBuf::from(path));
                audit(args).map(drop)
            }
            Choice::Demo => run_demo(false, false).map(drop),
        };
        if let Err(e) = done {
            println!("  {RED}error:{RED:#} {e}");
        }
        println!();
    }
    println!();
    Ok(0)
}
