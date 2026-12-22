//! Several computers at once, each from its own facts file: one line per computer, the ones
//! that need attention first.

use crate::assess::{Assessment, Verdict};
use crate::facts::Facts;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// More files than this in one run is taken for a mistake.
const MAX_FILES: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    Behind,
    /// The file, or the data for its Windows version, could not be read.
    Failed,
    Unknown,
    UpToDate,
}

#[derive(Debug, Clone, Serialize)]
pub struct Pc {
    /// The file's name without its ending: a facts file does not hold the computer's name.
    pub name: String,
    pub state: State,
    /// Why it is unknown or failed.
    pub reason: Option<String>,
    pub windows: Option<String>,
    pub missing: usize,
    pub critical: usize,
    pub exploited: usize,
    pub gap_days: Option<i64>,
    /// The update to install.
    pub install: Option<String>,
    pub holds: Vec<String>,
    pub restart_pending: Option<bool>,
    pub facts_collected: Option<String>,
    /// Counted by `--fail-on`.
    #[serde(skip)]
    pub fails: bool,
}

impl Pc {
    pub fn failed(name: String, reason: String) -> Pc {
        Pc {
            name,
            state: State::Failed,
            reason: Some(reason),
            windows: None,
            missing: 0,
            critical: 0,
            exploited: 0,
            gap_days: None,
            install: None,
            holds: vec![],
            restart_pending: None,
            facts_collected: None,
            fails: false,
        }
    }

    pub fn new(name: String, f: &Facts, a: &Assessment, fails: bool) -> Pc {
        Pc {
            name,
            state: match a.verdict {
                Verdict::Behind => State::Behind,
                Verdict::Unknown => State::Unknown,
                Verdict::UpToDate => State::UpToDate,
            },
            reason: a.reasons.first().cloned(),
            windows: Some(f.describe()),
            missing: a.counts.missing,
            critical: a.counts.critical,
            exploited: a.counts.exploited,
            gap_days: a.gap_days,
            install: a
                .latest
                .as_ref()
                .filter(|_| a.verdict == Verdict::Behind)
                .map(|l| format!("KB{}", l.kb)),
            holds: a.holds.iter().map(|h| h.reason.clone()).collect(),
            restart_pending: a.reboot_pending,
            facts_collected: Some(f.collected_at.clone()),
            fails,
        }
    }
}

/// Exploited vulnerabilities first, then the longest gap, then what could not be checked.
pub fn sort(pcs: &mut [Pc]) {
    pcs.sort_by(|a, b| {
        a.state
            .cmp(&b.state)
            .then(b.exploited.cmp(&a.exploited))
            .then(b.gap_days.cmp(&a.gap_days))
            .then(b.missing.cmp(&a.missing))
            .then(a.name.cmp(&b.name))
    });
}

/// The files to check: those named, and every .json file in the folders named.
pub fn files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in paths {
        if !p.is_dir() {
            out.push(p.clone());
            continue;
        }
        let bad = |e: std::io::Error| format!("could not read the folder {}: {e}", p.display());
        let mut found = Vec::new();
        for entry in std::fs::read_dir(p).map_err(bad)? {
            let path = entry.map_err(bad)?.path();
            let is_json = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("json"));
            if is_json && path.is_file() {
                found.push(path);
            }
        }
        if found.is_empty() {
            return Err(format!("no .json files in {}", p.display()));
        }
        found.sort();
        out.extend(found);
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|p| seen.insert(p.clone()));
    if out.len() > MAX_FILES {
        return Err(format!(
            "{} files is more than the {MAX_FILES} checked at once",
            out.len()
        ));
    }
    Ok(out)
}

pub fn name_of(path: &Path) -> String {
    let stem = path.file_stem().unwrap_or(path.as_os_str());
    kindware_core::text::plain(&stem.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_worst_comes_first() {
        let pc = |name: &str, state, exploited, gap| Pc {
            state,
            exploited,
            gap_days: gap,
            ..Pc::failed(name.into(), String::new())
        };
        let mut v = vec![
            pc("fine", State::UpToDate, 0, None),
            pc("unread", State::Failed, 0, None),
            pc("old", State::Behind, 0, Some(90)),
            pc("unsure", State::Unknown, 0, None),
            pc("attacked", State::Behind, 2, Some(14)),
            pc("newer", State::Behind, 0, Some(14)),
        ];
        sort(&mut v);
        let names: Vec<&str> = v.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            ["attacked", "old", "newer", "unread", "unsure", "fine"]
        );
    }

    #[test]
    fn folders_give_their_json_files_once() {
        let d = tempfile::tempdir().unwrap();
        for f in ["b.json", "a.JSON", "notes.txt"] {
            std::fs::write(d.path().join(f), "{}").unwrap();
        }
        let named = d.path().join("b.json");
        let got = files(&[d.path().to_path_buf(), named]).unwrap();
        let names: Vec<String> = got.iter().map(|p| name_of(p)).collect();
        assert_eq!(names, ["a", "b"]);
        let empty = tempfile::tempdir().unwrap();
        assert!(
            files(&[empty.path().to_path_buf()])
                .unwrap_err()
                .contains("no .json files")
        );
    }
}
