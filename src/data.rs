//! Microsoft's own fix data for one Windows version, from the public Security Update Guide
//! API (no key needed), plus CISA's list of vulnerabilities known to be exploited.
//!
//! Only the rows for this computer's product are fetched: Windows version (base build),
//! architecture and kind (client, server or Server Core), over the last N months. They are
//! kept in a small file so later checks can work offline.

use crate::facts::{Facts, Kind};
use crate::lifecycle::{Lifecycle, Release};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DATA_SCHEMA: u32 = 1;
pub const MSRC_URL: &str = "https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct";
pub const EOL_URL: &str = "https://endoflife.date/api/v1/products";
pub const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const PAGE: usize = 500;
/// 100 pages of 500 rows: far more than any Windows version has in three years.
const MAX_PAGES: usize = 100;
const MAX_PAGE_BYTES: u64 = 16 << 20;
const MAX_KEV_BYTES: u64 = 32 << 20;

/// One fix Microsoft lists for a CVE: a KB and the build that contains it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fix {
    pub kb: String,
    /// "Security Update", "Security Hotpatch Update" and the like.
    pub kind: String,
    /// The build that has the fix, as Microsoft wrote it. Not always a build number.
    pub build: Option<String>,
    pub reboot: Option<String>,
    pub supersedes: Option<String>,
}

impl Fix {
    pub fn is_hotpatch(&self) -> bool {
        self.kind.to_ascii_lowercase().contains("hotpatch")
    }
}

/// One CVE as it applies to this product.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub cve: String,
    /// The update month, like "2026-Dec".
    pub month: String,
    /// The date it was released (YYYY-MM-DD).
    pub released: String,
    pub severity: Option<String>,
    pub impact: Option<String>,
    pub score: Option<String>,
    /// False when Microsoft fixed it on its side and nothing needs installing.
    pub action: bool,
    pub fixes: Vec<Fix>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kev {
    pub version: String,
    pub released: String,
    /// Only the CVEs that are also in this data.
    pub cves: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Data {
    pub schema: u32,
    pub source: String,
    pub fetched_at: String,
    /// Rows released on or after this date (YYYY-MM-DD).
    pub since: String,
    /// Base version, like 10.0.26100.0.
    pub base: String,
    /// Architecture as Microsoft writes it: x64, ARM or x86.
    pub arch: String,
    pub kind: Kind,
    /// The products the rows are for. Exactly one is expected.
    pub products: Vec<String>,
    pub rows: Vec<Row>,
    pub kev: Option<Kev>,
    /// Support end dates for this Windows build (missing in files saved before they existed).
    #[serde(default)]
    pub lifecycle: Option<Lifecycle>,
}

/// Where the data for a computer is kept.
pub fn cache_path(dir: &Path, facts: &Facts) -> PathBuf {
    let [a, b, c] = facts.build.branch();
    let kind = match facts.kind {
        Kind::Client => "client",
        Kind::Server => "server",
        Kind::ServerCore => "server-core",
    };
    dir.join(format!(
        "msrc-{a}.{b}.{c}-{}-{kind}.json",
        facts.arch.msrc().to_ascii_lowercase()
    ))
}

/// The folder for saved data: PATCHPROOF_DATA, else the user's local app data or cache.
pub fn default_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("PATCHPROOF_DATA").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d));
    }
    if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("patchproof"))
    } else if let Some(d) = std::env::var_os("XDG_CACHE_HOME").filter(|d| !d.is_empty()) {
        Some(PathBuf::from(d).join("patchproof"))
    } else {
        std::env::var_os("HOME").map(|d| PathBuf::from(d).join(".cache").join("patchproof"))
    }
}

impl Data {
    pub fn load(path: &Path) -> Result<Data, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?;
        let data: Data = serde_json::from_str(&text).map_err(|e| {
            format!(
                "{} is damaged or not PatchProof data ({e}); run `patchproof update`",
                path.display()
            )
        })?;
        if data.schema != DATA_SCHEMA {
            return Err(format!(
                "{} was saved by another PatchProof version; run `patchproof update`",
                path.display()
            ));
        }
        Ok(data)
    }

    /// Writes to a temporary file first, so a failed write never leaves half a file.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("could not create {}: {e}", dir.display()))?;
        }
        let tmp = path.with_extension("json.part");
        let text = serde_json::to_string(self).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, text)
            .map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("could not write {}: {e}", path.display()))
    }

    /// How old the data is, in whole days. `None` if the time cannot be read.
    pub fn age_days(&self, now: jiff::Timestamp) -> Option<i64> {
        let then: jiff::Timestamp = self.fetched_at.parse().ok()?;
        Some(now.duration_since(then).as_secs().max(0) / 86_400)
    }
}

fn text(v: &Value, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Turns one row of the API's answer into a [`Row`]. `None` if it has no CVE or month.
pub fn parse_row(v: &Value) -> Option<(String, Row)> {
    let product = text(v, "product")?;
    let fixes = v
        .get("kbArticles")
        .and_then(Value::as_array)
        .map(|kbs| {
            kbs.iter()
                .filter_map(|k| {
                    let build = text(k, "fixedBuildNumber");
                    let kb = text(k, "articleName");
                    if kb.is_none() && build.is_none() {
                        return None;
                    }
                    Some(Fix {
                        kb: kb.unwrap_or_default(),
                        kind: text(k, "downloadName").unwrap_or_default(),
                        build,
                        reboot: text(k, "rebootRequired"),
                        supersedes: text(k, "supercedence"),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let released = text(v, "releaseDate").unwrap_or_default();
    Some((
        product,
        Row {
            cve: text(v, "cveNumber")?,
            month: text(v, "releaseNumber")?,
            released: released.get(..10).unwrap_or(&released).to_string(),
            severity: text(v, "severity"),
            impact: text(v, "impact"),
            score: text(v, "baseScore"),
            action: v
                .get("customerActionRequired")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            fixes,
        },
    ))
}

/// The API filter for one computer's product since a date.
pub fn filter(facts: &Facts, since: &str) -> String {
    let kind = match facts.kind {
        Kind::Client => "startswith(product,'Windows 1')".to_string(),
        Kind::Server => {
            "startswith(product,'Windows Server') and not endswith(product,'(Server Core installation)')".to_string()
        }
        Kind::ServerCore => "endswith(product,'(Server Core installation)')".to_string(),
    };
    format!(
        "baseProductVersion eq '{}' and architecture eq '{}' and {kind} and releaseDate ge {since}T00:00:00Z",
        facts.build.base(),
        facts.arch.msrc()
    )
}

/// Today's date in UTC.
pub fn utc_date(now: jiff::Timestamp) -> jiff::civil::Date {
    jiff::tz::TimeZone::UTC.to_datetime(now).date()
}

/// The first day of the month `months` months before `today`.
pub fn since(today: jiff::civil::Date, months: u32) -> String {
    let d = today
        .checked_sub(jiff::Span::new().months(i64::from(months)))
        .unwrap_or(today)
        .first_of_month();
    d.to_string()
}

pub struct Fetcher {
    agent: ureq::Agent,
    pub msrc_url: String,
    pub kev_url: String,
    pub eol_url: String,
}

impl Default for Fetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl Fetcher {
    pub fn new() -> Fetcher {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_global(Some(Duration::from_secs(120)))
            // No link in it: CISA's server answers 403 to user agents that have one.
            .user_agent(concat!("patchproof/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        // For tests: point PatchProof at a local copy of the services.
        let pick = |var: &str, default: &str| {
            std::env::var(var)
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or(default.into())
        };
        Fetcher {
            agent,
            msrc_url: pick("PATCHPROOF_MSRC_URL", MSRC_URL),
            kev_url: pick("PATCHPROOF_KEV_URL", KEV_URL),
            eol_url: pick("PATCHPROOF_EOL_URL", EOL_URL),
        }
    }

    fn get_json(&self, url: &str, query: &[(&str, &str)], limit: u64) -> Result<Value, String> {
        let mut req = self.agent.get(url).header("Accept", "application/json");
        for (k, v) in query {
            req = req.query(*k, *v);
        }
        let host = url.split('/').nth(2).unwrap_or(url);
        let resp = req.call().map_err(|e| match e {
            ureq::Error::Timeout(_) => format!("{host} did not answer in time"),
            ureq::Error::HostNotFound => format!("could not find {host}: is this computer online?"),
            other => format!("could not reach {host}: {other}"),
        })?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(format!("{host} answered HTTP {status}"));
        }
        let mut body = Vec::new();
        resp.into_body()
            .into_reader()
            .take(limit + 1)
            .read_to_end(&mut body)
            .map_err(|e| format!("the answer from {host} was cut off: {e}"))?;
        if body.len() as u64 > limit {
            return Err(format!(
                "the answer from {host} is larger than {} MB",
                limit >> 20
            ));
        }
        serde_json::from_slice(&body).map_err(|_| format!("{host} did not answer with JSON"))
    }

    /// Downloads every row for this computer's product since `since`, page by page.
    /// `progress` gets the rows received so far and the total Microsoft reports.
    pub fn fetch(
        &self,
        facts: &Facts,
        since: &str,
        mut progress: impl FnMut(usize, u64),
    ) -> Result<Data, String> {
        let filter = filter(facts, since);
        let mut rows: Vec<Row> = Vec::new();
        let mut products: Vec<String> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut total = None;
        for page in 0..MAX_PAGES {
            let skip = (page * PAGE).to_string();
            let top = PAGE.to_string();
            let doc = self.get_json(
                &self.msrc_url,
                &[
                    ("$filter", &filter),
                    ("$orderby", "id"),
                    ("$count", "true"),
                    ("$top", &top),
                    ("$skip", &skip),
                ],
                MAX_PAGE_BYTES,
            )?;
            let count = doc.get("@odata.count").and_then(Value::as_u64);
            let values = doc
                .get("value")
                .and_then(Value::as_array)
                .ok_or("Microsoft's answer has no list of updates")?;
            if total.is_none() {
                total = count;
            }
            for v in values {
                let Some((product, row)) = parse_row(v) else {
                    continue;
                };
                if seen.insert((product.clone(), row.cve.clone(), row.month.clone())) {
                    if !products.contains(&product) {
                        products.push(product);
                    }
                    rows.push(row);
                }
            }
            progress(rows.len(), total.unwrap_or(0));
            if values.len() < PAGE {
                break;
            }
            if page + 1 == MAX_PAGES {
                return Err(format!(
                    "Microsoft listed more than {} rows; stopped to stay bounded",
                    MAX_PAGES * PAGE
                ));
            }
        }
        let Some(t) = total else {
            return Err("Microsoft's answer did not say how many rows there are, so a complete download cannot be confirmed".into());
        };
        if (rows.len() as u64) < t {
            return Err(format!(
                "Microsoft reported {t} rows but sent {}; the list changed while downloading, try again",
                rows.len()
            ));
        }
        Ok(Data {
            schema: DATA_SCHEMA,
            source: self.msrc_url.clone(),
            fetched_at: jiff::Timestamp::now().to_string(),
            since: since.to_string(),
            base: facts.build.base(),
            arch: facts.arch.msrc().to_string(),
            kind: facts.kind,
            products,
            rows,
            kev: None,
            lifecycle: None,
        })
    }

    /// The support dates of every Windows release with this computer's build number.
    pub fn lifecycle(&self, facts: &Facts) -> Result<Lifecycle, String> {
        let product = match facts.kind {
            Kind::Client => "windows",
            Kind::Server | Kind::ServerCore => "windows-server",
        };
        let url = format!("{}/{product}/", self.eol_url.trim_end_matches('/'));
        let doc = self.get_json(&url, &[], 4 << 20)?;
        let list = doc
            .pointer("/result/releases")
            .and_then(Value::as_array)
            .ok_or("the lifecycle data has no list of releases")?;
        let [a, b, c] = facts.build.branch();
        let want = format!("{a}.{b}.{c}");
        let releases = list
            .iter()
            .filter(|r| r.pointer("/latest/name").and_then(Value::as_str) == Some(want.as_str()))
            .filter_map(|r| {
                Some(Release {
                    name: text(r, "name")?,
                    label: text(r, "label")?,
                    eol: text(r, "eolFrom"),
                    esu: text(r, "eoesFrom"),
                })
            })
            .collect();
        Ok(Lifecycle {
            source: url,
            releases,
        })
    }

    /// CISA's list, cut down to the CVEs in `data`.
    pub fn kev(&self, data: &Data) -> Result<Kev, String> {
        let doc = self.get_json(&self.kev_url, &[], MAX_KEV_BYTES)?;
        let list = doc
            .get("vulnerabilities")
            .and_then(Value::as_array)
            .ok_or("CISA's list has no vulnerabilities")?;
        let ours: std::collections::HashSet<&str> =
            data.rows.iter().map(|r| r.cve.as_str()).collect();
        let mut cves: Vec<String> = list
            .iter()
            .filter_map(|v| text(v, "cveID"))
            .filter(|c| ours.contains(c.as_str()))
            .collect();
        cves.sort();
        cves.dedup();
        Ok(Kev {
            version: text(&doc, "catalogVersion").unwrap_or_default(),
            released: text(&doc, "dateReleased").unwrap_or_default(),
            cves,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_a_real_shaped_row() {
        let v = json!({
            "releaseDate": "2026-12-10T08:00:00-08:00", "releaseNumber": "2026-Dec",
            "product": "Windows 11 Version 26H2 for x64-based Systems", "cveNumber": "CVE-2026-145712",
            "severity": "Important", "impact": "Elevation of Privilege", "baseScore": "7.8",
            "customerActionRequired": true,
            "kbArticles": [
                {"articleName": "5135566", "downloadName": "Security Update", "supercedence": "5132061",
                 "rebootRequired": "Yes", "fixedBuildNumber": "10.0.26300.10248"},
                {"articleName": "5135659", "downloadName": "Security Hotpatch Update", "rebootRequired": "No",
                 "fixedBuildNumber": "10.0.26300.10185"},
                {"downloadName": "Security Update", "fixedBuildNumber": "10.0.26300.1"},
                {"downloadName": "no article name and no build: skipped"}
            ]
        });
        let (product, row) = parse_row(&v).unwrap();
        assert_eq!(product, "Windows 11 Version 26H2 for x64-based Systems");
        assert_eq!(row.month, "2026-Dec");
        assert_eq!(row.released, "2026-12-10");
        assert_eq!(row.fixes.len(), 3);
        // a build without a KB number is kept
        assert_eq!(row.fixes[2].kb, "");
        assert!(!row.fixes[0].is_hotpatch() && row.fixes[1].is_hotpatch());
        assert_eq!(row.fixes[0].supersedes.as_deref(), Some("5132061"));
        assert!(row.action);
        assert!(parse_row(&json!({"product": "x", "releaseNumber": "2026-Dec"})).is_none());
    }

    #[test]
    fn months_back_starts_on_the_first() {
        let d = jiff::civil::date(2026, 12, 12);
        assert_eq!(since(d, 12), "2025-12-01");
        assert_eq!(since(d, 1), "2026-11-01");
        assert_eq!(since(jiff::civil::date(2026, 3, 31), 1), "2026-02-01");
    }
}
