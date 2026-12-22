//! A made-up computer and made-up data, to show what PatchProof's report looks like
//! without reading this computer or going online. Nothing in it is real: the CVE names
//! start with DEMO.

use crate::data::{DATA_SCHEMA, Data, Fix, Kev, Row};
use crate::facts::{Arch, Facts, Kind, Reboot};
use crate::holds::Updates;
use crate::lifecycle::{Lifecycle, Release};
use crate::version::Build;

pub fn facts(now: jiff::Timestamp) -> Facts {
    Facts {
        schema: 1,
        product_name: Some("Windows 10 Enterprise".into()),
        edition: Some("Enterprise".into()),
        display_version: Some("24H2".into()),
        kind: Kind::Client,
        arch: Arch::X64,
        build: Build([10, 0, 26100, 9711]),
        reboot: Reboot {
            servicing: Some(false),
            windows_update: Some(true),
            file_renames: Some(true),
        },
        updates: Some(Updates {
            paused_until: Some((now + jiff::SignedDuration::from_hours(24 * 14)).to_string()),
            service_disabled: Some(false),
            ..Updates::default()
        }),
        collected_at: now.to_string(),
    }
}

pub fn data(now: jiff::Timestamp) -> Data {
    let fix = |kb: &str, b: &str| Fix {
        kb: kb.into(),
        kind: "Security Update".into(),
        build: Some(format!("10.0.26100.{b}")),
        reboot: Some("Yes".into()),
        supersedes: None,
    };
    let row =
        |n: u32, month: &str, released: &str, sev: &str, impact: &str, score: &str, f: Fix| Row {
            cve: format!("DEMO-{n:04}"),
            month: month.into(),
            released: released.into(),
            severity: Some(sev.into()),
            impact: Some(impact.into()),
            score: Some(score.into()),
            action: true,
            fixes: vec![f],
        };
    let (oct, nov, dec) = (
        || fix("5000001", "9711"),
        || fix("5000002", "9974"),
        || fix("5000003", "10248"),
    );
    let rce = "Remote Code Execution";
    let eop = "Elevation of Privilege";
    let info = "Information Disclosure";
    let mut rows = vec![
        row(1, "2026-Oct", "2026-10-13", "Important", eop, "7.8", oct()),
        row(2, "2026-Oct", "2026-10-13", "Critical", rce, "8.8", oct()),
        row(3, "2026-Nov", "2026-11-10", "Critical", rce, "9.8", nov()),
        row(4, "2026-Nov", "2026-11-10", "Important", eop, "7.8", nov()),
        row(5, "2026-Nov", "2026-11-10", "Important", info, "5.5", nov()),
        row(6, "2026-Nov", "2026-11-10", "Important", eop, "7.0", nov()),
        row(7, "2026-Dec", "2026-12-08", "Critical", rce, "8.1", dec()),
        row(8, "2026-Dec", "2026-12-08", "Important", eop, "7.8", dec()),
        row(9, "2026-Dec", "2026-12-08", "Moderate", info, "4.4", dec()),
    ];
    rows.push(Row {
        cve: "ADV-DEMO-1".into(),
        fixes: vec![],
        ..rows[0].clone()
    });
    Data {
        schema: DATA_SCHEMA,
        source: "demo".into(),
        fetched_at: now.to_string(),
        since: "2026-10-01".into(),
        base: "10.0.26100.0".into(),
        arch: "x64".into(),
        kind: Kind::Client,
        products: vec!["Windows 11 Version 24H2 for x64-based Systems".into()],
        rows,
        kev: Some(Kev {
            version: "demo".into(),
            released: now.to_string(),
            cves: vec!["DEMO-0004".into()],
            ransomware: vec!["DEMO-0004".into()],
        }),
        lifecycle: Some(Lifecycle {
            source: "demo".into(),
            releases: vec![Release {
                name: "11-24h2-e".into(),
                label: "11 24H2 (E)".into(),
                eol: Some("2027-10-12".into()),
                esu: None,
            }],
        }),
    }
}
