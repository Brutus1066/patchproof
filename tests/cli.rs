//! End-to-end tests: the real binary against a local stand-in for Microsoft's and CISA's
//! services. Nothing here goes online.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

/// What the stand-in server got: path and query, one entry per request.
type Log = Arc<Mutex<Vec<String>>>;
type Handler = dyn Fn(&str, &str) -> (u16, String) + Send + Sync;

struct Server {
    url: String,
    log: Log,
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1
            }
            c => {
                out.push(c);
                i += 1
            }
        }
    }
    String::from_utf8(out).unwrap()
}

fn param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (decode(k) == name).then(|| decode(v))
    })
}

fn serve(handler: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let log: Log = Arc::default();
    let handler: Arc<Handler> = Arc::new(handler);
    let l2 = log.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let (log, handler) = (l2.clone(), handler.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                if reader.read_line(&mut first).is_err() {
                    return;
                }
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                }
                let target = first.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                log.lock().unwrap().push(target.clone());
                let (status, body) = handler(path, query);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                // Close gently: on Windows, dropping a socket at once can cut off the
                // end of a large reply.
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let _ = std::io::copy(&mut reader, &mut std::io::sink());
            });
        }
    });
    Server { url, log }
}

fn row(n: usize, month: &str, released: &str, build: &str, severity: &str) -> Value {
    json!({
        "id": format!("id-{n:06}"), "releaseNumber": month, "releaseDate": format!("{released}T08:00:00-08:00"),
        "product": "Windows 11 Version 24H2 for x64-based Systems", "cveNumber": format!("CVE-2026-{n}"),
        "severity": severity, "impact": "Remote Code Execution", "baseScore": "8.8", "customerActionRequired": true,
        "kbArticles": [{"articleName": if build.ends_with("9974") { "5132061" } else { "5127648" },
                        "downloadName": "Security Update", "rebootRequired": "Yes", "fixedBuildNumber": build}]
    })
}

/// `n` rows: the first `nov` fixed in November's 9974, the rest in October's 9711.
fn rows(n: usize, nov: usize) -> Vec<Value> {
    (0..n)
        .map(|i| {
            if i < nov {
                row(
                    i,
                    "2026-Nov",
                    "2026-11-10",
                    "10.0.26100.9974",
                    if i == 0 { "Critical" } else { "Important" },
                )
            } else {
                row(i, "2026-Oct", "2026-10-13", "10.0.26100.9711", "Important")
            }
        })
        .collect()
}

fn page(all: &[Value], query: &str) -> (u16, String) {
    let skip: usize = param(query, "$skip")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let top: usize = param(query, "$top")
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let part: Vec<Value> = all.iter().skip(skip).take(top).cloned().collect();
    (
        200,
        json!({"@odata.count": all.len(), "value": part}).to_string(),
    )
}

fn kev() -> (u16, String) {
    (
        200,
        json!({"catalogVersion": "2026.12.11", "dateReleased": "2026-12-11T20:18:40Z", "count": 2,
                 "vulnerabilities": [{"cveID": "CVE-2026-1"}, {"cveID": "CVE-1999-0001"}]})
        .to_string(),
    )
}

/// Real lifecycle entries for build 26100, in endoflife.date's shape.
fn eol() -> (u16, String) {
    let rel = |name: &str, label: &str, eol: &str, build: &str| json!({"name": name, "label": label, "eolFrom": eol, "eoesFrom": null, "latest": {"name": build}});
    (
        200,
        json!({"result": {"releases": [
            rel("11-25h2-w", "11 25H2 (W)", "2027-10-12", "10.0.26200"),
            rel("11-24h2-e", "11 24H2 (E)", "2027-10-12", "10.0.26100"),
            rel("11-24h2-w", "11 24H2 (W)", "2026-10-13", "10.0.26100"),
        ]}})
        .to_string(),
    )
}

/// A Microsoft, CISA and lifecycle stand-in that serves `all`.
fn services(all: Vec<Value>) -> Server {
    serve(move |path, query| match path {
        "/msrc" => page(&all, query),
        "/kev" => kev(),
        "/eol/windows/" => eol(),
        _ => (404, "{}".into()),
    })
}

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Env {
        Env {
            dir: tempfile::tempdir().unwrap(),
        }
    }
    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }
    fn facts(&self, ubr: u32) -> PathBuf {
        let p = self.dir.path().join(format!("facts-{ubr}.json"));
        std::fs::write(&p, facts_json(ubr)).unwrap();
        p
    }
    fn run(&self, server: &Server, args: &[&str]) -> (i32, String, String) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_patchproof"));
        cmd.args(args);
        // `facts` and `demo` keep no data
        if !matches!(args.first(), Some(&"facts" | &"demo")) {
            cmd.arg("--data-dir").arg(self.data());
        }
        let out = cmd
            .env("PATCHPROOF_MSRC_URL", format!("{}/msrc", server.url))
            .env("PATCHPROOF_KEV_URL", format!("{}/kev", server.url))
            .env("PATCHPROOF_EOL_URL", format!("{}/eol", server.url))
            .env("NO_COLOR", "1")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .output()
            .unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }
}

fn facts_json(ubr: u32) -> String {
    json!({"schema": 1, "product_name": "Windows 10 Enterprise", "edition": "Enterprise", "display_version": "24H2",
           "kind": "client", "arch": "x64", "build": format!("10.0.26100.{ubr}"),
           "reboot": {"servicing": false, "windows_update": false, "file_renames": false},
           "collected_at": "2026-12-12T00:00:00Z"})
    .to_string()
}

fn audit_json(env: &Env, server: &Server, facts: &Path, extra: &[&str]) -> (i32, Value) {
    let mut args = vec!["audit", "--json", "--facts", facts.to_str().unwrap()];
    args.extend_from_slice(extra);
    let (code, out, err) = env.run(server, &args);
    let v = serde_json::from_str(&out)
        .unwrap_or_else(|_| panic!("not JSON (exit {code}): {out}\n{err}"));
    (code, v)
}

#[test]
fn up_to_date_report_and_exit_0() {
    let (env, server) = (Env::new(), services(rows(10, 4)));
    let (code, out, err) = env.run(&server, &["--facts", env.facts(9974).to_str().unwrap()]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("UP TO DATE"), "{out}");
    assert!(
        out.contains("Windows 11 24H2 (build 26100.9974), x64"),
        "{out}"
    );
    assert!(out.contains("Checked 10 CVEs: 10 fixed."), "{out}");
    assert!(out.contains("CISA KEV 2026.12.11"), "{out}");
    assert!(
        out.contains(
            "Support    Windows 11 24H2 Enterprise and Education: security updates until 2027-10-12"
        ),
        "{out}"
    );
    assert!(err.contains("10 rows"), "{err}");
    assert!(!out.contains('\u{1b}'), "colours with NO_COLOR: {out:?}");
}

#[test]
fn behind_lists_the_missing_cves_and_exit_2() {
    let (env, server) = (Env::new(), services(rows(10, 4)));
    let (code, v) = audit_json(&env, &server, &env.facts(9711), &[]);
    assert_eq!(code, 2);
    let a = &v["assessment"];
    assert_eq!(a["verdict"], "behind");
    assert_eq!(a["counts"]["missing"], 4);
    assert_eq!(a["counts"]["fixed"], 6);
    assert_eq!(a["counts"]["critical"], 1);
    assert_eq!(a["counts"]["exploited"], 1);
    assert_eq!(a["latest"]["kb"], "5132061");
    let missing = &a["months"][0]["missing"];
    assert_eq!(missing[0]["cve"], "CVE-2026-1");
    assert_eq!(missing[0]["exploited"], true);
    assert_eq!(v["facts"]["build"], "10.0.26100.9711");

    let (code, out, _) = env.run(
        &server,
        &["--facts", env.facts(9711).to_str().unwrap(), "--offline"],
    );
    assert_eq!(code, 2);
    assert!(
        out.contains("BEHIND")
            && out.contains("missing the fixes for 4 CVEs (1 critical, 1 known to be exploited)"),
        "{out}"
    );
    assert!(
        out.contains(
            "KB5132061 (build 10.0.26100.9974, 2026-Nov) with Windows Update. It needs a restart."
        ),
        "{out}"
    );
    assert!(out.contains("EXPLOITED"), "{out}");
}

#[test]
fn every_page_is_fetched_with_the_right_filter() {
    let (env, server) = (Env::new(), services(rows(1203, 3)));
    let (code, v) = audit_json(&env, &server, &env.facts(9974), &[]);
    assert_eq!(code, 0);
    assert_eq!(v["assessment"]["counts"]["cves"], 1203);
    let log = server.log.lock().unwrap().clone();
    let msrc: Vec<&String> = log.iter().filter(|l| l.starts_with("/msrc")).collect();
    assert_eq!(msrc.len(), 3, "{log:?}");
    let skips: Vec<String> = msrc
        .iter()
        .map(|l| param(l.split_once('?').unwrap().1, "$skip").unwrap())
        .collect();
    assert_eq!(skips, ["0", "500", "1000"]);
    let q = msrc[0].split_once('?').unwrap().1;
    let filter = param(q, "$filter").unwrap();
    assert!(filter.starts_with("baseProductVersion eq '10.0.26100.0' and architecture eq 'x64' and startswith(product,'Windows 1') and releaseDate ge "), "{filter}");
    assert_eq!(param(q, "$orderby").unwrap(), "id");
}

#[test]
fn a_short_download_is_refused_and_nothing_is_saved() {
    let env = Env::new();
    let all = rows(600, 3);
    let server = serve(move |path, query| match path {
        // claims 600 rows, but the second page is empty
        "/msrc" if param(query, "$skip").as_deref() == Some("500") => {
            (200, json!({"@odata.count": 600, "value": []}).to_string())
        }
        "/msrc" => page(&all, query),
        _ => kev(),
    });
    let (code, _, err) = env.run(&server, &["--facts", env.facts(9974).to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("reported 600 rows but sent 500"), "{err}");
    assert!(!env.data().exists() || std::fs::read_dir(env.data()).unwrap().next().is_none());
}

#[test]
fn server_errors_fall_back_to_saved_data() {
    let env = Env::new();
    let facts = env.facts(9974);
    let broken = serve(|_, _| (500, "oops".into()));
    let (code, _, err) = env.run(&broken, &["--facts", facts.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("answered HTTP 500"), "{err}");

    let good = services(rows(10, 4));
    assert_eq!(
        env.run(&good, &["update", "--facts", facts.to_str().unwrap()])
            .0,
        0
    );
    let (code, v) = audit_json(&env, &broken, &facts, &["--refresh"]);
    assert_eq!(code, 0);
    let notes = v["assessment"]["notes"].as_array().unwrap();
    assert!(
        notes[0]
            .as_str()
            .unwrap()
            .contains("could not download new data")
            && notes[0].as_str().unwrap().contains("using the saved data"),
        "{notes:?}"
    );
}

#[test]
fn not_json_is_an_error() {
    let env = Env::new();
    let server = serve(|_, _| (200, "<html>maintenance</html>".into()));
    let (code, _, err) = env.run(&server, &["--facts", env.facts(9974).to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("did not answer with JSON"), "{err}");
}

#[test]
fn offline_uses_saved_data_only() {
    let (env, server) = (Env::new(), services(rows(10, 4)));
    let facts = env.facts(9974);
    let (code, _, err) = env.run(&server, &["--facts", facts.to_str().unwrap(), "--offline"]);
    assert_eq!(code, 1);
    assert!(err.contains("no saved data for this computer"), "{err}");
    assert!(server.log.lock().unwrap().is_empty());

    assert_eq!(
        env.run(&server, &["update", "--facts", facts.to_str().unwrap()])
            .0,
        0
    );
    let before = server.log.lock().unwrap().len();
    assert_eq!(
        env.run(&server, &["--facts", facts.to_str().unwrap(), "--offline"])
            .0,
        0
    );
    // data from today is reused without --offline as well
    assert_eq!(env.run(&server, &["--facts", facts.to_str().unwrap()]).0, 0);
    assert_eq!(server.log.lock().unwrap().len(), before);
    // --refresh downloads again
    assert_eq!(
        env.run(&server, &["--facts", facts.to_str().unwrap(), "--refresh"])
            .0,
        0
    );
    assert!(server.log.lock().unwrap().len() > before);
}

fn saved_file(env: &Env) -> PathBuf {
    env.data().join("msrc-10.0.26100-x64-client.json")
}

#[test]
fn stale_data_cannot_prove_up_to_date() {
    let (env, server) = (Env::new(), services(rows(10, 4)));
    let facts = env.facts(9974);
    let (code, out, _) = env.run(&server, &["update", "--facts", facts.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(
        out.contains("Saved 10 rows for Windows 11 Version 24H2 for x64-based Systems"),
        "{out}"
    );
    let path = saved_file(&env);
    let mut d: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    d["fetched_at"] = json!("2026-01-01T00:00:00Z");
    std::fs::write(&path, d.to_string()).unwrap();
    let (code, v) = audit_json(&env, &server, &facts, &["--offline"]);
    assert_eq!(code, 3);
    assert!(
        v["assessment"]["reasons"][0]
            .as_str()
            .unwrap()
            .contains("after this data was downloaded")
    );
    // behind is still proven
    assert_eq!(
        audit_json(&env, &server, &env.facts(9711), &["--offline"]).0,
        2
    );
}

#[test]
fn damaged_saved_data_is_reported() {
    let (env, server) = (Env::new(), services(rows(10, 4)));
    std::fs::create_dir_all(env.data()).unwrap();
    std::fs::write(saved_file(&env), "{\"schema\": 1, \"rows\": [").unwrap();
    let (code, _, err) = env.run(
        &server,
        &["--facts", env.facts(9974).to_str().unwrap(), "--offline"],
    );
    assert_eq!(code, 1);
    assert!(err.contains("damaged or not PatchProof data"), "{err}");
}

#[test]
fn a_kev_failure_is_a_note_not_an_error() {
    let env = Env::new();
    let all = rows(10, 4);
    let server = serve(move |path, query| {
        if path == "/msrc" {
            page(&all, query)
        } else {
            (403, "denied".into())
        }
    });
    let (code, v) = audit_json(&env, &server, &env.facts(9711), &[]);
    assert_eq!(code, 2);
    assert_eq!(v["assessment"]["counts"]["exploited"], 0);
    assert!(
        v["assessment"]["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n.as_str().unwrap().contains("CISA"))
    );
}

#[test]
fn no_rows_for_the_product_is_unknown() {
    let (env, server) = (Env::new(), services(vec![]));
    let (code, v) = audit_json(&env, &server, &env.facts(9974), &[]);
    assert_eq!(code, 3);
    assert!(
        v["assessment"]["reasons"][0]
            .as_str()
            .unwrap()
            .contains("no security updates")
    );
}

#[test]
fn facts_files_from_powershell_are_read() {
    let (env, server) = (Env::new(), services(rows(10, 4)));
    let text = facts_json(9974);
    // Windows PowerShell 5 `>` writes UTF-16 with a BOM; PowerShell 7 may add a UTF-8 BOM
    let utf16: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    let bom8: Vec<u8> = "\u{feff}".bytes().chain(text.bytes()).collect();
    for (name, bytes) in [("utf16.json", utf16), ("bom8.json", bom8)] {
        let p = env.dir.path().join(name);
        std::fs::write(&p, bytes).unwrap();
        assert_eq!(audit_json(&env, &server, &p, &[]).0, 0, "{name}");
    }
    let bad = env.dir.path().join("bad.json");
    std::fs::write(&bad, r#"{"schema": 1, "build": "Patch 9"}"#).unwrap();
    let (code, _, err) = env.run(&server, &["--facts", bad.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("not a PatchProof facts file"), "{err}");
    let (code, _, err) = env.run(&server, &["--facts", "does-not-exist.json"]);
    assert_eq!(code, 1);
    assert!(err.contains("could not read does-not-exist.json"), "{err}");
}

#[test]
fn demo_works_offline() {
    let server = serve(|_, _| panic!("the demo must not go online"));
    let env = Env::new();
    let (code, out, _) = env.run(&server, &["demo"]);
    assert_eq!(code, 2);
    assert!(
        out.contains("DEMO") && out.contains("BEHIND") && out.contains("DEMO-0004"),
        "{out}"
    );
    let (code, out, _) = env.run(&server, &["demo", "--json"]);
    assert_eq!(code, 2);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["demo"], true);
    assert_eq!(v["assessment"]["counts"]["missing"], 7);
    assert!(server.log.lock().unwrap().is_empty());
}

#[test]
fn bad_arguments_are_refused() {
    let (env, server) = (Env::new(), services(vec![]));
    assert_eq!(env.run(&server, &["--months", "0"]).0, 2);
    assert_eq!(env.run(&server, &["--months", "37"]).0, 2);
    assert_eq!(env.run(&server, &["--offline", "--refresh"]).0, 2);
    // an option before a command would be ignored, so it is refused
    assert_eq!(env.run(&server, &["--offline", "audit"]).0, 2);
}

#[cfg(windows)]
#[test]
fn facts_of_this_computer_can_be_saved_and_checked() {
    let (env, server) = (Env::new(), services(vec![]));
    let (code, out, err) = env.run(&server, &["facts", "--json"]);
    assert_eq!(code, 0, "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["schema"], 1);
    assert!(v["build"].as_str().unwrap().starts_with("10.0."));
    let p = env.dir.path().join("me.json");
    std::fs::write(&p, out).unwrap();
    // the saved file is accepted (no rows from the stand-in: unknown)
    assert_eq!(audit_json(&env, &server, &p, &[]).0, 3);
}

/// Runs the menu with `input` typed into it.
fn menu(env: &Env, server: &Server, input: &str) -> (i32, String) {
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_patchproof"))
        .args(["menu", "--data-dir"])
        .arg(env.data())
        .current_dir(env.dir.path())
        .env("PATCHPROOF_MSRC_URL", format!("{}/msrc", server.url))
        .env("PATCHPROOF_KEV_URL", format!("{}/kev", server.url))
        .env("PATCHPROOF_EOL_URL", format!("{}/eol", server.url))
        .env("NO_COLOR", "1")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

/// The number the menu shows for an entry (it differs between Windows and Linux).
fn number(menu_text: &str, entry: &str) -> String {
    let line = menu_text.lines().find(|l| l.contains(entry)).unwrap();
    line.split(['[', ']']).nth(1).unwrap().to_string()
}

#[test]
fn menu_checks_a_facts_file_and_quits() {
    let (env, server) = (Env::new(), services(rows(10, 4)));
    let (code, first) = menu(&env, &server, "q\n");
    assert_eq!(code, 0);
    assert!(first.contains("[q] Quit"), "{first}");
    assert!(first.is_ascii(), "{first}");

    let facts = env.facts(9711);
    let n = number(&first, "Check a saved facts file");
    // quoted, as Explorer's "Copy as path" gives it; then a wrong key; then end of input
    let (code, out) = menu(
        &env,
        &server,
        &format!("{n}\n\"{}\"\nzz\n", facts.display()),
    );
    assert_eq!(code, 0);
    assert!(out.contains("[!!] BEHIND"), "{out}");
    assert!(out.contains("Critical   #"), "{out}");
    assert!(out.contains("Type a number from the list"), "{out}");
}

#[test]
fn menu_shows_errors_and_carries_on() {
    let (env, server) = (Env::new(), services(rows(10, 4)));
    let (_, first) = menu(&env, &server, "");
    let file = number(&first, "Check a saved facts file");
    let demo = number(&first, "Demo");
    let (code, out) = menu(&env, &server, &format!("{file}\nnope.json\n{demo}\nq\n"));
    assert_eq!(code, 0);
    assert!(out.contains("could not read nope.json"), "{out}");
    assert!(out.contains("DEMO: made-up computer"), "{out}");
    assert!(out.is_ascii(), "{out}");
}

#[cfg(windows)]
#[test]
fn menu_saves_facts_without_overwriting() {
    let (env, server) = (Env::new(), services(vec![]));
    let (_, first) = menu(&env, &server, "q\n");
    let n = number(&first, "Save this computer");
    let saved = env.dir.path().join("patchproof-facts.json");
    assert!(
        menu(&env, &server, &format!("{n}\n"))
            .1
            .contains("Saved to")
    );
    std::fs::write(&saved, "keep me").unwrap();
    let out = menu(&env, &server, &format!("{n}\n")).1;
    assert!(out.contains("could not create"), "{out}");
    assert_eq!(std::fs::read_to_string(&saved).unwrap(), "keep me");
}

#[test]
fn an_edition_out_of_support_cannot_be_up_to_date() {
    let (env, server) = (Env::new(), services(rows(10, 4)));
    let p = env.dir.path().join("pro.json");
    std::fs::write(
        &p,
        facts_json(9974).replace("\"Enterprise\"", "\"Professional\""),
    )
    .unwrap();
    let (code, v) = audit_json(&env, &server, &p, &[]);
    assert_eq!(code, 3);
    let a = &v["assessment"];
    assert_eq!(a["support"]["state"], "ended");
    assert_eq!(a["support"]["ended"], "2026-10-13");
    assert!(
        a["reasons"][0]
            .as_str()
            .unwrap()
            .contains("reached the end of support on 2026-10-13")
    );
    let (_, out, _) = env.run(&server, &["--facts", p.to_str().unwrap(), "--offline"]);
    assert!(out.contains("OUT OF SUPPORT since 2026-10-13"), "{out}");
}

#[test]
fn lifecycle_failure_is_a_note() {
    let env = Env::new();
    let all = rows(10, 4);
    let server = serve(move |path, query| match path {
        "/msrc" => page(&all, query),
        "/kev" => kev(),
        _ => (500, "down".into()),
    });
    let (code, out, err) = env.run(&server, &["--facts", env.facts(9974).to_str().unwrap()]);
    assert_eq!(code, 3, "{out}{err}");
    assert!(
        out.contains("an out-of-support version would also look like this"),
        "{out}"
    );
    assert!(
        err.contains("support end dates could not be loaded"),
        "{err}"
    );
    assert!(out.contains("Support    unknown"), "{out}");
}

fn important_only() -> Vec<Value> {
    rows(10, 4)
        .into_iter()
        .map(|mut r| {
            r["severity"] = json!("Important");
            r
        })
        .collect()
}

#[test]
fn fail_on_picks_what_counts() {
    let (env, server) = (Env::new(), services(rows(10, 4)));
    let behind = env.facts(9711);
    let f = behind.to_str().unwrap();
    // 4 missing: CVE-2026-0 critical, CVE-2026-1 exploited
    assert_eq!(env.run(&server, &["--facts", f, "--json"]).0, 2);
    assert_eq!(
        env.run(&server, &["--facts", f, "--json", "--fail-on", "critical"])
            .0,
        2
    );
    assert_eq!(
        env.run(&server, &["--facts", f, "--json", "--fail-on", "exploited"])
            .0,
        2
    );

    // no critical ones, but one exploited: exploited counts for "critical" too
    let (env2, quiet) = (Env::new(), services(important_only()));
    let f2 = env2.facts(9711);
    assert_eq!(
        env2.run(
            &quiet,
            &[
                "--facts",
                f2.to_str().unwrap(),
                "--json",
                "--fail-on",
                "critical"
            ]
        )
        .0,
        2
    );

    // neither critical nor exploited: only "any" fails
    let all = important_only();
    let none = serve(move |path, query| match path {
        "/msrc" => page(&all, query),
        "/eol/windows/" => eol(),
        _ => (200, json!({"vulnerabilities": []}).to_string()),
    });
    let env3 = Env::new();
    let f3 = env3.facts(9711);
    let f3 = f3.to_str().unwrap();
    assert_eq!(env3.run(&none, &["--facts", f3, "--json"]).0, 2);
    assert_eq!(
        env3.run(&none, &["--facts", f3, "--json", "--fail-on", "critical"])
            .0,
        0
    );
    assert_eq!(
        env3.run(&none, &["--facts", f3, "--json", "--fail-on", "exploited"])
            .0,
        0
    );
    assert_eq!(
        env3.run(&none, &["--facts", f3, "--fail-on", "nope"]).0,
        2,
        "a bad value is a usage error"
    );
}

#[test]
fn reports_are_written() {
    let (env, server) = (Env::new(), services(rows(10, 4)));
    let f = env.facts(9711);
    let md = env.dir.path().join("r.md");
    let (code, out, _) = env.run(
        &server,
        &[
            "--facts",
            f.to_str().unwrap(),
            "--report",
            md.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 2);
    assert!(out.contains("Report saved to"), "{out}");
    let text = std::fs::read_to_string(&md).unwrap();
    assert!(text.starts_with("# PatchProof report: Behind"), "{text}");
    assert!(text.contains("**Install KB5132061**"), "{text}");
    assert!(
        text.contains("| CVE-2026-1 | Important | 8.8 | Remote Code Execution | KB5132061 (10.0.26100.9974) | yes |"),
        "{text}"
    );
    let js = env.dir.path().join("r.json");
    assert_eq!(
        env.run(
            &server,
            &[
                "--facts",
                f.to_str().unwrap(),
                "--offline",
                "--report",
                js.to_str().unwrap()
            ]
        )
        .0,
        2
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&js).unwrap()).unwrap();
    assert_eq!(v["assessment"]["counts"]["missing"], 4);
    let (code, _, err) = env.run(
        &server,
        &["--facts", f.to_str().unwrap(), "--report", "r.txt"],
    );
    assert_eq!(code, 1);
    assert!(
        err.contains("--report needs a file ending in .md or .json"),
        "{err}"
    );
}

#[test]
fn an_answer_without_a_row_count_is_refused() {
    let env = Env::new();
    let all = rows(10, 4);
    let server = serve(move |path, query| match path {
        "/msrc" => {
            let (_, body) = page(&all, query);
            let mut v: Value = serde_json::from_str(&body).unwrap();
            v.as_object_mut().unwrap().remove("@odata.count");
            (200, v.to_string())
        }
        "/eol/windows/" => eol(),
        _ => kev(),
    });
    let (code, _, err) = env.run(&server, &["--facts", env.facts(9974).to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("did not say how many rows"), "{err}");
    let log = server.log.lock().unwrap();
    assert!(
        log.iter()
            .any(|l| l.contains("%24count=true") || l.contains("$count=true")),
        "{log:?}"
    );
}

#[test]
fn without_cisas_list_fail_on_cannot_rule_out_exploited() {
    let env = Env::new();
    let all = important_only();
    let server = serve(move |path, query| match path {
        "/msrc" => page(&all, query),
        "/eol/windows/" => eol(),
        _ => (403, "denied".into()),
    });
    let f = env.facts(9711);
    assert_eq!(
        env.run(
            &server,
            &[
                "--facts",
                f.to_str().unwrap(),
                "--json",
                "--fail-on",
                "exploited"
            ]
        )
        .0,
        2
    );
    assert_eq!(
        env.run(
            &server,
            &[
                "--facts",
                f.to_str().unwrap(),
                "--json",
                "--offline",
                "--fail-on",
                "critical"
            ]
        )
        .0,
        2
    );
}
