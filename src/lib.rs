//! PatchProof: is this Windows computer missing security updates?
//!
//! It reads the computer's exact build from the registry (read-only), fetches Microsoft's
//! fix data for that Windows version, and checks every CVE against the build. The answer
//! is up to date, behind (with the missing CVEs and the update to install) or unknown
//! (with the reason). It never installs or changes anything.

pub mod assess;
pub mod data;
pub mod demo;
pub mod facts;
pub mod fleet;
pub mod holds;
pub mod lifecycle;
pub mod report;
pub mod version;
#[cfg(windows)]
mod windows;

/// Cleans every text in JSON from outside (a facts file, saved data, a web service), so
/// that none of it can steer the terminal it is later shown in.
pub(crate) fn clean_json(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) if s.contains(kindware_core::text::is_hidden) => {
            *s = kindware_core::text::plain(s);
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(clean_json),
        serde_json::Value::Object(o) => o.values_mut().for_each(clean_json),
        _ => {}
    }
}
