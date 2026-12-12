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
pub mod lifecycle;
pub mod report;
pub mod version;
#[cfg(windows)]
mod windows;
