//! What PatchProof knows about a computer: its Windows build, edition, architecture and
//! whether a restart is pending. Collected read-only from the registry on Windows, or
//! loaded from a JSON file saved on another computer with `patchproof facts --json`.

use crate::holds::Updates;
use crate::version::Build;
use serde::{Deserialize, Serialize};

pub const FACTS_SCHEMA: u32 = 1;

/// Collects the same facts in PowerShell, for computers without PatchProof.
pub const COLLECT_SCRIPT: &str = include_str!("collect.ps1");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    X64,
    Arm64,
    X86,
}

impl Arch {
    /// The value of the `architecture` field in Microsoft's data.
    pub fn msrc(self) -> &'static str {
        match self {
            Arch::X64 => "x64",
            Arch::Arm64 => "ARM",
            Arch::X86 => "x86",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Arch::X64 => "x64",
            Arch::Arm64 => "ARM64",
            Arch::X86 => "32-bit",
        }
    }

    /// From the PROCESSOR_ARCHITECTURE value Windows stores for the machine.
    pub fn from_processor(s: &str) -> Option<Arch> {
        match s.trim().to_ascii_uppercase().as_str() {
            "AMD64" => Some(Arch::X64),
            "ARM64" => Some(Arch::Arm64),
            "X86" => Some(Arch::X86),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Client,
    Server,
    ServerCore,
}

impl Kind {
    /// From the registry's InstallationType: Client, Server or Server Core.
    pub fn from_installation_type(s: &str) -> Option<Kind> {
        match s.trim() {
            "Client" => Some(Kind::Client),
            "Server" => Some(Kind::Server),
            "Server Core" => Some(Kind::ServerCore),
            _ => None,
        }
    }
}

/// Each signal is `None` when it could not be read (for example, access denied).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reboot {
    /// Component Based Servicing has finished installing something that needs a restart.
    pub servicing: Option<bool>,
    /// Windows Update says a restart is required.
    pub windows_update: Option<bool>,
    /// Files are waiting to be replaced at the next restart (set by many installers, not
    /// only Windows Update).
    pub file_renames: Option<bool>,
}

impl Reboot {
    /// Pending if servicing or Windows Update says so; not pending only if both were read.
    pub fn pending(&self) -> Option<bool> {
        match (self.servicing, self.windows_update) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Facts {
    pub schema: u32,
    /// The registry's ProductName. On Windows 11 it often still says "Windows 10"; the
    /// build number decides which it is.
    pub product_name: Option<String>,
    pub edition: Option<String>,
    /// "24H2" and the like; ReleaseId on older versions.
    pub display_version: Option<String>,
    pub kind: Kind,
    pub arch: Arch,
    pub build: Build,
    pub reboot: Reboot,
    /// Settings that keep updates away. Missing in files from before 1.0.0.
    #[serde(default)]
    pub updates: Option<Updates>,
    /// When the facts were collected (RFC 3339).
    pub collected_at: String,
}

impl Facts {
    pub fn is_windows_11(&self) -> bool {
        self.kind == Kind::Client && self.build.0[0] == 10 && self.build.0[2] >= 22000
    }

    /// A short, correct name: "Windows 11 26H2 (build 26300.7019), x64".
    pub fn describe(&self) -> String {
        let name = match self.kind {
            Kind::Client if self.build.0[0] == 10 => {
                if self.is_windows_11() {
                    "Windows 11".to_string()
                } else {
                    "Windows 10".to_string()
                }
            }
            Kind::Client => self
                .product_name
                .clone()
                .unwrap_or_else(|| "Windows".into()),
            Kind::Server | Kind::ServerCore => {
                let mut n = self
                    .product_name
                    .clone()
                    .unwrap_or_else(|| "Windows Server".into());
                if self.kind == Kind::ServerCore {
                    n.push_str(" (Server Core)");
                }
                n
            }
        };
        let version = match (&self.kind, &self.display_version) {
            (Kind::Client, Some(v)) => format!(" {v}"),
            _ => String::new(),
        };
        format!(
            "{name}{version} (build {}.{}), {}",
            self.build.0[2],
            self.build.0[3],
            self.arch.label()
        )
    }

    pub fn from_json(text: &str) -> Result<Facts, String> {
        let bad = |e| format!("not a PatchProof facts file: {e}");
        let mut v: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
        crate::clean_json(&mut v);
        let f: Facts = serde_json::from_value(v).map_err(bad)?;
        if f.schema != FACTS_SCHEMA {
            return Err(format!(
                "facts file schema {} is not supported (this PatchProof reads {FACTS_SCHEMA})",
                f.schema
            ));
        }
        Ok(f)
    }
}

/// Collects the facts of this computer.
pub fn collect() -> Result<Facts, String> {
    #[cfg(windows)]
    {
        crate::windows::collect()
    }
    #[cfg(not(windows))]
    {
        Err("this computer is not running Windows. PatchProof checks Windows; to check another computer, \
             run `patchproof facts --json > pc.json` there and `patchproof audit --facts pc.json` here"
            .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn sample() -> Facts {
        Facts {
            schema: 1,
            product_name: Some("Windows 10 Pro".into()),
            edition: Some("Professional".into()),
            display_version: Some("24H2".into()),
            kind: Kind::Client,
            arch: Arch::X64,
            build: Build([10, 0, 26100, 9711]),
            reboot: Reboot::default(),
            updates: None,
            collected_at: "2026-12-12T10:00:00Z".into(),
        }
    }

    #[test]
    fn windows_11_is_decided_by_the_build_not_the_product_name() {
        let f = sample();
        assert!(f.is_windows_11());
        assert_eq!(f.describe(), "Windows 11 24H2 (build 26100.9711), x64");
        let mut ten = sample();
        ten.build = Build([10, 0, 19045, 7000]);
        ten.display_version = Some("22H2".into());
        assert_eq!(ten.describe(), "Windows 10 22H2 (build 19045.7000), x64");
    }

    #[test]
    fn reboot_signals() {
        let r = |s, w| Reboot {
            servicing: s,
            windows_update: w,
            file_renames: Some(true),
        };
        assert_eq!(r(Some(true), None).pending(), Some(true));
        assert_eq!(r(None, Some(true)).pending(), Some(true));
        assert_eq!(r(Some(false), Some(false)).pending(), Some(false));
        // file renames alone do not count: many installers set them
        assert_eq!(r(Some(false), None).pending(), None);
    }

    #[test]
    fn facts_round_trip_and_schema_check() {
        let f = sample();
        let text = serde_json::to_string(&f).unwrap();
        assert_eq!(Facts::from_json(&text).unwrap(), f);
        assert!(
            Facts::from_json(&text.replace("\"schema\":1", "\"schema\":9"))
                .unwrap_err()
                .contains("schema 9")
        );
        assert!(Facts::from_json("{}").is_err());
        assert!(Facts::from_json(&text.replace("10.0.26100.9711", "Patch 9")).is_err());
    }

    #[test]
    fn text_in_a_facts_file_cannot_steer_the_terminal() {
        let mut f = sample();
        f.edition = Some("Pro\u{1b}[2J\u{202e}x".into());
        let back = Facts::from_json(&serde_json::to_string(&f).unwrap()).unwrap();
        assert_eq!(back.edition.as_deref(), Some("Pro [2J x"));
        let text = serde_json::to_string(&sample()).unwrap();
        let e = Facts::from_json(&text.replace("10.0.26100.9711", "\\u001b[2J")).unwrap_err();
        assert!(!e.contains('\u{1b}'), "{e:?}");
    }

    #[test]
    fn names_from_windows() {
        assert_eq!(Arch::from_processor("AMD64"), Some(Arch::X64));
        assert_eq!(Arch::from_processor("arm64"), Some(Arch::Arm64));
        assert_eq!(Arch::from_processor("IA64"), None);
        assert_eq!(
            Kind::from_installation_type("Server Core"),
            Some(Kind::ServerCore)
        );
        assert_eq!(Kind::from_installation_type("Nano Server"), None);
    }
}
