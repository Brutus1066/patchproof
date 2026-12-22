//! Reads the facts of this Windows computer from the registry. Every key is opened with
//! read access only (`KEY_READ`), in the 64-bit view, so a 32-bit build sees the same
//! values. Nothing is written.

use crate::facts::{Arch, FACTS_SCHEMA, Facts, Kind, Reboot};
use crate::holds::Updates;
use crate::version::Build;
use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ,
    REG_SZ, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
};

const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const ENVIRONMENT: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
const SERVICING_REBOOT: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";
const UPDATE_REBOOT: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired";
const PAUSE: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
const POLICY_AU: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
/// The same policies when they come from device management (MDM, Intune).
const MDM: &str = r"SOFTWARE\Microsoft\PolicyManager\current\device\Update";
const UPDATE_SERVICE: &str = r"SYSTEM\CurrentControlSet\Services\wuauserv";
const SESSION_MANAGER: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// An open registry key, closed when dropped.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful RegOpenKeyExW and is closed once.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

enum Open {
    Yes(Key),
    Missing,
    Failed(u32),
}

fn open(path: &str) -> Open {
    let path = wide(path);
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: `path` is NUL-terminated and outlives the call; `key` is a valid out pointer.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    match rc {
        ERROR_SUCCESS => Open::Yes(Key(key)),
        ERROR_FILE_NOT_FOUND => Open::Missing,
        other => Open::Failed(other),
    }
}

enum Value {
    Text(String),
    Number(u32),
    Lines(Vec<String>),
    Other,
}

/// Reads one value. `Ok(None)` when it does not exist.
fn read(key: &Key, name: &str) -> Result<Option<Value>, u32> {
    let name = wide(name);
    let mut kind = 0u32;
    let mut size = 0u32;
    // SAFETY: a size query with a null data pointer, as the API documents.
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            ptr::null(),
            &mut kind,
            ptr::null_mut(),
            &mut size,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS {
        return Err(rc);
    }
    if size > 1 << 20 {
        return Ok(Some(Value::Other));
    }
    let mut buf = vec![0u8; size as usize + 4];
    let mut len = size;
    // SAFETY: `buf` holds `len` bytes; the API writes at most that many.
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            name.as_ptr(),
            ptr::null(),
            &mut kind,
            buf.as_mut_ptr(),
            &mut len,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(rc);
    }
    buf.truncate(len as usize);
    let utf16 = |b: &[u8]| -> Vec<u16> {
        b.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect()
    };
    Ok(Some(match kind {
        REG_DWORD if buf.len() >= 4 => {
            Value::Number(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
        }
        REG_SZ | REG_EXPAND_SZ => {
            let w = utf16(&buf);
            let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
            Value::Text(String::from_utf16_lossy(&w[..end]))
        }
        REG_MULTI_SZ => {
            let w = utf16(&buf);
            Value::Lines(
                w.split(|&c| c == 0)
                    .filter(|s| !s.is_empty())
                    .map(String::from_utf16_lossy)
                    .collect(),
            )
        }
        _ => Value::Other,
    }))
}

fn text(key: &Key, name: &str) -> Option<String> {
    match read(key, name) {
        Ok(Some(Value::Text(s))) if !s.trim().is_empty() => Some(s.trim().to_string()),
        _ => None,
    }
}

fn number(key: &Key, name: &str) -> Option<u32> {
    match read(key, name) {
        Ok(Some(Value::Number(n))) => Some(n),
        _ => None,
    }
}

/// True if the key exists, false if it does not, `None` if it could not be checked.
fn exists(path: &str) -> Option<bool> {
    match open(path) {
        Open::Yes(_) => Some(true),
        Open::Missing => Some(false),
        Open::Failed(_) => None,
    }
}

fn file_renames() -> Option<bool> {
    let Open::Yes(key) = open(SESSION_MANAGER) else {
        return None;
    };
    match read(&key, "PendingFileRenameOperations") {
        Ok(None) => Some(false),
        Ok(Some(Value::Lines(l))) => Some(!l.is_empty()),
        Ok(Some(_)) => Some(true),
        Err(_) => None,
    }
}

fn number_at(path: &str, name: &str) -> Option<u32> {
    match open(path) {
        Open::Yes(k) => number(&k, name),
        _ => None,
    }
}

fn text_at(path: &str, name: &str) -> Option<String> {
    match open(path) {
        Open::Yes(k) => text(&k, name),
        _ => None,
    }
}

/// The settings that keep updates away. collect.ps1 reads the same ones.
fn updates() -> Updates {
    Updates {
        paused_until: text_at(PAUSE, "PauseUpdatesExpiryTime"),
        service_disabled: number_at(UPDATE_SERVICE, "Start").map(|n| n == 4),
        automatic_off: number_at(POLICY_AU, "NoAutoUpdate") == Some(1)
            || number_at(MDM, "AllowAutoUpdate") == Some(5),
        own_server: number_at(POLICY_AU, "UseWUServer") == Some(1)
            && text_at(POLICY, "WUServer").is_some(),
        delay_days: number_at(POLICY, "DeferQualityUpdates")
            .filter(|n| *n == 1)
            .and_then(|_| number_at(POLICY, "DeferQualityUpdatesPeriodInDays"))
            .or_else(|| number_at(MDM, "DeferQualityUpdatesPeriodInDays"))
            .filter(|n| *n > 0),
        held_at: number_at(POLICY, "TargetReleaseVersion")
            .filter(|n| *n == 1)
            .and_then(|_| text_at(POLICY, "TargetReleaseVersionInfo")),
    }
}

pub fn collect() -> Result<Facts, String> {
    let key = match open(CURRENT_VERSION) {
        Open::Yes(k) => k,
        Open::Missing => return Err("the Windows version key is missing from the registry".into()),
        Open::Failed(rc) => {
            return Err(format!(
                "could not read the Windows version from the registry (error {rc})"
            ));
        }
    };
    let major = number(&key, "CurrentMajorVersionNumber").ok_or(
        "the registry has no CurrentMajorVersionNumber: Windows older than 10 is not supported",
    )?;
    let minor = number(&key, "CurrentMinorVersionNumber").unwrap_or(0);
    let build: u32 = text(&key, "CurrentBuildNumber")
        .and_then(|s| s.parse().ok())
        .ok_or("the registry has no usable CurrentBuildNumber")?;
    let ubr = number(&key, "UBR").ok_or("the registry has no UBR (update build revision)")?;
    let kind_text = text(&key, "InstallationType").unwrap_or_default();
    let kind = Kind::from_installation_type(&kind_text)
        .ok_or_else(|| format!("unsupported installation type '{kind_text}' (Client, Server and Server Core are supported)"))?;

    let arch_text = match open(ENVIRONMENT) {
        Open::Yes(env) => text(&env, "PROCESSOR_ARCHITECTURE"),
        _ => None,
    }
    .or_else(|| std::env::var("PROCESSOR_ARCHITECTURE").ok())
    .unwrap_or_default();
    let arch = Arch::from_processor(&arch_text)
        .ok_or_else(|| format!("unsupported processor architecture '{arch_text}'"))?;

    Ok(Facts {
        schema: FACTS_SCHEMA,
        product_name: text(&key, "ProductName"),
        edition: text(&key, "EditionID"),
        display_version: text(&key, "DisplayVersion").or_else(|| text(&key, "ReleaseId")),
        kind,
        arch,
        build: Build([major, minor, build, ubr]),
        reboot: Reboot {
            servicing: exists(SERVICING_REBOOT),
            windows_update: exists(UPDATE_REBOOT),
            file_renames: file_renames(),
        },
        updates: Some(updates()),
        collected_at: jiff::Timestamp::now().to_string(),
    })
}
