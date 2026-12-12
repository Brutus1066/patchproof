# PatchProof

Is this Windows PC missing security updates? PatchProof reads the PC's exact build, gets Microsoft's own fix data for that Windows version, and checks it **CVE by CVE**. The answer is **up to date**, **behind** (with what is missing and the update to install) or **unknown** (with the reason). It never guesses, and it never installs or changes anything in Windows.

![PatchProof showing a made-up PC that is behind by two months](docs/screenshot.png)

Output of `patchproof demo`, rendered as an image. The demo's computer and CVE names are made up.

## Install

Windows, in PowerShell (no administrator rights needed):

```
irm https://raw.githubusercontent.com/Brutus1066/patchproof/main/install.ps1 | iex
```

Linux:

```
curl -fsSL https://raw.githubusercontent.com/Brutus1066/patchproof/main/install.sh | sh
```

Or `cargo install patchproof --locked`, or download a binary from the releases page: Windows x64, Linux x64 and arm64 (static), macOS Apple silicon and Intel. Each release has a `SHA256SUMS.txt` and build attestations (`gh attestation verify FILE -R Brutus1066/patchproof`).

## Usage

Run `patchproof` with nothing after it to get the menu. Or use the commands directly:

```
patchproof audit              # check this PC
patchproof audit --all        # list every missing CVE
patchproof audit --json       # for scripts
patchproof update             # download the newest data now
patchproof facts              # show what is read about this PC
patchproof demo               # example report, offline
```

| Option | |
|---|---|
| `--offline` | use the saved data only |
| `--refresh` | download again even if today's data is saved |
| `--months N` | how far back to fetch (default 12, up to 36) |
| `--facts FILE` | check a PC described in a file, not this one |
| `--data-dir DIR` | where data is kept (also `PATCHPROOF_DATA`) |

Exit codes: `0` up to date, `2` behind, `3` unknown, `1` error.

### Check a PC from somewhere else

On the Windows PC:

```
patchproof facts --json > pc.json
```

Then anywhere, Linux and macOS included:

```
patchproof audit --facts pc.json
```

The file holds the Windows edition, build, architecture, restart state and time. It has no computer name, user name or serial number.

## How it decides

1. **Read the build.** For example `10.0.26100.9974`: the Windows version and the update revision. The registry often calls Windows 11 "Windows 10", so the build number decides.
2. **Get Microsoft's rows** for exactly that product: version, architecture, and client, server or Server Core. A year of one product is about 1 MB.
3. **Compare.** A CVE is fixed when the build is at or above a build Microsoft lists as fixing it. Cumulative updates contain all earlier fixes.
4. **Hotpatch.** Hotpatch builds are numbered below the same month's normal update, so a hotpatch fix counts only on exactly that build, or on a later normal update.
5. **Say unknown when unsure.** No matching product, more than one, a CVE with no usable build number, or data older than 35 days that shows nothing missing: the answer is unknown.

## What it does not check

- **Only Windows itself.** Not Office, .NET, browsers, drivers or other software.
- **Only installed updates, not settings.** Some fixes also need a setting or registry change that Microsoft documents separately.
- **Windows 8.1 and Server 2012 or older** are not supported.
- **Linux is not audited.** Distributions backport fixes into older version numbers, so a build comparison would give wrong answers.
- A pending restart is reported: an update may not be active until you restart.

If you need older Windows versions, [WES-NG](https://github.com/bitsadmin/wesng) works from `systeminfo` output. Other projects on GitHub are also named PatchProof; they check code patches and are unrelated.

## Data and privacy

PatchProof contacts two sites: `api.msrc.microsoft.com` (Microsoft) and `www.cisa.gov`. The request to Microsoft names the Windows version, architecture and kind, nothing else about the PC. There is no telemetry. Data is saved in `%LOCALAPPDATA%\patchproof` or `~/.cache/patchproof`.

## Build from source

```
cargo build --release
cargo test
```

Rust 1.89 or newer. The tests use a local stand-in for Microsoft and CISA and do not go online.

## Licence

MIT or Apache-2.0, at your option. Made by [LAZYFROG, kindware.dev](https://kindware.dev).
