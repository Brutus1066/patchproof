# Changelog

## 1.0.0

Answers for one CVE and for many PCs, and says why a PC is behind.

- **Changed: the exit codes** are now those of the other Kindware tools: `0` up to date, `1` behind, `2` unknown or could not check. They were 0, 2, 3 and 1. Scripts that read them need a change.
- `patchproof cve CVE-...`: is this PC safe from it? A CVE older than the saved data is looked up at Microsoft.
- `patchproof fleet FOLDER`: many PCs from their facts files in one table, the worst first, with one download per Windows version.
- Says why a PC is behind: updates paused in Settings, a disabled update service, a policy that turns updates off or delays them, or an organisation's update server. A PC that is up to date gets a note when such a setting will make it fall behind.
- `patchproof facts --script`: a PowerShell script that saves the same facts on a PC without PatchProof.
- `--build 26100.9974 --edition pro` checks a build you type.
- Shows how long the oldest missing fix has been out, and which missing CVEs ransomware is known to use.
- Security: text in a facts file or in downloaded data could send escape codes to the terminal. It is now cleaned.
- Fixed: a hotpatch without a KB number could be taken for a normal update.
- A clock that is behind the data makes the answer unknown instead of "up to date".
- A service that is busy is asked once more. Two runs at the same time no longer write to the same temporary file.

## 0.1.0

First release.

- Reads the exact Windows build, edition, architecture and pending-restart state from the registry, read-only.
- Downloads Microsoft's fix data for only that Windows version (Security Update Guide, no key) and CISA's list of exploited vulnerabilities.
- Judges every CVE against the build: up to date, behind (with the missing CVEs by month and the update to install) or unknown (with the reason).
- Understands hotpatch builds: follows Microsoft's supersedes links from the PC's hotpatch to its baseline update and counts only fixes in that chain.
- "Up to date" needs data downloaded after Microsoft's latest Patch Tuesday, and known support dates.
- Says whether Microsoft still supports the Windows version and edition (Home and Pro, Enterprise and Education, LTSC, IoT LTSC, Server), with the end date. Out of support means the answer cannot be "up to date". Windows 10 22H2 is shown as ESU-only.
- `--report FILE` saves a Markdown or JSON report. `--fail-on critical|exploited` makes scripts fail only on what matters to them.
- Interactive menu, JSON output, offline use of saved data, checking a saved facts file from another computer, and an offline demo.
