# Changelog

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
