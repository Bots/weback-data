# WeBack data

Git-backed data for the WeBack root framework.

This repository stores CVE notes, PoC notes, method metadata, and device profiles.
The app reads these files from GitHub raw URLs and falls back to bundled assets.

## Files

- `methods.json`: method registry (id, label, CVE, PoC, runner, mode, evidence).
- `profiles.json`: device profile catalog.
- `cves/`: CVE notes.
- `pocs/`: PoC notes.

## Source

App default remote: `Bots/weback-data` branch `main`.

Raw URL pattern:
`https://raw.githubusercontent.com/Bots/weback-data/main/<path>`

## No warranty

This data drives security research software that exploits kernel
vulnerabilities. Profiles and methods marked unverified may fail, panic,
bootloop, or in a worst case lose data. Use only on devices you own and
back up first. The project and its contributors assume no liability for
any damage. Verified status is claimed only after a manual run on the
exact build.
