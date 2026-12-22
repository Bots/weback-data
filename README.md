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
