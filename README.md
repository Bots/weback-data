# WeBack data

Git-backed data for the WeBack root framework.

This repository stores CVE notes, PoC notes, method metadata, and device profiles.
The app reads these files from GitHub raw URLs and falls back to bundled assets.

## Files

- `methods.json`: method registry (id, label, CVE, PoC, runner, mode, evidence).
- `profiles.json`: device profile catalog.
- `cves/`: CVE notes.
- `pocs/`: PoC notes.

## Ledger

`ledger.json` is the single source of truth for community-verified root
entries. The app fetches it plus its ECDSA signature (`ledger.json.sig`)
on every launch and falls back to bundled assets only if the fetch or
signature check fails.

### Adding an entry (no signing needed)

1. Open a PR that appends your entry to `entries` in `ledger.json`
   (or file an issue with the ledger-entry template and a maintainer
   will add it). Set `verified: true` only for a run you actually
   performed; maintainer review of the PR is the confirmation.
2. On merge, the `sign-ledger` workflow validates the file, re-signs it
   with the repo's signing key (stored as the `WEBACK_SIGNING_KEY`
   secret), verifies the signature against the app-pinned public key,
   and commits `ledger.json.sig`.
3. Every WeBack install picks the entry up on its next launch.

Nobody contributing an entry ever needs the signing key; CI is the only
thing that signs.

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
