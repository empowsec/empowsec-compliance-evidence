# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-18

### Added

- `empowsec-evidence collect --period ...`: training, e-mail/SMS/voice phishing and (opt-in) risk score
  reports; compliance packs, per-control evidence, governance report, governance evidence events and
  SIEM connector health; a signed evidence export, waited for until `ready`.
- Periods: `2026-Q4`, `2026-11`, `2026`, `2026-11-01..2026-11-30`, `last-month`, `last-quarter`,
  `last-year`, `this-month`, `this-quarter`, `this-year` (UTC).
- Governance `to` values are sent as explicit UTC moments (last second of the period), correct whether
  the API reads a plain date as the start or the whole of that day.
- Dated run folders with `manifest.json` (API requests, timestamps, SHA-256 of every file),
  `SHA256SUMS`, `summary.md` and `index.html` mapping controls and reports to files, JSON and CSV of every
  report.
- `empowsec-evidence upload` and `verify`.
- Destinations: folder or network share, SharePoint Online / OneDrive for Business (Microsoft Graph,
  app-only, `Sites.Selected`, client secret or managed identity), Google Drive (service account, shared
  drive), Amazon S3 and S3-compatible storage. Idempotent; never overwrites or deletes.
- Clear message when the company's plan lacks Email Security (`mail_security`); `--governance require`
  to fail instead.
- Scheduling examples: cron, Windows Task Scheduler, GitHub Actions, Azure Functions; non-root Docker
  image.

[0.1.0]: https://github.com/empowsec/empowsec-compliance-evidence/releases/tag/v0.1.0
