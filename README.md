# empowsec-compliance-evidence

[![CI](https://github.com/empowsec/empowsec-compliance-evidence/actions/workflows/ci.yml/badge.svg)](https://github.com/empowsec/empowsec-compliance-evidence/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/empowsec/empowsec-compliance-evidence/blob/main/LICENSE)

Audit evidence of your [EmpowSec](https://empowsec.com) security awareness programme, collected on a
schedule and stored where your auditors look: a file share, SharePoint or OneDrive, Google Drive or an
S3 bucket.

- [For compliance officers](#for-compliance-officers)
- [Which evidence supports which control](#which-evidence-supports-which-control)
- [Install](#install)
- [Credentials and scopes](#credentials-and-scopes)
- [Quick start](#quick-start)
- [Commands and options](#commands-and-options)
- [Destinations](#destinations)
- [Scheduling](#scheduling)
- [The evidence folder](#the-evidence-folder)
- [Dates and time zones](#dates-and-time-zones)
- [Security and privacy](#security-and-privacy)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

API documentation: <https://app.empowsec.com/docs>. API description (OpenAPI 3.1):
<https://app.empowsec.com/docs/api/openapi.yaml>.

## For compliance officers

ISO 27001, SOC 2, NIST CSF, NIS2, cyber insurers and most customer security questionnaires ask the same
question every year: *show that your people were trained and tested, regularly*. EmpowSec already holds
the answer. This tool fetches it for a period (a month, a quarter, a year) and files it in a dated folder:

```text
EmpowSec/2026-Q4/20270102T061500Z/
  index.html                 open this first: every control and report, with links to the files
  summary.md                 the same as plain text
  reports/                   awareness training and phishing simulation reports (JSON + CSV for Excel)
  governance/                governance report, packs, evidence events, the evidence export file
  controls/iso27001/A.6.3/   the evidence EmpowSec links to that control, within the period
  manifest.json              what was collected, from which API address, when, and a fingerprint
  SHA256SUMS                 (SHA-256) of every file, so anyone can check nothing was changed later
```

What you can tell an auditor:

- **What happened in the period**: training assignments and completion rates, phishing simulations by
  e-mail, SMS and voice with click and report rates, by department and month, exactly as EmpowSec reports
  them.
- **How it is mapped**: for each compliance pack enabled in EmpowSec, each control's status and the
  evidence events linked to it, filed per control.
- **That it is complete and unchanged**: every file has a SHA-256 fingerprint in `manifest.json`, and the
  manifest records every API request (address, time, result). `empowsec-evidence verify <folder>` or
  `sha256sum -c SHA256SUMS` proves the folder is as collected. Evidence is never overwritten or deleted,
  in the folder or at the destination.
- **On a schedule**: run monthly or quarterly from a server, a scheduled task, GitHub Actions, an Azure
  Function or a container (see [Scheduling](#scheduling)).

Ask your IT team to set it up once (about 30 minutes, see [Quick start](#quick-start)); after that the
folders appear by themselves.

## Which evidence supports which control

The tool only files what the EmpowSec API returns; it adds no mappings of its own. Control mappings come
from EmpowSec's compliance packs and are product reporting mappings, not legal advice: agree with your
auditor which evidence they accept.

| Evidence (file) | What it shows | Typical use |
|---|---|---|
| `reports/training.*` | Training assignments created in the period: assigned, completed, overdue, escalated, completion rate; by trigger, department, month | Security awareness and training controls |
| `reports/phishing.*`, `reports/phishing-sms.*`, `reports/phishing-voice.*` | Simulation campaigns created in the period: sent, opened, clicked, reported; by campaign, department, month | Evidence that awareness is tested, not only taught |
| `controls/<pack>/<control>/evidence.*` | For each control of an **enabled** compliance pack: status, last evidence, the event types mapped to it (`mappings`) and the linked evidence events of the period | The mapping EmpowSec maintains, per framework control |
| `governance/compliance-packs.json`, `compliance-controls.csv` | Every pack and control with status and evidence count | Overview for the auditor |
| `governance/governance-report.*` | Mail security controls (status, score) with the framework references EmpowSec reports for them, evidence matrix, audit trail of domain and policy changes | E-mail security and monitoring controls |
| `governance/evidence-events.*` | Every governance evidence event of the period (privacy-redacted) | Raw evidence behind the controls |
| `governance/siem-connector-health.*` | Delivery health of SIEM connectors at collection time | Logging and monitoring controls |
| `governance/empowsec-evidence-export-<id>-<date>.json` | The evidence export EmpowSec created for the period, exactly as downloaded; its SHA-256 was checked against the API's checksum | EmpowSec's own export of the period's evidence events |
| `governance/evidence-export.json` | The export record: request, ID, status, SHA-256 checksum, expiry, and the result of the download check | Ties the export file to the API's checksum |
| `reports/risk-scores.*` (opt-in) | Human risk score distribution at collection time | Risk management (contains the names and e-mail addresses of the 10 highest scores, so it is off by default) |

At the time of writing EmpowSec offers starter packs for **ISO 27001**, **SOC 2** and **NIST CSF**. Which
packs are enabled for your company is shown in `governance/compliance-packs.json` (`enabled`); if none is,
ask your EmpowSec contact. The tool picks up whatever packs the API returns, including future ones, and
`--all-packs` files the controls of packs that are not enabled too. For frameworks without a pack (for
example NIS2 or Cyber Essentials), the training and phishing reports are the evidence auditors usually
ask for.

The governance parts (packs, controls, evidence events, export) need the **Email Security**
(`mail_security`) capability on your EmpowSec plan. Without it the tool still collects the training and
phishing reports and says clearly that governance evidence is not available.

## Install

Python 3.10 or newer.

```bash
pip install empowsec-compliance-evidence            # once it is on PyPI
```

Until then, install the API client and the tool from GitHub:

```bash
pip install \
  "empowsec @ https://github.com/empowsec/empowsec-python/archive/refs/tags/v0.1.0.tar.gz" \
  "empowsec-compliance-evidence @ https://github.com/empowsec/empowsec-compliance-evidence/archive/refs/tags/v0.1.0.tar.gz"
```

Optional extras: `[s3]` for S3 (installs `boto3`), `[gdrive]` for Google Drive (installs `google-auth`).
For example `"empowsec-compliance-evidence[s3] @ https://..."`. A container image is described under
[Scheduling](#docker).

## Credentials and scopes

The tool uses the **Company API**. A Company Admin creates an API key (`csk_...`) or an OAuth client on
the **API** page of the company settings in EmpowSec. Give it only these scopes:

| Scope | Needed for |
|---|---|
| `reports:read` | Training, phishing (e-mail, SMS, voice) and governance reports. Narrower alternatives: `training:read` + `phishing:read` (then the governance report needs `mail_security.governance:read`) |
| `governance:read` (or `mail_security.governance:read`) | Compliance packs, control evidence, evidence events, SIEM health, export status and download |
| `governance:write` (or `mail_security.governance:write`) | Creating the evidence export. Not needed with `--no-export` |

API access must be part of your plan (otherwise every request answers 403 `API_NOT_INCLUDED`).

Provide the credential as environment variables, from your secret store; never put it in a script or
a repository:

| Variable | Content |
|---|---|
| `EMPOWSEC_API_KEY` | The API key (`csk_...`), or: |
| `EMPOWSEC_CLIENT_ID`, `EMPOWSEC_CLIENT_SECRET` | An OAuth client (tokens are fetched and renewed automatically) |
| `EMPOWSEC_BASE_URL` | Optional, default `https://app.empowsec.com` |

## Quick start

```bash
export EMPOWSEC_API_KEY="csk_..."          # PowerShell: $env:EMPOWSEC_API_KEY = "csk_..."

empowsec-evidence collect --period 2026-Q4
# -> evidence/2026-Q4/20270102T061500Z  (the folder is printed on the last line)

empowsec-evidence collect --period last-month --dest '\\fileserver\Audit\EmpowSec'
empowsec-evidence verify evidence/2026-Q4/20270102T061500Z
```

Open `index.html` of the new folder in a browser.

## Commands and options

### `empowsec-evidence collect`

| Option | Default | Meaning |
|---|---|---|
| `--period` | (required) | `2026-Q4`, `2026-11`, `2026`, `2026-11-01..2026-11-30`, or for schedules `last-month`, `last-quarter`, `last-year`, `this-month`, `this-quarter`, `this-year`. UTC calendar days, at most 366 days |
| `--output` | `./evidence` | Where run folders are written (`<output>/<period>/<run id>/`) |
| `--dest` | none | Also copy the run to a destination (repeatable): a folder or share, `sharepoint://...`, `onedrive://...`, `gdrive://...`, `s3://...` |
| `--reports` | `training,phishing,phishing-sms,phishing-voice` | Comma-separated; add `risk-scores` for the risk score snapshot |
| `--governance` | `auto` | `auto`: collect governance evidence when the plan has Email Security; `require`: fail without it; `skip`: do not collect it |
| `--no-export` | off | Do not create and download an evidence export (then `governance:write` is not needed) |
| `--export-timeout` | `300` | Seconds to wait for the export to be `ready` (checked with growing pauses: 2, 4, 8 ... 30 s) |
| `--all-packs` | off | Control folders for every compliance pack, not only the enabled ones |
| `--max-events` | `5000` | Most governance evidence events to collect for the period |
| `--base-url` | `EMPOWSEC_BASE_URL` or `https://app.empowsec.com` | API origin |
| `--max-retries` | `5` | Retries after 429 and 5xx answers (honouring `Retry-After`) |
| `--sharepoint-library` | the site's default library | SharePoint document library name, for example `Audit` |
| `--verbose`, `--quiet` | | More or less output (on standard error) |

### `empowsec-evidence upload`

`empowsec-evidence upload <run folder> --dest <uri> [--dest <uri> ...] [--sharepoint-library NAME]` copies
an existing run folder, for example after a destination was unreachable. Files that are already there with
the same SHA-256 are skipped, so it is safe to repeat.

### `empowsec-evidence verify`

`empowsec-evidence verify <run folder>` checks every file against `manifest.json` and `SHA256SUMS` and
lists files that are not part of the evidence. It works on any copy (a share, a download from SharePoint).

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Everything requested was collected (and copied) |
| 1 | Failed: credentials rejected, API access not in the plan, API unreachable, `--governance require` without Email Security, a destination unusable, or `verify` found a problem |
| 2 | Wrong usage (unknown period, option or report) |
| 3 | Collected, but some parts failed (listed in the output and in `manifest.json`), or a destination already held a *different* file with the same name |

## Destinations

All destinations behave the same: the run is copied to `<destination>/<period>/<run id>/`, content first
and `SHA256SUMS` last (a copy that has `SHA256SUMS` is complete), files already there with the same hash
are skipped, and a different existing file is **never overwritten**: it is reported as a conflict. Nothing
is ever deleted. Step-by-step setup: [docs/destinations.md](https://github.com/empowsec/empowsec-compliance-evidence/blob/main/docs/destinations.md).

| Destination | URI | Credentials | Least privilege |
|---|---|---|---|
| Folder or network share | `D:\Audit\EmpowSec`, `\\fileserver\Audit\EmpowSec`, `/mnt/audit`, `file:///...` | The account running the tool | Write (no delete) on that folder |
| SharePoint Online | `sharepoint://example.sharepoint.com/sites/Compliance/EmpowSec` | `EMPOWSEC_EVIDENCE_GRAPH_TENANT_ID`, `EMPOWSEC_EVIDENCE_GRAPH_CLIENT_ID`, `EMPOWSEC_EVIDENCE_GRAPH_CLIENT_SECRET`, or an Azure managed identity | Graph application permission `Sites.Selected` + `write` on that one site |
| OneDrive for Business | `onedrive://example-my.sharepoint.com/personal/jane_example_com/Evidence` | As SharePoint | As SharePoint (a OneDrive is a site) |
| Google Drive | `gdrive://<folder id>/EmpowSec` | `EMPOWSEC_EVIDENCE_GDRIVE_CREDENTIALS` (key file path) or `EMPOWSEC_EVIDENCE_GDRIVE_CREDENTIALS_JSON` | Service account added to one **shared drive** as Content manager |
| Amazon S3 or compatible | `s3://audit-bucket/empowsec` | The usual AWS sources (`AWS_ACCESS_KEY_ID`, `AWS_PROFILE`, roles); `AWS_ENDPOINT_URL` or `EMPOWSEC_EVIDENCE_S3_ENDPOINT_URL` for MinIO, Wasabi, R2 ... | `s3:GetObject`, `s3:PutObject` and a prefix-limited `s3:ListBucket`; add Object Lock for write-once storage |

**SharePoint with `Sites.Selected`, in short**: register an app in Microsoft Entra ID, add the Microsoft
Graph *application* permission `Sites.Selected` and grant admin consent (the app can now access *no*
site), then grant it `write` on the evidence site only, for example with PnP PowerShell:

```powershell
Grant-PnPAzureADAppSitePermission -AppId "<application (client) id>" -DisplayName "EmpowSec evidence" `
    -Site "https://example.sharepoint.com/sites/Compliance" -Permissions Write
```

or with Microsoft Graph (`POST /v1.0/sites/{site-id}/permissions`); both in
[docs/destinations.md](https://github.com/empowsec/empowsec-compliance-evidence/blob/main/docs/destinations.md#sharepoint-online-and-onedrive-for-business).

## Scheduling

Collect each period once it is over, for example on the 2nd of every month for `last-month` and on the
2nd of January, April, July and October for `last-quarter`. Complete examples, with secret handling, are
in [examples/](https://github.com/empowsec/empowsec-compliance-evidence/tree/main/examples/) and explained in [docs/scheduling.md](https://github.com/empowsec/empowsec-compliance-evidence/blob/main/docs/scheduling.md):

| Where | Example |
|---|---|
| Linux cron | [examples/cron](https://github.com/empowsec/empowsec-compliance-evidence/tree/main/examples/cron): `/etc/cron.d` entry + wrapper reading a root-only env file |
| Windows Task Scheduler | [examples/windows-task-scheduler](https://github.com/empowsec/empowsec-compliance-evidence/tree/main/examples/windows-task-scheduler): monthly and quarterly tasks under a service account, API key protected with DPAPI |
| GitHub Actions | [examples/github-actions/compliance-evidence.yml](https://github.com/empowsec/empowsec-compliance-evidence/blob/main/examples/github-actions/compliance-evidence.yml): secrets, upload to a destination and keep as artifact |
| Azure Functions | [examples/azure-function](https://github.com/empowsec/empowsec-compliance-evidence/tree/main/examples/azure-function): timer trigger, SharePoint through the function's managed identity, API key from Key Vault |
| Docker | [Dockerfile](https://github.com/empowsec/empowsec-compliance-evidence/blob/main/Dockerfile): non-root image, see below |

### Docker

```bash
docker build -t empowsec-evidence .
docker run --rm -e EMPOWSEC_API_KEY -v "$PWD/evidence:/data" empowsec-evidence \
    collect --period last-month --output /data
```

The image runs as an unprivileged user (UID 10001), writes only to `/data`, and contains the S3 and
Google Drive extras. Make the mounted folder writable for UID 10001.

## The evidence folder

`manifest.json` holds:

- `period` and `collected`: the period, the moment of collection and, for a period that was not over
  yet, the moment the data ends (`period_complete: false`);
- `sections`: each part (`report:training`, `governance`, `controls`, `evidence-export` ...) with
  status `ok`, `unavailable`, `error` or `skipped`, a message and its files;
- `api_calls`: every API request with operation, method, URL, HTTP status, time and duration (no
  credentials: they travel in headers, which are never recorded);
- `evidence_export`: the export's request, ID, status, SHA-256 checksum and download check (`download.status`
  `verified`, `checksum_mismatch`, `unverified` or `failed`);
- `files`: path, SHA-256, size, source operation and description of every file.

`SHA256SUMS` lists every file including `manifest.json`. JSON files are exactly what the API returned
(pretty-printed); CSV files are UTF-8 with a byte order mark so Excel shows accents correctly, nested
values are flattened to columns such as `summary.completion_rate`, and text that a spreadsheet would run
as a formula is prefixed with an apostrophe.

Each run writes a new folder named after the collection time, so collecting the same period twice keeps
both. The folder is written as `.<run id>.partial` and renamed when complete.

### The evidence export file

Once the export is `ready`, the tool downloads its file and computes the SHA-256 of the body it received
(after any gzip or brotli decoding). It keeps the file only if that matches both the
`X-EmpowSec-Checksum-SHA256` header of the download and `checksum_sha256` in the export list. On a
mismatch it stops that part with `CHECKSUM MISMATCH ...`, keeps no file and exits with code 3. The
export's `metadata.signed` means EmpowSec also seals the file with a key only EmpowSec holds; that seal is
not part of the download and cannot be checked outside EmpowSec, so the checksum is what you verify. Each
download appears in EmpowSec's evidence as a `governance.evidence_export_downloaded` event.

An export can be downloaded until its `expires_at`; after that the list shows `expired` and the file is
deleted the following night. Every run creates a new export, so this does not affect scheduled runs.

## Dates and time zones

All periods are calendar days in **UTC**, the time zone of the EmpowSec API. `2026-11` means
2026-11-01T00:00:00Z to 2026-11-30T23:59:59Z.

The governance evidence and export endpoints compare their `to` parameter with the time of each event. A
plain date there includes that whole day (UTC); API versions before 1.4.0 read it as 00:00 UTC of that
day, which left the day out. The tool sends an explicit moment, the last second of the period (for
example `to=2026-11-30T23:59:59+00:00`), which is correct under both readings. The training, phishing and
governance reports take plain dates and include the whole last day.

For a period that is not over yet (`this-month`, or `2026-Q4` collected in December), data ends at the
moment of collection and the manifest says so.

## Security and privacy

- Credentials come only from environment variables (or the platform's secret store feeding them). They
  are never written to the evidence folder, the manifest or the logs; `--verbose` logs redact the
  `Authorization` header.
- TLS certificate verification is always on; redirects are not followed; every request has a timeout;
  429 and 5xx answers are retried with backoff honouring `Retry-After`.
- Only read operations are used, plus one write: creating the evidence export in EmpowSec.
  [`src/empowsec_evidence/operations.py`](https://github.com/empowsec/empowsec-compliance-evidence/blob/main/src/empowsec_evidence/operations.py) lists every operation.
- The evidence contains what the API returns: aggregate reports, campaign and department names, and
  governance events in their privacy-redacted form (actors as e-mail hashes). Person names appear only in
  the opt-in `risk-scores` report. Store the evidence with the same care as other audit records.
- No telemetry: the tool talks to the EmpowSec API and to the destinations you configure, nothing else.

Report security problems privately to support@empowsec.com (see [SECURITY.md](https://github.com/empowsec/empowsec-compliance-evidence/blob/main/SECURITY.md)).

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `Set EMPOWSEC_API_KEY ...` | No credential in the environment of the process (scheduled tasks and services do not see your shell's variables) |
| `rejected the credential (401 UNAUTHORIZED)` | Key revoked or mistyped, OAuth secret wrong, or a Partner API key (`rsk_`) instead of a Company API key (`csk_`) |
| `403 FORBIDDEN: Missing required scope: ...` | The key lacks a scope; the message lists the scopes of which one is needed. Edit the key's scopes in EmpowSec |
| `Governance evidence needs the Email Security (mail_security) capability` | The plan has no Email Security: training and phishing evidence is still collected. Use `--governance skip` to silence it, or ask your EmpowSec account manager or partner |
| `403 API_NOT_INCLUDED` / `ACCOUNT_SUSPENDED` | API access is not in the plan, or the company is suspended: contact EmpowSec |
| `429 TOO_MANY_REQUESTS` | 60 requests a minute per credential. The tool waits and retries; if other integrations share the key, give the tool its own key |
| `Evidence export ... is still 'pending'` | The export finishes on the server; raise `--export-timeout` or run again later |
| `ended with status 'failed'` / `'expired'` | Create a new export by running again; contact EmpowSec if it keeps failing |
| `CHECKSUM MISMATCH for evidence export ...` | The downloaded file does not match the API's checksum; it was not kept. Run again; contact EmpowSec support if it repeats |
| `... is not ready for download` (409 `EXPORT_NOT_READY`) | The export is pending or failed although the list said `ready`; run again later |
| `... has expired` / `... no longer available` (410 `EXPORT_EXPIRED` / `EXPORT_FILE_UNAVAILABLE`) | The file is gone; run again to create a new export |
| `a different file already exists` (exit code 3) | The destination holds a file with the same path but other content; it was left unchanged. Check who changed it |
| SharePoint `HTTP 403` | The app has `Sites.Selected` but no grant on this site, or only `read` |
| Google Drive `storageQuotaExceeded` | The folder is in a user's My Drive; use a shared drive |
| S3 `access denied` | Add `s3:ListBucket` limited to the prefix (S3 answers 403 instead of 404 without it) |

Run with `--verbose` to see every request (without credentials). Questions about your account or data:
EmpowSec support at <https://empowsec.com>.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install "empowsec @ https://github.com/empowsec/empowsec-python/archive/refs/tags/v0.1.0.tar.gz"
pip install -e . --group dev
pytest --cov          # offline: the EmpowSec API, Microsoft Graph and Google Drive are mocked, S3 is stubbed
ruff check . && ruff format --check . && mypy
python scripts/update_spec.py --check   # is spec/empowsec-api.yaml current?
```

The tests never contact EmpowSec, Microsoft, Google or AWS. `tests/test_parity.py` checks every operation
the tool uses against the OpenAPI description in `spec/`. See [CONTRIBUTING.md](https://github.com/empowsec/empowsec-compliance-evidence/blob/main/CONTRIBUTING.md).

## License

MIT, Copyright (c) 2026 EmpowSec Corporation. See [LICENSE](https://github.com/empowsec/empowsec-compliance-evidence/blob/main/LICENSE). Use of the EmpowSec API is governed
by the EmpowSec Terms of Service.
