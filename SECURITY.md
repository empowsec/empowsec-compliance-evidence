# Security policy

## Reporting a vulnerability

Please report security issues privately to **support@empowsec.com** with "Security" in the subject.
Do not open a public issue, discussion or pull request for a security problem.

Include what you found, where (file, function or version), how to reproduce it and what an attacker
could do with it. We confirm receipt within three business days and keep you informed until the issue
is resolved. Please give us reasonable time to release a fix before you disclose the issue.

This covers the code in this repository. For issues in the empowsec service itself, use the same
address.

## How the tool handles credentials and evidence

- The empowsec credential comes from `EMPOWSEC_API_KEY` or `EMPOWSEC_CLIENT_ID` + `EMPOWSEC_CLIENT_SECRET`;
  destination credentials from their own environment variables or the platform's identity (managed
  identity, instance role). Keep them in a secret store, never in scripts or repositories.
- Credentials are never written to the evidence folder, the manifest or the logs. Request URLs in the
  manifest carry no secrets (credentials travel in headers); query parameters with secret-looking names
  are masked anyway. Debug logs redact the `Authorization` header.
- TLS certificate verification is always on, redirects are not followed, every request has a timeout,
  and 429/5xx answers are retried with backoff honouring `Retry-After`.
- Destinations are written without overwriting or deleting anything; a run folder that no longer matches
  its manifest is not uploaded.
- CSV cells that a spreadsheet would run as a formula are prefixed with an apostrophe; the HTML summary
  escapes every value from the API.
- The tool sends no telemetry.

## Supported versions

Only the latest release receives fixes.
