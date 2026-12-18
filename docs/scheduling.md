# Scheduling

Collect each period after it ends: `last-month` on the 2nd of every month, `last-quarter` on the 2nd of
January, April, July and October. The periods are UTC calendar periods, so a run on the 2nd is safely
after the end of the previous period in every time zone.

Exit codes for monitoring: `0` complete, `3` collected with warnings (some part failed, or a destination
conflict), `1` failed, `2` wrong usage. Alert on anything but `0`.

Keep the EmpowSec API key (and destination credentials) in the platform's secret store; every example
below does.

## Linux: cron

Files: [examples/cron](../examples/cron).

1. Install into a virtual environment as described at the top of `run-evidence.sh`.
2. Create `/etc/empowsec-evidence.env` (mode `0640`, owner `root`, group `evidence`) with
   `EMPOWSEC_API_KEY`, `EVIDENCE_DESTINATION` and the destination's credentials.
3. Copy `empowsec-evidence.cron` to `/etc/cron.d/empowsec-evidence`.

The run folders stay in `/var/lib/empowsec-evidence/runs` as a local copy; remove old ones with your
usual retention tooling if you do not want to keep them twice.

A systemd timer works the same way: `OnCalendar=*-*-02 06:15:00`, `User=evidence`,
`EnvironmentFile=/etc/empowsec-evidence.env`, `ExecStart=/opt/empowsec-evidence/run-evidence.sh last-month`.

## Windows: Task Scheduler

Files: [examples/windows-task-scheduler](../examples/windows-task-scheduler).

1. Create a service account (a domain account or a group managed service account) with write access to
   the destination share and nothing else.
2. Install Python and the tool into `C:\EmpowSec\venv` (see `Register-EvidenceTask.ps1`), and copy
   `Invoke-EvidenceCollection.ps1` to `C:\EmpowSec`.
3. Signed in **as the service account**, store the API key with DPAPI (only that account, on that
   computer, can decrypt it):

   ```powershell
   Get-Credential -UserName 'empowsec-api-key' -Message 'Paste the csk_ API key as the password' |
       Export-Clixml -Path 'C:\EmpowSec\empowsec-api-key.xml'
   ```

4. As an administrator: `.\Register-EvidenceTask.ps1 -ServiceAccount 'EXAMPLE\svc-empowsec-evidence'`.

The tasks appear under **Task Scheduler Library > EmpowSec**. For a SharePoint destination add the three
`EMPOWSEC_EVIDENCE_GRAPH_*` values the same way and set them in `Invoke-EvidenceCollection.ps1`.

## GitHub Actions

File: [examples/github-actions/compliance-evidence.yml](../examples/github-actions/compliance-evidence.yml).

Put it in a **private** repository of your organization, add the secrets it lists, and optionally the
`EVIDENCE_DESTINATION` variable. Without a destination the evidence is kept as a workflow artifact for 90
days; with one it is also copied there. For S3, prefer OIDC (`aws-actions/configure-aws-credentials`
with `role-to-assume`) over stored access keys. Scheduled workflows in a repository without activity
are paused by GitHub after 60 days; the manual *Run workflow* button keeps working.

## Azure Functions

Files: [examples/azure-function](../examples/azure-function).

1. Create a Function App (Python 3.11 or later, Linux, consumption or flex plan) with a system-assigned
   managed identity.
2. Give the identity `Sites.Selected` and `write` on the evidence site
   ([docs/destinations.md](destinations.md#sharepoint-online-and-onedrive-for-business)).
3. Put the API key in Key Vault, give the identity *Key Vault Secrets User*, and set the app setting
   `EMPOWSEC_API_KEY` to `@Microsoft.KeyVault(SecretUri=https://<vault>.vault.azure.net/secrets/empowsec-api-key/)`.
4. Set `EMPOWSEC_EVIDENCE_DESTINATION` (and optionally `EMPOWSEC_EVIDENCE_PERIOD`), then deploy the folder
   (`func azure functionapp publish <app name>`).

The function writes to a temporary folder and copies the run to SharePoint; nothing stays on the
function's disk. Change `SCHEDULE` for a quarterly run: `0 45 6 2 1,4,7,10 *`.

## Docker

The [Dockerfile](../Dockerfile) builds a small image that runs as an unprivileged user (UID 10001) and
writes only to `/data`:

```bash
docker build -t empowsec-evidence .
docker run --rm \
    -e EMPOWSEC_API_KEY \
    -e EMPOWSEC_EVIDENCE_GRAPH_TENANT_ID -e EMPOWSEC_EVIDENCE_GRAPH_CLIENT_ID -e EMPOWSEC_EVIDENCE_GRAPH_CLIENT_SECRET \
    -v /srv/empowsec-evidence:/data \
    empowsec-evidence collect --period last-month --output /data \
        --dest sharepoint://example.sharepoint.com/sites/Compliance/EmpowSec
```

`-e NAME` without a value passes the variable from the host environment, so secrets do not appear in the
command line. In Kubernetes, run it as a `CronJob` with the variables from a `Secret` and
`securityContext: { runAsNonRoot: true, readOnlyRootFilesystem: true }` (mount a volume or `emptyDir` at
`/data`). The image's build argument `EMPOWSEC_PYTHON_REF` selects the API client release.
