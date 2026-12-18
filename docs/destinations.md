# Destinations: step-by-step setup

Every destination receives a run as `<destination>/<period>/<run id>/...`. Files already there with the
same SHA-256 are skipped, a different file with the same name is left unchanged and reported as a
conflict, and nothing is ever deleted. `SHA256SUMS` is copied last: a copy that has it is complete.

- [Folder or network share](#folder-or-network-share)
- [SharePoint Online and OneDrive for Business](#sharepoint-online-and-onedrive-for-business)
- [Google Drive](#google-drive)
- [Amazon S3 and S3-compatible storage](#amazon-s3-and-s3-compatible-storage)

## Folder or network share

```bash
empowsec-evidence collect --period last-month --dest /mnt/audit/EmpowSec
empowsec-evidence collect --period last-month --dest '\\fileserver\Audit\EmpowSec'
```

The account running the tool needs *create files / write data* and *create folders* on the folder. It
needs no delete or modify rights: grant exactly those on Windows (advanced NTFS permissions), so even a
compromised account cannot change collected evidence.

## SharePoint Online and OneDrive for Business

```text
sharepoint://<tenant>.sharepoint.com/sites/<site>[/<folder>/...]
sharepoint://<tenant>.sharepoint.com/teams/<site>[/<folder>/...]
onedrive://<tenant>-my.sharepoint.com/personal/<user_domain_com>[/<folder>/...]
```

The folder is created in the site's default document library; pick another library with
`--sharepoint-library "Audit"`.

The tool signs in **app-only** (no user) and uses the Microsoft Graph permission `Sites.Selected`, which
on its own gives access to **no** site. An administrator then grants it access to exactly one site.

### 1. App registration (or managed identity)

With a client secret:

1. Microsoft Entra admin center > **App registrations** > **New registration**, name for example
   `EmpowSec evidence upload`, single tenant, no redirect URI.
2. **API permissions** > **Add a permission** > **Microsoft Graph** > **Application permissions** >
   `Sites.Selected` > **Add**, then **Grant admin consent**.
3. **Certificates & secrets** > **New client secret**. Store the value in your secret store.
4. Provide to the tool:

   | Variable | Value |
   |---|---|
   | `EMPOWSEC_EVIDENCE_GRAPH_TENANT_ID` | Directory (tenant) ID |
   | `EMPOWSEC_EVIDENCE_GRAPH_CLIENT_ID` | Application (client) ID |
   | `EMPOWSEC_EVIDENCE_GRAPH_CLIENT_SECRET` | The secret |

With the **managed identity** of an Azure Function or App Service there is no secret: leave the three
variables unset and the tool uses `IDENTITY_ENDPOINT` / `IDENTITY_HEADER`, which Azure sets. For a
user-assigned identity set `EMPOWSEC_EVIDENCE_GRAPH_CLIENT_ID` to its client ID. Give the identity the
`Sites.Selected` application permission with Microsoft Graph PowerShell (as a Privileged Role
Administrator):

```powershell
Connect-MgGraph -Scopes "AppRoleAssignment.ReadWrite.All", "Application.Read.All"
$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$role = $graph.AppRoles | Where-Object { $_.Value -eq "Sites.Selected" -and $_.AllowedMemberTypes -contains "Application" }
$identity = Get-MgServicePrincipal -Filter "displayName eq 'func-empowsec-evidence'"
New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $identity.Id -PrincipalId $identity.Id `
    -ResourceId $graph.Id -AppRoleId $role.Id
```

### 2. Grant write access on the one site

A SharePoint administrator grants the app (its application/client ID) `write` on the evidence site.

With PnP PowerShell:

```powershell
Connect-PnPOnline -Url "https://example-admin.sharepoint.com" -Interactive -ClientId "<your PnP app id>"
Grant-PnPAzureADAppSitePermission -AppId "<application (client) id>" -DisplayName "EmpowSec evidence upload" `
    -Site "https://example.sharepoint.com/sites/Compliance" -Permissions Write
```

Or with Microsoft Graph (for example in Graph Explorer, signed in as an administrator who has consented
`Sites.FullControl.All`):

```http
GET https://graph.microsoft.com/v1.0/sites/example.sharepoint.com:/sites/Compliance?$select=id

POST https://graph.microsoft.com/v1.0/sites/{site-id}/permissions
Content-Type: application/json

{
  "roles": ["write"],
  "grantedToIdentities": [
    { "application": { "id": "<application (client) id>", "displayName": "EmpowSec evidence upload" } }
  ]
}
```

`write` is enough: the tool reads items to compare hashes and creates files with
`conflictBehavior=fail`, so it never replaces a file. For a OneDrive, grant on the personal site
(`https://example-my.sharepoint.com/personal/jane_example_com`).

To keep evidence immutable, apply a SharePoint **retention label or policy** (Microsoft Purview) to the
library: files can then not be deleted or changed by anyone, including the app.

### 3. Run

```bash
export EMPOWSEC_EVIDENCE_GRAPH_TENANT_ID=... EMPOWSEC_EVIDENCE_GRAPH_CLIENT_ID=... EMPOWSEC_EVIDENCE_GRAPH_CLIENT_SECRET=...
empowsec-evidence collect --period last-quarter --dest sharepoint://example.sharepoint.com/sites/Compliance/EmpowSec
```

Files up to 4 MiB are uploaded in one request, larger ones in an upload session. Throttling (429/503) is
retried after the `Retry-After` time. Existing files are compared by the hash SharePoint reports
(`quickXorHash`, or `sha256Hash` where available).

## Google Drive

```text
gdrive://<folder id>[/<sub folder>/...]
```

The folder ID is the last part of the folder's address
(`https://drive.google.com/drive/folders/<folder id>`).

1. In the Google Cloud console, create (or pick) a project and enable the **Google Drive API**.
2. **IAM & Admin** > **Service accounts** > **Create service account** (no project roles needed), then
   **Keys** > **Add key** > **JSON**. If your organization blocks key creation, run the tool where you
   can use a key, or use another destination.
3. Service accounts have no storage of their own, so use a **shared drive**: in Google Drive, open the
   shared drive > **Manage members** > add the service account's e-mail address as **Content manager**.
   It can then see that shared drive only. (*Contributor* cannot create folders in every configuration;
   *Content manager* can, and cannot delete the drive.)
4. Install the extra and provide the key:

   ```bash
   pip install "empowsec-compliance-evidence[gdrive] @ https://github.com/empowsec/empowsec-compliance-evidence/archive/refs/tags/v0.1.0.tar.gz"
   export EMPOWSEC_EVIDENCE_GDRIVE_CREDENTIALS=/etc/empowsec-evidence/drive-key.json   # file path, or:
   export EMPOWSEC_EVIDENCE_GDRIVE_CREDENTIALS_JSON="$(cat drive-key.json)"            # the key itself (CI secrets)
   empowsec-evidence collect --period last-month --dest gdrive://0AbCdEfExampleFolderId/EmpowSec
   ```

`GOOGLE_APPLICATION_CREDENTIALS` is used when neither variable is set. The tool requests the
`https://www.googleapis.com/auth/drive` scope; what it can reach is limited by what is shared with the
service account. Each uploaded file carries its SHA-256 as an app property (`empowsecSha256`), and the
next run compares it (or Drive's own `sha256Checksum`).

## Amazon S3 and S3-compatible storage

```text
s3://<bucket>[/<prefix>]
```

Install the extra (`[s3]`, which brings `boto3`). Credentials come from the usual AWS sources:
environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`), `AWS_PROFILE`, an
instance profile, an ECS/EKS task role, or GitHub Actions OIDC (`aws-actions/configure-aws-credentials`).
Set `AWS_REGION`. For MinIO, Wasabi, Cloudflare R2, Backblaze B2 and others set `AWS_ENDPOINT_URL` (or
`EMPOWSEC_EVIDENCE_S3_ENDPOINT_URL`).

Least-privilege IAM policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject"],
      "Resource": "arn:aws:s3:::audit-bucket/empowsec/*"
    },
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::audit-bucket",
      "Condition": { "StringLike": { "s3:prefix": ["empowsec/*"] } }
    }
  ]
}
```

`s3:ListBucket` is needed only so that S3 answers 404 (not 403) for a file that is not there yet. The
tool never deletes; for write-once evidence enable **S3 Object Lock** on the bucket with a default
retention in *compliance* mode (boto3 1.36 and later send the checksums Object Lock requires).

Each object carries its SHA-256 as metadata (`x-amz-meta-sha256`), which the next run compares.
