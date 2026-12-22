<#
.SYNOPSIS
    Collect one period of empowsec audit evidence and copy it to a file share or SharePoint.

.DESCRIPTION
    Run by the scheduled task that Register-EvidenceTask.ps1 creates. The API key is stored with
    Windows DPAPI: only the service account, on this computer, can read it. Store it once, signed in
    as the service account:

        Get-Credential -UserName 'empowsec-api-key' -Message 'Paste the csk_ API key as the password' |
            Export-Clixml -Path 'C:\EmpowSec\empowsec-api-key.xml'

.PARAMETER Period
    last-month (default), last-quarter, 2026-Q4, 2026-11 ...

.PARAMETER Destination
    A folder or share (\\fileserver\Audit\EmpowSec), sharepoint://..., gdrive://... or s3://...
#>
[CmdletBinding()]
param(
    [string] $Period = 'last-month',
    [string] $Destination = '\\fileserver\Audit\EmpowSec',
    [string] $WorkFolder = 'C:\EmpowSec\runs',
    [string] $Executable = 'C:\EmpowSec\venv\Scripts\empowsec-evidence.exe'
)

$ErrorActionPreference = 'Stop'

$credential = Import-Clixml -Path (Join-Path $PSScriptRoot 'empowsec-api-key.xml')
$env:EMPOWSEC_API_KEY = $credential.GetNetworkCredential().Password

try {
    & $Executable collect --period $Period --output $WorkFolder --dest $Destination
    $code = $LASTEXITCODE
}
finally {
    Remove-Item Env:\EMPOWSEC_API_KEY -ErrorAction SilentlyContinue
}

# 0 = complete, 3 = collected with warnings (see the log), anything else = failed
if ($code -ne 0) {
    Write-EventLog -LogName Application -Source 'EmpowSec Evidence' -EventId 1000 -EntryType Warning `
        -Message "empowsec-evidence exited with code $code for period $Period" -ErrorAction SilentlyContinue
}
exit $code
