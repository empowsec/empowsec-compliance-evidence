<#
.SYNOPSIS
    Register a monthly and a quarterly scheduled task that collect EmpowSec audit evidence.

.DESCRIPTION
    Run once, as an administrator. Install the tool first:

        py -3.13 -m venv C:\EmpowSec\venv
        C:\EmpowSec\venv\Scripts\pip install `
            "empowsec @ https://github.com/empowsec/empowsec-python/archive/refs/tags/v0.1.0.tar.gz" `
            "empowsec-compliance-evidence @ https://github.com/empowsec/empowsec-compliance-evidence/archive/refs/tags/v0.1.0.tar.gz"
        Copy-Item .\Invoke-EvidenceCollection.ps1 C:\EmpowSec\

    The tasks run as a dedicated service account (no administrator rights needed) that can write to the
    destination share. schtasks asks for the account's password.

.PARAMETER ServiceAccount
    For example EXAMPLE\svc-empowsec-evidence
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ServiceAccount,
    [string] $Destination = '\\fileserver\Audit\EmpowSec',
    [string] $ScriptPath = 'C:\EmpowSec\Invoke-EvidenceCollection.ps1'
)

$ErrorActionPreference = 'Stop'

function New-EvidenceTask([string] $Name, [string] $Period, [string[]] $Schedule) {
    $command = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`" -Period $Period -Destination `"$Destination`""
    schtasks.exe /Create /F /TN "EmpowSec\$Name" /TR $command /RU $ServiceAccount /RP '*' @Schedule
    if ($LASTEXITCODE -ne 0) { throw "schtasks failed for $Name" }
}

# 06:15 on the 2nd of every month: the previous month
New-EvidenceTask -Name 'Evidence monthly' -Period 'last-month' -Schedule @('/SC', 'MONTHLY', '/D', '2', '/ST', '06:15')
# 06:45 on the 2nd of January, April, July and October: the previous quarter
New-EvidenceTask -Name 'Evidence quarterly' -Period 'last-quarter' `
    -Schedule @('/SC', 'MONTHLY', '/M', 'JAN,APR,JUL,OCT', '/D', '2', '/ST', '06:45')
