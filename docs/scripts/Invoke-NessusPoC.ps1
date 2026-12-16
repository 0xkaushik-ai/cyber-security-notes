<#
.SYNOPSIS
    Read-only PowerShell PoC checks that validate common Nessus findings on a Windows host.

.DESCRIPTION
    Runs local checks and records evidence for each one: OS build, missing KBs, patch age,
    pending reboot, SMBv1, SMB signing, SSL/TLS protocols, unquoted service paths,
    PowerShell v2, RDP NLA, installed software versions, HTTP header disclosure and,
    optionally, the WinSxS component store.

    The script makes NO changes. Remediation commands are only printed as suggestions.

    Status values:
      VULNERABLE  - finding confirmed (true positive)
      OK          - not vulnerable (Nessus result may be a false positive)
      REVIEW      - needs a manual decision (OS defaults, pending reboot, superseded KB)
      INFO        - information only
      ERROR       - check could not run (usually needs Administrator)

.PARAMETER KB
    KB numbers from the Nessus findings, e.g. KB5034441,KB5036893

.PARAMETER Software
    Product names to look up in installed programs, e.g. '7-Zip','Java'

.PARAMETER Url
    URLs to check for version-disclosing HTTP headers, e.g. https://localhost

.PARAMETER IncludeWinSxS
    Also analyze the WinSxS component store with DISM (slow; needs Administrator).

.PARAMETER PatchAgeDays
    Flag the host if the newest hotfix is older than this many days. Default 45.

.PARAMETER OutputDir
    Folder for the CSV and HTML reports. Default .\NessusPoC_Results

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-NessusPoC.ps1

.EXAMPLE
    .\Invoke-NessusPoC.ps1 -KB KB5034441 -Software '7-Zip','Java' -Url https://localhost -IncludeWinSxS

.NOTES
    Run as Administrator, only on systems you administer or are authorized to assess.
#>
[CmdletBinding()]
param(
    [string[]]$KB = @(),
    [string[]]$Software = @(),
    [string[]]$Url = @(),
    [switch]$IncludeWinSxS,
    [int]$PatchAgeDays = 45,
    [string]$OutputDir = (Join-Path -Path (Get-Location) -ChildPath 'NessusPoC_Results')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:Results      = New-Object System.Collections.Generic.List[object]
$script:CurrentCheck = ''

# ---------------------------------------------------------------- helpers

function Add-Result {
    param(
        [ValidateSet('VULNERABLE', 'OK', 'REVIEW', 'INFO', 'ERROR')]
        [string]$Status,
        [string]$Evidence,
        [string]$Remediation = '',
        [string]$Check = $script:CurrentCheck
    )
    $script:Results.Add([pscustomobject]@{
        Host        = $env:COMPUTERNAME
        Check       = $Check
        Status      = $Status
        Evidence    = $Evidence
        Remediation = $Remediation
        Timestamp   = (Get-Date).ToString('s')
    })
    $color = switch ($Status) {
        'VULNERABLE' { 'Red' }
        'OK'         { 'Green' }
        'REVIEW'     { 'Yellow' }
        'ERROR'      { 'Magenta' }
        default      { 'Gray' }
    }
    Write-Host ("    [{0}] {1}" -f $Status, $Evidence) -ForegroundColor $color
}

function Invoke-Check {
    param([string]$Name, [scriptblock]$Body)
    $script:CurrentCheck = $Name
    Write-Host "[*] $Name" -ForegroundColor Cyan
    try   { & $Body }
    catch { Add-Result -Status ERROR -Evidence $_.Exception.Message }
}

function Get-RegValue {
    # Returns a registry value, or $null if the key or value does not exist.
    param([string]$Path, [string]$Name)
    $item = Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue
    if ($null -ne $item -and $item.PSObject.Properties[$Name]) { return $item.$Name }
    return $null
}

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    Write-Warning 'Not running as Administrator: some checks will return ERROR or incomplete results.'
}

# ---------------------------------------------------------------- 1. OS build

Invoke-Check 'OS version / build' {
    $os   = Get-CimInstance Win32_OperatingSystem
    $cv   = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $ubr  = Get-RegValue $cv 'UBR'
    $disp = Get-RegValue $cv 'DisplayVersion'
    Add-Result -Status INFO -Evidence ("{0} {1} build {2}.{3}, last boot {4}" -f
        $os.Caption, $disp, $os.BuildNumber, $ubr, $os.LastBootUpTime)
}

# ---------------------------------------------------------------- 2. Specific KBs

foreach ($id in $KB) {
    $kbId = $id.Trim().ToUpper()
    if ($kbId -notmatch '^KB') { $kbId = "KB$kbId" }
    Invoke-Check "Patch $kbId installed" {
        $hf = Get-HotFix -Id $kbId -ErrorAction SilentlyContinue
        if ($hf) {
            Add-Result -Status OK -Evidence ("{0} installed on {1}" -f $hf.HotFixID, $hf.InstalledOn)
        } else {
            Add-Result -Status VULNERABLE `
                -Evidence "$kbId not found by Get-HotFix (check whether a later cumulative update superseded it by comparing the OS build)" `
                -Remediation "Install $kbId or the latest cumulative update, reboot, then rescan"
        }
    }
}

# ---------------------------------------------------------------- 3. Patch age

Invoke-Check 'Last patch install date' {
    $latest = Get-HotFix | Where-Object { $_.InstalledOn } |
              Sort-Object InstalledOn -Descending | Select-Object -First 1
    if (-not $latest) {
        Add-Result -Status REVIEW -Evidence 'No hotfix install dates found'
        return
    }
    $age = ((Get-Date) - [datetime]$latest.InstalledOn).Days
    $msg = "Newest hotfix {0} installed {1:yyyy-MM-dd} ({2} days ago)" -f $latest.HotFixID, $latest.InstalledOn, $age
    if ($age -gt $PatchAgeDays) {
        Add-Result -Status VULNERABLE -Evidence $msg -Remediation 'Apply the latest Windows cumulative update'
    } else {
        Add-Result -Status OK -Evidence $msg
    }
}

# ---------------------------------------------------------------- 4. Pending reboot

Invoke-Check 'Pending reboot' {
    $reasons = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $reasons += 'CBS RebootPending'
    }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $reasons += 'WindowsUpdate RebootRequired'
    }
    if (Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations') {
        $reasons += 'PendingFileRenameOperations'
    }
    if ($reasons.Count) {
        Add-Result -Status REVIEW -Evidence ("Reboot pending: {0}. Installed patches may not be active yet (a common cause of Nessus false positives)." -f ($reasons -join ', ')) `
            -Remediation 'Reboot the host, then rescan'
    } else {
        Add-Result -Status OK -Evidence 'No pending reboot'
    }
}

# ---------------------------------------------------------------- 5-6. SMB

Invoke-Check 'SMBv1 enabled' {
    $cfg = Get-SmbServerConfiguration
    if ($cfg.EnableSMB1Protocol) {
        Add-Result -Status VULNERABLE -Evidence 'EnableSMB1Protocol : True' `
            -Remediation 'Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force; Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol'
    } else {
        Add-Result -Status OK -Evidence 'EnableSMB1Protocol : False'
    }
}

Invoke-Check 'SMB signing required' {
    $cfg = Get-SmbServerConfiguration
    if ($cfg.RequireSecuritySignature) {
        Add-Result -Status OK -Evidence 'RequireSecuritySignature : True'
    } else {
        Add-Result -Status VULNERABLE -Evidence 'RequireSecuritySignature : False' `
            -Remediation 'Set-SmbServerConfiguration -RequireSecuritySignature $true -Force (or Group Policy: "Microsoft network server: Digitally sign communications (always)")'
    }
}

# ---------------------------------------------------------------- 7. SSL / TLS

foreach ($proto in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
    Invoke-Check "$proto (Schannel server)" {
        $path    = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$proto\Server"
        $enabled = Get-RegValue $path 'Enabled'
        $dbd     = Get-RegValue $path 'DisabledByDefault'
        $fix     = "Set HKLM:\...\SCHANNEL\Protocols\$proto\Server Enabled=0 and DisabledByDefault=1 (or use IIS Crypto), then reboot"

        if ($null -eq $enabled) {
            if ($proto -like 'SSL*') {
                Add-Result -Status INFO -Evidence 'No registry override; disabled by default on Windows 10 / Server 2016 and later'
            } else {
                Add-Result -Status REVIEW `
                    -Evidence 'No registry override; the OS default applies (enabled on Server 2019 and earlier). Verify from outside: nmap --script ssl-enum-ciphers -p 443 <host>' `
                    -Remediation $fix
            }
        } elseif ($enabled -eq 0) {
            Add-Result -Status OK -Evidence "Enabled=$enabled DisabledByDefault=$dbd"
        } else {
            Add-Result -Status VULNERABLE -Evidence "Enabled=$enabled DisabledByDefault=$dbd" -Remediation $fix
        }
    }
}

# ---------------------------------------------------------------- 8. Unquoted service paths

Invoke-Check 'Unquoted service paths' {
    $bad = Get-CimInstance Win32_Service | Where-Object {
        $_.PathName -and
        $_.PathName -notmatch '^\s*"' -and
        $_.PathName -match '^(.+?\.exe)' -and
        $Matches[1] -match ' '
    }
    if ($bad) {
        $list = ($bad | ForEach-Object { "{0} -> {1}" -f $_.Name, $_.PathName }) -join '; '
        Add-Result -Status VULNERABLE -Evidence $list `
            -Remediation 'Wrap each ImagePath in quotes: HKLM:\SYSTEM\CurrentControlSet\Services\<name>\ImagePath'
    } else {
        Add-Result -Status OK -Evidence 'No unquoted service paths with spaces'
    }
}

# ---------------------------------------------------------------- 9. PowerShell v2

Invoke-Check 'PowerShell v2 enabled' {
    $state = $null
    $f = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction SilentlyContinue
    if ($f) {
        $state = [string]$f.State
    } elseif (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
        $sf = Get-WindowsFeature -Name PowerShell-V2 -ErrorAction SilentlyContinue
        if ($sf) { $state = [string]$sf.InstallState }
    }

    if ($null -eq $state) {
        Add-Result -Status OK -Evidence 'PowerShell v2 feature not present on this OS'
    } elseif ($state -match 'Enabled|Installed') {
        Add-Result -Status VULNERABLE -Evidence "PowerShell v2 state: $state (allows downgrade to bypass logging and AMSI)" `
            -Remediation 'Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root'
    } else {
        Add-Result -Status OK -Evidence "PowerShell v2 state: $state"
    }
}

# ---------------------------------------------------------------- 10. RDP NLA

Invoke-Check 'RDP Network Level Authentication' {
    $deny = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    if ($deny -eq 1) {
        Add-Result -Status OK -Evidence 'RDP is disabled (fDenyTSConnections=1)'
        return
    }
    $ts = Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
    if ($ts.UserAuthenticationRequired -eq 1) {
        Add-Result -Status OK -Evidence 'RDP enabled, NLA required (UserAuthenticationRequired=1)'
    } else {
        Add-Result -Status VULNERABLE -Evidence 'RDP enabled, NLA NOT required (UserAuthenticationRequired=0)' `
            -Remediation 'System Properties > Remote > "Allow connections only from computers running Remote Desktop with Network Level Authentication"'
    }
}

# ---------------------------------------------------------------- 11. Installed software versions

$uninstallKeys = @(
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($name in $Software) {
    Invoke-Check "Installed version: $name" {
        $apps = Get-ItemProperty -Path $uninstallKeys -ErrorAction SilentlyContinue | Where-Object {
            $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like "*$name*"
        }
        if (-not $apps) {
            Add-Result -Status OK -Evidence "No installed program matching '$name'"
            return
        }
        $list = ($apps | ForEach-Object {
            $ver = if ($_.PSObject.Properties['DisplayVersion']) { $_.DisplayVersion } else { 'unknown' }
            "{0} {1}" -f $_.DisplayName, $ver
        }) -join '; '
        Add-Result -Status REVIEW -Evidence $list -Remediation "Compare with the 'Fixed version' in the Nessus plugin; upgrade if lower"
    }
}

# ---------------------------------------------------------------- 12. HTTP header disclosure (IIS etc.)

foreach ($u in $Url) {
    Invoke-Check "HTTP headers: $u" {
        $req = @{ Uri = $u; UseBasicParsing = $true; TimeoutSec = 15 }
        if ($PSVersionTable.PSVersion.Major -ge 7) { $req.SkipCertificateCheck = $true }
        try   { $resp = Invoke-WebRequest @req -Method Head }
        catch { $resp = Invoke-WebRequest @req -Method Get }   # some servers reject HEAD

        $leaks = @()
        foreach ($h in 'Server', 'X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version') {
            if ($resp.Headers.ContainsKey($h)) { $leaks += "${h}: $($resp.Headers[$h] -join ', ')" }
        }
        if ($u -like 'https*' -and -not $resp.Headers.ContainsKey('Strict-Transport-Security')) {
            $leaks += 'Strict-Transport-Security header missing'
        }

        if ($leaks.Count) {
            Add-Result -Status VULNERABLE -Evidence ($leaks -join '; ') `
                -Remediation 'IIS: <requestFiltering removeServerHeader="true" />, remove X-Powered-By in HTTP Response Headers, <httpRuntime enableVersionHeader="false" />, add HSTS'
        } else {
            Add-Result -Status OK -Evidence 'No version-disclosing headers; HSTS present'
        }
    }
}

# ---------------------------------------------------------------- 13. WinSxS component store (optional)

if ($IncludeWinSxS) {
    Invoke-Check 'WinSxS component store' {
        $out = & dism.exe /Online /Cleanup-Image /AnalyzeComponentStore 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw "DISM exit code $LASTEXITCODE (needs Administrator). $out" }

        $lines = ($out -split "`r?`n" | Where-Object { $_ -match ' : ' } | ForEach-Object { $_.Trim() }) -join '; '
        $recommended = if ($out -match 'Cleanup Recommended\s*:\s*(\w+)') { $Matches[1] } else { 'unknown' }

        if ($recommended -eq 'Yes') {
            Add-Result -Status REVIEW -Evidence $lines `
                -Remediation 'Dism /Online /Cleanup-Image /StartComponentCleanup (removes superseded component versions that can trigger file-version findings)'
        } else {
            Add-Result -Status INFO -Evidence $lines
        }
    }
}

# ---------------------------------------------------------------- report

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$base  = Join-Path $OutputDir ("{0}_{1}" -f $env:COMPUTERNAME, $stamp)

$script:Results | Export-Csv -Path "$base.csv" -NoTypeInformation -Encoding UTF8

$css = @'
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px}
table{border-collapse:collapse;width:100%}
th,td{border:1px solid #ccc;padding:6px;text-align:left;vertical-align:top;font-size:13px}
th{background:#f0f0f0}
</style>
'@
$script:Results |
    Select-Object Check, Status, Evidence, Remediation, Timestamp |
    ConvertTo-Html -Head $css -Title "Nessus PoC - $env:COMPUTERNAME" `
        -PreContent "<h1>Nessus PoC validation: $env:COMPUTERNAME</h1><p>Generated $(Get-Date). Read-only checks.</p>" |
    Out-File -FilePath "$base.html" -Encoding UTF8

Write-Host ''
Write-Host '==================== SUMMARY ====================' -ForegroundColor Cyan
$script:Results | Group-Object Status | Sort-Object Name |
    ForEach-Object { Write-Host ("{0,-11} {1}" -f $_.Name, $_.Count) }
Write-Host ''
Write-Host "CSV : $base.csv"
Write-Host "HTML: $base.html"
