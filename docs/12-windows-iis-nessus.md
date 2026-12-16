# 12 — Windows, IIS & Nessus PowerShell PoC

## IIS — Internet Information Services

Microsoft's web server for Windows (like Apache/Nginx on Linux).

- Current: **IIS 10** (Server 2016, 2019, 2022, 2025)
- Hosts ASP.NET/.NET, classic ASP, PHP, static sites
- Config: `web.config` (site), `applicationHost.config` (server)
- Web root `C:\inetpub\wwwroot`, logs `C:\inetpub\logs\LogFiles`

| Component | Purpose |
|---|---|
| HTTP.sys | Kernel-mode HTTP listener |
| Application pools | Isolated `w3wp.exe` worker processes |
| Modules | Auth, compression, URL rewrite |
| Handlers | Process file types (`.aspx`, `.php`) |

Recon:
```bash
curl -I https://target.example.com
# Server: Microsoft-IIS/10.0
# X-Powered-By: ASP.NET
```

| | IIS | Apache | Nginx |
|---|---|---|---|
| OS | Windows | Mostly Linux | Mostly Linux |
| Config | `web.config` | `.htaccess`, `httpd.conf` | `nginx.conf` |
| Best for | .NET | PHP, general | Reverse proxy, high traffic |

**Notable CVEs:** CVE-2015-1635 (MS15-034, HTTP.sys Range), CVE-2017-7269 (IIS 6 WebDAV), CVE-2021-31166 (HTTP stack, wormable), CVE-2022-21907 (HTTP.sys).

**Common issues:** tilde (`~`) shortname enumeration, version disclosure, detailed errors, directory browsing, WebDAV, exposed `web.config` / leaked **machineKey** (ViewState deserialization RCE), default files, weak TLS.

**Hardening**
```xml
<system.webServer>
  <directoryBrowse enabled="false" />
  <httpErrors errorMode="Custom" />
  <security>
    <requestFiltering removeServerHeader="true" />
  </security>
</system.webServer>
<system.web>
  <customErrors mode="On" />
</system.web>
```
Patch regularly, disable WebDAV/unused modules, separate low-privilege app pools, encrypt `web.config` secrets, unique machineKeys, central logging, `fsutil 8dot3name set 1`, TLS 1.2/1.3 only (IIS Crypto).

## Nessus PowerShell PoC

A **validation PoC**: PowerShell commands and output on the Windows host that **prove a Nessus finding is real** (or a false positive). Not an exploit — it only reads config, versions and patches.

| Finding | PowerShell check | Vulnerable when |
|---|---|---|
| Missing KB | `Get-HotFix -Id KB5034441` | Not found |
| SMBv1 | `Get-SmbServerConfiguration \| Select EnableSMB1Protocol` | True |
| SMB signing | `Get-SmbServerConfiguration \| Select RequireSecuritySignature` | False |
| TLS 1.0 | `Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server"` | Missing key (OS default) or Enabled=1 |
| Unquoted service path | `Get-CimInstance Win32_Service` filter | Exe path with spaces, no quotes |
| PowerShell v2 | `Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root` | Enabled |
| Old software | Uninstall registry keys | Version below fixed version |
| IIS headers | `(Invoke-WebRequest -Uri https://server -Method Head -UseBasicParsing).Headers` | `Server`/`X-Powered-By` present |
| RDP without NLA | `Win32_TSGeneralSetting.UserAuthenticationRequired` | 0 |

Report format:
```
Finding:  SMBv1 Protocol Enabled (Nessus Plugin 100464)
Host:     10.10.5.20 (FILESRV01)
Status:   Confirmed (true positive)
PoC:      PS C:\> Get-SmbServerConfiguration | Select EnableSMB1Protocol
          True
Fix:      Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
```

**False positive causes:** pending reboot, superseding cumulative update, unauthenticated scan, distro/WinSxS file versions. Prefer **credentialed scans**.

## Script

[`scripts/Invoke-NessusPoC.ps1`](scripts/Invoke-NessusPoC.ps1) runs all of these checks (plus OS build, patch age, pending reboot, SSL 2/3, TLS 1.1, optional WinSxS analysis), marks each **VULNERABLE / OK / REVIEW / INFO / ERROR**, and writes CSV + HTML reports. Read-only; makes no changes.

```powershell
# Run as Administrator
powershell -ExecutionPolicy Bypass -File .\Invoke-NessusPoC.ps1
.\Invoke-NessusPoC.ps1 -KB KB5034441,KB5036893 -Software '7-Zip','Java' -Url https://localhost -IncludeWinSxS
```

Not yet tested on Windows — try it on a lab VM first.
