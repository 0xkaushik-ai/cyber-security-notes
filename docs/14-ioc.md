# 14 — IOC (Indicator of Compromise)

An **IOC** is a piece of **forensic evidence that a system has been or is being attacked**: a "fingerprint" the attacker left behind. Defenders search for IOCs to find compromised hosts, block attackers and investigate incidents.

## Types of IOC

| Type | Examples |
|---|---|
| **File hashes** | MD5 / SHA1 / SHA256 of malware, web shells, tools |
| **IP addresses** | C2 servers, scanning or exfiltration IPs |
| **Domains / URLs** | Phishing sites, malware download URLs, C2 domains |
| **Email indicators** | Sender address, subject, attachment name, mail server |
| **File names / paths** | `C:\inetpub\wwwroot\uploads\shell.aspx`, `/tmp/.x/miner` |
| **Registry keys** | Run keys used for persistence |
| **Processes / command lines** | `powershell -enc ...`, `w3wp.exe → cmd.exe` |
| **Network artifacts** | User-Agent strings, JA3/JA4 TLS fingerprints, unusual ports |
| **Accounts / tasks / services** | New admin users, scheduled tasks, unknown services |

## IOC vs IOA vs BIOC

| | IOC | IOA (Indicator of Attack) / BIOC |
|---|---|---|
| Describes | **What** was left behind (artifacts) | **Behavior** — what the attacker is doing |
| Example | SHA256 of a known web shell | Web server process spawning PowerShell |
| Timing | Often after the fact (reactive) | Can catch attacks in progress (proactive) |
| Evasion | Easy — change one byte, new IP | Harder — behavior must change |

## Pyramid of Pain (David Bianco)

How much it hurts the attacker when you detect and block each indicator type:

```
              ▲  TTPs (tactics, techniques, procedures)   ← tough for attacker to change
              │  Tools
              │  Network / host artifacts
              │  Domain names
              │  IP addresses
              │  Hash values                              ← trivial for attacker to change
```

Hashes and IPs are cheap to block but easy to evade; behavior/TTP detection (MITRE ATT&CK) lasts longer.

## Where IOCs come from

- Threat intel feeds: AlienVault OTX, abuse.ch (URLhaus, MalwareBazaar, ThreatFox), MISP communities, CISA advisories, vendor reports
- Your own incident investigations
- Sandboxes: VirusTotal, Any.Run, WildFire

**Formats:** STIX/TAXII (standard sharing), MISP, OpenIOC, YARA (file patterns), Sigma (log detections), Snort/Suricata (network).

## Using IOCs

| Tool | Use |
|---|---|
| EDR / XDR (Cortex XDR, CrowdStrike, Defender) | Block hashes, hunt across endpoints |
| SIEM (Splunk, Sentinel) | Search logs for IPs/domains |
| Firewall / proxy / DNS | Block IPs, domains, URLs |
| Email gateway | Block senders, attachments |
| VirusTotal | Check a hash, IP or domain reputation |

PowerShell examples (on a host you administer):

```powershell
# Hash a suspicious file and compare with an IOC list
Get-FileHash C:\inetpub\wwwroot\uploads\shell.aspx -Algorithm SHA256

# Look for connections to a known-bad IP
Get-NetTCPConnection | Where-Object RemoteAddress -eq '203.0.113.50'

# Recently created .aspx files in the web root (web shell hunting)
Get-ChildItem C:\inetpub\wwwroot -Recurse -Include *.aspx,*.ashx,*.asmx |
  Where-Object CreationTime -gt (Get-Date).AddDays(-7)
```

Cortex XDR XQL — hunt for an IOC hash:

```sql
dataset = xdr_data
| filter action_file_sha256 = "<sha256-from-ioc-feed>"
| fields agent_hostname, action_file_path, _time
```

## Limits

- IOCs go stale fast (attackers rotate IPs, domains and hashes).
- Shared IPs/CDNs cause false positives.
- Combine IOCs with behavioral detection (IOA/BIOC, ATT&CK).
