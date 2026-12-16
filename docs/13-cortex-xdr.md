# 13 — Cortex XDR

**Cortex XDR** is Palo Alto Networks' **Extended Detection and Response** platform: detects, investigates and responds to attacks across endpoints, network, cloud and identity.

## EDR vs XDR vs SIEM

| | EDR | XDR | SIEM |
|---|---|---|---|
| Watches | Endpoints | Endpoints + network + cloud + identity | Logs from everything |
| Job | Stop threats on a machine | Correlate into one attack story, respond | Store, search, alert |
| Examples | CrowdStrike Falcon, Defender for Endpoint | Cortex XDR, Defender XDR, SentinelOne | Splunk, Sentinel, QRadar |

## How it works

```
XDR agent (Win/Linux/Mac) ─┐
Palo Alto firewalls       ─┤
Cloud logs                ─┼─► Data lake → ML analytics + rules + threat intel ─► Incidents
Identity (AD)             ─┤                                                    ► Causality chain
3rd-party logs            ─┘                                                    ► Automated response
```

## Capabilities

**Prevention:** ML + WildFire malware analysis, exploit protection, ransomware protection, behavioral threat protection (e.g. `w3wp.exe → cmd.exe → powershell.exe`).

**Detection:** UEBA analytics, MITRE ATT&CK mapping, custom BIOCs and IOCs.

**Investigation:** causality view (`outlook.exe → invoice.docm → winword.exe → powershell.exe → C2`), incident grouping, XQL hunting:

```sql
dataset = xdr_data
| filter event_type = ENUM.PROCESS
   and actor_process_image_name = "w3wp.exe"
   and action_process_image_name in ("cmd.exe", "powershell.exe")
| fields agent_hostname, actor_process_image_name, action_process_image_command_line
```

**Response:** isolate host, kill process, quarantine file, block hash, Live Terminal, run scripts, XSOAR playbooks.

**Extras (licence-dependent):** host inventory, vulnerability assessment, device control, host firewall, disk encryption, forensics.

## Cortex family

| Product | Role |
|---|---|
| Cortex XDR | Detection and response |
| Cortex XSOAR | SOAR — automation and playbooks |
| Cortex XSIAM | AI SOC platform (SIEM + XDR + SOAR + ASM) |
| Cortex Xpanse | Attack surface management |
| Cortex Cloud | CNAPP, successor to Prisma Cloud (comparable to Wiz) |

Names and bundles change often — check Palo Alto's site.

## Connections to other topics

| Topic | Cortex XDR role |
|---|---|
| RCE / shell execution | Detects web server spawning shells |
| Payloads / reverse shells | Flags suspicious outbound connections and PowerShell |
| CVE / patching | Endpoint vulnerability assessment |
| Nessus PoC | Live Terminal / scripts can run checks across hosts |
| Code execution in production | Isolate, investigate, collect forensics |

Competitors: CrowdStrike Falcon Insight XDR, Microsoft Defender XDR, SentinelOne Singularity, Trend Micro Vision One, Sophos XDR.
