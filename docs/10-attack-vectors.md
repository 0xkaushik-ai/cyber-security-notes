# 10 — Attack Vectors

An **attack vector** is the **path or method** an attacker uses to reach and attack a target. House analogy: front door, windows, back door, chimney.

## In CVSS (AV metric)

| Value | Name | Meaning | Example |
|---|---|---|---|
| **AV:N** | Network | Remotely, over the internet | Log4Shell, HTTP.sys RCE |
| **AV:A** | Adjacent | Same LAN / Wi-Fi / Bluetooth | ARP spoofing |
| **AV:L** | Local | Logged-in access or user opens a file | Local privesc, malicious document |
| **AV:P** | Physical | Must touch the device | USB, cold-boot |

```
Physical → Local → Adjacent → Network
lower risk ───────────────► higher risk
```

## Common network attack vectors

| Vector | Example |
|---|---|
| Exposed services / open ports | RDP 3389, SMB 445, SSH 22, DB ports |
| Vulnerable web apps | SQLi, XSS, RCE |
| Unpatched software | EternalBlue, ProxyLogon |
| Phishing | Malicious links/attachments (most common initial access) |
| Weak / stolen credentials | Default creds, password spraying, credential stuffing |
| VPN / edge devices | Fortinet, Ivanti, Citrix, Palo Alto CVEs |
| Cloud misconfiguration | Public buckets, `0.0.0.0/0` |
| Man-in-the-middle | ARP spoofing, rogue Wi-Fi, no TLS |
| DNS attacks | Spoofing, hijacking |
| Insecure Wi-Fi | Weak encryption, evil twin |
| Supply chain | SolarWinds, xz-utils |
| Removable media | Stuxnet |
| Insider threat | Staff misusing access |

## Related terms

| Term | Meaning | Analogy |
|---|---|---|
| Attack surface | All entry points | Every door and window |
| Attack vector | One specific path | The back window |
| Vulnerability | Weakness in the path | Broken lock |
| Exploit | Technique to abuse it | Sliding the window open |
| Payload | What's delivered | Hidden camera |

## Discovering vectors (authorized only)

```bash
nmap -sV -p- target.example.com
nmap --script vuln target.example.com
```

Also: Shodan, Censys, Nessus, OpenVAS, Nuclei.

```
22/tcp   open  ssh     OpenSSH 7.2         ← old version
80/tcp   open  http    Microsoft-IIS/10.0  ← web app vector
3389/tcp open  ms-wbt  RDP                 ← brute-force vector
```

## Reducing vectors

Close unused ports (default deny), no internet-exposed admin services (VPN/bastion/zero trust), patch edge devices fast, MFA, segmentation, TLS 1.2+ and WPA3, WAF/IDS/IPS, phishing training and email security, IaC scanning and CSPM, SIEM/EDR monitoring.
