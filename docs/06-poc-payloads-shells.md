# 06 — PoC, Payloads, Shells

## PoC — Proof of Concept

Code, steps or a request that **proves a vulnerability is real**, usually harmlessly.

| Vulnerability | Typical PoC |
|---|---|
| XSS | `<script>alert(1)</script>` |
| SQL injection | `' OR 1=1--` or `' AND SLEEP(5)--` |
| RCE / command injection | `id`, `whoami`, `hostname` |
| Path traversal | `../../../../etc/passwd` |
| SSTI | `{{7*7}}` → `49` |
| Log4Shell | `${jndi:ldap://callback-server/a}` → DNS/LDAP callback |

| | PoC | Exploit |
|---|---|---|
| Purpose | Prove the bug | Abuse the bug |
| Payload | Harmless | Damaging (shell, data theft) |
| Reliability | Often lab-only | Built for real targets |

**Why PoC matters:** vendors need it to confirm; once public, attackers weaponize it within hours or days; EPSS rises.

**Where published:** GitHub, Exploit-DB, Packet Storm, Nuclei templates, Metasploit modules, researcher blogs, NVD references.

Nuclei template as a safe detector:

```yaml
id: CVE-XXXX-YYYY
info:
  name: Example Path Traversal
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/download?file=../../../../etc/passwd"
    matchers:
      - type: regex
        regex:
          - "root:.*:0:0:"
```

**Warning:** fake PoC repos on GitHub have spread malware to researchers. Read the code first; run only in an isolated VM.

Lifecycle: researcher finds bug → PoC → vendor report → CVE → patch → advisory → public PoC → exploits/scanner templates.

## Payload

The data sent to a vulnerable app to trigger the bug.

- Vulnerability = unlocked door; exploit = how you open it; payload = what you carry in.
- "Sending a payload" = putting it in a URL, form field, header, cookie, JSON body or uploaded file.

```http
GET /api/ping?host=8.8.8.8;id HTTP/1.1
Host: target.example.com
```

| Type | Purpose |
|---|---|
| PoC / test payload | Prove harmlessly |
| Weaponized payload | Malware, web shell, reverse shell |

Tools (authorized testing): Burp Suite (Repeater, Intruder), OWASP ZAP, curl, sqlmap, Nuclei.

## Shells

"Getting / sending a shell" = using a payload to gain interactive command access.

| Type | How it works | Why used |
|---|---|---|
| **Web shell** | Malicious `.php`/`.aspx`/`.jsp` uploaded; runs commands sent over HTTP | Persistent, blends with web traffic |
| **Reverse shell** | Server connects **out** to attacker | Bypasses inbound firewalls |
| **Bind shell** | Server opens a port, attacker connects in | Simple, but usually blocked |
| **C2 agent** | Metasploit Meterpreter, Sliver, Cobalt Strike | File transfer, pivoting, privesc |

```
Recon → vulnerability → exploit → PoC payload → shell payload → post-exploitation
                                                                (privesc, secrets, lateral movement)
```

## Defenses

**Stop payloads:** input validation, output encoding, parameterized queries, no shell with user input, patch CVEs, WAF.

**Stop shells:** egress filtering, safe uploads (type check, outside web root, non-executable folder), minimal containers (no bash/curl/nc), least privilege.

**Detect:** EDR alerts on web server → shell process (`w3wp.exe → cmd.exe`), file integrity monitoring on web root, unusual outbound connections, runtime tools (Falco, Wiz Defend, Sysdig, Cortex XDR).
