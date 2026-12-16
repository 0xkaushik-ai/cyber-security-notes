# Cyber Security Notes

Study notes on application and infrastructure security: how vulnerabilities are found, scored, validated, patched and detected. Includes a PowerShell script that validates common Nessus findings on Windows hosts.

## What's inside

```
.
├── README.md                        ← you are here
└── docs/
    ├── README.md                    full index + learning map
    ├── 01-security-testing-types.md SAST, DAST, SCA, IAST, IaC, secrets scanning
    ├── 02-tools.md                  Semgrep, Wiz Code, TruffleHog, Nessus
    ├── 03-dependencies-and-sca.md   direct vs transitive dependencies, SBOM, reachability
    ├── 04-findings-and-triage.md    reading and triaging SAST / SCA / DAST / IaC findings
    ├── 05-cve-cwe-cvss.md           CVE, CWE, CVSS vectors, EPSS, KEV
    ├── 06-poc-payloads-shells.md    proof of concept, payloads, web / reverse / bind shells
    ├── 07-rce-and-code-execution.md RCE, shell execution, production compromise, incident response
    ├── 08-xss.md                    cross-site scripting
    ├── 09-iac-scanning.md           Checkov, Trivy, KICS, CI/CD integration
    ├── 10-attack-vectors.md         attack vectors and attack surface
    ├── 11-patching.md               patch availability, patch diffing, WinSxS
    ├── 12-windows-iis-nessus.md     IIS, Nessus PowerShell validation PoCs
    ├── 13-cortex-xdr.md             EDR vs XDR vs SIEM, Cortex XDR
    ├── 14-ioc.md                    Indicators of Compromise, Pyramid of Pain
    ├── glossary.md                  every term, linked to its page
    └── scripts/
        └── Invoke-NessusPoC.ps1     read-only Nessus finding validator
```

**Start with [docs/README.md](docs/README.md).**

## The big picture

| Stage | Practice | Finds | Example tools |
|---|---|---|---|
| Write code | SAST | Bugs in your own code (CWE) | Semgrep, CodeQL |
| Add libraries | SCA | Known CVEs in dependencies | Trivy, Snyk, Dependabot |
| Commit | Secrets scanning | Leaked keys | TruffleHog, Gitleaks |
| Infrastructure code | IaC scanning | Cloud misconfigurations | Checkov, Trivy, KICS |
| Running app | DAST | Exploitable issues | OWASP ZAP, Burp Suite |
| Servers | Vulnerability scanning + patching | Missing patches, weak config | Nessus, OpenVAS |
| Runtime | EDR / XDR + SIEM | Active attacks | Cortex XDR, CrowdStrike |
| Live cloud | CSPM | Deployed misconfigurations | Wiz, Prowler |

## Nessus PoC script

[`docs/scripts/Invoke-NessusPoC.ps1`](docs/scripts/Invoke-NessusPoC.ps1) runs **read-only** checks on a Windows host and marks each one VULNERABLE / OK / REVIEW / INFO / ERROR, with evidence and suggested fixes. Results are saved as CSV and HTML.

Checks: OS build, specific KBs, patch age, pending reboot, SMBv1, SMB signing, SSL 2.0/3.0 and TLS 1.0/1.1, unquoted service paths, PowerShell v2, RDP NLA, installed software versions, HTTP header disclosure, and (optionally) the WinSxS component store.

```powershell
# Run in an elevated PowerShell session
powershell -ExecutionPolicy Bypass -File .\docs\scripts\Invoke-NessusPoC.ps1

# With values from a Nessus report
.\docs\scripts\Invoke-NessusPoC.ps1 -KB KB5034441,KB5036893 -Software '7-Zip','Java' -Url https://localhost -IncludeWinSxS
```

> Not yet tested on a Windows host. Try it on a lab VM first.

## Legal

Only scan, test or run PoCs against systems you own or have written permission to assess.
Practice on PortSwigger Web Security Academy, TryHackMe, HackTheBox, DVWA or OWASP Juice Shop.
