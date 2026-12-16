# Application & Infrastructure Security — Study Notes

Notes collected from a Q&A study session. Start with the learning map, then read the topics in order.

## Contents

| # | File | Topics |
|---|---|---|
| 01 | [Security testing types](01-security-testing-types.md) | SAST, DAST, SCA, IAST, IaC scanning, secrets scanning, how they fit together |
| 02 | [Tools](02-tools.md) | Semgrep, Wiz Code, TruffleHog, Nessus, scanners by category |
| 03 | [Dependencies & SCA](03-dependencies-and-sca.md) | Direct vs transitive dependencies, SBOM, supply chain, Semgrep and transitive analysis |
| 04 | [Findings & triage](04-findings-and-triage.md) | SAST, SCA, DAST and IaC findings; how to triage them |
| 05 | [CVE, CWE, CVSS](05-cve-cwe-cvss.md) | CVE IDs, CWE weakness types, CVSS scores and vectors, EPSS, KEV |
| 06 | [PoC, payloads, shells](06-poc-payloads-shells.md) | Proof of concept, payloads, web/reverse/bind shells |
| 07 | [RCE & code execution](07-rce-and-code-execution.md) | RCE, shell execution, code execution on a deployed server, incident response |
| 08 | [XSS](08-xss.md) | Reflected, stored and DOM XSS; prevention |
| 09 | [IaC scanning](09-iac-scanning.md) | Checkov, Trivy, KICS, common findings, CI/CD |
| 10 | [Attack vectors](10-attack-vectors.md) | General meaning, CVSS AV metric, network attack vectors |
| 11 | [Patching](11-patching.md) | Patch availability, zero-day vs N-day, patch diffing, WinSxS |
| 12 | [Windows, IIS & Nessus PoC](12-windows-iis-nessus.md) | IIS, Nessus findings, PowerShell validation PoCs |
| 13 | [Cortex XDR](13-cortex-xdr.md) | EDR vs XDR vs SIEM, Cortex XDR features, Cortex product family |
| 14 | [IOC](14-ioc.md) | Indicators of Compromise, IOC vs IOA, Pyramid of Pain, hunting |
| — | [Glossary](glossary.md) | Every acronym and term in one place |
| — | [scripts/Invoke-NessusPoC.ps1](scripts/Invoke-NessusPoC.ps1) | Read-only PowerShell checks that validate common Nessus Windows findings |

## Learning map

```
   Write code ──► SAST (Semgrep)          → bugs in YOUR code            (CWE)
       │
   Add libraries ──► SCA (Snyk/Trivy)     → known bugs in dependencies   (CVE)
       │
   Commit ──► Secrets (TruffleHog)        → leaked keys
       │
   Infra code ──► IaC (Checkov)           → cloud misconfigurations
       │
   Deploy & run ──► DAST (ZAP/Burp)       → exploitable issues in the live app
       │
   Servers ──► Vuln scan (Nessus) + patching
       │
   Runtime ──► EDR/XDR (Cortex XDR) + SIEM → detect and respond to attacks
       │
   Cloud ──► CSPM (Wiz/Prowler)           → live cloud misconfigurations
```

## Legal note

Only scan, send payloads to, or run PoCs against systems you own or have written permission to test.
Practice legally on PortSwigger Web Security Academy, TryHackMe, HackTheBox, DVWA or OWASP Juice Shop.
