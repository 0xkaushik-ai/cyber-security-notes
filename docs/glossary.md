# Glossary

| Term | Meaning | See |
|---|---|---|
| **AC / AV / PR / UI / S** | CVSS metrics: Attack Complexity, Attack Vector, Privileges Required, User Interaction, Scope | [05](05-cve-cwe-cvss.md) |
| **Attack surface** | All possible entry points | [10](10-attack-vectors.md) |
| **Attack vector** | One path used to attack | [10](10-attack-vectors.md) |
| **Backport** | Fix applied to an older version line | [11](11-patching.md) |
| **Bind shell** | Target opens a port; attacker connects in | [06](06-poc-payloads-shells.md) |
| **BIOC / IOC / IOA** | Behavioral IOC / Indicator of Compromise / Indicator of Attack | [14](14-ioc.md) |
| **CAPEC** | Catalog of attack patterns | [05](05-cve-cwe-cvss.md) |
| **CNA** | Organization allowed to assign CVE IDs | [05](05-cve-cwe-cvss.md) |
| **CSPM** | Cloud Security Posture Management | [09](09-iac-scanning.md) |
| **CVE** | ID for a specific public vulnerability | [05](05-cve-cwe-cvss.md) |
| **CVSS** | Severity score 0–10 | [05](05-cve-cwe-cvss.md) |
| **CWE** | Type of weakness | [05](05-cve-cwe-cvss.md) |
| **DAST** | Dynamic testing of a running app | [01](01-security-testing-types.md) |
| **Dependency (direct / transitive)** | Library you use / library your libraries use | [03](03-dependencies-and-sca.md) |
| **EDR / XDR** | Endpoint / Extended Detection and Response | [13](13-cortex-xdr.md) |
| **Egress filtering** | Blocking unexpected outbound traffic | [06](06-poc-payloads-shells.md) |
| **EOL** | End of life; no more patches | [11](11-patching.md) |
| **EPSS** | Probability of exploitation in 30 days | [05](05-cve-cwe-cvss.md) |
| **Exploit** | Technique/code that abuses a vulnerability | [06](06-poc-payloads-shells.md) |
| **IaC** | Infrastructure as Code | [09](09-iac-scanning.md) |
| **IAST** | Interactive AST (instrumented running app) | [01](01-security-testing-types.md) |
| **IIS** | Microsoft's web server | [12](12-windows-iis-nessus.md) |
| **KEV** | CISA Known Exploited Vulnerabilities catalog | [05](05-cve-cwe-cvss.md) |
| **Lockfile** | Exact versions of all dependencies | [03](03-dependencies-and-sca.md) |
| **N-day** | Known vuln with patch, still unpatched | [11](11-patching.md) |
| **Nessus** | Tenable vulnerability scanner | [12](12-windows-iis-nessus.md) |
| **NVD** | NIST database enriching CVEs with CVSS | [05](05-cve-cwe-cvss.md) |
| **OWASP Top 10** | Top web risk categories | [05](05-cve-cwe-cvss.md) |
| **Patch diffing** | Comparing pre/post-patch code to find the bug | [11](11-patching.md) |
| **Payload** | Data sent to trigger a vulnerability | [06](06-poc-payloads-shells.md) |
| **PoC** | Proof of Concept | [06](06-poc-payloads-shells.md) |
| **RCE** | Remote Code Execution | [07](07-rce-and-code-execution.md) |
| **Reachability** | Whether your code calls the vulnerable function | [03](03-dependencies-and-sca.md) |
| **Reverse shell** | Target connects out to attacker | [06](06-poc-payloads-shells.md) |
| **SAST** | Static analysis of source code | [01](01-security-testing-types.md) |
| **SBOM** | Software Bill of Materials | [03](03-dependencies-and-sca.md) |
| **SCA** | Software Composition Analysis (dependencies) | [03](03-dependencies-and-sca.md) |
| **Semgrep** | Open-source SAST tool | [02](02-tools.md) |
| **Shell execution** | Running OS commands through a shell | [07](07-rce-and-code-execution.md) |
| **SIEM / SOAR** | Log analytics / security automation | [13](13-cortex-xdr.md) |
| **Sink / Source** | Dangerous function / untrusted input (taint analysis) | [01](01-security-testing-types.md) |
| **SSTI** | Server-Side Template Injection | [07](07-rce-and-code-execution.md) |
| **Taint analysis** | Tracking untrusted data from source to sink | [01](01-security-testing-types.md) |
| **TruffleHog** | Secrets scanner with live verification | [02](02-tools.md) |
| **Virtual patching** | WAF/IPS rule blocking exploitation | [11](11-patching.md) |
| **WAF** | Web Application Firewall | [06](06-poc-payloads-shells.md) |
| **Web shell** | Malicious server script that runs commands | [06](06-poc-payloads-shells.md) |
| **WinSxS** | Windows component store | [11](11-patching.md) |
| **Wiz Code** | Wiz's code-to-cloud security product | [02](02-tools.md) |
| **XSS** | Cross-Site Scripting | [08](08-xss.md) |
| **Zero-day** | Exploited before a patch exists | [11](11-patching.md) |
