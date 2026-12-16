# 01 — Security Testing Types

## SAST — Static Application Security Testing

Analyzes **source code, bytecode or binaries without running them**. White-box testing.

**Finds:** SQL injection, XSS, command injection, path traversal, hardcoded secrets, weak crypto, unsafe deserialization, buffer overflows.

**How it works**
1. Parses code into an AST or data-flow graph.
2. Applies rules ("user input must not reach `eval()`").
3. **Taint analysis:** traces untrusted input (**source**, e.g. `request.args`) to a dangerous function (**sink**, e.g. `db.execute()`). No sanitization on the path → finding.

```python
user = request.args.get("name")                                # source (tainted)
db.execute("SELECT * FROM users WHERE name='" + user + "'")   # sink → SQL injection
```

| Pros | Cons |
|---|---|
| Finds bugs early, while coding | Many false positives |
| Points to exact file and line | Misses runtime and config issues |
| No running app needed | Depends on language support |
| Easy to add to CI/CD and IDEs | Misses complex business-logic bugs |

**Tools:** Semgrep, CodeQL, Bandit (Python), SpotBugs (Java), Brakeman (Rails), Gosec (Go); commercial: Checkmarx, Veracode, Fortify, Snyk Code, SonarQube, Wiz Code.

## DAST — Dynamic Application Security Testing

Tests a **running** application from the outside, like an attacker. Black-box testing.

**How it works**
1. **Crawl** pages, forms, parameters and APIs.
2. **Attack** every input with payloads (`' OR 1=1--`, `<script>alert(1)</script>`, `../../etc/passwd`).
3. **Analyze responses** (SQL errors, reflected scripts, time delays, leaked files).
4. **Report** with the proving request and response.

**Finds:** injection in the live app, auth/session flaws, server misconfiguration, missing security headers, TLS weaknesses, exposed admin panels, SSRF, open redirects, CORS issues.

| Pros | Cons |
|---|---|
| Any language or framework | Needs a running app (later in the cycle) |
| Finds runtime and config issues | Doesn't show the line of code |
| Fewer false positives | Misses pages the crawler can't reach |
| Tests the real environment | Slow; can be noisy or destructive |

**Tools:** OWASP ZAP, Nikto, Nuclei, sqlmap, Wapiti; commercial: Burp Suite Pro/Enterprise, Invicti, Acunetix, Rapid7 InsightAppSec, StackHawk, Qualys WAS.

```bash
docker run -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://your-app.example.com
```

## SAST vs DAST

| | SAST | DAST |
|---|---|---|
| Tests | Source code | Running app |
| View | White-box | Black-box |
| When | Early, while coding | Later, staging or production |
| Shows line of code | Yes | No |
| Finds runtime/config bugs | No | Yes |
| Example | Semgrep | OWASP ZAP, Burp Suite |

Most teams use both.

## All testing types

| Type | What it tests | Example tools |
|---|---|---|
| **SAST** | Your own source code | Semgrep, CodeQL |
| **DAST** | The running app | OWASP ZAP, Burp Suite |
| **SCA** (Software Composition Analysis) | Third-party libraries / dependencies | Snyk, Dependabot, Trivy |
| **IAST** (Interactive AST) | Running app with instrumentation inside it | Contrast Security |
| **Secrets scanning** | Leaked keys and passwords | TruffleHog, Gitleaks |
| **IaC scanning** | Terraform / Kubernetes / Docker config | Checkov, Trivy, KICS |
| **CSPM** (Cloud Security Posture Management) | Already-deployed cloud resources | Wiz, Prowler |
| **Vulnerability scanning** | Servers, OS, network services | Nessus, OpenVAS, Qualys |
| **EDR / XDR** | Runtime attacks on hosts | Cortex XDR, CrowdStrike, Defender |
