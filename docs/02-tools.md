# 02 — Tools

## Semgrep ("semantic grep")

Open-source **SAST** tool. Rules look like the code you want to find, not like regex.

- Understands code structure (AST): ignores whitespace, comments, formatting.
- Metavariables like `$X` match any expression.
- 30+ languages: Python, JS/TS, Go, Java, C, Ruby, PHP, Terraform, …

```yaml
rules:
  - id: no-eval
    pattern: eval($X)
    message: Avoid eval() — possible code injection
    languages: [python, javascript]
    severity: ERROR
```

```bash
pip install semgrep
semgrep --config auto .              # community rules for your code
semgrep --config p/owasp-top-ten .
semgrep --config myrule.yaml src/
semgrep --config p/terraform .       # IaC rules
```

**Editions**

| Edition | Scope |
|---|---|
| Community (free) | SAST, single file / single function analysis |
| Pro / AppSec Platform | Cross-file and cross-function (interprocedural, interfile) taint analysis |
| Supply Chain | SCA from lockfiles, direct + transitive dependencies, reachability |
| Secrets | Secret detection |

Taint-mode rule:

```yaml
rules:
  - id: sqli-taint
    mode: taint
    pattern-sources:
      - pattern: request.args.get(...)
    pattern-sinks:
      - pattern: db.execute(...)
    message: User input reaches SQL query
    languages: [python]
    severity: ERROR
```

```bash
semgrep --config rule.yaml .         # CE: misses cross-file flows
semgrep --pro --config rule.yaml .   # Pro: follows flows across files
```

Suppress a reviewed false positive: `cursor.execute(query)  # nosemgrep: rule-id -- reason`

## Wiz Code

Code-security product from **Wiz** (cloud security company, launched 2024). Google announced in March 2025 it would acquire Wiz for about $32B — check current status.

**Scans:** IaC, secrets, SCA (dependency CVEs), SAST, container images, sensitive data/malware in repos.

**Differentiator — code-to-cloud tracing:** maps a running cloud resource back to its repo, commit and developer, and prioritizes code findings by real cloud exposure (Wiz Security Graph).

**Runs in:** VS Code extension, `wizcli`, GitHub/GitLab/Bitbucket/Azure DevOps PR checks, CI/CD.

| | Semgrep | Wiz Code |
|---|---|---|
| Core strength | Custom code-pattern rules | Code-to-cloud context |
| Open source | Yes (CE) | No |
| Best for | Dev/AppSec teams writing rules | Cloud security teams using Wiz |

## TruffleHog

Open-source **secrets scanner** by Truffle Security.

- Scans **full git history** (deleted secrets still found).
- 800+ secret types (AWS keys, GitHub tokens, Stripe, Slack, DB creds, private keys).
- **Verifies** each secret against the real service → `verified` / `unverified` / `unknown`. Cuts false positives.
- Sources: git, GitHub/GitLab orgs, filesystem, S3/GCS, Docker images, Jenkins, Postman, Slack, Confluence, Jira, …

```bash
trufflehog git https://github.com/org/repo --results=verified
trufflehog github --org=myorg --token=$GITHUB_TOKEN
trufflehog filesystem ./path
trufflehog docker --image myimage:latest
```

| Tool | Notes |
|---|---|
| TruffleHog | Live verification; many source types |
| Gitleaks | Fast, regex-based, popular in CI; no verification |
| Semgrep Secrets / Wiz Code | Part of larger platforms |

Verification authenticates to third-party services — only use on authorized targets.

## Nessus

Tenable's **vulnerability scanner** for servers, workstations and network devices. Reports missing patches (CVEs), misconfigurations, weak credentials, end-of-life software. Each finding is a **plugin** with ID, CVEs, CVSS, "Exploit available", solution and evidence.

Use **credentialed scans** for far fewer false positives. See [12 — Windows, IIS & Nessus](12-windows-iis-nessus.md).

## Tools by category

| Category | Free | Commercial |
|---|---|---|
| SAST | Semgrep CE, CodeQL, Bandit, Gosec | Checkmarx, Veracode, Snyk Code, Semgrep Pro |
| DAST | OWASP ZAP, Nuclei, Nikto, sqlmap | Burp Suite, Invicti, Acunetix |
| SCA | Dependabot, npm audit, pip-audit, OSV-Scanner, Trivy, Grype | Snyk, Mend, Sonatype, Semgrep Supply Chain |
| Secrets | TruffleHog, Gitleaks | GitGuardian, Wiz Code |
| IaC | Checkov, Trivy, KICS, Terrascan, hadolint, kube-linter | Wiz Code, Prisma Cloud, Snyk IaC |
| Vuln scanning | OpenVAS, Nmap NSE, Nuclei | Nessus, Qualys, Rapid7 |
| CSPM | Prowler | Wiz, Prisma Cloud, Cortex Cloud |
| EDR/XDR | Wazuh | Cortex XDR, CrowdStrike, Defender XDR, SentinelOne |
