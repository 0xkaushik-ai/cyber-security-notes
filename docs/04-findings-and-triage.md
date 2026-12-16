# 04 — Findings & Triage

## SAST finding

An alert that **your own code** has a likely weakness at a specific **file and line**. Tagged with a **CWE** (no CVE — nobody has published it).

```
❌ HIGH  python.flask.security.injection.tainted-sql-string
   CWE:    CWE-89: SQL Injection
   OWASP:  A03:2021 – Injection
   File:   app/login.py:42
   Source: request.form["username"]   (line 40)
   Sink:   cursor.execute(query)      (line 42)
   Fix:    cursor.execute("SELECT * FROM users WHERE name = %s", (username,))
```

| Field | Meaning |
|---|---|
| Rule ID | Which check fired |
| Severity | Low / Medium / High / Critical |
| CWE / OWASP | Weakness type and risk category |
| File + line | Location in your code |
| Source → Sink | Data-flow from untrusted input to dangerous function |
| Confidence | How sure the tool is |

Common SAST findings: SQLi (CWE-89), XSS (CWE-79), command injection (CWE-78), path traversal (CWE-22), hardcoded secret (CWE-798), weak crypto (CWE-327), insecure deserialization (CWE-502), SSRF (CWE-918).

## SCA finding

An alert that a **dependency** has a **known vulnerability (CVE)**, bad license, or is malicious/abandoned.

```
❌ CRITICAL  CVE-2021-44228  (Log4Shell)
   Package:    org.apache.logging.log4j:log4j-core
   Installed:  2.14.1
   Fixed in:   2.17.1
   Dependency: transitive (via spring-boot-starter-log4j2)
   CVSS:       10.0
   Reachable:  Yes
   File:       pom.xml
```

Types: vulnerability, license, malicious package, outdated/abandoned.

## Comparison

| | SAST | SCA | DAST | IaC |
|---|---|---|---|---|
| Problem in | Your code | A library | Running app | Infra config |
| Points to | File + line | Package + version | URL + parameter | Resource + file |
| ID | CWE | CVE | CWE (sometimes CVE) | Check ID (e.g. CKV_AWS_24) |
| Fix | Change code | Upgrade package | Fix code/config, retest | Fix config |

## Triage steps

1. **True positive?** Read the code, follow the data flow. Input may be validated somewhere the tool can't see.
2. **Exploitable / reachable?** Can an attacker control the source? Is the function actually called? Internet-facing?
3. **Prioritize** with CVSS + EPSS + KEV + exposure + reachability.
4. **Fix:**
   - SAST → secure pattern (parameterized queries, encoding, validation, safe APIs).
   - SCA direct → upgrade; transitive → upgrade parent or override.
   - No fix available → workaround, WAF, replace library.
5. **False positive / accepted risk** → suppress **with a written reason**.
6. **Rescan** to confirm.

```python
cursor.execute(query)  # nosemgrep: tainted-sql-string -- input validated by allowlist above
```
