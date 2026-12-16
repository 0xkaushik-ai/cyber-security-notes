# 07 — RCE, Shell Execution & Code Execution on a Deployed Server

## RCE — Remote Code Execution

An attacker can run their own commands or code on a remote machine over the network. Usually the most severe vulnerability class.

**Impact:** steal data, install malware/ransomware/miners, backdoors, lateral movement, delete or modify anything.

| Cause | Example | CWE |
|---|---|---|
| Command injection | `os.system("ping " + input)` | CWE-78 |
| Insecure deserialization | `pickle.loads(data)`, Java `ObjectInputStream` | CWE-502 |
| Code injection | `eval(user_input)` | CWE-94 |
| File upload | Uploading `shell.aspx` | CWE-434 |
| Template injection | `{{7*7}}` | CWE-1336 |
| Memory corruption | Buffer overflows (HTTP.sys bugs) | CWE-787 |
| Vulnerable library | Log4Shell | CWE-917 |

Other meanings of "RC": Release Candidate (`v2.0-rc1`), RC4 (broken cipher), race condition, root cause.

## Shell execution

Running OS commands through a shell (Bash, sh, cmd.exe, PowerShell). The shell interprets special characters:

| Char | Meaning |
|---|---|
| `;` | Run next command |
| `&&` / `\|\|` | Run next if success / failure |
| `\|` | Pipe |
| `` `cmd` `` / `$(cmd)` | Command substitution |
| `>` `<` | Redirect |

```python
os.system("ping -c 1 " + host)                     # ❌ shell
subprocess.run("ping -c 1 " + host, shell=True)    # ❌ shell=True
subprocess.run(["ping", "-c", "1", host])          # ✅ no shell, argument list
```

Input `8.8.8.8; cat /etc/passwd` runs both commands in the unsafe versions.

| Language | Risky functions |
|---|---|
| Python | `os.system`, `os.popen`, `subprocess(shell=True)` |
| PHP | `system`, `exec`, `shell_exec`, `passthru`, backticks |
| Node.js | `child_process.exec`, `execSync` (use `execFile` / `spawn`) |
| Java | `Runtime.exec("sh -c ...")` |
| Ruby | `system`, backticks, `%x()` |
| .NET | `Process.Start("cmd.exe", "/c " + input)` |

Semgrep rule:

```yaml
rules:
  - id: subprocess-shell-true
    pattern: subprocess.$FUNC(..., shell=True, ...)
    message: Avoid shell=True – risk of command injection
    metadata:
      cwe: "CWE-78: OS Command Injection"
    languages: [python]
    severity: ERROR
```

## Code execution on a deployed server

Someone can run their own code on your **live production** system.

| | Normal | Malicious |
|---|---|---|
| Who | Your developers | Attacker |
| How | CI/CD, reviewed code | Exploiting a bug |
| Permission | Authorized | Unauthorized |

**Why production is critical:** it holds secrets (env vars, `web.config`, `.env`), real databases, cloud metadata (`169.254.169.254` → IAM credentials), internal network access, and all users' sessions.

| Path in | Caught by |
|---|---|
| Command injection | SAST, DAST |
| Vulnerable dependency | SCA |
| Deserialization | SAST |
| File upload → web shell | DAST, review |
| SSTI | DAST, SAST |
| Unpatched server software | Vuln scanner, CVE tracking |
| Misconfiguration | IaC scanning, CSPM |
| Leaked credentials | Secrets scanning |
| Supply chain | SCA, pipeline security |

Example flow:
```
1. /api/ping?host=8.8.8.8
2. /api/ping?host=8.8.8.8;id        (PoC)
3. uid=33(www-data)                 (confirmed)
4. env → DB_PASSWORD, AWS keys      (secrets)
5. pivot to DB / cloud              (impact)
```

## Prevention (defense in depth)

- **Code:** no `eval`, no `shell=True`, no unsafe deserialization; patch libraries.
- **Hardening:** non-root user, read-only filesystem, dropped capabilities, minimal/distroless images, patched OS and web server.
- **Secrets:** secret manager, IMDSv2 on AWS, least-privilege IAM role.
- **Network:** WAF, egress filtering, segmentation.
- **Infra:** IaC scanning before deploy, CSPM after.

## Detection signs

- Web server process spawning a shell (`w3wp.exe → cmd.exe`, `java → /bin/sh`)
- New `.aspx`/`.php`/`.jsp` files in the web root
- Unusual outbound connections, high CPU (miners)
- New users, cron jobs, scheduled tasks, SSH keys
- Unusual metadata access or cloud API calls

Tools: EDR/XDR (Cortex XDR, CrowdStrike, Defender), runtime security (Falco, Wiz Defend, Sysdig), SIEM.

## Incident response basics

1. **Contain** — isolate host, block IPs.
2. **Preserve evidence** — snapshots, logs.
3. **Rotate all secrets** the server could reach.
4. **Root cause** — which vulnerability?
5. **Rebuild from a clean image** — don't just "clean".
6. **Patch and rescan** (SAST/SCA/DAST).
7. **Hunt for lateral movement.**
