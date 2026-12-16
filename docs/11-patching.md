# 11 — Patching: Availability, Patch Diffing, WinSxS

## Patch availability

Whether a fix exists yet for a vulnerability.

| Status | Action |
|---|---|
| ✅ Patch available | Update / upgrade |
| 🟡 Temporary fix / hotfix | Apply, watch for official patch |
| 🟠 Workaround only | Config change, disable feature, WAF rule, block port |
| 🔴 No patch (incl. zero-day) | Mitigate, isolate, monitor |
| ⚫ Won't fix / EOL | Replace or isolate |

CVSS **Remediation Level**: RL:O official, RL:T temporary, RL:W workaround, RL:U unavailable.

**Where you see it:** SCA "Fixed version" field, Microsoft Patch Tuesday (2nd Tuesday) and Security Update Guide, Ubuntu USN / Red Hat RHSA / Debian DSA, GitHub advisories, NVD references.

```
             Patch available?
             /            \
          YES              NO
           |                |
   Patch (by CVSS/      Workaround? ─YES─► mitigate + monitor
   EPSS/KEV priority)       |
                           NO → isolate, WAF, disable, monitor, replace
```

| Situation | Action |
|---|---|
| CVSS 9.8 + patch + KEV | Patch immediately |
| CVSS 9.8 + no patch + public PoC | Mitigate now |
| CVSS 5.0 + patch + unreachable | Normal cycle |
| EOL product | Plan replacement |

| Term | Meaning |
|---|---|
| Zero-day | Exploited before a patch exists |
| N-day | Patch exists but systems unpatched — most real attacks |
| Patch gap | Time from patch release to deployment |
| Hotfix | Urgent out-of-cycle fix |
| Backport | Fix applied to an older version line |
| Virtual patching | Blocking exploitation with WAF/IPS rules |
| EOL | No more patches |
| SLA | e.g. Critical 7 days, High 30 days |

**Backport trap:** distros (Ubuntu, RHEL) backport fixes without changing the upstream version number. Check the distro security tracker before trusting a version-based finding.

```bash
sudo apt update && apt list --upgradable
sudo dnf check-update --security
npm outdated && npm audit fix
pip list --outdated && pip-audit --fix
trivy image myapp:latest
```
```powershell
Get-HotFix
```

**When no patch exists:** disable the feature, virtual patch, restrict network access, vendor workaround, monitor, replace, document accepted risk with owner and review date.

## Patch diffing

Comparing a program **before and after a security patch** to find exactly what changed — and therefore where the bug was.

```
vulnerable.dll ─┐
                ├─► diff ─► changed functions ─► the bug
patched.dll    ─┘
```

- **Source diff** (open source): `git diff v2.14.1 v2.15.0`
- **Binary diff** (closed source): BinDiff, Diaphora, Ghidra Version Tracking, ghidriff. Old/new Windows files come from update packages or WinSxS.

| User | Why |
|---|---|
| Defenders | Understand the CVE, write detections |
| Researchers | Build a PoC |
| Attackers | Build N-day exploits days after Patch Tuesday |

**Lesson:** a released patch reveals the bug, so patching speed matters.

## WinSxS (Windows Side-by-Side)

`C:\Windows\WinSxS` is Windows' **component store**: every version of system files installed by updates.

- Enables repair, update rollback, side-by-side DLL versions.
- Looks huge (10–20 GB+) partly because many files are hard links to System32.
- **Never delete files by hand.** Use DISM:

```powershell
Dism /Online /Cleanup-Image /AnalyzeComponentStore
Dism /Online /Cleanup-Image /StartComponentCleanup
Dism /Online /Cleanup-Image /StartComponentCleanup /ResetBase   # can't uninstall updates afterwards
```

**Nessus relevance:** old vulnerable DLLs left in WinSxS, or patches staged but not active until reboot, can cause file-version false positives. Component cleanup + reboot often clears them.
