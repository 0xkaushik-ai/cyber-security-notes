# 03 — Dependencies & SCA

## What dependencies are

External code (libraries, packages, frameworks) your app relies on. You didn't write it, but the app can't run without it.

Analogy: flour and sugar are a cake's dependencies. Contaminated flour → contaminated cake, even with a perfect recipe.

```python
import requests   # dependency
import flask      # dependency
```

| Language | File | Package manager |
|---|---|---|
| Python | `requirements.txt`, `pyproject.toml` | pip |
| JavaScript | `package.json` | npm, yarn, pnpm |
| Java | `pom.xml`, `build.gradle` | Maven, Gradle |
| Go | `go.mod` | go modules |
| Ruby | `Gemfile` | bundler |
| PHP | `composer.json` | Composer |
| Rust | `Cargo.toml` | cargo |

## Direct vs transitive

- **Direct:** packages you installed yourself.
- **Transitive:** dependencies of your dependencies.

```
your-app
 └── express            ← direct
      ├── body-parser   ← transitive
      │    └── qs       ← transitive
      └── cookie        ← transitive
```

A typical Node app has hundreds to thousands of transitive dependencies. **Lockfiles** (`package-lock.json`, `poetry.lock`, `go.sum`, …) list them with exact versions — commit them.

## Why it matters for security

Commonly cited: 70–90% of a modern app is third-party code.

- **Vulnerable dependency = vulnerable app** (Log4Shell, CVE-2021-44228).
- **Supply-chain attacks:** event-stream (2018), xz-utils backdoor (CVE-2024-3094), typosquatting (`reqeusts`).
- **Abandoned packages** never get fixes.

## SBOM

**Software Bill of Materials** — full ingredients list of every dependency and version. When a new CVE drops, you can check instantly whether you're affected.

## SCA tools

```bash
npm audit / npm audit fix      # Node
pip-audit / pip-audit --fix    # Python
osv-scanner -r .               # reads lockfiles
trivy fs .                     # whole project
trivy fs --ignore-unfixed .    # only findings that have a fix
```

List the dependency tree:

```bash
npm ls --all
pipdeptree
mvn dependency:tree
go mod graph
cargo tree
```

## Semgrep and "transitive"

| Question | Answer |
|---|---|
| Transitive **dependencies** | Not in free Semgrep CE (SAST only). **Semgrep Supply Chain** (paid) reads lockfiles, labels findings direct/transitive, and does **reachability** (does your code call the vulnerable function?). Transitive reachability support is newer — check current docs per language. |
| Transitive **function calls** in your code | CE: single file/function only. **Semgrep Pro** (`--pro`): cross-function and cross-file taint tracking. |

## Fixing a vulnerable transitive dependency

Upgrade the parent package, or force a version:

```json
// package.json
"overrides": { "lodash": "4.17.21" }
```
