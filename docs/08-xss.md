# 08 — XSS (Cross-Site Scripting)

An attacker gets a website to **run their JavaScript in other users' browsers**, because the site shows user input without escaping it.

- **CWE-79**, OWASP **A03:2021 Injection**, #1 in CWE Top 25 (2024).

## Example

```html
<p>You searched for: <?= $_GET["q"] ?></p>
```

Link: `https://site.com/search?q=<script>alert(document.cookie)</script>`
Result: the victim's browser runs the script as if it came from the trusted site.

## Impact

Session hijacking (steal cookies/tokens), actions as the victim, fake login forms, keylogging, redirects, worms (Samy MySpace worm, 2005, ~1M profiles in a day).

## Types

| Type | How | Example |
|---|---|---|
| **Reflected** | Payload in the request, reflected back; victim must click a link | `?q=<script>...</script>` |
| **Stored** | Payload saved on the server, runs for everyone who views it — most dangerous | Malicious comment |
| **DOM-based** | Flaw is in client-side JS; server may never see the payload | `el.innerHTML = location.hash` |

```javascript
// DOM XSS
document.getElementById("msg").innerHTML = location.hash.substring(1);
// https://site.com/#<img src=x onerror=alert(1)>
```

## Test payloads (authorized testing)

```html
<script>alert(1)</script>
<img src=x onerror=alert(1)>
<svg onload=alert(1)>
"><script>alert(1)</script>
javascript:alert(1)
```

## Prevention

1. **Output encoding** — `<`→`&lt;`, `>`→`&gt;`, `"`→`&quot;`, `'`→`&#x27;`, `&`→`&amp;`.
2. **Auto-escaping frameworks** (React, Angular, Vue, Jinja2, Django). Avoid escape hatches: `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrustHtml`, `|safe`.
3. **Safe DOM APIs** — `el.textContent = input` ✅, `el.innerHTML = input` ❌.
4. **Sanitize** when HTML is needed — `DOMPurify.sanitize(input)`.
5. **CSP** — `Content-Security-Policy: default-src 'self'; script-src 'self'`.
6. **HttpOnly cookies** — `Set-Cookie: session=abc; HttpOnly; Secure; SameSite=Lax`.
7. **Input validation** with allowlists.

## Detection

SAST (Semgrep):

```yaml
rules:
  - id: dom-xss-innerhtml
    pattern: $EL.innerHTML = $X
    message: Possible DOM XSS – use textContent or sanitize with DOMPurify
    languages: [javascript]
    severity: WARNING
```

DAST (ZAP, Burp) injects payloads into every parameter and checks for unescaped reflection.

## Practice

PortSwigger Web Security Academy, OWASP Juice Shop, DVWA, Google XSS game, HackTheBox, TryHackMe.
