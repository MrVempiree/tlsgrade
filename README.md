# tlsgrade

[![CI](https://github.com/MrVempiree/tlsgrade/actions/workflows/ci.yml/badge.svg)](https://github.com/MrVempiree/tlsgrade/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

**Grade any site's TLS and security headers A–F — live handshake analysis, CSP parsing, cookie flags, exact fixes.**

tlsgrade is a small, dependency-free CLI (Python 3.11+, standard library only). Give it a URL and it performs a live TLS handshake analysis — TLS versions offered, certificate expiry and validity, weak ciphers — plus a security-header grading: HSTS (including preload), Content-Security-Policy (parsed directive by directive), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, cookie flags, and server version disclosure. Every finding comes with an exact fix, in human-readable or JSON output, so it drops straight into CI.

## Why

Most header checkers only fetch headers. tlsgrade also opens a real TLS connection: it tells you which TLS versions the server actually offers, when the certificate expires, and what cipher was negotiated — the things a header-only check cannot see. The output is a grade (A–F), a score, and a fix for every finding, so you can fail a build on a bad grade instead of eyeballing a report.

## Install

```bash
git clone https://github.com/MrVempiree/tlsgrade.git
cd tlsgrade
pip install .
```

Requires Python 3.11 or newer. No third-party dependencies.

## Usage

```bash
tlsgrade https://example.com
tlsgrade https://example.com --json
tlsgrade https://example.com --timeout 5
```

Exit codes: `0` = clean (no findings), `1` = findings present, `2` = error (bad URL, unreachable host).

### Real output

The runs below are against a local test fixture (a `python http.server` serving chosen headers, and a local TLS server with a self-signed certificate) — no third-party site was touched.

A clean site:

```
$ tlsgrade http://127.0.0.1:34649/good
(exit code: 0)
tlsgrade 0.1.0  —  http://127.0.0.1:34649/good
Final URL: http://127.0.0.1:34649/good  (HTTP 200)
Grade: A  (score 100/100)

No findings — clean.
```

A site with no security headers at all:

```
$ tlsgrade http://127.0.0.1:34649/bad
(exit code: 1)
tlsgrade 0.1.0  —  http://127.0.0.1:34649/bad
Final URL: http://127.0.0.1:34649/bad  (HTTP 200)
Grade: F  (score 19/100)

Findings (11):
  1. [HIGH] Strict-Transport-Security header is missing.
     Fix: Send Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  2. [HIGH] Content-Security-Policy header is missing.
     Fix: Send a Content-Security-Policy header, e.g. default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'.
  3. [MEDIUM] X-Frame-Options header is missing.
     Fix: Send X-Frame-Options: DENY (or SAMEORIGIN).
  4. [MEDIUM] X-Content-Type-Options: nosniff is missing.
     Fix: Send X-Content-Type-Options: nosniff
  5. [LOW] Referrer-Policy header is missing.
     Fix: Send Referrer-Policy: strict-origin-when-cross-origin
  6. [LOW] Permissions-Policy header is missing.
     Fix: Send Permissions-Policy, e.g. camera=(), microphone=(), geolocation=()
  7. [LOW] Server header discloses software/version: 'Apache/2.4.41 (Ubuntu)'.
     Fix: Suppress or minimise the Server header (e.g. server_tokens off; in nginx).
  8. [LOW] X-Powered-By header discloses stack: 'PHP/7.4.3'.
     Fix: Remove the X-Powered-By header.
  9. [MEDIUM] Cookie 'session' is missing the Secure flag.
     Fix: Set the Secure flag on cookie 'session' so it is only sent over HTTPS.
  10. [MEDIUM] Cookie 'session' is missing the HttpOnly flag.
     Fix: Set the HttpOnly flag on cookie 'session' so JavaScript cannot read it.
  11. [LOW] Cookie 'session' is missing the SameSite attribute.
     Fix: Set SameSite=Lax (or Strict) on cookie 'session'.
```

JSON output with live TLS details:

```
$ tlsgrade https://127.0.0.1:40845/good --json
(exit code: 0)
{
  "url": "https://127.0.0.1:40845/good",
  "final_url": "https://127.0.0.1:40845/good",
  "status": 200,
  "grade": "A",
  "score": 100,
  "findings": [],
  "tls": {
    "host": "127.0.0.1",
    "port": 40845,
    "negotiated_version": "TLSv1.3",
    "cipher": "TLS_AES_256_GCM_SHA384",
    "cipher_bits": 256,
    "certificate": {
      "subject": [[["commonName", "localhost"]]],
      "issuer": [[["commonName", "localhost"]]],
      "not_before": "Dec  2 07:11:18 2026 GMT",
      "not_after": "Dec  2 07:11:18 2027 GMT",
      "days_to_expiry": 364,
      "expired": false
    },
    "versions_offered": {
      "TLSv1.0": false,
      "TLSv1.1": false,
      "TLSv1.2": true,
      "TLSv1.3": true
    }
  },
  "headers_checked": [
    "content-length",
    "content-security-policy",
    "date",
    "permissions-policy",
    "referrer-policy",
    "server",
    "set-cookie",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options"
  ]
}
```

## What it checks

| Area | Checks |
| --- | --- |
| TLS | Negotiated version, cipher, certificate expiry/validity, TLS 1.0/1.1 still offered, weak ciphers |
| HSTS | Presence, `max-age` (flags < 6 months), `includeSubDomains`, `preload` |
| CSP | Parsed directive by directive — flags `unsafe-inline`, `unsafe-eval`, wildcards, `data:` URIs, missing `object-src` / `base-uri` |
| Clickjacking / MIME | `X-Frame-Options`, `X-Content-Type-Options: nosniff` |
| Privacy | `Referrer-Policy`, `Permissions-Policy` |
| Cookies | `Secure`, `HttpOnly`, `SameSite` on every `Set-Cookie` (including `SameSite=None` without `Secure`) |
| Disclosure | `Server` and `X-Powered-By` version leaks |

## Grading

Starts at 100 and deducts per finding (missing HSTS/CSP −15, missing X-Frame-Options/X-Content-Type-Options −10, TLS 1.0 offered −15, expired certificate −25, and so on). Grades: **A** ≥ 90, **B** ≥ 80, **C** ≥ 70, **D** ≥ 60, **F** < 60.

## CI use

```yaml
- name: Grade staging
  run: tlsgrade https://staging.example.com --json > tlsgrade.json
```

Exit code 1 fails the step when any finding exists, so a grade drop blocks the deploy.

## How tlsgrade differs from fang-scan

[fang-scan](https://github.com/MrVempiree/fang-scan) (also by Lavish Gangwar) is a **client-side (browser) headers checker** — it inspects headers from inside the browser. **tlsgrade is different: it is a CLI** that performs a **live TLS handshake analysis** (versions offered, certificate dates, negotiated cipher) that a browser-side checker cannot do, adds **cookie-flag checks** and **directive-level CSP parsing** (flagging `unsafe-inline`, wildcards, missing `object-src`/`base-uri` per directive), and produces **machine-readable JSON output with exit codes for CI**. Use fang-scan for a quick in-browser check; use tlsgrade for automated, repeatable grading in a pipeline.

## Scope and limitations

- Only scans URLs you own or are authorised to test. Do not point it at sites without permission.
- The header fetch deliberately does not abort on an invalid certificate — a bad certificate is reported as a finding by the TLS probe instead of crashing the scan.
- TLS 1.0/1.1 probing depends on the local OpenSSL build: some systems disable those versions entirely, in which case the probe reports them as not usable rather than not offered.
- Certificate details are read from the leaf certificate only; full chain validation is not performed.
- The scanner follows redirects and grades the final response.
- Plain-HTTP URLs skip the TLS probe (there is no TLS to grade) and are graded on headers only.

## Tests

```bash
pip install pytest
python -m pytest -q
```

37 tests pass (unit tests for the CSP parser, cookie parser and grading logic; integration tests against a local HTTP fixture and a local TLS server with a self-signed certificate). No test touches a real third-party site.

## Keywords

tls scanner, ssl grading, security headers checker, hsts, csp, content security policy, ssl certificate expiry, tls versions, appsec, cybersecurity, security headers audit, cookie flags, http security headers, cli security scanner, python security tool.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.
