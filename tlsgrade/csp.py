"""Content-Security-Policy parsing and directive-level analysis.

Parses a CSP header value into ``{directive: [source, ...]}`` and turns
each risky directive into a finding with an exact fix.
"""

from __future__ import annotations

# Directives whose absence is itself a finding when a CSP exists.
RECOMMENDED_DIRECTIVES = ("default-src", "object-src", "base-uri")


def parse_csp(value: str) -> dict[str, list[str]]:
    """Parse a Content-Security-Policy header value.

    Returns a dict mapping lower-cased directive names to their list of
    source expressions. Directives without sources map to an empty list.
    Malformed/empty input yields an empty dict.
    """
    directives: dict[str, list[str]] = {}
    if not value:
        return directives
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        directives[name] = tokens[1:]
    return directives


def analyze_csp(value: str | None) -> list[dict]:
    """Return findings for a CSP header value (``None`` = header missing)."""
    findings: list[dict] = []
    if value is None:
        findings.append(
            {
                "rule": "csp-missing",
                "severity": "high",
                "message": "Content-Security-Policy header is missing.",
                "fix": "Send a Content-Security-Policy header, e.g. "
                "default-src 'self'; object-src 'none'; base-uri 'self'; "
                "frame-ancestors 'none'.",
                "deduction": 15,
            }
        )
        return findings

    directives = parse_csp(value)

    if not directives:
        findings.append(
            {
                "rule": "csp-empty",
                "severity": "high",
                "message": "Content-Security-Policy header is present but empty.",
                "fix": "Send a real policy, e.g. default-src 'self'; "
                "object-src 'none'; base-uri 'self'.",
                "deduction": 15,
            }
        )
        return findings

    for directive, sources in directives.items():
        lowered = [s.strip("'\"").lower() for s in sources]
        raw = [s.lower() for s in sources]
        if "'unsafe-inline'" in raw:
            findings.append(
                {
                    "rule": f"csp-{directive}-unsafe-inline",
                    "severity": "high",
                    "message": f"CSP directive '{directive}' allows 'unsafe-inline'.",
                    "fix": f"Remove 'unsafe-inline' from {directive}; use a nonce "
                    f"or hash for inline scripts/styles instead.",
                    "deduction": 8,
                }
            )
        if "'unsafe-eval'" in raw:
            findings.append(
                {
                    "rule": f"csp-{directive}-unsafe-eval",
                    "severity": "high",
                    "message": f"CSP directive '{directive}' allows 'unsafe-eval'.",
                    "fix": f"Remove 'unsafe-eval' from {directive}; refactor code "
                    "that relies on eval() or new Function().",
                    "deduction": 5,
                }
            )
        if "*" in lowered or "http:" in lowered or "https:" in lowered:
            findings.append(
                {
                    "rule": f"csp-{directive}-wildcard",
                    "severity": "medium",
                    "message": f"CSP directive '{directive}' allows a wildcard "
                    "or any http(s) source.",
                    "fix": f"Replace '*' / http: / https: in {directive} with an "
                    "explicit allow-list of trusted origins.",
                    "deduction": 5,
                }
            )
        if "data:" in lowered:
            findings.append(
                {
                    "rule": f"csp-{directive}-data-uri",
                    "severity": "medium",
                    "message": f"CSP directive '{directive}' allows data: URIs.",
                    "fix": f"Remove data: from {directive} unless the page "
                    "genuinely needs inline data URIs.",
                    "deduction": 3,
                }
            )

    for directive in ("object-src", "base-uri"):
        if directive not in directives:
            findings.append(
                {
                    "rule": f"csp-{directive}-missing",
                    "severity": "low",
                    "message": f"CSP is missing the '{directive}' directive.",
                    "fix": f"Add {directive} 'none'" if directive == "object-src"
                    else "Add base-uri 'self'",
                    "deduction": 3,
                }
            )
    return findings
