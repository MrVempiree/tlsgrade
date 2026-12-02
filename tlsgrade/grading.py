"""Grading: turn a list of findings into a 0-100 score and an A-F grade."""

from __future__ import annotations


def grade_from_score(score: int) -> str:
    """Map a 0-100 score to a letter grade."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def score_findings(findings: list[dict]) -> tuple[int, str]:
    """Compute (score, grade) from findings.

    Starts at 100 and subtracts each finding's ``deduction``.
    Score is clamped to 0-100.
    """
    score = 100
    for finding in findings:
        score -= int(finding.get("deduction", 0))
    score = max(0, min(100, score))
    return score, grade_from_score(score)


def analyze_headers(headers: dict[str, str | list[str]]) -> list[dict]:
    """Grade the security headers in a (lower-cased-key) header mapping.

    ``headers`` keys must be lower-case; ``set-cookie`` may be a list.
    Returns findings; each has rule, severity, message, fix, deduction.
    """
    from .csp import analyze_csp
    from .cookies import analyze_cookies

    findings: list[dict] = []
    get = lambda name: headers.get(name)  # noqa: E731

    # --- Strict-Transport-Security ---
    hsts = get("strict-transport-security")
    if hsts is None:
        findings.append(
            {
                "rule": "hsts-missing",
                "severity": "high",
                "message": "Strict-Transport-Security header is missing.",
                "fix": "Send Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains; preload",
                "deduction": 15,
            }
        )
    else:
        lowered = hsts.lower()
        max_age = None
        for part in lowered.split(";"):
            part = part.strip()
            if part.startswith("max-age="):
                try:
                    max_age = int(part.split("=", 1)[1])
                except ValueError:
                    max_age = None
        if max_age is not None and max_age < 15768000:  # < 6 months
            findings.append(
                {
                    "rule": "hsts-short-max-age",
                    "severity": "medium",
                    "message": f"HSTS max-age is only {max_age} seconds (< 6 months).",
                    "fix": "Raise HSTS max-age to at least 31536000 (1 year).",
                    "deduction": 5,
                }
            )
        if "includesubdomains" not in lowered:
            findings.append(
                {
                    "rule": "hsts-no-subdomains",
                    "severity": "low",
                    "message": "HSTS does not include includeSubDomains.",
                    "fix": "Add includeSubDomains to the HSTS header.",
                    "deduction": 5,
                }
            )
        if "preload" not in lowered:
            findings.append(
                {
                    "rule": "hsts-no-preload",
                    "severity": "low",
                    "message": "HSTS does not include preload.",
                    "fix": "Add preload to the HSTS header and submit the "
                    "domain at hstspreload.org.",
                    "deduction": 3,
                }
            )

    # --- Content-Security-Policy ---
    findings.extend(analyze_csp(get("content-security-policy")))

    # --- X-Frame-Options ---
    xfo = get("x-frame-options")
    if xfo is None:
        findings.append(
            {
                "rule": "xfo-missing",
                "severity": "medium",
                "message": "X-Frame-Options header is missing.",
                "fix": "Send X-Frame-Options: DENY (or SAMEORIGIN).",
                "deduction": 10,
            }
        )
    elif xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
        findings.append(
            {
                "rule": "xfo-invalid",
                "severity": "medium",
                "message": f"X-Frame-Options has an unexpected value: {xfo!r}.",
                "fix": "Send X-Frame-Options: DENY (or SAMEORIGIN).",
                "deduction": 5,
            }
        )

    # --- X-Content-Type-Options ---
    xcto = get("x-content-type-options")
    if xcto is None or xcto.strip().lower() != "nosniff":
        findings.append(
            {
                "rule": "xcto-missing",
                "severity": "medium",
                "message": "X-Content-Type-Options: nosniff is missing.",
                "fix": "Send X-Content-Type-Options: nosniff",
                "deduction": 10,
            }
        )

    # --- Referrer-Policy ---
    if get("referrer-policy") is None:
        findings.append(
            {
                "rule": "referrer-policy-missing",
                "severity": "low",
                "message": "Referrer-Policy header is missing.",
                "fix": "Send Referrer-Policy: strict-origin-when-cross-origin",
                "deduction": 5,
            }
        )

    # --- Permissions-Policy ---
    if get("permissions-policy") is None:
        findings.append(
            {
                "rule": "permissions-policy-missing",
                "severity": "low",
                "message": "Permissions-Policy header is missing.",
                "fix": "Send Permissions-Policy, e.g. camera=(), microphone=(), "
                "geolocation=()",
                "deduction": 5,
            }
        )

    # --- Server version disclosure ---
    server = get("server")
    if server:
        findings.append(
            {
                "rule": "server-disclosure",
                "severity": "low",
                "message": f"Server header discloses software/version: {server!r}.",
                "fix": "Suppress or minimise the Server header (e.g. "
                "server_tokens off; in nginx).",
                "deduction": 5,
            }
        )
    powered_by = get("x-powered-by")
    if powered_by:
        findings.append(
            {
                "rule": "x-powered-by-disclosure",
                "severity": "low",
                "message": f"X-Powered-By header discloses stack: {powered_by!r}.",
                "fix": "Remove the X-Powered-By header.",
                "deduction": 3,
            }
        )

    # --- Cookies ---
    set_cookie = get("set-cookie")
    if set_cookie:
        values = set_cookie if isinstance(set_cookie, list) else [set_cookie]
        findings.extend(analyze_cookies(values))

    return findings
