"""Set-Cookie parsing and cookie-flag analysis."""

from __future__ import annotations


def parse_set_cookie(value: str) -> dict:
    """Parse one Set-Cookie header value into name, value and attributes.

    Attribute names are lower-cased; flag attributes (Secure, HttpOnly)
    map to ``True``; valued attributes (SameSite, Path, ...) keep their
    value as a string.
    """
    parts = [p.strip() for p in value.split(";") if p.strip()]
    cookie: dict = {"name": "", "value": "", "attrs": {}}
    if not parts:
        return cookie
    name, _, val = parts[0].partition("=")
    cookie["name"] = name.strip()
    cookie["value"] = val.strip()
    for part in parts[1:]:
        key, _, attr_val = part.partition("=")
        key = key.strip().lower()
        cookie["attrs"][key] = True if not attr_val else attr_val.strip()
    return cookie


def analyze_cookies(set_cookie_values: list[str]) -> list[dict]:
    """Return one finding per missing cookie flag, per cookie."""
    findings: list[dict] = []
    for raw in set_cookie_values:
        cookie = parse_set_cookie(raw)
        name = cookie["name"] or "(unnamed)"
        attrs = cookie["attrs"]
        if "secure" not in attrs:
            findings.append(
                {
                    "rule": "cookie-no-secure",
                    "severity": "medium",
                    "message": f"Cookie '{name}' is missing the Secure flag.",
                    "fix": f"Set the Secure flag on cookie '{name}' so it is "
                    "only sent over HTTPS.",
                    "deduction": 5,
                }
            )
        if "httponly" not in attrs:
            findings.append(
                {
                    "rule": "cookie-no-httponly",
                    "severity": "medium",
                    "message": f"Cookie '{name}' is missing the HttpOnly flag.",
                    "fix": f"Set the HttpOnly flag on cookie '{name}' so "
                    "JavaScript cannot read it.",
                    "deduction": 5,
                }
            )
        samesite = attrs.get("samesite")
        if samesite is None:
            findings.append(
                {
                    "rule": "cookie-no-samesite",
                    "severity": "low",
                    "message": f"Cookie '{name}' is missing the SameSite attribute.",
                    "fix": f"Set SameSite=Lax (or Strict) on cookie '{name}'.",
                    "deduction": 3,
                }
            )
        elif str(samesite).lower() == "none" and "secure" not in attrs:
            findings.append(
                {
                    "rule": "cookie-samesite-none-no-secure",
                    "severity": "high",
                    "message": f"Cookie '{name}' uses SameSite=None without Secure.",
                    "fix": f"SameSite=None requires the Secure flag on cookie '{name}'.",
                    "deduction": 8,
                }
            )
    return findings
