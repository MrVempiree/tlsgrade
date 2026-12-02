"""Orchestration: fetch headers, probe TLS, grade, build the report."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .grading import analyze_headers, score_findings
from .tls_probe import analyze_tls, probe_tls


class ScanError(Exception):
    """Raised when a scan cannot be performed at all (exit code 2)."""


def fetch_headers(url: str, timeout: float) -> tuple[int, str, dict]:
    """GET ``url`` (following redirects) and return (status, final_url, headers).

    Headers are lower-cased keys; ``set-cookie`` is a list of values.
    Only the response headers are needed, so the body is discarded.
    """
    request = urllib.request.Request(
        url, headers={"User-Agent": "tlsgrade/0.1.0"}, method="GET"
    )
    # Deliberately unverified: tlsgrade grades certificate problems as
    # findings (via its own TLS probe) instead of aborting on them.
    # The default context would refuse self-signed/expired certs.
    context = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            raw = response.headers
            headers: dict[str, str | list[str]] = {}
            for key, value in raw.items():
                key = key.lower()
                if key == "set-cookie":
                    headers.setdefault("set-cookie", []).append(value)  # type: ignore[attr-defined]
                else:
                    headers[key] = value
            response.read(1)  # start the body so the connection is real
            return response.status, response.geturl(), headers
    except urllib.error.HTTPError as exc:
        # An HTTP error response still carries headers worth grading.
        raw = exc.headers
        headers = {}
        if raw is not None:
            for key, value in raw.items():
                key = key.lower()
                if key == "set-cookie":
                    headers.setdefault("set-cookie", []).append(value)  # type: ignore[attr-defined]
                else:
                    headers[key] = value
        return exc.code, exc.geturl(), headers
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise ScanError(f"could not fetch {url}: {exc}") from exc


def scan(url: str, timeout: float = 10.0) -> dict:
    """Scan one URL and return the full report dict."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ScanError(f"invalid URL (need http(s)://host): {url}")

    status, final_url, headers = fetch_headers(url, timeout)
    findings = analyze_headers(headers)

    tls: dict | None = None
    if parsed.scheme == "https":
        host = parsed.hostname
        port = parsed.port or 443
        try:
            tls = probe_tls(host, port, timeout)
            findings.extend(analyze_tls(tls))
        except Exception as exc:  # TLS handshake/connection failure
            findings.append(
                {
                    "rule": "tls-probe-failed",
                    "severity": "high",
                    "message": f"TLS probe failed: {exc}",
                    "fix": "Check that the server listens on the TLS port "
                    "and presents a valid certificate chain.",
                    "deduction": 20,
                }
            )
            tls = {"host": host, "port": port, "error": str(exc)}

    score, grade = score_findings(findings)
    return {
        "url": url,
        "final_url": final_url,
        "status": status,
        "grade": grade,
        "score": score,
        "findings": findings,
        "tls": tls,
        "headers_checked": sorted(headers.keys()),
    }
