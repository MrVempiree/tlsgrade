"""Live TLS handshake probing using only the Python standard library.

Connects to a host, records the negotiated TLS version and cipher, reads
the leaf certificate (subject, issuer, validity dates), and probes which
TLS versions (1.0-1.3) the server offers.
"""

from __future__ import annotations

import socket
import ssl
import tempfile
from datetime import datetime, timezone

TLS_VERSIONS = [
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
]


def _decode_cert_der(der_bytes: bytes) -> dict:
    """Decode DER certificate bytes via ssl's test decoder (stdlib only)."""
    pem = ssl.DER_cert_to_PEM_cert(der_bytes)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=True) as fh:
        fh.write(pem)
        fh.flush()
        return ssl._ssl._test_decode_cert(fh.name)


def _parse_cert_date(value: str) -> datetime | None:
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _probe_version(host: str, port: int, version, timeout: float) -> bool | None:
    """Try a handshake pinned to one TLS version.

    Returns True if offered, False if the handshake failed, None if the
    version is not usable on this system (e.g. TLS 1.0/1.1 disabled
    at the OpenSSL security level).
    """
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except ssl.SSLError:
        return False
    except OSError:
        return False


def probe_tls(host: str, port: int = 443, timeout: float = 10.0) -> dict:
    """Probe a live TLS endpoint. Returns a dict with handshake details.

    Raises the underlying exception on connection failure; callers turn
    that into an error report.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            version = tls.version() or "unknown"
            cipher = tls.cipher()
            der = tls.getpeercert(binary_form=True)

    cert: dict = {}
    if der:
        decoded = _decode_cert_der(der)
        not_before = _parse_cert_date(decoded.get("notBefore", ""))
        not_after = _parse_cert_date(decoded.get("notAfter", ""))
        now = datetime.now(timezone.utc)
        days_left = (not_after - now).days if not_after else None
        cert = {
            "subject": decoded.get("subject", []),
            "issuer": decoded.get("issuer", []),
            "not_before": decoded.get("notBefore"),
            "not_after": decoded.get("notAfter"),
            "days_to_expiry": days_left,
            "expired": bool(not_after and not_after < now),
        }

    offered: dict[str, bool | None] = {}
    for label, version_enum in TLS_VERSIONS:
        offered[label] = _probe_version(host, port, version_enum, timeout)

    return {
        "host": host,
        "port": port,
        "negotiated_version": version,
        "cipher": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else None,
        "certificate": cert,
        "versions_offered": offered,
    }


def analyze_tls(tls: dict) -> list[dict]:
    """Turn TLS probe results into findings."""
    findings: list[dict] = []
    cert = tls.get("certificate", {})

    if cert.get("expired"):
        findings.append(
            {
                "rule": "tls-cert-expired",
                "severity": "high",
                "message": "TLS certificate has expired.",
                "fix": "Renew the TLS certificate immediately.",
                "deduction": 25,
            }
        )
    elif cert.get("days_to_expiry") is not None:
        days = cert["days_to_expiry"]
        if days < 30:
            findings.append(
                {
                    "rule": "tls-cert-expiring-soon",
                    "severity": "high",
                    "message": f"TLS certificate expires in {days} day(s).",
                    "fix": "Renew the TLS certificate now and set up "
                    "expiry monitoring/alerts.",
                    "deduction": 10,
                }
            )
        elif days < 90:
            findings.append(
                {
                    "rule": "tls-cert-expiring",
                    "severity": "medium",
                    "message": f"TLS certificate expires in {days} day(s).",
                    "fix": "Plan certificate renewal and set up expiry alerts.",
                    "deduction": 5,
                }
            )

    offered = tls.get("versions_offered", {})
    for old in ("TLSv1.0", "TLSv1.1"):
        if offered.get(old) is True:
            findings.append(
                {
                    "rule": f"tls-{old.lower()}-offered",
                    "severity": "high",
                    "message": f"Server still offers {old}, which is deprecated "
                    "and insecure.",
                    "fix": f"Disable {old} on the server; require TLS 1.2 or higher.",
                    "deduction": 15,
                }
            )
    if offered.get("TLSv1.2") is False and offered.get("TLSv1.3") is False:
        findings.append(
            {
                "rule": "tls-no-modern-version",
                "severity": "high",
                "message": "Server offers neither TLS 1.2 nor TLS 1.3.",
                "fix": "Enable TLS 1.2 and TLS 1.3 on the server.",
                "deduction": 20,
            }
        )

    cipher = (tls.get("cipher") or "").upper()
    weak_markers = ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", " anon", "ADH")
    if any(marker in cipher for marker in weak_markers):
        findings.append(
            {
                "rule": "tls-weak-cipher",
                "severity": "high",
                "message": f"Negotiated TLS cipher looks weak: {tls.get('cipher')}.",
                "fix": "Disable weak ciphers (RC4, 3DES, NULL, EXPORT, MD5); "
                "use AEAD ciphers such as AES-GCM or ChaCha20-Poly1305.",
                "deduction": 10,
            }
        )
    return findings
