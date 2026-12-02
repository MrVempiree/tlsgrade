"""Command-line interface for tlsgrade.

Exit codes: 0 = clean (no findings), 1 = findings present, 2 = error.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .scanner import ScanError, scan


def _human_report(report: dict) -> str:
    lines = [
        f"tlsgrade {__version__}  —  {report['url']}",
        f"Final URL: {report['final_url']}  (HTTP {report['status']})",
        f"Grade: {report['grade']}  (score {report['score']}/100)",
        "",
    ]
    tls = report.get("tls")
    if tls and "error" not in tls:
        cert = tls.get("certificate", {})
        lines.append(
            f"TLS: {tls.get('negotiated_version')}  cipher {tls.get('cipher')} "
            f"({tls.get('cipher_bits')} bits)"
        )
        if cert.get("not_after"):
            lines.append(
                f"Certificate expires: {cert['not_after']} "
                f"({cert.get('days_to_expiry')} days left)"
            )
        offered = tls.get("versions_offered", {})
        lines.append(
            "TLS versions offered: "
            + ", ".join(
                f"{k}={'yes' if v else 'no' if v is False else 'n/a'}"
                for k, v in offered.items()
            )
        )
        lines.append("")
    if not report["findings"]:
        lines.append("No findings — clean.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(report['findings'])}):")
    for i, finding in enumerate(report["findings"], 1):
        lines.append(
            f"  {i}. [{finding['severity'].upper()}] {finding['message']}"
        )
        lines.append(f"     Fix: {finding['fix']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tlsgrade",
        description="Grade a site's TLS and security headers A-F.",
    )
    parser.add_argument("url", help="URL to scan, e.g. https://example.com")
    parser.add_argument("--json", action="store_true",
                        help="print the full report as JSON")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="network timeout in seconds (default: 10)")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        report = scan(args.url, timeout=args.timeout)
    except ScanError as exc:
        print(f"tlsgrade: error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print(_human_report(report))
    return 0 if not report["findings"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
