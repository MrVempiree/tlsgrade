"""Integration tests against local HTTP/HTTPS fixtures (no external network)."""

import json

import pytest

from tlsgrade.cli import main
from tlsgrade.scanner import ScanError, scan
from tlsgrade.tls_probe import analyze_tls, probe_tls


def test_scan_bad_http_site_gets_f_grade(http_base):
    report = scan(f"{http_base}/bad")
    assert report["grade"] == "F"
    assert report["score"] < 60
    rules = [f["rule"] for f in report["findings"]]
    for expected in (
        "hsts-missing",
        "csp-missing",
        "xfo-missing",
        "xcto-missing",
        "server-disclosure",
        "cookie-no-secure",
        "cookie-no-httponly",
    ):
        assert expected in rules


def test_scan_good_http_site_is_clean(http_base):
    report = scan(f"{http_base}/good")
    assert report["findings"] == []
    assert report["grade"] == "A"
    assert report["score"] == 100
    assert report["tls"] is None  # plain HTTP: no TLS probe


def test_cli_exit_codes(http_base, capsys):
    assert main([f"{http_base}/good"]) == 0
    assert main([f"{http_base}/bad"]) == 1
    assert main(["http://127.0.0.1:1/"]) == 2  # unreachable port -> error


def test_cli_json_output_is_parseable(http_base, capsys):
    assert main([f"{http_base}/bad", "--json"]) == 1
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["grade"] == "F"
    assert isinstance(report["findings"], list)
    assert all("fix" in f for f in report["findings"])


def test_scan_invalid_url_raises():
    with pytest.raises(ScanError):
        scan("not-a-url")
    with pytest.raises(ScanError):
        scan("ftp://example.com")


def test_tls_probe_against_local_server(https_base):
    host, port = "127.0.0.1", int(https_base.rsplit(":", 1)[1])
    tls = probe_tls(host, port, timeout=5)
    assert tls["negotiated_version"] in ("TLSv1.2", "TLSv1.3")
    assert tls["cipher"]
    cert = tls["certificate"]
    assert cert["days_to_expiry"] is not None and cert["days_to_expiry"] > 300
    assert cert["expired"] is False
    assert tls["versions_offered"]["TLSv1.2"] is True
    assert tls["versions_offered"]["TLSv1.3"] is True


def test_tls_analysis_clean_for_valid_cert(https_base):
    host, port = "127.0.0.1", int(https_base.rsplit(":", 1)[1])
    tls = probe_tls(host, port, timeout=5)
    assert analyze_tls(tls) == []


def test_tls_analysis_flags_expired_cert():
    tls = {
        "certificate": {"expired": True, "days_to_expiry": -5},
        "versions_offered": {"TLSv1.0": False, "TLSv1.1": False,
                             "TLSv1.2": True, "TLSv1.3": True},
        "cipher": "TLS_AES_256_GCM_SHA384",
    }
    findings = analyze_tls(tls)
    assert any(f["rule"] == "tls-cert-expired" for f in findings)


def test_tls_analysis_flags_old_versions():
    tls = {
        "certificate": {"expired": False, "days_to_expiry": 300},
        "versions_offered": {"TLSv1.0": True, "TLSv1.1": False,
                             "TLSv1.2": True, "TLSv1.3": True},
        "cipher": "TLS_AES_256_GCM_SHA384",
    }
    findings = analyze_tls(tls)
    assert any(f["rule"] == "tls-tlsv1.0-offered" for f in findings)


def test_scan_https_fixture_is_clean(https_base):
    report = scan(f"{https_base}/good")
    assert report["tls"] is not None
    assert report["tls"]["negotiated_version"] in ("TLSv1.2", "TLSv1.3")
    assert report["findings"] == []
    assert report["grade"] == "A"
