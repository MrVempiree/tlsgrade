"""Unit tests for header grading rules and score/grade computation."""

from tlsgrade.grading import analyze_headers, grade_from_score, score_findings


def test_grade_boundaries():
    assert grade_from_score(100) == "A"
    assert grade_from_score(90) == "A"
    assert grade_from_score(89) == "B"
    assert grade_from_score(80) == "B"
    assert grade_from_score(79) == "C"
    assert grade_from_score(70) == "C"
    assert grade_from_score(69) == "D"
    assert grade_from_score(60) == "D"
    assert grade_from_score(59) == "F"
    assert grade_from_score(0) == "F"


def test_score_sums_deductions_and_clamps():
    score, grade = score_findings([{"deduction": 30}, {"deduction": 80}])
    assert score == 0
    assert grade == "F"
    score, grade = score_findings([])
    assert (score, grade) == (100, "A")


def test_empty_headers_produce_expected_findings():
    findings = analyze_headers({})
    rules = [f["rule"] for f in findings]
    assert "hsts-missing" in rules
    assert "csp-missing" in rules
    assert "xfo-missing" in rules
    assert "xcto-missing" in rules
    assert "referrer-policy-missing" in rules
    assert "permissions-policy-missing" in rules
    assert all(f["fix"] for f in findings)


def test_full_good_headers_have_no_findings():
    headers = {
        "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
        "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=(), microphone=(), geolocation=()",
    }
    assert analyze_headers(headers) == []


def test_hsts_partial_flags():
    headers = {"strict-transport-security": "max-age=86400"}
    findings = analyze_headers(headers)
    rules = [f["rule"] for f in findings]
    assert "hsts-short-max-age" in rules
    assert "hsts-no-subdomains" in rules
    assert "hsts-no-preload" in rules
    assert "hsts-missing" not in rules


def test_hsts_long_max_age_no_short_finding():
    headers = {"strict-transport-security": "max-age=31536000; includeSubDomains; preload"}
    findings = analyze_headers(headers)
    assert not any(f["rule"].startswith("hsts-") for f in findings)


def test_xfo_invalid_value_flagged():
    headers = {"x-frame-options": "ALLOWALL"}
    findings = analyze_headers(headers)
    assert any(f["rule"] == "xfo-invalid" for f in findings)


def test_server_disclosure_flagged():
    headers = {"server": "nginx/1.18.0", "x-powered-by": "Express"}
    findings = analyze_headers(headers)
    rules = [f["rule"] for f in findings]
    assert "server-disclosure" in rules
    assert "x-powered-by-disclosure" in rules
