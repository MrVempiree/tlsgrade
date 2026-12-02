"""Unit tests for the CSP parser and directive-level analysis."""

from tlsgrade.csp import analyze_csp, parse_csp


def test_parse_basic_directives():
    parsed = parse_csp("default-src 'self'; script-src 'self' cdn.example.com; object-src 'none'")
    assert parsed["default-src"] == ["'self'"]
    assert parsed["script-src"] == ["'self'", "cdn.example.com"]
    assert parsed["object-src"] == ["'none'"]


def test_parse_empty_value():
    assert parse_csp("") == {}
    assert parse_csp("   ") == {}


def test_parse_directive_names_case_insensitive():
    parsed = parse_csp("Default-Src 'self'; OBJECT-SRC 'none'")
    assert "default-src" in parsed
    assert "object-src" in parsed


def test_parse_directive_without_sources():
    assert parse_csp("upgrade-insecure-requests") == {"upgrade-insecure-requests": []}


def test_missing_csp_is_high_finding():
    findings = analyze_csp(None)
    assert len(findings) == 1
    assert findings[0]["rule"] == "csp-missing"
    assert findings[0]["severity"] == "high"
    assert findings[0]["fix"]


def test_empty_csp_is_high_finding():
    findings = analyze_csp("")
    assert any(f["rule"] == "csp-empty" for f in findings)


def test_unsafe_inline_flagged_per_directive():
    findings = analyze_csp("default-src 'self'; script-src 'self' 'unsafe-inline'")
    rules = [f["rule"] for f in findings]
    assert "csp-script-src-unsafe-inline" in rules
    assert "csp-default-src-unsafe-inline" not in rules


def test_unsafe_eval_flagged():
    findings = analyze_csp("default-src 'self'; script-src 'unsafe-eval'; object-src 'none'; base-uri 'self'")
    assert any(f["rule"] == "csp-script-src-unsafe-eval" for f in findings)


def test_wildcard_flagged():
    findings = analyze_csp("default-src *; object-src 'none'; base-uri 'self'")
    assert any(f["rule"] == "csp-default-src-wildcard" for f in findings)


def test_missing_object_src_and_base_uri_flagged():
    findings = analyze_csp("default-src 'self'")
    rules = [f["rule"] for f in findings]
    assert "csp-object-src-missing" in rules
    assert "csp-base-uri-missing" in rules


def test_strict_csp_has_no_findings():
    findings = analyze_csp("default-src 'self'; object-src 'none'; base-uri 'self'")
    assert findings == []
