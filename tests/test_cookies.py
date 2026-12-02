"""Unit tests for the Set-Cookie parser and cookie-flag analysis."""

from tlsgrade.cookies import analyze_cookies, parse_set_cookie


def test_parse_flags_and_attributes():
    cookie = parse_set_cookie("session=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert cookie["name"] == "session"
    assert cookie["value"] == "abc"
    assert cookie["attrs"]["secure"] is True
    assert cookie["attrs"]["httponly"] is True
    assert cookie["attrs"]["samesite"] == "Lax"
    assert cookie["attrs"]["path"] == "/"


def test_parse_attribute_names_case_insensitive():
    cookie = parse_set_cookie("id=1; SECURE; HTTPONLY")
    assert "secure" in cookie["attrs"]
    assert "httponly" in cookie["attrs"]


def test_parse_bare_cookie():
    cookie = parse_set_cookie("token=xyz")
    assert cookie["name"] == "token"
    assert cookie["attrs"] == {}


def test_fully_flagged_cookie_has_no_findings():
    findings = analyze_cookies(["session=abc; Secure; HttpOnly; SameSite=Strict"])
    assert findings == []


def test_bare_cookie_gets_three_findings():
    findings = analyze_cookies(["session=abc"])
    rules = [f["rule"] for f in findings]
    assert rules == ["cookie-no-secure", "cookie-no-httponly", "cookie-no-samesite"]
    assert all(f["fix"] for f in findings)


def test_samesite_none_without_secure_is_high():
    findings = analyze_cookies(["id=1; SameSite=None"])
    rules = [f["rule"] for f in findings]
    assert "cookie-samesite-none-no-secure" in rules
    assert "cookie-no-secure" in rules


def test_samesite_none_with_secure_is_ok():
    findings = analyze_cookies(["id=1; Secure; HttpOnly; SameSite=None"])
    assert findings == []


def test_multiple_cookies_each_checked():
    findings = analyze_cookies(["a=1; Secure; HttpOnly; SameSite=Lax", "b=2"])
    assert len(findings) == 3
    assert all("b" in f["message"] for f in findings)
