from headscan.analyzer import analyze
from headscan.headers import Severity


def _find(findings, header_name):
    return next(f for f in findings if f.header == header_name)


class TestHSTS:
    def test_missing(self):
        f = _find(analyze({}), "Strict-Transport-Security")
        assert f.severity == Severity.FAIL

    def test_good(self):
        headers = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains"}
        f = _find(analyze(headers), "Strict-Transport-Security")
        assert f.severity == Severity.PASS

    def test_low_max_age(self):
        headers = {"Strict-Transport-Security": "max-age=3600"}
        f = _find(analyze(headers), "Strict-Transport-Security")
        assert f.severity == Severity.WARN
        assert "3600" in f.message

    def test_missing_include_subdomains(self):
        headers = {"Strict-Transport-Security": "max-age=31536000"}
        f = _find(analyze(headers), "Strict-Transport-Security")
        assert f.severity == Severity.WARN

    def test_no_max_age(self):
        headers = {"Strict-Transport-Security": "includeSubDomains"}
        f = _find(analyze(headers), "Strict-Transport-Security")
        assert f.severity == Severity.FAIL


class TestCSP:
    def test_missing(self):
        f = _find(analyze({}), "Content-Security-Policy")
        assert f.severity == Severity.FAIL

    def test_good(self):
        headers = {"Content-Security-Policy": "default-src 'self'"}
        f = _find(analyze(headers), "Content-Security-Policy")
        assert f.severity == Severity.PASS

    def test_unsafe_inline(self):
        headers = {"Content-Security-Policy": "script-src 'unsafe-inline'"}
        f = _find(analyze(headers), "Content-Security-Policy")
        assert f.severity == Severity.WARN
        assert "unsafe-inline" in f.message

    def test_unsafe_eval(self):
        headers = {"Content-Security-Policy": "script-src 'unsafe-eval'"}
        f = _find(analyze(headers), "Content-Security-Policy")
        assert f.severity == Severity.WARN


class TestXFrameOptions:
    def test_missing(self):
        f = _find(analyze({}), "X-Frame-Options")
        assert f.severity == Severity.FAIL

    def test_deny(self):
        headers = {"X-Frame-Options": "DENY"}
        f = _find(analyze(headers), "X-Frame-Options")
        assert f.severity == Severity.PASS

    def test_sameorigin(self):
        headers = {"X-Frame-Options": "SAMEORIGIN"}
        f = _find(analyze(headers), "X-Frame-Options")
        assert f.severity == Severity.PASS

    def test_invalid(self):
        headers = {"X-Frame-Options": "ALLOW-FROM https://example.com"}
        f = _find(analyze(headers), "X-Frame-Options")
        assert f.severity == Severity.WARN


class TestXContentTypeOptions:
    def test_missing(self):
        f = _find(analyze({}), "X-Content-Type-Options")
        assert f.severity == Severity.FAIL

    def test_nosniff(self):
        headers = {"X-Content-Type-Options": "nosniff"}
        f = _find(analyze(headers), "X-Content-Type-Options")
        assert f.severity == Severity.PASS

    def test_wrong_value(self):
        headers = {"X-Content-Type-Options": "sniff"}
        f = _find(analyze(headers), "X-Content-Type-Options")
        assert f.severity == Severity.WARN


class TestReferrerPolicy:
    def test_missing(self):
        f = _find(analyze({}), "Referrer-Policy")
        assert f.severity == Severity.FAIL

    def test_good(self):
        headers = {"Referrer-Policy": "strict-origin-when-cross-origin"}
        f = _find(analyze(headers), "Referrer-Policy")
        assert f.severity == Severity.PASS

    def test_unsafe_url(self):
        headers = {"Referrer-Policy": "unsafe-url"}
        f = _find(analyze(headers), "Referrer-Policy")
        assert f.severity == Severity.WARN


class TestPermissionsPolicy:
    def test_missing(self):
        f = _find(analyze({}), "Permissions-Policy")
        assert f.severity == Severity.FAIL

    def test_present(self):
        headers = {"Permissions-Policy": "camera=(), microphone=()"}
        f = _find(analyze(headers), "Permissions-Policy")
        assert f.severity == Severity.PASS

    def test_empty(self):
        headers = {"Permissions-Policy": ""}
        f = _find(analyze(headers), "Permissions-Policy")
        assert f.severity == Severity.WARN


class TestXXSSProtection:
    def test_missing_is_info(self):
        f = _find(analyze({}), "X-XSS-Protection")
        assert f.severity == Severity.INFO

    def test_present_is_info(self):
        headers = {"X-XSS-Protection": "1; mode=block"}
        f = _find(analyze(headers), "X-XSS-Protection")
        assert f.severity == Severity.INFO


class TestCOOP:
    def test_missing(self):
        f = _find(analyze({}), "Cross-Origin-Opener-Policy")
        assert f.severity == Severity.FAIL

    def test_present(self):
        headers = {"Cross-Origin-Opener-Policy": "same-origin"}
        f = _find(analyze(headers), "Cross-Origin-Opener-Policy")
        assert f.severity == Severity.PASS


class TestCORP:
    def test_missing(self):
        f = _find(analyze({}), "Cross-Origin-Resource-Policy")
        assert f.severity == Severity.FAIL

    def test_present(self):
        headers = {"Cross-Origin-Resource-Policy": "same-origin"}
        f = _find(analyze(headers), "Cross-Origin-Resource-Policy")
        assert f.severity == Severity.PASS


class TestCaseInsensitivity:
    def test_header_lookup_is_case_insensitive(self):
        headers = {"strict-transport-security": "max-age=31536000; includeSubDomains"}
        f = _find(analyze(headers), "Strict-Transport-Security")
        assert f.severity == Severity.PASS

    def test_mixed_case(self):
        headers = {"CONTENT-SECURITY-POLICY": "default-src 'self'"}
        f = _find(analyze(headers), "Content-Security-Policy")
        assert f.severity == Severity.PASS


class TestAllHeadersMissing:
    def test_empty_headers_returns_all_findings(self):
        findings = analyze({})
        assert len(findings) == 9
        fail_count = sum(1 for f in findings if f.severity == Severity.FAIL)
        assert fail_count == 8
