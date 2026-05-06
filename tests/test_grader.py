from headscan.analyzer import analyze
from headscan.grader import grade


PERFECT_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class TestGrading:
    def test_perfect_score_is_A(self):
        findings = analyze(PERFECT_HEADERS)
        g = grade(findings)
        assert g.letter == "A"
        assert g.percentage == 100.0
        assert g.score == g.max_score

    def test_no_headers_is_F(self):
        findings = analyze({})
        g = grade(findings)
        assert g.letter == "F"
        assert g.score == 0.0

    def test_partial_headers_intermediate_grade(self):
        partial = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        }
        findings = analyze(partial)
        g = grade(findings)
        assert g.letter == "F"
        assert 0 < g.score < g.max_score

    def test_warn_gives_half_credit(self):
        weak = {
            "Strict-Transport-Security": "max-age=3600",
        }
        findings = analyze(weak)
        g = grade(findings)
        assert g.score == 10.0

    def test_max_score_is_100(self):
        findings = analyze({})
        g = grade(findings)
        assert g.max_score == 100.0

    def test_deprecated_header_does_not_affect_score(self):
        with_xss = dict(PERFECT_HEADERS)
        with_xss["X-XSS-Protection"] = "1; mode=block"
        g_with = grade(analyze(with_xss))
        g_without = grade(analyze(PERFECT_HEADERS))
        assert g_with.score == g_without.score

    def test_grade_boundaries(self):
        assert grade(analyze(PERFECT_HEADERS)).letter == "A"

        headers_90 = dict(PERFECT_HEADERS)
        del headers_90["Cross-Origin-Resource-Policy"]
        del headers_90["Cross-Origin-Opener-Policy"]
        g = grade(analyze(headers_90))
        assert g.letter == "A"

        headers_80 = dict(PERFECT_HEADERS)
        del headers_80["Cross-Origin-Resource-Policy"]
        del headers_80["Cross-Origin-Opener-Policy"]
        del headers_80["Permissions-Policy"]
        g = grade(analyze(headers_80))
        assert g.letter == "B"
