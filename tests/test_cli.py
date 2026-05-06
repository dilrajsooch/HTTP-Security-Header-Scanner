from unittest.mock import patch

from headscan.cli import main
from headscan.scanner import ScanResult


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


def _mock_scan(headers):
    async def fake_scan(urls, concurrency=10, timeout=15, method="auto"):
        return [ScanResult(url=u, headers=headers, status=200) for u in urls]
    return fake_scan


class TestFailOnGrade:
    @patch("headscan.cli.scan", side_effect=_mock_scan(PERFECT_HEADERS))
    def test_perfect_site_passes_threshold_A(self, _mock):
        code = main(["https://example.com", "--fail-on-grade", "A"])
        assert code == 0

    @patch("headscan.cli.scan", side_effect=_mock_scan({}))
    def test_empty_headers_fails_threshold_A(self, _mock):
        code = main(["https://example.com", "--fail-on-grade", "A"])
        assert code == 2

    @patch("headscan.cli.scan", side_effect=_mock_scan({}))
    def test_threshold_F_never_fails(self, _mock):
        code = main(["https://example.com", "--fail-on-grade", "F"])
        assert code == 0


class TestTimeout:
    @patch("headscan.cli.scan")
    def test_timeout_passed_to_scan(self, mock_scan):
        async def fake_scan(urls, concurrency=10, timeout=15, method="auto"):
            fake_scan.received_timeout = timeout
            return [ScanResult(url=urls[0], headers={}, status=200)]
        mock_scan.side_effect = fake_scan
        main(["https://example.com", "--timeout", "30"])
        assert fake_scan.received_timeout == 30
