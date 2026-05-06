import pytest
from aioresponses import aioresponses

from headscan.scanner import scan


@pytest.mark.asyncio
async def test_scan_single_url():
    with aioresponses() as mocked:
        mocked.get(
            "https://example.com",
            status=200,
            headers={"X-Content-Type-Options": "nosniff"},
        )
        results = await scan(["https://example.com"], method="GET")
        assert len(results) == 1
        assert results[0].status == 200
        assert results[0].error is None
        assert "X-Content-Type-Options" in results[0].headers


@pytest.mark.asyncio
async def test_scan_adds_https_prefix():
    with aioresponses() as mocked:
        mocked.get(
            "https://example.com",
            status=200,
            headers={},
        )
        results = await scan(["example.com"], method="GET")
        assert results[0].url == "https://example.com"
        assert results[0].error is None


@pytest.mark.asyncio
async def test_scan_handles_error():
    with aioresponses() as mocked:
        mocked.head("https://bad.invalid", exception=ConnectionError("DNS failed"))
        results = await scan(["https://bad.invalid"], method="HEAD")
        assert len(results) == 1
        assert results[0].error is not None
        assert results[0].status == 0


@pytest.mark.asyncio
async def test_scan_multiple_urls():
    with aioresponses() as mocked:
        mocked.get("https://a.com", status=200, headers={"X-Frame-Options": "DENY"})
        mocked.get("https://b.com", status=200, headers={"Referrer-Policy": "no-referrer"})
        results = await scan(["https://a.com", "https://b.com"], method="GET")
        assert len(results) == 2
        urls = {r.url for r in results}
        assert urls == {"https://a.com", "https://b.com"}


@pytest.mark.asyncio
async def test_scan_respects_concurrency():
    with aioresponses() as mocked:
        for i in range(20):
            mocked.get(f"https://site{i}.com", status=200, headers={})
        urls = [f"https://site{i}.com" for i in range(20)]
        results = await scan(urls, concurrency=5, method="GET")
        assert len(results) == 20
        assert all(r.error is None for r in results)


@pytest.mark.asyncio
async def test_auto_uses_head_when_headers_present():
    with aioresponses() as mocked:
        mocked.head(
            "https://good.com",
            status=200,
            headers={"X-Content-Type-Options": "nosniff"},
        )
        results = await scan(["https://good.com"], method="auto")
        assert results[0].status == 200
        assert "X-Content-Type-Options" in results[0].headers


@pytest.mark.asyncio
async def test_auto_falls_back_to_get_when_head_missing_headers():
    with aioresponses() as mocked:
        mocked.head("https://sparse.com", status=200, headers={})
        mocked.get(
            "https://sparse.com",
            status=200,
            headers={"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"},
        )
        results = await scan(["https://sparse.com"], method="auto")
        assert results[0].status == 200
        assert "X-Frame-Options" in results[0].headers


@pytest.mark.asyncio
async def test_auto_falls_back_to_get_on_non_2xx_head():
    with aioresponses() as mocked:
        mocked.head("https://nohead.com", status=405, headers={})
        mocked.get(
            "https://nohead.com",
            status=200,
            headers={"Strict-Transport-Security": "max-age=31536000"},
        )
        results = await scan(["https://nohead.com"], method="auto")
        assert results[0].status == 200
        assert "Strict-Transport-Security" in results[0].headers


@pytest.mark.asyncio
async def test_explicit_head_method():
    with aioresponses() as mocked:
        mocked.head("https://example.com", status=200, headers={"X-Frame-Options": "DENY"})
        results = await scan(["https://example.com"], method="HEAD")
        assert results[0].status == 200
        assert "X-Frame-Options" in results[0].headers
