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
        results = await scan(["https://example.com"])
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
        results = await scan(["example.com"])
        assert results[0].url == "https://example.com"
        assert results[0].error is None


@pytest.mark.asyncio
async def test_scan_handles_error():
    with aioresponses() as mocked:
        mocked.get("https://bad.invalid", exception=ConnectionError("DNS failed"))
        results = await scan(["https://bad.invalid"])
        assert len(results) == 1
        assert results[0].error is not None
        assert results[0].status == 0


@pytest.mark.asyncio
async def test_scan_multiple_urls():
    with aioresponses() as mocked:
        mocked.get("https://a.com", status=200, headers={"X-Frame-Options": "DENY"})
        mocked.get("https://b.com", status=200, headers={"Referrer-Policy": "no-referrer"})
        results = await scan(["https://a.com", "https://b.com"])
        assert len(results) == 2
        urls = {r.url for r in results}
        assert urls == {"https://a.com", "https://b.com"}


@pytest.mark.asyncio
async def test_scan_respects_concurrency():
    with aioresponses() as mocked:
        for i in range(20):
            mocked.get(f"https://site{i}.com", status=200, headers={})
        urls = [f"https://site{i}.com" for i in range(20)]
        results = await scan(urls, concurrency=5)
        assert len(results) == 20
        assert all(r.error is None for r in results)
