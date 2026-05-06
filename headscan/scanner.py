from __future__ import annotations

import asyncio
from dataclasses import dataclass

import aiohttp


@dataclass(frozen=True)
class ScanResult:
    url: str
    headers: dict[str, str]
    status: int
    error: str | None = None


async def fetch_headers(
    session: aiohttp.ClientSession,
    url: str,
    semaphore: asyncio.Semaphore,
) -> ScanResult:
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    try:
        async with semaphore:
            async with session.get(url, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                headers = {k: v for k, v in resp.headers.items()}
                return ScanResult(url=url, headers=headers, status=resp.status)
    except Exception as exc:
        return ScanResult(url=url, headers={}, status=0, error=str(exc))


async def scan(urls: list[str], concurrency: int = 10) -> list[ScanResult]:
    semaphore = asyncio.Semaphore(concurrency)
    async with aiohttp.ClientSession(
        headers={"User-Agent": "headscan/0.1.0"}
    ) as session:
        tasks = [fetch_headers(session, url, semaphore) for url in urls]
        return await asyncio.gather(*tasks)
