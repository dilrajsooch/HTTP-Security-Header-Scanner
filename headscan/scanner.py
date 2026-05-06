from __future__ import annotations

import asyncio
from dataclasses import dataclass

import aiohttp

_CRITICAL_HEADERS = {
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
}


@dataclass(frozen=True)
class ScanResult:
    url: str
    headers: dict[str, str]
    status: int
    error: str | None = None


async def _request(
    session: aiohttp.ClientSession,
    method: str,
    url: str,
    timeout: float,
) -> tuple[dict[str, str], int]:
    req = session.head if method == "HEAD" else session.get
    async with req(url, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=timeout)) as resp:
        headers = {k: v for k, v in resp.headers.items()}
        return headers, resp.status


def _head_looks_incomplete(headers: dict[str, str], status: int) -> bool:
    if status < 200 or status >= 300:
        return True
    lower_keys = {k.lower() for k in headers}
    return not lower_keys & _CRITICAL_HEADERS


async def fetch_headers(
    session: aiohttp.ClientSession,
    url: str,
    semaphore: asyncio.Semaphore,
    timeout: float = 15,
    method: str = "auto",
) -> ScanResult:
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"
    try:
        async with semaphore:
            if method == "auto":
                headers, status = await _request(session, "HEAD", url, timeout)
                if _head_looks_incomplete(headers, status):
                    headers, status = await _request(session, "GET", url, timeout)
            else:
                headers, status = await _request(session, method, url, timeout)
            return ScanResult(url=url, headers=headers, status=status)
    except Exception as exc:
        return ScanResult(url=url, headers={}, status=0, error=str(exc))


async def scan(
    urls: list[str],
    concurrency: int = 10,
    timeout: float = 15,
    method: str = "auto",
) -> list[ScanResult]:
    semaphore = asyncio.Semaphore(concurrency)
    async with aiohttp.ClientSession(
        headers={"User-Agent": "headscan/0.1.0"}
    ) as session:
        tasks = [
            fetch_headers(session, url, semaphore, timeout=timeout, method=method)
            for url in urls
        ]
        return await asyncio.gather(*tasks)
