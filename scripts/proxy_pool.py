#!/usr/bin/env python3
"""Fetch and validate free open-source HTTP proxies from GitHub lists."""

from __future__ import annotations

import itertools
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable

import requests

PROXY_SOURCES = (
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
)
_PROXY_RE = re.compile(r"^(?:https?://)?(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5})$")


class ProxyPool:
    """Thread-safe rotating pool of validated HTTP proxies."""

    def __init__(self, proxies: list[str] | None = None) -> None:
        self._lock = threading.Lock()
        self._proxies: list[str] = list(proxies or [])
        self._cycle = itertools.cycle(self._proxies) if self._proxies else None

    def size(self) -> int:
        with self._lock:
            return len(self._proxies)

    def get(self) -> str | None:
        with self._lock:
            if not self._proxies or self._cycle is None:
                return None
            return next(self._cycle)

    def report_bad(self, proxy: str | None) -> None:
        if not proxy:
            return
        with self._lock:
            if proxy in self._proxies and len(self._proxies) > 1:
                self._proxies.remove(proxy)
                self._cycle = itertools.cycle(self._proxies)


def fetch_raw_proxies(
    sources: Iterable[str] = PROXY_SOURCES,
    *,
    timeout: float = 8.0,
    max_candidates: int = 250,
) -> list[str]:
    """Download candidate IP:PORT proxies from open-source GitHub lists."""
    seen: set[str] = set()
    candidates: list[str] = []

    for url in sources:
        try:
            resp = requests.get(url, timeout=(4.0, timeout))
            if resp.status_code != 200:
                continue
            for line in resp.text.splitlines():
                match = _PROXY_RE.match(line.strip())
                if not match:
                    continue
                proxy_url = f"http://{match.group(1)}"
                if proxy_url not in seen:
                    seen.add(proxy_url)
                    candidates.append(proxy_url)
                    if len(candidates) >= max_candidates:
                        return candidates
        except requests.RequestException:
            continue

    return candidates


def _test_proxy(proxy_url: str, timeout: float = 4.0) -> str | None:
    """Return proxy_url if it can reach chatgpt.com without timing out."""
    try:
        resp = requests.get(
            "https://chatgpt.com/api/auth/session",
            proxies={"http": proxy_url, "https": proxy_url},
            timeout=(3.0, timeout),
            headers={"User-Agent": "Mozilla/5.0"},
        )
        if resp.status_code in (200, 401):
            return proxy_url
    except requests.RequestException:
        pass
    return None


def build_free_proxy_pool(
    *,
    max_candidates: int = 200,
    target_working: int = 25,
    workers: int = 32,
    timeout: float = 4.0,
) -> ProxyPool:
    """Fetch and validate working free proxies in parallel."""
    candidates = fetch_raw_proxies(max_candidates=max_candidates)
    if not candidates:
        return ProxyPool([])

    working: list[str] = []
    with ThreadPoolExecutor(max_workers=min(workers, len(candidates))) as executor:
        futures = [executor.submit(_test_proxy, p, timeout) for p in candidates]
        for future in as_completed(futures):
            res = future.result()
            if res:
                working.append(res)
                if len(working) >= target_working:
                    for pending in futures:
                        pending.cancel()
                    break

    return ProxyPool(working)
