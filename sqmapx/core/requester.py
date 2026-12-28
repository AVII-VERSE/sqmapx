import asyncio
import random
import time
from typing import Optional, Dict
import httpx
from loguru import logger as log


class Requester:
    def __init__(self, config: dict, delay: float = 0.0):
        self.timeout = config.get("timeout", 15)
        self.verify = config.get("verify_ssl", False)
        self.ua_pool = config.get("user_agents", ["Mozilla/5.0"])
        self.max_redirects = config.get("max_redirects", 5)
        self.delay = delay
        self.client: Optional[httpx.AsyncClient] = None

    async def __aenter__(self):
        self.client = httpx.AsyncClient(
            timeout=self.timeout,
            verify=self.verify,
            follow_redirects=True,
            max_redirects=self.max_redirects,
            http2=True,
            headers=self._headers(),
        )
        return self

    async def __aexit__(self, *a):
        if self.client:
            await self.client.aclose()

    def _headers(self) -> Dict[str, str]:
        return {
            "User-Agent": random.choice(self.ua_pool),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "keep-alive",
        }

    async def request(self, method: str, url: str, **kwargs) -> Optional[dict]:
        if self.delay:
            await asyncio.sleep(self.delay)
        headers = dict(kwargs.pop("headers", None) or {})
        if "User-Agent" not in headers and "user-agent" not in {k.lower() for k in headers}:
            headers["User-Agent"] = random.choice(self.ua_pool)
        start = time.perf_counter()
        try:
            resp = await self.client.request(method, url, headers=headers, **kwargs)
            elapsed = time.perf_counter() - start
            return {
                "status": resp.status_code,
                "text": resp.text,
                "length": len(resp.text),
                "headers": dict(resp.headers),
                "elapsed": elapsed,
            }
        except Exception as e:
            log.debug(f"Request failed: {method} {url} ({type(e).__name__}: {e})")
            return None
