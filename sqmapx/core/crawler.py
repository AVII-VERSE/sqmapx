from urllib.parse import urljoin, urlparse, urldefrag
from bs4 import BeautifulSoup
from typing import List, Set
from loguru import logger as log
from sqmapx.core.parser import extract_forms

SKIP_EXT = (
    ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".css", ".js",
    ".woff", ".woff2", ".ttf", ".ico", ".svg", ".zip", ".rar",
)


class Crawler:
    def __init__(self, requester, start_url: str, max_pages: int = 30,
                 same_host_only: bool = True):
        self.req = requester
        self.start_url = start_url.rstrip("/")
        self.max_pages = max_pages
        self.same_host_only = same_host_only
        self.host = urlparse(start_url).netloc
        self.visited: Set[str] = set()
        self.urls: List[str] = []
        self.forms: List[dict] = []

    def _ok(self, url: str) -> bool:
        if not url or url in self.visited:
            return False
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            return False
        if self.same_host_only and p.netloc != self.host:
            return False
        if any(p.path.lower().endswith(ext) for ext in SKIP_EXT):
            return False
        return True

    async def crawl(self):
        queue = [self.start_url]
        self.visited.add(self.start_url)

        while queue and len(self.visited) < self.max_pages:
            url = queue.pop(0)
            log.info(f"[crawl] {url}")
            r = await self.req.request("GET", url)
            if not r:
                continue
            soup = BeautifulSoup(r["text"], "lxml")

            for a in soup.find_all("a", href=True):
                href = urldefrag(urljoin(url, a["href"]))[0]
                if self._ok(href):
                    self.visited.add(href)
                    queue.append(href)
                    if "?" in href:
                        self.urls.append(href)

            for form in extract_forms(r["text"], url, default_value="1"):
                self.forms.append(form)

        log.info(f"[crawl] visited {len(self.visited)}, found {len(self.urls)} URLs, {len(self.forms)} forms")
        return self.urls, self.forms
