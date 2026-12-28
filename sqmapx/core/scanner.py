import asyncio
from pathlib import Path
from typing import List, Dict, Optional, Tuple
import yaml
from loguru import logger as log
from sqmapx.core.requester import Requester
from sqmapx.core.parser import extract_query_params
from sqmapx.core.detector import Detector
from sqmapx.core.extractor import Extractor
from sqmapx.core.time_extractor import TimeExtractor
from sqmapx.core.crawler import Crawler
from sqmapx.core.xss_detector import XssDetector
from sqmapx.core.cmd_detector import CmdDetector
from sqmapx.core.ssrf_detector import SsrfDetector
from sqmapx.core.path_detector import PathDetector

BASE_DIR = Path(__file__).resolve().parents[1]


def load_yaml(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


class Scanner:
    def __init__(self, target: str, verbose: bool = False,
                 extract: Optional[str] = None, table: Optional[str] = None,
                 column: Optional[str] = None, crawl: bool = False,
                 time_based: bool = False, scan_types: Optional[List[str]] = None):
        self.target = target
        self.verbose = verbose
        self.extract = extract
        self.table = table
        self.column = column
        self.crawl = crawl
        self.time_based = time_based
        self.scan_types = scan_types or ["sqli"]
        self.cfg = load_yaml(BASE_DIR / "config" / "settings.yaml")
        self.payloads = load_yaml(BASE_DIR / "payloads" / "payloads.yaml")
        self.findings: List[Dict] = []
        self.extracted: List[str] = []
        self.xss_findings: List[Dict] = []
        self.cmd_findings: List[Dict] = []
        self.ssrf_findings: List[Dict] = []
        self.path_findings: List[Dict] = []
        self._cookie = None
        self._custom_header = None

    def set_cookie(self, cookie_string: str):
        self._cookie = cookie_string

    def set_header(self, header_tuple):
        self._custom_header = header_tuple

    def _dedupe_targets(self, targets: List[Tuple[str, str, Dict[str, str]]]):
        seen, uniq = set(), []
        for method, url, params in targets:
            key = (method, url, tuple(sorted(params.items())))
            if key not in seen:
                seen.add(key)
                uniq.append((method, url, params))
        return uniq

    async def run(self):
        concurrency = max(1, int(self.cfg["scanner"].get("concurrency", 10)))
        sem = asyncio.Semaphore(concurrency)

        async with Requester(self.cfg["http"], self.cfg["scanner"]["delay"]) as req:
            if self._cookie:
                req.client.cookies.update(dict(
                    part.strip().split("=", 1) for part in self._cookie.split(";") if "=" in part
                ))
            if self._custom_header:
                req.client.headers[self._custom_header[0]] = self._custom_header[1]

            det = Detector(req, self.payloads, self.cfg["scanner"])
            xd = XssDetector(req, self.cfg["scanner"])
            cd = CmdDetector(req, self.cfg["scanner"])
            sd = SsrfDetector(req, self.cfg["scanner"])
            pd = PathDetector(req, self.cfg["scanner"])

            targets: List[Tuple[str, str, Dict[str, str]]] = [
                ("GET", self.target, extract_query_params(self.target))
            ]
            if self.crawl:
                cr = Crawler(req, self.target)
                urls, forms = await cr.crawl()
                for u in urls:
                    targets.append(("GET", u, extract_query_params(u)))
                for f in forms:
                    targets.append((f["method"], f["action"], f["params"]))

            targets = self._dedupe_targets(targets)
            log.info(f"Scanning {len(targets)} target(s) (concurrency={concurrency})")

            for method, tgt, params in targets:
                if not params:
                    continue
                log.info(f"[scan] {method} {tgt}")

                target_findings: List[Dict] = []
                if "sqli" in self.scan_types:
                    tasks = [self._scan_one(sem, det, method, tgt, p, params) for p in params]
                    results = await asyncio.gather(*tasks)
                    for r in results:
                        target_findings.extend(r)
                    self.findings.extend(target_findings)

                if "xss" in self.scan_types:
                    for p in params:
                        res = await xd.scan(method, tgt, p, params)
                        if res:
                            self.xss_findings.extend(res)

                if "cmd" in self.scan_types:
                    for p in params:
                        res = await cd.scan(method, tgt, p, params)
                        if res:
                            self.cmd_findings.extend(res)

                if "ssrf" in self.scan_types:
                    for p in params:
                        res = await sd.scan(method, tgt, p, params)
                        if res:
                            self.ssrf_findings.extend(res)

                if "path" in self.scan_types:
                    for p in params:
                        res = await pd.scan(method, tgt, p, params)
                        if res:
                            self.path_findings.extend(res)

                if self.extract and target_findings and "sqli" in self.scan_types:
                    vuln_param = target_findings[-1]["param"]
                    db = target_findings[-1].get("db") or "sqlite"
                    log.info(
                        f"Running extract '{self.extract}' on {method} {tgt} "
                        f"param={vuln_param} db={db}"
                    )
                    if self.time_based:
                        ext = TimeExtractor(req, method, tgt, vuln_param, params, db, sleep_seconds=2)
                    else:
                        ext = Extractor(req, method, tgt, vuln_param, params, db, 0, 0)
                    try:
                        if await ext.calibrate():
                            self.extracted.extend(await self._do_extract(ext))
                            break
                        else:
                            log.error("Oracle unavailable — try --time for time-based")
                    except RuntimeError as e:
                        log.error(f"Extraction aborted: {e}")

        return (self.findings, self.extracted, self.xss_findings,
                self.cmd_findings, self.ssrf_findings, self.path_findings)

    async def _do_extract(self, ext) -> List[str]:
        out = []
        if self.extract == "version":
            v = await ext.extract_string(ext.dbms.version_expr(), max_len=80)
            out.append(f"version = {v}")
        elif self.extract == "user":
            v = await ext.extract_string(ext.dbms.user_expr(), max_len=80)
            out.append(f"user = {v}")
        elif self.extract == "dbs":
            v = await ext.extract_string(ext.dbms.dbs_expr())
            out.append(f"databases = {v}")
        elif self.extract == "tables":
            v = await ext.extract_string(ext.dbms.tables_expr())
            out.append(f"tables = {v}")
        elif self.extract == "columns":
            if not self.table:
                log.error("--table required for --extract columns")
                return out
            v = await ext.extract_string(ext.dbms.columns_expr(self.table))
            out.append(f"columns({self.table}) = {v}")
        elif self.extract == "data":
            if not self.table or not self.column:
                log.error("--table and --column required for --extract data")
                return out
            for row in range(0, 50):
                expr = ext.dbms.data_expr(self.table, self.column, row)
                if not await ext._check(f"({expr}) IS NOT NULL"):
                    break
                v = await ext.extract_string(expr)
                if not v:
                    break
                out.append(f"{self.table}[{row}].{self.column} = {v}")
        return out

    async def _scan_one(self, sem, det, method, url, param, params) -> List[Dict]:
        async with sem:
            try:
                return await det.scan_param(method, url, param, params) or []
            except Exception as e:
                log.error(f"Scan error on {param}: {e}")
                return []
