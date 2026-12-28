import asyncio, yaml
from typing import List, Dict, Optional
from sqmapx.core.requester import Requester
from sqmapx.core.parser import extract_forms, extract_query_params
from sqmapx.core.detector import Detector
from sqmapx.core.extractor import Extractor
from sqmapx.core.time_extractor import TimeExtractor
from sqmapx.core.crawler import Crawler
from sqmapx.core.xss_detector import XssDetector
from sqmapx.core.cmd_detector import CmdDetector
from sqmapx.core.ssrf_detector import SsrfDetector
from sqmapx.core.path_detector import PathDetector
from sqmapx.utils.logger import setup_logger

log = setup_logger()

def load_yaml(path: str) -> dict:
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
        self.cfg = load_yaml("sqmapx/config/settings.yaml")
        self.payloads = load_yaml("sqmapx/payloads/payloads.yaml")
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

    async def run(self):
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

            targets = [self.target]
            if self.crawl:
                cr = Crawler(req, self.target)
                urls, forms = await cr.crawl()
                targets.extend(urls)
                for f in forms:
                    qs = "&".join(f"{k}={v}" for k, v in f["params"].items())
                    sep = "&" if "?" in f["action"] else "?"
                    targets.append(f"{f['action']}{sep}{qs}")

            seen, uniq = set(), []
            for t in targets:
                if t not in seen:
                    seen.add(t)
                    uniq.append(t)
            targets = uniq
            log.info(f"Scanning {len(targets)} target(s)")

            for tgt in targets:
                qparams = extract_query_params(tgt)
                if not qparams:
                    continue
                log.info(f"[scan] {tgt}")

                if "sqli" in self.scan_types:
                    tasks = [self._scan_one(det, "GET", tgt, p, qparams)
                             for p in qparams]
                    if tasks:
                        await asyncio.gather(*tasks)

                if "xss" in self.scan_types:
                    for p in qparams:
                        res = await xd.scan("GET", tgt, p, qparams)
                        if res:
                            self.xss_findings.extend(res)

                if "cmd" in self.scan_types:
                    for p in qparams:
                        res = await cd.scan("GET", tgt, p, qparams)
                        if res:
                            self.cmd_findings.extend(res)

                if "ssrf" in self.scan_types:
                    for p in qparams:
                        res = await sd.scan("GET", tgt, p, qparams)
                        if res:
                            self.ssrf_findings.extend(res)

                if "path" in self.scan_types:
                    for p in qparams:
                        res = await pd.scan("GET", tgt, p, qparams)
                        if res:
                            self.path_findings.extend(res)

                if self.extract and self.findings and "sqli" in self.scan_types:
                    vuln_param = self.findings[-1]["param"]
                    db = self.findings[-1].get("db") or "sqlite"
                    log.info(f"Running extract '{self.extract}' on {tgt} param={vuln_param} db={db}")
                    if self.time_based:
                        ext = TimeExtractor(req, "GET", tgt, vuln_param, qparams, db, sleep_seconds=2)
                    else:
                        ext = Extractor(req, "GET", tgt, vuln_param, qparams, db, 0, 0)
                    if await ext.calibrate():
                        self.extracted.extend(await self._do_extract(ext))
                        break
                    else:
                        log.error("Oracle unavailable — try --time for time-based")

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

    async def _scan_one(self, det, method, url, param, params):
        try:
            res = await det.scan_param(method, url, param, params)
            if res:
                self.findings.extend(res)
        except Exception as e:
            log.error(f"Scan error on {param}: {e}")