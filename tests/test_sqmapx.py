import os
import tempfile
import unittest
from sqmapx.core.cmd_detector import CmdDetector, _marker_matched
from sqmapx.core.dbms import DBMS
from sqmapx.core.detector import Detector
from sqmapx.core.extractor import Extractor
from sqmapx.core.parser import extract_forms, extract_query_params
from sqmapx.core.path_detector import PathDetector
from sqmapx.core.reporter import write_html_report
from sqmapx.core.ssrf_detector import SsrfDetector
from sqmapx.core.waf import WafEncoder
from sqmapx.core.xss_detector import XssDetector


class FakeRequester:
    """Simple async mock requester recording every call."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    async def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.handler(method, url, **kwargs)


class TestWafAndDetector(unittest.IsolatedAsyncioTestCase):
    def test_waf_variants_tag_pre_encoded(self):
        waf = WafEncoder()
        variants = dict((v, enc) for v, enc in waf.variants("' OR 1=1--"))
        self.assertTrue(variants["%27 OR 1=1--"])
        self.assertTrue(variants["%2527 OR 1=1--"])
        self.assertFalse(variants["'/**/OR/**/1=1--"])

    async def test_no_waf_variants_sent_when_not_blocked(self):
        def handler(method, url, **kwargs):
            return {"status": 200, "text": "<html>OK</html>", "length": 15, "elapsed": 0.05}

        req = FakeRequester(handler)
        det = Detector(req, {"error_based": ["'"], "errors": {}}, {"max_retries": 1})
        base = await det.baseline("GET", "http://example.test/item", {"id": "1"})
        res = await det.test_payload("GET", "http://example.test/item", "id", "'", base, {"id": "1"})
        self.assertIsNone(res)
        # 1 baseline + 1 base payload (no WAF block -> no variant storm)
        self.assertEqual(len(req.calls), 2)

    async def test_waf_bypass_avoids_double_encoding_on_get(self):
        def handler(method, url, **kwargs):
            params = kwargs.get("params")
            if params is None:
                # Raw URL path — check single-encoded %27 arrived un-double-encoded
                if "id=%27" in url and "%2527" not in url:
                    return {
                        "status": 200,
                        "text": "sqlite3.OperationalError: syntax error",
                        "length": 38,
                        "elapsed": 0.05,
                    }
                return {"status": 403, "text": "Blocked", "length": 7, "elapsed": 0.05}
            return {"status": 403, "text": "Access denied", "length": 13, "elapsed": 0.05}

        req = FakeRequester(handler)
        payloads = {"error_based": ["'"], "errors": {"sqlite": ["sqlite3.OperationalError"]}}
        det = Detector(req, payloads, {"max_retries": 1})
        base = {"status": 200, "text": "ok", "length": 2, "elapsed": 0.05}
        res = await det.test_payload("GET", "http://example.test/item?id=1", "id", "'", base, {"id": "1"})
        self.assertIsNotNone(res)
        self.assertTrue(res.get("waf_bypass"))
        self.assertEqual(res["payload"], "%27")
        self.assertEqual(res["db"], "sqlite")


class TestDBMSAndExtractor(unittest.IsolatedAsyncioTestCase):
    def test_mssql_sleep_is_conditional(self):
        p = DBMS("mssql").sleep_payload("1", "1=1", 3)
        self.assertIn("IF (1=1) WAITFOR DELAY '0:0:3'", p)

    def test_postgres_sleep_returns_boolean_expression(self):
        p = DBMS("postgres").sleep_payload("1", "1=1", 2)
        self.assertIn("SELECT 1 FROM pg_sleep(2)", p)
        self.assertTrue(p.endswith("=1--"))

    def test_mysql_sleep_expression(self):
        p = DBMS("mysql").sleep_payload("1", "1=1", 2)
        self.assertIn("IF((1=1),SLEEP(2),0)=0", p)

    async def test_extractor_raises_instead_of_treating_none_as_true(self):
        req = FakeRequester(lambda *a, **kw: None)
        ext = Extractor(req, "GET", "http://example.test/", "id", {"id": "1"}, "sqlite")
        ext.true_len = 50
        ext.false_len = 100
        ext.threshold = 75
        ext.base_value = "1"
        with self.assertRaises(RuntimeError):
            await ext._check("1=1")


class TestDetectors(unittest.IsolatedAsyncioTestCase):
    def test_xss_context_ignores_payload_itself(self):
        xd = XssDetector(None, {})
        payload = "<script>alert(1)</script>"
        self.assertEqual(xd._context(payload, f"<html><body><p>{payload}</p></body></html>"), "html-body")
        self.assertEqual(xd._context(payload, f"<script>var x = '{payload}';</script>"), "script")
        self.assertEqual(xd._context(payload, f'<input value="{payload}">'), "attribute")
        self.assertEqual(xd._context(payload, f"<!-- {payload} -->"), "html-comment")

    def test_cmd_marker_rejects_baseline_and_partial_words(self):
        self.assertFalse(_marker_matched("root", "root user logged in", "root user logged in", "; whoami"))
        self.assertFalse(_marker_matched("root", "uprooted tree", "normal page", "; whoami"))
        self.assertTrue(_marker_matched("CMDINJ_TEST", "out: CMDINJ_TEST", "out: test", "; echo CMDINJ_TEST"))
        self.assertFalse(_marker_matched("CMDINJ_TEST", "echoed: ; echo CMDINJ_TEST", "normal", "; echo CMDINJ_TEST"))

    async def test_ssrf_ignores_reflected_payload(self):
        def handler(method, url, **kwargs):
            val = kwargs["params"]["url"]
            return {"status": 200, "text": f"<p>Invalid URL: {val}</p>", "length": 40, "elapsed": 0.05}

        sd = SsrfDetector(FakeRequester(handler), {})
        res = await sd.scan("GET", "http://example.test/fetch", "url", {"url": "test"})
        self.assertEqual(res, [])

    async def test_path_traversal_ignores_reflected_payload(self):
        def handler(method, url, **kwargs):
            val = kwargs["params"]["file"]
            return {"status": 200, "text": f"Missing: {val}", "length": 30, "elapsed": 0.05}

        pd = PathDetector(FakeRequester(handler), {})
        res = await pd.scan("GET", "http://example.test/read", "file", {"file": "a.txt"})
        self.assertEqual(res, [])


class TestParserAndReporter(unittest.TestCase):
    def test_extract_forms_resolves_relative_action_and_post(self):
        html = '<form action="/login" method="post"><input name="user"><input name="pass" value="x"></form>'
        forms = extract_forms(html, "http://example.test/app/index.html")
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["action"], "http://example.test/login")
        self.assertEqual(forms[0]["method"], "POST")
        self.assertEqual(forms[0]["params"], {"user": "test", "pass": "x"})

    def test_extract_query_params(self):
        self.assertEqual(extract_query_params("http://example.test/a?x=1&y="), {"x": "1", "y": ""})

    def test_html_report_escapes_type_and_shows_all_details(self):
        findings = [
            {
                "param": "q",
                "type": "xss",
                "payload": "<script>alert(1)</script>",
                "context": "html-body",
                "url": "http://example.test/search",
                "method": "GET",
            },
            {
                "param": "t",
                "type": "<img src=x>",
                "payload": "p",
                "marker": "CMDINJ_TEST",
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.html")
            write_html_report(out, "http://example.test", findings, ["item"])
            with open(out, "r", encoding="utf-8") as f:
                body = f.read()
        self.assertIn("Vulnerability Scan Report", body)
        self.assertIn("html-body", body)
        self.assertIn("CMDINJ_TEST", body)
        self.assertIn("&lt;img src=x&gt;", body)
        self.assertNotIn("<img src=x>", body)


if __name__ == "__main__":
    unittest.main()
