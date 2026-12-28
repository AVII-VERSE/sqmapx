from sqmapx.utils.comparator import similarity, length_delta
from sqmapx.utils.logger import setup_logger
from sqmapx.core.waf import WafEncoder

log = setup_logger()

class Detector:
    def __init__(self, requester, payloads: dict, cfg: dict):
        self.req = requester
        self.payloads = payloads
        self.cfg = cfg
        self.error_signatures = payloads.get("errors", {})
        self.waf = WafEncoder()

    def _match_error(self, text: str):
        low = text.lower()
        for db, sigs in self.error_signatures.items():
            for s in sigs:
                if s.lower() in low:
                    return db, s
        return None, None

    async def test_payload(self, method, url, param, payload, baseline, params):
        for variant in self.waf.variants(payload):
            new_params = dict(params)
            new_params[param] = variant
            if method == "GET":
                r = await self.req.request("GET", url, params=new_params)
            else:
                r = await self.req.request(method, url, data=new_params)
            if not r:
                continue
            if self.waf.is_blocked(r):
                log.debug(f"WAF blocked variant: {variant[:40]}")
                continue
            result = {"payload": variant, "param": param}
            db, sig = self._match_error(r["text"])
            if db:
                result.update({"type": "error-based", "db": db, "signature": sig})
                if variant != payload:
                    result["waf_bypass"] = True
                return result
            if r["elapsed"] > baseline["elapsed"] + 4.5:
                result.update({"type": "time-based", "delay": r["elapsed"] - baseline["elapsed"]})
                if variant != payload:
                    result["waf_bypass"] = True
                return result
            sim = similarity(baseline["text"], r["text"])
            if sim < 0.90:
                result.update({
                    "type": "boolean/union",
                    "similarity": sim,
                    "length_delta": length_delta(baseline["length"], r["length"]),
                })
                if result["length_delta"] > 0.15:
                    if variant != payload:
                        result["waf_bypass"] = True
                    return result
        return None

    async def baseline(self, method, url, params):
        for _ in range(self.cfg.get("max_retries", 3)):
            r = await self.req.request("GET", url, params=params) if method == "GET" \
                else await self.req.request(method, url, data=params)
            if r:
                return r
        raise RuntimeError("Baseline request failed")

    async def scan_param(self, method, url, param, params):
        baseline = await self.baseline(method, url, params)
        findings = []
        all_payloads = (self.payloads["error_based"]
                        + self.payloads["time_based"]
                        + self.payloads["boolean_based"])
        for p in all_payloads:
            res = await self.test_payload(method, url, param, p, baseline, params)
            if res:
                log.success(f"[{res['type']}] param={param} payload={p[:40]}")
                findings.append(res)
                break
        return findings
