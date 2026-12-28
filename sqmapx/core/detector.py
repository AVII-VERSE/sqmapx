from urllib.parse import quote, urlsplit, urlunsplit
from loguru import logger as log
from sqmapx.utils.comparator import similarity, length_delta
from sqmapx.core.waf import WafEncoder


def _build_raw_pairs(params: dict, target_param: str, raw_value: str) -> str:
    """Encode all params normally except target_param, which is already encoded."""
    parts = []
    for k, v in params.items():
        ek = quote(str(k), safe="")
        ev = raw_value if k == target_param else quote(str(v), safe="")
        parts.append(f"{ek}={ev}")
    return "&".join(parts)


def _with_raw_query(url: str, raw_query: str) -> str:
    sp = urlsplit(url)
    return urlunsplit((sp.scheme, sp.netloc, sp.path, raw_query, sp.fragment))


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

    async def _send(self, method: str, url: str, param: str, value: str,
                    params: dict, pre_encoded: bool = False):
        if pre_encoded:
            raw = _build_raw_pairs(params, param, value)
            if method == "GET":
                return await self.req.request("GET", _with_raw_query(url, raw))
            return await self.req.request(
                method,
                url,
                content=raw,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
        new_params = dict(params)
        new_params[param] = value
        if method == "GET":
            return await self.req.request("GET", url, params=new_params)
        return await self.req.request(method, url, data=new_params)

    def _evaluate(self, param: str, variant: str, base_payload: str,
                  r: dict, baseline: dict, waf_bypass: bool = False):
        result = {"payload": variant, "param": param}
        db, sig = self._match_error(r["text"])
        if db:
            result.update({"type": "error-based", "db": db, "signature": sig})
            if waf_bypass:
                result["waf_bypass"] = True
            return result
        if r["elapsed"] > baseline["elapsed"] + 4.5:
            result.update({
                "type": "time-based",
                "delay": r["elapsed"] - baseline["elapsed"],
            })
            if waf_bypass:
                result["waf_bypass"] = True
            return result
        sim = similarity(baseline["text"], r["text"])
        if sim < 0.90:
            delta = length_delta(baseline["length"], r["length"])
            if delta > 0.15:
                result.update({
                    "type": "boolean/union",
                    "similarity": sim,
                    "length_delta": delta,
                })
                if waf_bypass:
                    result["waf_bypass"] = True
                return result
        return None

    async def test_payload(self, method, url, param, payload, baseline, params):
        r = await self._send(method, url, param, payload, params, pre_encoded=False)
        if not r:
            return None

        if not self.waf.is_blocked(r):
            return self._evaluate(param, payload, payload, r, baseline, waf_bypass=False)

        log.debug(f"WAF blocked base payload: {payload[:40]} — trying evasion variants")
        for variant, pre_encoded in self.waf.variants(payload):
            if variant == payload and not pre_encoded:
                continue
            vr = await self._send(method, url, param, variant, params, pre_encoded=pre_encoded)
            if not vr:
                continue
            if self.waf.is_blocked(vr):
                log.debug(f"WAF blocked variant: {variant[:40]}")
                continue
            hit = self._evaluate(param, variant, payload, vr, baseline, waf_bypass=True)
            if hit:
                return hit
        return None

    async def baseline(self, method, url, params):
        for _ in range(self.cfg.get("max_retries", 3)):
            r = (await self.req.request("GET", url, params=params) if method == "GET"
                 else await self.req.request(method, url, data=params))
            if r:
                return r
        raise RuntimeError("Baseline request failed")

    async def scan_param(self, method, url, param, params):
        baseline = await self.baseline(method, url, params)
        findings = []
        all_payloads = (
            self.payloads.get("error_based", [])
            + self.payloads.get("time_based", [])
            + self.payloads.get("boolean_based", [])
            + self.payloads.get("stacked", [])
        )
        for p in all_payloads:
            res = await self.test_payload(method, url, param, p, baseline, params)
            if res:
                log.success(f"[{res['type']}] param={param} payload={res['payload'][:40]}")
                findings.append(res)
                break
        return findings
