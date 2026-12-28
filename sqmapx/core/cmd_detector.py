import re
from sqmapx.utils.logger import setup_logger

log = setup_logger()

# Timing-based payloads (sab 2 second sleep karte hain)
TIME_PAYLOADS = [
    "; sleep 2",
    "| sleep 2",
    "&& sleep 2",
    "|| sleep 2",
    "& sleep 2 &",
    "$(sleep 2)",
    "`sleep 2`",
    "; ping -c 2 127.0.0.1",
    "| ping -n 2 127.0.0.1",
    "; timeout 2",
    "; wait 2",
]

# Output-based payloads (command ka output response me aata hai)
OUTPUT_PAYLOADS = [
    ("; id", ["uid=", "gid="]),
    ("| id", ["uid=", "gid="]),
    ("&& id", ["uid=", "gid="]),
    ("; whoami", ["root", "www-data", "apache", "nginx", "user"]),
    ("; echo CMDINJ_TEST", ["CMDINJ_TEST"]),
    ("| echo CMDINJ_TEST", ["CMDINJ_TEST"]),
    ("$(echo CMDINJ_TEST)", ["CMDINJ_TEST"]),
]

class CmdDetector:
    def __init__(self, requester, cfg):
        self.req = requester
        self.cfg = cfg
        self.delay = cfg.get("delay", 0.3)

    async def _send(self, method, url, param, payload, params):
        p = dict(params)
        p[param] = payload
        if method == "GET":
            return await self.req.request("GET", url, params=p)
        return await self.req.request(method, url, data=p)

    async def _baseline(self, method, url, param, params):
        for _ in range(3):
            r = await self._send(method, url, param, "test", params)
            if r:
                return r
        return None

    async def scan(self, method, url, param, params) -> list:
        findings = []
        baseline = await self._baseline(method, url, param, params)
        if not baseline:
            return findings
        base_time = baseline["elapsed"]

        # 1. Output-based detection (fast, try first)
        for payload, markers in OUTPUT_PAYLOADS:
            r = await self._send(method, url, param, payload, params)
            if not r:
                continue
            for marker in markers:
                if marker in r["text"]:
                    findings.append({
                        "param": param,
                        "type": "cmd-injection",
                        "payload": payload,
                        "detection": "output",
                        "marker": marker,
                        "url": url,
                        "method": method,
                    })
                    log.success(f"[cmd-injection] param={param} payload={payload} marker={marker}")
                    return findings

        # 2. Timing-based detection
        for payload in TIME_PAYLOADS:
            r = await self._send(method, url, param, payload, params)
            if not r:
                continue
            delta = r["elapsed"] - base_time
            if delta > 1.5:
                findings.append({
                    "param": param,
                    "type": "cmd-injection",
                    "payload": payload,
                    "detection": "time-based",
                    "delay": round(delta, 2),
                    "url": url,
                    "method": method,
                })
                log.success(f"[cmd-injection] param={param} payload={payload} delay={delta:.2f}s")
                return findings

        return findings