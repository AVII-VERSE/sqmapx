from bs4 import BeautifulSoup
from urllib.parse import urlparse, parse_qs, urljoin
from typing import List, Dict


def extract_forms(html: str, base_url: str, default_value: str = "test") -> List[Dict]:
    soup = BeautifulSoup(html, "lxml")
    forms = []
    for f in soup.find_all("form"):
        action = urljoin(base_url, f.get("action") or base_url)
        method = (f.get("method") or "GET").upper()
        params = {}
        for inp in f.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            if inp.name == "select":
                opt = inp.find("option")
                params[name] = opt.get("value", "") if opt else ""
            else:
                params[name] = inp.get("value") or default_value
        if params:
            forms.append({"action": action, "method": method, "params": params})
    return forms


def extract_query_params(url: str) -> Dict[str, str]:
    q = parse_qs(urlparse(url).query, keep_blank_values=True)
    return {k: v[0] for k, v in q.items()}
