"""Web reputation via the Exa Search API. Optional: it runs only when EXA_API_KEY is set.

The chain can't tell us what people are saying. Exa searches live web pages for the
token's symbol and its deployer in a scam context: news stories, community alerts,
regulator warnings. A page only counts when it names the token (symbol or address)
AND carries scam language on the same page, so a token called LINK doesn't inherit
yesterday's unrelated hack headline.

Nothing here decides a verdict. WEB_ALERT is one finding the rules engine weighs
with everything else, and each alert carries its source so a user can go read it.
"""
from __future__ import annotations
import os, re, time
import httpx
from . import tools

URL = "https://api.exa.ai/search"
UA = {"User-Agent": "rugradar/0.2 (+https://github.com/Darkjay123/rugradar)"}
SCAM_WORDS = re.compile(
    r"scam|scammer|fraud|fraudulent|rug ?pull|hacked?|hacker|drained?|drainer|ponzi|pyramid|"
    r"phishing|counterfeit|stolen|theft|stealing|warn(?:ing|s|ed)?|caution(?:ed)?|alert|"
    r"investigat\w*|arrest\w*|charged|lawsuit|sued|banned|delist\w*|blacklist\w*|exit ?scam",
    re.I)


def ready() -> bool:
    return bool(os.environ.get("EXA_API_KEY", "").strip())


def _post(body: dict, key: str, timeout: float = 8.0) -> dict:
    tools._check_host(URL)
    r = httpx.post(URL, json=body, headers={**UA, "x-api-key": key}, timeout=timeout)
    if r.status_code == 429 or r.status_code >= 500:
        raise tools.ToolError(f"exa upstream {r.status_code}")
    r.raise_for_status()
    return r.json()


def _hits(query: str, symbol: str, any_of: str, key: str, num: int = 5) -> list[dict]:
    data = _post({"query": query, "numResults": num,
                  "contents": {"text": {"maxCharacters": 600}}}, key)
    sym_re = re.compile(rf"(?<![a-z0-9]){re.escape(symbol)}(?![a-z0-9])", re.I) if symbol else None
    addr_re = re.compile(re.escape(any_of), re.I) if any_of else None
    out = []
    for r in data.get("results", []):
        text = f"{r.get('title') or ''} {r.get('text') or ''}"
        if not text.strip():
            continue
        named = bool(addr_re and addr_re.search(text)) or bool(sym_re and sym_re.search(text))
        if not named or not SCAM_WORDS.search(text):
            continue
        out.append({"title": (r.get("title") or "")[:120], "url": r.get("url"),
                    "date": ((r.get("publishedDate") or "")[:10]) or None})
    return out


def web_alerts(symbol: str | None, address: str, creator: str | None, trace=None) -> dict | None:
    """Scam talk on the live web about this token or its deployer. None when Exa isn't set up."""
    key = os.environ.get("EXA_API_KEY", "").strip()
    if not key:
        return None
    symbol = (symbol or "").strip()
    creator = (creator or "").strip() or None
    address = (address or "").strip() or None
    queries = []
    if symbol and address:
        queries.append((f'"{symbol}" crypto token scam', address))   # name it OR name the address
    if address:
        queries.append((f'"{address}"', address))                    # addresses are unique
    if creator and creator != address:
        queries.append((f'"{creator}" scam', creator))
    t0, alerts, seen = time.time(), [], set()
    for q, any_of in queries:
        try:
            for h in _hits(q, symbol, any_of, key):
                if h["url"] and h["url"] not in seen:
                    seen.add(h["url"])
                    alerts.append(h)
        except Exception:
            continue  # one failed query degrades the check, it never fails it
    alerts.sort(key=lambda a: a.get("date") or "", reverse=True)
    if trace is not None:
        trace.append({"tool": "exa_web", "cached": False, "ms": int((time.time() - t0) * 1000),
                      "found": bool(alerts)})
    return {"alerts": alerts[:3], "queries": len(queries)}
