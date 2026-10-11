"""Privacy-friendly visitor stats for the admin page.

No cookies, no IPs stored. A visitor is counted once per day as a salted hash of (IP, browser, day);
the salt rotates daily and is thrown away, so yesterday's hashes can't be linked to today's or to a person.
What we keep per day: page views, unique visitors, and counts by page, referrer site, country and device.
"""
from __future__ import annotations
import hashlib, re, secrets, time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse
from . import store

DIMS = ("page", "ref", "country", "device")
KEEP = 400 * 24 * 3600
_BOT = re.compile(r"bot|crawl|spider|slurp|preview|facebookexternalhit|whatsapp|telegram|headless|lighthouse|curl|python|wget", re.I)


def day(ts: float | None = None) -> str:
    return datetime.fromtimestamp(ts or time.time(), timezone.utc).strftime("%Y-%m-%d")


def _salt(d: str) -> str:
    s = store.get(f"v:salt:{d}")
    if not s:
        s = secrets.token_hex(16)
        store.put(f"v:salt:{d}", s, ttl=2 * 24 * 3600)
    return s


def _page(path: str) -> str:
    path = (path or "/").split("?")[0][:80]
    if path.startswith("/r/"):
        return "shared report"
    return {"/": "home", "/admin": "admin"}.get(path, path)


def _ref(ref: str, host: str) -> str:
    if not ref:
        return "direct"
    h = (urlparse(ref).hostname or "").lower().removeprefix("www.")
    if not h or h == host:
        return "direct"
    alias = {"t.co": "x.com", "twitter.com": "x.com", "l.facebook.com": "facebook.com", "lm.facebook.com": "facebook.com",
             "m.facebook.com": "facebook.com", "out.reddit.com": "reddit.com", "l.instagram.com": "instagram.com", "lnkd.in": "linkedin.com"}
    return alias.get(h, h)[:60]


def _device(ua: str) -> str:
    if re.search(r"iPad|Tablet", ua):
        return "tablet"
    return "mobile" if re.search(r"Mobi|Android|iPhone", ua) else "desktop"


def record(ip: str, ua: str, path: str, ref: str, country: str, host: str) -> bool:
    if not ua or _BOT.search(ua):
        return False
    page = _page(path)
    if page == "admin":
        return False  # the owner looking at stats shouldn't inflate them
    d = day()
    vid = hashlib.sha256(f"{_salt(d)}|{ip}|{ua}".encode()).hexdigest()[:20]
    store.incr(f"v:pv:{d}")
    store.expire(f"v:pv:{d}", KEEP)
    if store.sadd(f"v:ids:{d}", vid):
        store.incr(f"v:uv:{d}")
        store.expire(f"v:uv:{d}", KEEP)
    store.expire(f"v:ids:{d}", 2 * 24 * 3600)
    vals = {"page": page, "ref": _ref(ref, host), "country": (country or "??").upper()[:2], "device": _device(ua)}
    for dim, val in vals.items():
        val = re.sub(r"[^\w .:/-]", "", val)[:60] or "?"
        store.sadd(f"v:{dim}s:{d}", val)
        store.expire(f"v:{dim}s:{d}", KEEP)
        store.incr(f"v:{dim}:{d}:{val}")
        store.expire(f"v:{dim}:{d}:{val}", KEEP)
    return True


def summary(days: int = 30) -> dict:
    today = datetime.now(timezone.utc).date()
    ds = [(today - timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]
    pv = store.mget([f"v:pv:{d}" for d in ds])
    uv = store.mget([f"v:uv:{d}" for d in ds])
    series = [{"day": d, "views": int(p or 0), "visitors": int(u or 0)} for d, p, u in zip(ds, pv, uv)]
    tops = {}
    for dim in DIMS:
        agg: dict[str, int] = {}
        for d in ds:
            members = store.smembers(f"v:{dim}s:{d}")
            for m, n in zip(members, store.mget([f"v:{dim}:{d}:{m}" for m in members])):
                agg[m] = agg.get(m, 0) + int(n or 0)
        tops[dim] = sorted(agg.items(), key=lambda kv: -kv[1])[:12]
    return {"series": series, "top": tops}
