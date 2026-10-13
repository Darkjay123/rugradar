"""Agent memory + resumable checkpoints.

memory:      every token remembers its last few checks, so the agent can say what changed
             (and a pool drained since last time becomes a LIQUIDITY_PULLED rule).
checkpoints: each source result is saved under the run's trace_id the moment it lands.
             If a run crashes or times out, /api/resume/{trace_id} finishes it without re-calling
             the sources that already answered. The saved inputs double as a replay fixture,
             which is how a thumbs-down becomes an eval case.
"""
from __future__ import annotations
import time
from . import store

RUN_TTL = 7 * 24 * 3600
REPORT_TTL = 30 * 24 * 3600
PRIVATE_FIELDS = ("message_flags", "removed", "cost_usd", "route", "prompt_version")


def _tok(chain: str, address: str) -> str:
    return f"mem:{chain}:{address}"


def last(chain: str, address: str) -> dict | None:
    hist = store.safe(store.items, _tok(chain, address), 1, default=[]) or []
    if not hist:
        return None
    h = dict(hist[0])
    h["hours_ago"] = max(0.0, (time.time() - h["ts"]) / 3600)
    return h


def remember(chain: str, address: str, verdict: str, score: int, liquidity_usd, holder_count):
    store.safe(store.push, _tok(chain, address), {"ts": time.time(), "verdict": verdict, "score": score,
                                                  "liquidity_usd": liquidity_usd, "holder_count": holder_count}, cap=20)


def summarize(prev: dict | None, verdict: str, score: int, liquidity_usd) -> dict | None:
    if not prev:
        return None
    out = {"last_checked_hours_ago": round(prev["hours_ago"], 1), "last_verdict": prev["verdict"], "last_score": prev["score"]}
    if prev.get("liquidity_usd") and liquidity_usd is not None:
        out["liquidity_change_pct"] = round((liquidity_usd - prev["liquidity_usd"]) / prev["liquidity_usd"] * 100, 1)
    out["changed"] = prev["verdict"] != verdict or abs(prev["score"] - score) >= 10
    return out


# --- checkpoints
def start_run(trace_id: str, req: dict):
    store.safe(store.put, f"run:{trace_id}", {"req": req, "status": "running", "ts": time.time()}, ttl=RUN_TTL)


def finish_run(trace_id: str, summary: dict):
    store.safe(store.put, f"run:{trace_id}", {**summary, "status": "done", "ts": time.time()}, ttl=RUN_TTL)


def get_run(trace_id: str) -> dict | None:
    return store.safe(store.get, f"run:{trace_id}")


def save_step(trace_id: str, step: str, value):
    store.safe(store.put, f"cp:{trace_id}:{step}", {"v": value}, ttl=RUN_TTL)


def load_step(trace_id: str, step: str):
    """Returns (found, value)."""
    hit = store.safe(store.get, f"cp:{trace_id}:{step}")
    return (True, hit["v"]) if hit is not None else (False, None)


# --- saved report pages (what a WhatsApp share link opens)
def save_report(trace_id: str, report: dict):
    """Only public chain facts are kept: anything about the pasted message or our internals is dropped."""
    pub = {k: v for k, v in report.items() if k not in PRIVATE_FIELDS}
    store.safe(store.put, f"rep:{trace_id}", pub, ttl=REPORT_TTL)


def get_report(trace_id: str) -> dict | None:
    return store.safe(store.get, f"rep:{trace_id}")


# --- deployer memory: remember every creator whose token we have checked, so a repeat
# deployer (43.9% of launches on one launchpad) is recognised on the next launch
def _dep(chain: str, creator: str) -> str:
    key = creator.lower() if isinstance(creator, str) and creator.startswith("0x") else creator
    return f"dep:{chain}:{key}"


def deployer_summary(chain: str, creator: str | None, token: str) -> dict | None:
    """Prior checks of OTHER tokens by the same creator; re-checks of one token count once."""
    if not creator:
        return None
    hist = store.safe(store.items, _dep(chain, creator), 10, default=[]) or []
    norm = lambda a: a.lower() if isinstance(a, str) and a.startswith("0x") else a
    cur = norm(token)
    seen, prior = set(), []
    for h in hist:
        t = norm(h.get("token") or "")
        if not t or t == cur or t in seen:
            continue
        seen.add(t)
        prior.append(h)
    return {"launches_seen": len(prior), "prior": prior[:5]} if prior else None


def remember_deployer(chain: str, creator: str | None, token: str, verdict: str, score: int):
    if not creator or verdict == "UNKNOWN":
        return
    store.safe(store.push, _dep(chain, creator),
               {"ts": time.time(), "token": token, "verdict": verdict, "score": score}, cap=10)


# --- self-grown bundler blocklist: wallets our own funding graph caught bundle-buying, tracked
# per chain with provenance (which token they were caught on), capped so it can't grow without bound
BUNDLER_CAP = 3000


def _norm_addr(a: str) -> str:
    return a.lower() if isinstance(a, str) and a.startswith("0x") else a


def remember_bundlers(chain: str, wallets: list[str], token: str):
    if not wallets:
        return
    key, tok = f"bundler:{chain}", _norm_addr(token)
    known = store.safe(store.hgetall, key, default={}) or {}
    full = len(known) >= BUNDLER_CAP
    for w in wallets:
        w = _norm_addr(w)
        e = known.get(w) or {"tokens": [], "ts": 0}
        if tok in [_norm_addr(t) for t in (e.get("tokens") or [])]:
            continue
        if full and w not in known:
            continue
        e["tokens"] = (e.get("tokens") or [])[-4:] + [token]
        e["ts"] = time.time()
        known[w] = e
        store.safe(store.hset, key, w, e)


def bundler_set(chain: str, exclude_token: str | None = None) -> set[str]:
    """Known bundler wallets for a chain; wallets only ever seen on the token being checked now are left out,
    so a re-check of that token never gets double-punished."""
    known = store.safe(store.hgetall, f"bundler:{chain}", default={}) or {}
    if not known:
        return set()
    if exclude_token:
        tok = _norm_addr(exclude_token)
        return {w for w, e in known.items() if tok not in [_norm_addr(t) for t in (e.get("tokens") or [])]}
    return set(known)
