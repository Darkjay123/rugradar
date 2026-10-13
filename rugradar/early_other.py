"""Launch-window (sniper / insider) check for the non-EVM networks, starting with TON and Tron.

Same question early.py answers on the EVM side: who bought in the first moments after the pool
opened, how much of the supply did they take, and are they still holding it? Read-only, public
APIs, no keys.

  Tron: SunSwap-style pools are accounts; Trongrid's public TRC-20 transfer list for the pair
        gives every buy with sender, amount and block number, no key needed.
  TON:  toncenter's public v3 API lists every transfer of a jetton, worldwide, oldest first.
        In the first minutes after launch the address sending the most tokens out IS the pool's
        jetton wallet, whichever DEX the token launched on (DeDust routes through vaults,
        STON.fi through pools; the transfer stream sees both).
Same-block on Tron means the same block number; on TON, the same second (blocks are ~5s there).
The other non-EVM networks keep the market-data-only tier until their own build lands.
"""
from __future__ import annotations
import json, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
from urllib.parse import urlencode, urlsplit, quote
from urllib.request import Request, urlopen
from .native import HOSTS, NativeError

WINDOW_S = 120          # "early" = first two minutes after first liquidity, same as the EVM check
MAX_AGE_DAYS = 30
MAX_EVENTS = 2000       # cap on the raw transfer stream (TON pages of 1000)
MAX_BUYERS = 20         # current-balance lookups cap

_TON = "toncenter.com"
_TRON = "api.trongrid.io"
_TONAPI = "tonapi.io"
OWNER_T = "TJRabPrwbZy45sbavfcjinPJC18kjpRTv8"   # dummy owner for Tron constant calls, public faucet address
HOSTS.update({_TON, _TRON, _TONAPI})


def supported(chain: str) -> bool:
    return chain in ("tron", "ton")


def _g(url: str, params: dict | None = None, timeout: float = 12.0):
    return _call(url, params, timeout)


def _p(url: str, body: dict, timeout: float = 12.0):
    return _call(url, None, timeout, body)


def _call(url, params, timeout, body=None):
    u = url + (("?" + urlencode(params)) if params else "")
    if urlsplit(u).hostname not in {_TON, _TRON, _TONAPI}:
        raise NativeError("host not allowed")
    kw = {"headers": {"User-Agent": "Mozilla/5.0"}}
    if body is not None:
        kw["data"] = json.dumps(body).encode()
        kw["method"] = "POST"
    for i in range(2):
        try:
            with urlopen(Request(u, **kw), timeout=timeout) as r:
                return json.loads(r.read())
        except NativeError:
            raise
        except Exception as e:
            if i:
                raise NativeError(str(e)[:120])
            time.sleep(0.4)
    raise NativeError("unreachable")


def _int(s) -> int:
    try:
        return int(str(s).strip() or "0")
    except (ValueError, AttributeError):
        return 0


# --- shared analyzer: same output shape as early.early_buyers, so scoring needs no changes -----------

def _analyze(transfers: list[dict], supply: int, created_s: int, t0: float, deadline: float,
             same_block: bool, pool_hint: str = "", bal_fn=None) -> dict:
    ev = [x for x in transfers if x.get("frm") and x.get("to") and x["frm"] != x["to"] and _int(x.get("amount")) > 0]
    ev.sort(key=lambda x: (x["ts_ms"], str(x.get("block") or 0)))
    start_ms = (created_s - 5) * 1000
    win_ms = WINDOW_S * 1000
    cands = [x for x in ev if start_ms <= x["ts_ms"] <= (created_s + WINDOW_S) * 1000]
    senders = Counter(x["frm"] for x in cands)
    pool = ""
    if senders:
        top, cnt = senders.most_common(1)[0]
        if cnt >= 2:
            pool = top
    if not pool and pool_hint and any(pool_hint in (x["frm"], x["to"]) for x in cands):
        pool = pool_hint
    if not pool:
        return {"buyers": 0, "window_s": WINDOW_S, "note": "no launch-window transfers found"}
    into = [x for x in ev if x["to"] == pool and x["frm"] != pool]
    lp = min((x["ts_ms"] for x in into), default=None)
    if lp is None and ev:
        lp = ev[0]["ts_ms"]   # bonding-curve launches: trading starts with the first transfer, no liquidity add
    if lp is None:
        return {"buyers": 0, "window_s": WINDOW_S, "note": "no first liquidity in the launch window"}
    lp_block = next((x["block"] for x in into if x["ts_ms"] == lp and x.get("block") is not None), None)
    end = lp + win_ms
    bought: dict[str, int] = {}
    first_b: set[str] = set()
    for x in ev:
        if x["frm"] != pool or x["to"] == pool or x["ts_ms"] < lp or x["ts_ms"] > end:
            continue
        bought[x["to"]] = bought.get(x["to"], 0) + _int(x["amount"])
        if same_block and x.get("block") is not None and x["block"] == lp_block:
            first_b.add(x["to"])
        if not same_block and x["ts_ms"] // 1000 == lp // 1000:
            first_b.add(x["to"])
    if not bought:
        return {"buyers": 0, "window_s": WINDOW_S}
    out = {"buyers": len(bought), "first_block_buyers": len(first_b), "window_s": WINDOW_S}
    if supply:
        out["bought_pct"] = round(min(1.0, sum(bought.values()) / supply), 4)
        out["first_block_pct"] = round(min(1.0, sum(bought[w] for w in first_b) / supply), 4)
        out["launch_block"] = lp_block if lp_block is not None else lp // 1000
    if bal_fn is not None and supply and deadline - time.time() > 1.0:
        wallets = sorted(bought, key=lambda w: -bought[w])[:MAX_BUYERS]
        ex = ThreadPoolExecutor(max_workers=5)
        futs = {w: ex.submit(bal_fn, w) for w in wallets}
        done, _ = wait(futs.values(), timeout=max(0.1, deadline - time.time()))
        ex.shutdown(wait=False, cancel_futures=True)
        vals = {}
        for w, f in futs.items():
            if f in done and not f.exception():
                v = f.result()
                if v is not None:
                    vals[w] = v
        if vals:
            out["held_pct"] = round(min(1.0, sum(vals.values()) / supply), 4)
            out["still_holding"] = sum(1 for v in vals.values() if v > 0)
            out["checked"] = len(vals)
    out["ms"] = int((time.time() - t0) * 1000)
    return out


# --- Tron ------------------------------------------------------------------------------------------

def _tron_rows(j: dict) -> list[dict]:
    return [{"ts_ms": _int(r.get("block_timestamp")), "frm": r.get("from") or "", "to": r.get("to") or "",
             "amount": _int(r.get("value")), "block": r.get("blockNumber")}
            for r in (j or {}).get("data") or []]


def _tron_supply(token: str) -> int:
    r = _p("https://api.trongrid.io/wallet/triggerconstantcontract",
           {"owner_address": OWNER_T, "contract_address": token, "function_selector": "totalSupply()", "visible": True})
    cr = (r or {}).get("constant_result") or []
    try:
        return int(cr[0], 16)
    except (IndexError, ValueError):
        return 0


def _tron_balance(wallet: str, token: str):
    try:
        d = _g(f"https://api.trongrid.io/v1/accounts/{wallet}")
    except NativeError:
        return None
    for row in (((d or {}).get("data") or [{}])[0].get("trc20") or []):
        if isinstance(row, dict) and token in row:
            return _int(row[token])
    return 0


def _tron(chain: str, token: str, first: dict, t0: float, deadline: float) -> dict | None:
    pool = first.get("pairAddress") or ""
    if not pool.startswith("T"):
        return None
    created = int(first["pairCreatedAt"] / 1000)
    rows: list[dict] = []
    fp = ""
    base = {"contract_address": token, "min_timestamp": max(0, (created - 5) * 1000),
            "limit": 200, "order_by": "block_timestamp,asc"}
    for _ in range(4):
        j = _g("https://api.trongrid.io/v1/accounts/%s/transactions/trc20" % pool,
               dict(base, **({"fingerprint": fp} if fp else {})))
        rows += _tron_rows(j)
        fp = ((j.get("meta") or {}).get("fingerprint")) or ""
        if not fp or time.time() > deadline or len(rows) >= MAX_EVENTS:
            break
    bal = lambda w: _tron_balance(w, token)
    return _analyze(rows, _tron_supply(token), created, t0, deadline, same_block=True, pool_hint=pool, bal_fn=bal)


# --- TON --------------------------------------------------------------------------------------------

def _ton_raw(a: str) -> str:
    """Raw 0:hex form; toncenter already speaks it, DexScreener/tonapi speak EQ/UQ or 0:hex."""
    from .tonsim import raw_address
    try:
        r = raw_address(a)
        if isinstance(r, str) and r:
            return r
    except Exception:
        pass
    return a


def _ton_stream(token_raw: str, created_s: int, deadline: float) -> list[dict]:
    # only the launch window matters; filter server-side so old, heavily traded tokens
    # can't crowd out the first two minutes (a token can predate its first pool by months)
    out: list[dict] = []
    after = 0
    for _ in range(2):
        params = {"jetton_address": token_raw, "limit": 1000, "sort": "asc",
                  "start_utime": max(0, created_s - 5), "end_utime": created_s + WINDOW_S + 10}
        if after:
            params["start_utime"] = after
        j = _g("https://toncenter.com/api/v3/jetton/transfers", params)
        rows = (j or {}).get("jetton_transfers") or []
        if not rows:
            break
        out += [{"ts_ms": _int(r.get("transaction_now")) * 1000, "frm": _ton_raw(r.get("source") or ""),
                 "to": _ton_raw(r.get("destination") or ""), "amount": _int(r.get("amount"))}
                for r in rows]
        if len(rows) < 1000:
            break
        after = _int(rows[-1].get("transaction_now")) + 1
        if after > created_s + WINDOW_S + 10 or time.time() > deadline or len(out) >= MAX_EVENTS:
            break
    return out


def _ton_balance(owner: str, token_raw: str):
    try:
        j = _g(f"https://tonapi.io/v2/accounts/{quote(owner, safe='')}/jettons/{quote(token_raw, safe='')}")
    except NativeError:
        return None
    bs = (j or {}).get("balances") or []
    return _int(bs[0].get("balance")) if bs else 0


def _ton(chain: str, token: str, first: dict, t0: float, deadline: float) -> dict | None:
    created = int(first["pairCreatedAt"] / 1000)
    tok = _ton_raw(token)
    rows = _ton_stream(tok, created, deadline)
    try:
        m = _g(f"https://tonapi.io/v2/jettons/{quote(token, safe='')}")
    except NativeError:
        m = {}
    bal = lambda w: _ton_balance(w, tok)
    return _analyze(rows, _int((m or {}).get("total_supply")), created, t0, deadline,
                    same_block=False, pool_hint=_ton_raw(first.get("pairAddress") or ""), bal_fn=bal)


def early_buyers(chain: str, token: str, pairs: list, budget_s: float = 8.0) -> dict | None:
    if not supported(chain):
        return None
    mine = [p for p in pairs or [] if (p.get("chainId") == chain) and p.get("pairCreatedAt")]
    if not mine:
        return None
    first = min(mine, key=lambda p: p["pairCreatedAt"])
    created = int(first["pairCreatedAt"] / 1000)
    if time.time() - created > MAX_AGE_DAYS * 86400:
        return None
    t0 = time.time()
    deadline = t0 + max(2.0, budget_s)
    try:
        return {"tron": _tron, "ton": _ton}[chain](chain, token, first, t0, deadline)
    except NativeError:
        return None
