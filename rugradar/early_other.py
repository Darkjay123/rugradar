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
_ALLOWED = {_TON, _TRON, _TONAPI, "mainnet-idx.algonode.cloud",
            "mainnet-public.mirrornode.hedera.com", "api.nearblocks.io", "free.rpc.fastnear.com",
            "api.mainnet.aptoslabs.com", "starknet-rpc.publicnode.com", "api.multiversx.com",
            "api.hiro.so", "xrplcluster.com", "s1.ripple.com", "s2.ripple.com",
            "graphql.mainnet.sui.io", "sui-rpc.publicnode.com", "api.koios.rest"}
OWNER_T = "TJRabPrwbZy45sbavfcjinPJC18kjpRTv8"   # dummy owner for Tron constant calls, public faucet address
HOSTS.update({_TON, _TRON, _TONAPI})


def supported(chain: str) -> bool:
    return chain in HANDLERS or chain == "seiv2"


def _g(url: str, params: dict | None = None, timeout: float = 12.0):
    return _call(url, params, timeout)


def _p(url: str, body: dict, timeout: float = 12.0):
    return _call(url, None, timeout, body)


def _call(url, params, timeout, body=None):
    u = url + (("?" + urlencode(params)) if params else "")
    if urlsplit(u).hostname not in _ALLOWED:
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
    if isinstance(s, bool):
        return int(s)
    if isinstance(s, float):
        return int(s)          # str(float) keeps a ".0" that int() rejects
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
    if chain == "seiv2":
        from . import early as evm
        return evm.early_buyers("seiv2", token, pairs, budget_s=budget_s)
    handler = HANDLERS.get(chain)
    if not handler:
        return None
    try:
        return handler(chain, token, first, t0, deadline)
    except NativeError:
        return None
    except Exception:
        return None


# --- Algorand -----------------------------------------------------------------------

def _algorand(chain: str, token: str, first: dict, t0: float, deadline: float) -> dict | None:
    aid = str(token).strip()
    created = int(first["pairCreatedAt"] / 1000)
    iso0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(created - 5))
    iso1 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(created + WINDOW_S + 10))
    rows: list[dict] = []
    nxt = ""
    for _ in range(3):
        u = f"https://mainnet-idx.algonode.cloud/v2/assets/{aid}/transactions?after-time={iso0}&before-time={iso1}&limit=1000"
        if nxt:
            u += "&next=" + quote(nxt, safe="")
        j = _g(u)
        for t in (j or {}).get("transactions") or []:
            at = t.get("asset-transfer-transaction") or {}
            amt = _int(at.get("amount"))
            if amt > 0 and at.get("receiver") and t.get("sender"):
                rows.append({"ts_ms": _int(t.get("round-time")) * 1000, "frm": t["sender"], "to": at["receiver"],
                             "amount": amt, "block": _int(t.get("confirmed-round"))})
        nxt = (j or {}).get("next-token") or ""
        if not nxt or time.time() > deadline or len(rows) >= MAX_EVENTS:
            break
    meta = _g(f"https://mainnet-idx.algonode.cloud/v2/assets/{aid}")
    supply = _int((((meta or {}).get("asset") or {}).get("params") or {}).get("total"))

    def bal(w):
        j = _g(f"https://mainnet-idx.algonode.cloud/v2/accounts/{quote(w, safe='')}")
        for r in (((j or {}).get("account") or {}).get("assets") or []):
            if str(r.get("asset-id")) == aid:
                return _int(r.get("amount"))
        return 0
    return _analyze(rows, supply, created, t0, deadline, same_block=True,
                    pool_hint=str(first.get("pairAddress") or ""), bal_fn=bal)


# --- Hedera -------------------------------------------------------------------------

def _hedera(chain: str, token: str, first: dict, t0: float, deadline: float) -> dict | None:
    tid = token.strip()
    created = int(first["pairCreatedAt"] / 1000)
    t0i = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(created - 5))
    t1i = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(created + WINDOW_S + 10))
    rows: list[dict] = []
    link = ""
    for _ in range(3):
        u = f"https://mainnet-public.mirrornode.hedera.com/api/v1/tokens/{tid}/transfers?timestamp=gte:{t0i}&timestamp=lte:{t1i}&limit=100"
        if link:
            u = "https://mainnet.mirrornode.hedera.com" + link
        j = _g(u)
        groups: dict[str, list] = {}
        for r in (j or {}).get("transfers") or []:
            groups.setdefault(r.get("transaction_id") or "", []).append(r)
        for g in groups.values():
            neg = [r for r in g if _int(r.get("amount")) < 0]
            pos = [r for r in g if _int(r.get("amount")) > 0]
            if not neg or not pos:
                continue
            ts = _int(str(g[0].get("consensus_timestamp") or "0").split(".")[0]) * 1000
            for p in pos:
                rows.append({"ts_ms": ts, "frm": neg[0]["account"], "to": p["account"], "amount": _int(p["amount"])})
        link = ((j or {}).get("links") or {}).get("next") or ""
        if not link or time.time() > deadline:
            break
    meta = _g(f"https://mainnet.mirrornode.hedera.com/api/v1/tokens/{tid}")
    supply = _int((meta or {}).get("total_supply"))

    def bal(w):
        j = _g(f"https://mainnet.mirrornode.hedera.com/api/v1/accounts/{quote(w, safe='')}/tokens?token.id={tid}")
        bs = (j or {}).get("balances") or []
        return _int(bs[0].get("balance")) if bs else 0
    return _analyze(rows, supply, created, t0, deadline, same_block=False,
                    pool_hint=str(first.get("pairAddress") or ""), bal_fn=bal)


# --- NEAR ---------------------------------------------------------------------------

def _near(chain: str, token: str, first: dict, t0: float, deadline: float) -> dict | None:
    created = int(first["pairCreatedAt"] / 1000)
    a = (created - 5) * 10**9
    b = (created + WINDOW_S + 10) * 10**9
    rows: list[dict] = []
    u = f"https://api.nearblocks.io/v1/fts/{quote(token, safe='')}/txns?after={a}&before={b}&limit=100"
    j = _g(u)
    for r in (j or {}).get("txns") or []:
        d = _int(r.get("delta_amount"))
        aff, inv = r.get("affected_account_id"), r.get("involved_account_id")
        if not aff or not inv or d == 0:
            continue
        frm, to = (inv, aff) if d > 0 else (aff, inv)
        rows.append({"ts_ms": _int(r.get("block_timestamp")) // 10**6, "frm": frm, "to": to, "amount": abs(d),
                     "block": _int(((r.get("block") or {}).get("block_height")))})
    try:
        meta = _g(f"https://api.nearblocks.io/v1/fts/{quote(token, safe='')}")
        supply = _int(((meta or {}).get("contract") or {}).get("total_supply"))
    except NativeError:
        supply = 0   # meta endpoint 500s intermittently; transfers still work

    def bal(w):
        j = _g(f"https://api.fastnear.com/v1/account/{quote(w, safe='')}/ft")
        for r in (j or {}).get("balances") or []:
            if r.get("token_id") == token:
                return _int(r.get("balance"))
        return None
    return _analyze(rows, supply, created, t0, deadline, same_block=True,
                    pool_hint=str(first.get("pairAddress") or ""), bal_fn=bal)


# --- Aptos --------------------------------------------------------------------------

_APTOS_GQL = "https://api.mainnet.aptoslabs.com/v1/graphql"

def _apt_fa(a: str) -> str:
    a = a.split("::")[0].replace("0x", "")
    return "0x" + a.rjust(64, "0")

def _aptos(chain: str, token: str, first: dict, t0: float, deadline: float) -> dict | None:
    token = _apt_fa(token)
    created = int(first["pairCreatedAt"] / 1000)
    f = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(created - 5))
    l = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(created + WINDOW_S + 10))
    q = ('query { fungible_asset_activities(where: {asset_type: {_eq: "%s"}, transaction_timestamp: '
         '{_gte: "%s", _lte: "%s"}, is_transaction_success: {_eq: true}}, limit: 2000, '
         'order_by: [{transaction_version: asc}]) { transaction_version amount owner_address } }') % (token, f, l)
    js = _p(_APTOS_GQL, {"query": q})
    acts = ((js or {}).get("data") or {}).get("fungible_asset_activities") or []
    byv: dict[str, list] = {}
    for r in acts:
        byv.setdefault(str(r.get("transaction_version")), []).append(r)
    rows: list[dict] = []
    for v in sorted(byv, key=lambda x: _int(x)):
        g = byv[v]
        neg = [r for r in g if float(r.get("amount") or 0) < 0]
        pos = [r for r in g if float(r.get("amount") or 0) > 0]
        if not neg or not pos:
            continue
        for p in pos:
            rows.append({"ts_ms": created * 1000, "frm": neg[0]["owner_address"], "to": p["owner_address"],
                         "amount": _int(float(p["amount"])), "block": _int(v)})
    q2 = ('query { current_fungible_asset_balances_aggregate(where: {asset_type: {_eq: "%s"}}) '
          '{ aggregate { sum { amount } } } }') % token
    js2 = _p(_APTOS_GQL, {"query": q2})
    agg = ((((js2 or {}).get("data") or {}).get("current_fungible_asset_balances_aggregate")
            or {}).get("aggregate") or {}).get("sum") or {}
    supply = _int(float(agg.get("amount") or 0))

    def bal(w):
        q3 = ('query { current_fungible_asset_balances(where: {asset_type: {_eq: "%s"}, '
              'owner_address: {_eq: "%s"}}, limit: 1) { amount } }') % (token, w)
        js3 = _p(_APTOS_GQL, {"query": q3})
        rs = ((js3 or {}).get("data") or {}).get("current_fungible_asset_balances") or []
        return _int(float(rs[0].get("amount") or 0)) if rs else 0
    return _analyze(rows, supply, created, t0, deadline, same_block=True,
                    pool_hint=str(first.get("pairAddress") or ""), bal_fn=bal)


# --- Starknet -----------------------------------------------------------------------

_SN = "https://starknet-rpc.publicnode.com"
SN_TRANSFER = "0x99cd8bde557814842a3121e8ddfd433a539b8c9f14bf31ebf108d12e6196e9"

def _hx(s) -> int:
    try:
        return int(str(s or "0").replace("0x", "") or "0", 16)
    except (ValueError, AttributeError):
        return 0

def _sn_felt(a: str) -> str:
    a = a.split("::")[0].replace("0x", "")
    return "0x" + a.rjust(64, "0")

def _sn_call(method: str, params: list, timeout: float = 10.0):
    return _p(_SN, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout)

def _sn_block_ts(n: int) -> int:
    j = _sn_call("starknet_getBlockWithTxHashes", [{"block_number": n}])
    return _int(((j or {}).get("result") or {}).get("timestamp"))

def _sn_selector(name: str) -> str:
    from Crypto.Hash import keccak as _k
    h = _k.new(digest_bits=256)
    h.update(name.encode())
    return hex(int(h.hexdigest(), 16) & ((1 << 250) - 1))

def _sn_transfer_key(token: str, deadline: float) -> str:
    # Cairo1 event keys hash the full event path (e.g. "erc20::erc20::ERC20::Transfer"),
    # so read the token's own ABI instead of assuming the Cairo0 constant
    try:
        cj = _sn_call("starknet_getClassHashAt", [{"contract_address": _sn_felt(token)}, "latest"])
        ch = ((cj or {}).get("result") or "")
        cls = _sn_call("starknet_getClass", [{"class_hash": ch}])
        abi = ((cls or {}).get("result") or {}).get("abi") or []
        for it in abi if isinstance(abi, list) else []:
            if it.get("type") == "event" and str(it.get("name", "")).endswith("::Transfer"):
                return "0x" + format(int(_sn_selector(it["name"]), 16), "x")
            if it.get("type") == "event" and it.get("name") == "Transfer":
                return "0x" + format(int(_sn_selector("Transfer"), 16), "x")
    except Exception:
        pass
    return SN_TRANSFER

def _starknet(chain: str, token: str, first: dict, t0: float, deadline: float) -> dict | None:
    created = int(first["pairCreatedAt"] / 1000)
    sn_key = _sn_transfer_key(token, deadline)
    head = _int(_sn_call("starknet_blockNumber", [])["result"])
    ts_head = _sn_block_ts(head)
    ts_ref = _sn_block_ts(max(0, head - 10000))
    bt = max(0.5, (ts_head - ts_ref) / 10000)
    lo, hi = max(0, head - int(31 * 86400 / bt)), head
    while lo < hi:
        mid = (lo + hi) // 2
        if _sn_block_ts(mid) < created:
            lo = mid + 1
        else:
            hi = mid
        if time.time() > deadline:
            break
    start = lo
    end = min(head, start + (WINDOW_S + 30) // 3)
    ts_cache: dict[int, int] = {}
    rows: list[dict] = []
    cont = None
    for _ in range(4):
        q = {"from_block": {"block_number": max(0, start - 1)}, "to_block": {"block_number": end},
             "address": _sn_felt(token), "keys": [[sn_key]], "chunk_size": 500}
        if cont:
            q["continuation_token"] = cont
        j = _sn_call("starknet_getEvents", [q])
        res = (j or {}).get("result") or {}
        for e in res.get("events") or []:
            data = e.get("data") or []
            keys = e.get("keys") or []
            bn = _int(e.get("block_number"))
            if bn not in ts_cache:
                ts_cache[bn] = _sn_block_ts(bn)
            def f(x):
                return "0x" + str(x or "").replace("0x", "").rjust(64, "0")
            if len(data) >= 3:  # Cairo1: keys=[key], data=[from, to, value_lo, value_hi]
                frm_raw, to_raw, val = data[0], data[1], data[2:]
            elif len(keys) >= 3:  # Cairo0: keys=[key, from, to], data=[value_lo, value_hi]
                frm_raw, to_raw, val = keys[1], keys[2], data
            else:
                continue
            amount = _hx(val[0]) if val else 0
            if len(val) > 1:
                amount += _hx(val[1]) * (1 << 128)
            rows.append({"ts_ms": ts_cache[bn] * 1000, "frm": f(frm_raw), "to": f(to_raw),
                         "amount": amount, "block": bn})
        cont = res.get("continuation_token")
        if not cont or time.time() > deadline or len(rows) >= MAX_EVENTS:
            break
    try:
        sel = _sn_selector("total_supply")
        cj = _sn_call("starknet_call", [{"contract_address": _sn_felt(token), "entry_point_selector": sel,
                                         "calldata": []}, "latest"])
        supply = _hx(((cj or {}).get("result") or ["0x0"])[0])
    except Exception:
        supply = 0
    try:
        bsel = _sn_selector("balanceOf")

        def bal(w):
            rj = _sn_call("starknet_call", [{"contract_address": _sn_felt(token), "entry_point_selector": bsel,
                                             "calldata": [str(int(w, 16))]}, "latest"])
            rs = (rj or {}).get("result") or []
            return _hx(rs[0]) if rs else 0
    except Exception:
        bal = None
    return _analyze(rows, supply, created, t0, deadline, same_block=True,
                    pool_hint=_sn_felt(first.get("pairAddress") or ""), bal_fn=bal)



# --- XRPL ------------------------------------------------------------------------------

_RIPPLE_EPOCH = 946684800
_XRPL = "https://xrplcluster.com/"


def _xrpl_tok(token: str):
    """DexScreener format "{40-hex currency}.{issuer}" (3-char codes pass through)."""
    if "." not in token:
        return "", ""
    cur, iss = token.rsplit(".", 1)
    return cur.strip(), iss.strip()


def _xrpl_ascii(cur: str) -> str:
    try:
        return bytes.fromhex(cur).decode("ascii", "ignore").strip("\x00").strip()
    except ValueError:
        return ""


def _xrpc(method: str, params: dict, deadline: float) -> dict:
    res = None
    for host in (_XRPL, "https://s1.ripple.com/", "https://s2.ripple.com/"):
        if time.time() > deadline:
            break
        try:
            j = _p(host, {"method": method, "params": [params]})
        except NativeError:
            continue          # busy / rate limited / unreachable: try the next mirror
        res = (j or {}).get("result")
        if isinstance(res, dict) and not res.get("error"):
            return res
    raise NativeError(str(res)[:120] if res else "xrpl: no live node")


def _xrpl_ledger_at(ts_s: int, deadline: float) -> int:
    """First ledger index with close_time >= ts_s (rippled closes ~every 4s)."""
    tip = _xrpc("ledger", {"ledger_index": "validated"}, deadline)
    hi = int(tip.get("ledger_index") or 0)
    close = ((tip.get("ledger") or {}).get("close_time") or 0)
    if not hi:
        return 0
    hi_t = int(close or 0) + _RIPPLE_EPOCH if close else ts_s
    guess = hi - max(0, (hi_t - ts_s)) // 4 if close else hi
    for _ in range(10):
        if time.time() > deadline or guess <= 1:
            return max(1, guess)
        led = _xrpc("ledger", {"ledger_index": guess}, deadline)
        t = int(((led.get("ledger") or {}).get("close_time") or 0)) + _RIPPLE_EPOCH
        if not t:
            return guess
        if abs(t - ts_s) <= 20:
            return guess
        guess += max(1, (ts_s - t) // 4)
    return max(1, guess)


def _xrpl_tx_rows(transactions: list, cur: str, iss: str) -> list[dict]:
    rows: list[dict] = []
    aliases = {cur, _xrpl_ascii(cur)}
    for t in transactions or []:
        tx = t.get("tx") or t.get("tx_json") or {}
        if (tx.get("TransactionType") or "") != "Payment":
            continue
        am = tx.get("DeliverMax") or tx.get("Amount") or {}
        if not isinstance(am, dict):
            continue
        if str(am.get("currency") or "") not in aliases or am.get("issuer") != iss:
            continue
        d = t.get("date") if t.get("date") is not None else tx.get("date")
        if d is None:
            continue
        try:
            val = float(am.get("value") or 0)
        except (TypeError, ValueError):
            continue
        rows.append({"ts_ms": (int(d) + _RIPPLE_EPOCH) * 1000,
                     "frm": tx.get("Account") or "", "to": tx.get("Destination") or "",
                     "amount": _int(val), "block": t.get("ledger_index") or tx.get("ledger_index")})
    return rows


def _xrpl_amm(cur: str, iss: str, quote: str, deadline: float):
    """AMM pool account for {cur}/{quote}, else None (offer-book-only tokens)."""
    def side(code):
        if "." in code:
            c, i = code.rsplit(".", 1)
            return {"currency": c, "issuer": i}
        return {"currency": code or "XRP"}

    try:
        res = _xrpc("amm_info", {"asset": side(cur) if cur else side(cur),
                                 "asset2": side(quote)}, deadline)
        return ((res.get("amm") or {}).get("account") or "")
    except (NativeError, Exception):
        return ""


def _xrpl(chain: str, token: str, first: dict, t0: float, deadline: float) -> dict | None:
    cur, iss = _xrpl_tok(token)
    if not iss:
        return None
    created = int(first["pairCreatedAt"] / 1000)
    quote = str(first.get("quoteAddress") or "XRP")
    led0 = _xrpl_ledger_at(created - 30, deadline)
    led1 = _xrpl_ledger_at(created + WINDOW_S + 60, deadline)
    acct = _xrpl_amm(cur, iss, quote, deadline) or iss
    rows: list[dict] = []
    marker = None
    while time.time() < deadline and len(rows) < MAX_EVENTS:
        req = {"account": acct, "ledger_index_min": led0, "ledger_index_max": led1, "limit": 200}
        if marker:
            req["marker"] = marker
        res = _xrpc("account_tx", req, deadline)
        rows.extend(_xrpl_tx_rows(res.get("transactions") or [], cur, iss))
        marker = res.get("marker")
        if not marker:
            break
    supply = 0
    try:
        gb = _xrpc("gateway_balances", {"account": iss, "ledger_index": "validated"}, deadline)
        ob = gb.get("obligations") or {}
        supply = _int(abs(float(ob.get(cur) or ob.get(_xrpl_ascii(cur)) or 0)))
    except (NativeError, Exception):
        supply = 0
    return _analyze(rows, supply, created, t0, deadline, same_block=True,
                    pool_hint=str(first.get("pairAddress") or acct or ""), bal_fn=None)


# --- Sui --------------------------------------------------------------------------------

def _iso_ms(s) -> int:
    try:
        from datetime import datetime
        dt = datetime.fromisoformat(str(s or "").replace("Z", "+00:00"))
        return int(dt.timestamp() * 1000)
    except Exception:
        return 0


def _sui_tx_rows(nodes: list, pkg: str, pool: str = "") -> list[dict]:
    rows: list[dict] = []
    for n in nodes or []:
        eff = n.get("effects") or {}
        ts = _iso_ms(eff.get("timestamp"))
        bcs = ((eff.get("balanceChanges") or {}).get("nodes")) or []
        tok = [b for b in bcs
               if (((b.get("coinType") or {}).get("repr") or "").split("::")[0].lower() == pkg)]
        if not tok:
            continue
        neg = [b for b in tok if _int(float(b.get("amount") or 0)) < 0]
        pos = [b for b in tok if _int(float(b.get("amount") or 0)) > 0]
        for b in pos:      # buyer received: pool side is the (invisible) object owner
            rows.append({"ts_ms": ts, "frm": pool, "to": ((b.get("owner") or {}).get("address") or ""),
                         "amount": _int(float(b.get("amount") or 0)), "block": None})
        for b in neg:      # someone sent tokens into the pool (seed or sell)
            rows.append({"ts_ms": ts, "frm": ((b.get("owner") or {}).get("address") or ""),
                         "to": pool, "amount": _int(-float(b.get("amount") or 0)), "block": None})
    return rows


def _sui(chain: str, token: str, first: dict, t0: float, deadline: float) -> dict | None:
    pool = str(first.get("pairAddress") or "")
    if not pool:
        return None
    created = int(first["pairCreatedAt"] / 1000)
    pkg = "0x" + token.replace("0x", "").lower()
    nodes: list[dict] = []
    after = None
    while time.time() < deadline and len(nodes) < MAX_EVENTS:
        q = (f'query($after: String) {{ transactions(first: 50, after: $after, '
             f'filter: {{ affectedObject: "{pool}" }}) {{ pageInfo {{ hasNextPage endCursor }} '
             f'nodes {{ digest effects {{ timestamp balanceChanges {{ nodes {{ owner {{ address }} '
             f'amount coinType {{ repr }} }} }} }} }} }} }}')
        j = _p("https://graphql.mainnet.sui.io/graphql", {"query": q, "variables": {"after": after}})
        if j.get("errors"):
            raise NativeError(str(j["errors"])[:120])
        conn = ((j.get("data") or {}).get("transactions") or {})
        nodes.extend(conn.get("nodes") or [])
        if not conn.get("pageInfo") or not conn["pageInfo"].get("hasNextPage"):
            break
        after = conn["pageInfo"].get("endCursor")
    rows = _sui_tx_rows(nodes, pkg, pool)
    supply = 0
    for n in nodes:
        for b in ((((n.get("effects") or {}).get("balanceChanges") or {}).get("nodes")) or []):
            rep = ((b.get("coinType") or {}).get("repr") or "")
            if rep.split("::")[0].lower() == pkg and "::" in rep:
                try:
                    cm = _p("https://graphql.mainnet.sui.io/graphql",
                            {"query": 'query($t: MoveType!) { coinMetadata(type: $t) { supply } }',
                             "variables": {"t": rep}})
                    supply = _int(float((((cm.get("data") or {}).get("coinMetadata") or {}).get("supply")) or 0))
                except (NativeError, Exception):
                    supply = 0
                break
        if supply:
            break
    return _analyze(rows, supply, created, t0, deadline, same_block=False,
                    pool_hint=pool, bal_fn=None)


# --- Cardano ------------------------------------------------------------------------------

_KOIOS = "https://api.koios.rest/api/v1"


def _cardano_split(token: str):
    t = token.strip().lower()
    if "." in t:
        pol, name = t.split(".", 1)
    else:
        pol, name = t[:56], t[56:]
    return pol, name


def _cardano_utxo_rows(utxos: list, pol: str, name: str, bh: dict, bt: dict) -> list[dict]:
    rows: list[dict] = []
    for tx in utxos or []:
        h = tx.get("tx_hash") or ""
        for o in tx.get("outputs") or []:
            for a in o.get("asset_list") or []:
                if str(a.get("policy_id") or "").lower() == pol and str(a.get("asset_name") or "").lower() == name:
                    rows.append({"ts_ms": _int(bt.get(h)) * 1000,
                                 "frm": "", "to": o.get("address") or "",
                                 "amount": _int(a.get("quantity")),
                                 "block": _int(bh.get(h))})
    return rows


def _cardano(chain: str, token: str, first: dict, t0: float, deadline: float) -> dict | None:
    pol, name = _cardano_split(token)
    if len(pol) != 56:
        return None
    created = int(first["pairCreatedAt"] / 1000)
    j = _g(f"{_KOIOS}/asset_txs?_asset_policy={pol}&_asset_name={name}")
    win = [r for r in (j or []) if created - 5 <= _int(r.get("block_time")) <= created + WINDOW_S + 10]
    if not win:
        return {"buyers": 0, "window_s": WINDOW_S, "note": "no launch-window transfers found"}
    supply = 0
    try:
        ai = _g(f"{_KOIOS}/asset_info?_asset_policy={pol}&_asset_name={name}")
        supply = _int(((ai[0] or {}).get("token_supply")) if ai else 0)
    except NativeError:
        supply = 0
    bh = {r.get("tx_hash"): r.get("block_height") for r in win}
    bt = {r.get("tx_hash"): r.get("block_time") for r in win}
    rows: list[dict] = []
    hashes = [r.get("tx_hash") for r in win][:120]
    for i in range(0, len(hashes), 25):
        if time.time() > deadline:
            break
        u = _p(f"{_KOIOS}/tx_utxos", {"_tx_hashes": hashes[i:i + 25]})
        rows.extend(_cardano_utxo_rows(u, pol, name, bh, bt))
    return _analyze(rows, supply, created, t0, deadline, same_block=True,
                    pool_hint=str(first.get("pairAddress") or ""), bal_fn=None)


HANDLERS = {"tron": _tron, "ton": _ton, "algorand": _algorand,
            "near": _near, "aptos": _aptos, "starknet": _starknet,
            "xrpl": _xrpl, "sui": _sui, "cardano": _cardano}
