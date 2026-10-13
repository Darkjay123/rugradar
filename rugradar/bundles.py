"""Bundle / insider-cluster detection: who funded the top holders?

Ported from CrawlHive's crawler_bundles (MIT, github.com/h100envy/crawl-hive). GMGN's whole edge
is tagging wallets that sneak in early or buy in coordinated bundles; this answers the same
question for every network we can trace on, from free public data.

Funding rule (CrawlHive's): a wallet's funder is whoever sent it its first inbound transfer of the
chain's native currency; on Solana, whoever PAID THE FEE of the wallet's first transaction (bundlers
spin up dozens of wallets signed by one hot wallet). Wallets funded from the same place, or by a
wallet that is itself a top holder, are one actor spreading a buy across many addresses.

Tiers:
  solana ....... full funding graph via public RPC (no key)
  EVM .......... one free Etherscan V2 key (ETHERSCAN_API_KEY) covers ~60 chains through a single
                 endpoint with a chainid parameter; chains with a Blockscout explorer work with no key
  everything else  not traced: the report says so instead of guessing
"""
from __future__ import annotations
import os
import random
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

from .chains import GOPLUS

# --- thresholds, straight from CrawlHive ---
FRESH_MS = 3 * 86_400_000          # wallets younger than 3 days
MAX_WALLETS = 12
TRANSFER_PAGE = 10000  # Etherscan per-page cap for tokentx
TRANSFER_PAGES = 3     # 30k transfers of full history; beyond that we skip, never guess
ANKR_IDS = {"ethereum": "eth", "bsc": "bsc", "polygon": "polygon", "base": "base", "arbitrum": "arbitrum",
            "optimism": "optimism", "avalanche": "avalanche", "fantom": "fantom", "zksync": "zksync",
            "linea": "linea", "scroll": "scroll", "gnosis": "gnosis"}     # 30k transfers of full history; beyond that we skip, never guess                   # trace at most the top 12 holders
OLD_WALLET_TXS = 1000              # 1000+ transactions = old and active, not a fresh sybil
EXCHANGE_SOL = 5_000               # a funder holding this much SOL/native is an exchange hot wallet
V2_URL = "https://api.etherscan.io/v2/api"
SYSTEM = "11111111111111111111111111111111"
SPL_TOKENS = {"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"}

_C = httpx.Client(timeout=15.0, headers={"User-Agent": "rugradar/1.0"})

# EVM chainid per RugRadar chain key. GoPlus ids are EVM chainids, so they carry over; the rest are
# filled in by hand. A chain Etherscan does not list just fails the call and reports "not traced".
_EXTRA = {"pulsechain": 369, "hyperevm": 999, "ink": 57073, "apechain": 33139, "fantom": 250,
          "metis": 1088, "soneium": 1868, "flowevm": 747, "kava": 2222, "katana": 7475, "flare": 14,
          "fuse": 122, "beam": 4337, "conflux": 1030, "telos": 40, "megaeth": 6342, "arc": 5042,
          "unichain": 130, "stepnetwork": 4381, "seiv2": 1329}
CHAINID: dict[str, int] = {}
for _k, _g in GOPLUS.items():
    if _g and _g != "tron" and _k != "solana":
        try:
            CHAINID[_k] = int(_g)
        except ValueError:
            pass
CHAINID.update(_EXTRA)

# Blockscout explorers answer with no key at all; the adapter tries these before Etherscan.
BLOCKSCOUT = {"ethereum": "https://eth.blockscout.com", "base": "https://base.blockscout.com",
              "optimism": "https://optimism.blockscout.com", "arbitrum": "https://arbitrum.blockscout.com",
              "pulsechain": "https://api.scan.pulsechain.com"}

ETHERSCAN_KEY = os.environ.get("ETHERSCAN_API_KEY", "").strip()
ANKR_KEY = os.environ.get("ANKR_API_KEY", "").strip()


# --------------------------------------------------------------------------- pure logic (no I/O)

def linkable_funders(traces: list[dict], pct_by: dict[str, float]) -> set[str]:
    """A funder links wallets when it funded >= 2 holders or is itself a holder."""
    count: dict[str, int] = {}
    for t in traces:
        if t.get("funder"):
            count[t["funder"]] = count.get(t["funder"], 0) + 1
    return {f for f, n in count.items() if n > 1 or f in pct_by}


def cluster_holders(traces: list[dict], pct_by: dict[str, float], exchange_like: set[str] | None = None) -> list[dict]:
    """Union-find clustering of holders through their shared funders."""
    linkable, exchange_like = linkable_funders(traces, pct_by), exchange_like or set()
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        r = x
        while parent.get(r, r) != r:
            r = parent[r]
        while parent.get(x, x) != r:  # path compression
            parent[x], x = r, parent[x]
        return r

    for t in traces:
        f = t.get("funder")
        if not f or f in exchange_like or f not in linkable:
            continue
        parent[find(t["wallet"])] = find(f)

    groups: dict[str, list[str]] = {}
    for t in traces:
        groups.setdefault(find(t["wallet"]), []).append(t["wallet"])
    return sorted(({"wallets": len(ws), "pct": sum(pct_by.get(w, 0) for w in ws), "funder": root,
                    "members": sorted(ws)[:30]}
                   for root, ws in groups.items() if len(ws) > 1), key=lambda c: -c["pct"])


def bundler_wallets(report: dict) -> list[str]:
    """Member wallets of strong clusters (the BUNDLED threshold): the feed for our own cross-chain
    bundler blocklist. Wallets caught bundle-buying one token get flagged when they show up in others."""
    dead = {"0x" + "0" * 40, "0x000000000000000000000000000000000000dead"}
    out: set[str] = set()
    for c in report.get("clusters") or []:
        if c.get("pct", 0) >= 0.10 or c.get("wallets", 0) >= 5:
            out |= {m for m in (c.get("members") or []) if isinstance(m, str) and m.lower() not in dead}
    return sorted(out)


def fresh_wallets(traces: list[dict], pct_by: dict[str, float], now_ms: float | None = None) -> dict:
    now = now_ms if now_ms is not None else time.time() * 1000
    wallets = sum(1 for t in traces if t.get("firstAt") and now - t["firstAt"] < FRESH_MS)
    pct = sum(pct_by.get(t["wallet"], 0) for t in traces if t.get("firstAt") and now - t["firstAt"] < FRESH_MS)
    return {"wallets": wallets, "pct": round(pct, 4)}


def build_report(traces: list[dict], pct_by: dict[str, float], exchange_like: set[str] | None = None, now_ms: float | None = None) -> dict:
    return {"checked": sum(1 for t in traces if not t.get("skipped")),
            "clusters": cluster_holders(traces, pct_by, exchange_like),
            "fresh": fresh_wallets(traces, pct_by, now_ms)}


def score_factors(report: dict, now_ms: float | None = None) -> list[dict]:
    """Turn a report into risk factors using the same thresholds as CrawlHive.impact here is risk
    points added to RugRadar's score (positive = riskier), CrawlHive docks a trust score instead."""
    out: list[dict] = []
    c = next(iter(report.get("clusters") or []), None)
    if c and (c.get("pct", 0) >= 0.10 or c.get("wallets", 0) >= 5):
        out.append({"label": "Bundled", "impact": 25, "reason": f"{c['wallets']} linked wallets hold {c['pct']:.1%} of supply"})
    elif c and (c.get("pct", 0) >= 0.04 or c.get("wallets", 0) >= 3):
        out.append({"label": "Linked wallets", "impact": 10, "reason": f"{c['wallets']} top wallets share a funder ({c['pct']:.1%} of supply)"})
    fr = report.get("fresh") or {}
    if (fr.get("pct") or 0) >= 0.15:
        out.append({"label": "Fresh wallets", "impact": 10, "reason": f"{fr['wallets']} wallets under 3 days old hold {fr['pct']:.1%}"})
    return out


# --------------------------------------------------------------------------- EVM adapter

def _get(url: str):
    r = _C.get(url)
    r.raise_for_status()
    return r.json()


_LAST_ES_MSG = ""

def _es(params: dict):
    global _LAST_ES_MSG
    try:
        j = _get(f"{V2_URL}?{'&'.join(f'{k}={v}' for k, v in params.items())}&apikey={ETHERSCAN_KEY}")
    except Exception:
        _LAST_ES_MSG = "request failed"
        return None
    if str(j.get("status")) == "1":
        return j
    _LAST_ES_MSG = str(j.get("result") or j.get("message") or "rejected")[:120]
    return None


def _token_holders_es(chain: str, token: str, limit: int = MAX_WALLETS) -> list[dict] | None:
    """Top holders straight from Etherscan V2 (for chains we have no local holder list for)."""
    j = _es({"chainid": CHAINID[chain], "module": "token", "action": "tokenholderlist",
             "contractaddress": token.lower(), "page": 1, "offset": limit})
    rows = (j or {}).get("result")
    if not isinstance(rows, list) or not rows:
        return None
    sup = _es({"chainid": CHAINID[chain], "module": "token", "action": "tokensupply", "contractaddress": token.lower()})
    try:
        supply = float(sup.get("result")) if sup else 0.0
    except (TypeError, ValueError):
        supply = 0.0
    out = []
    for r in rows:
        try:
            pct = float(r.get("tokenHolderPercentage")) / 100.0 if r.get("tokenHolderPercentage") else (
                float(r.get("value")) / supply if supply else 0.0)
        except (TypeError, ValueError):
            continue
        if pct > 0:
            out.append({"address": str(r.get("address", "")).lower(), "percent": str(pct)})
    return out or None


def _first_inbound_es(chain: str, wallet: str) -> dict:
    w = wallet.lower()
    j = _es({"chainid": CHAINID[chain], "module": "account", "action": "txlist", "address": w,
             "startblock": 0, "endblock": 99999999, "page": 1, "offset": OLD_WALLET_TXS, "sort": "asc"})
    rows = (j or {}).get("result")
    if not isinstance(rows, list) or not rows:
        return {"wallet": w, "skipped": "no-history"}
    if len(rows) >= OLD_WALLET_TXS:
        return {"wallet": w, "skipped": "old-wallet"}
    for tx in rows:
        if str(tx.get("to") or "").lower() == w and int(tx.get("value") or 0) > 0:
            return {"wallet": w, "funder": str(tx.get("from") or "").lower(), "firstAt": int(tx["timeStamp"]) * 1000}
    ij = _es({"chainid": CHAINID[chain], "module": "account", "action": "txlistinternal", "address": w,
              "startblock": 0, "endblock": 99999999, "page": 1, "offset": 100, "sort": "asc"})
    irows = (ij or {}).get("result")
    if isinstance(irows, list) and irows:   # batch-funded wallets: first tx is a contract-internal credit
        return {"wallet": w, "funder": str(irows[0].get("from") or "").lower(), "firstAt": int(irows[0]["timeStamp"]) * 1000}
    return {"wallet": w, "skipped": "no-history"}


def _first_inbound_blockscout(base: str, wallet: str) -> dict:
    j = _get(f"{base}/api/v2/addresses/{wallet}/transactions?filter=to")
    items = j.get("items") or []
    if not items:
        return {"wallet": wallet, "skipped": "no-history"}
    first = items[-1]
    ts = None
    if first.get("timestamp"):
        try:
            from datetime import datetime
            ts = int(datetime.fromisoformat(str(first["timestamp"]).replace("Z", "+00:00")).timestamp() * 1000)
        except ValueError:
            ts = None
    return {"wallet": wallet, "funder": str((first.get("from") or {}).get("hash") or "").lower(), "firstAt": ts}


def _holders_from_transfers(chain: str, token: str) -> list[dict] | None:
    """Exact top holders rebuilt from the token's full transfer history.

    tokenholderlist is a PRO endpoint on Etherscan, so on the free key this is the
    real way to get holders on chains without a Blockscout explorer. Works when the
    whole history fits in TRANSFER_PAGES pages, which covers every young token, the
    ones this check exists for. Anything bigger is skipped rather than guessed.
    """
    cid = CHAINID[chain]
    page, rows = 1, []
    while True:
        j = _es({"chainid": cid, "module": "account", "action": "tokentx",
                 "contractaddress": token.lower(), "page": page, "offset": TRANSFER_PAGE, "sort": "asc"})
        chunk = (j or {}).get("result") if isinstance(j, dict) else None
        if not isinstance(chunk, list):
            return None
        rows.extend(chunk)
        if len(chunk) < TRANSFER_PAGE:
            break
        if page >= TRANSFER_PAGES:
            return None
        page += 1
    if not rows:
        return None
    bal: dict[str, int] = {}
    for r in rows:
        try:
            v = int(r.get("value") or 0)
        except (TypeError, ValueError):
            continue
        f = str(r.get("from") or "").lower()
        t = str(r.get("to") or "").lower()
        if not f or not t or f == t:
            continue
        bal[f] = bal.get(f, 0) - v
        bal[t] = bal.get(t, 0) + v
    sup = _es({"chainid": cid, "module": "token", "action": "tokensupply", "contractaddress": token.lower()})
    try:
        supply = float(sup.get("result")) if sup else 0.0
    except (TypeError, ValueError):
        supply = 0.0
    if supply <= 0:
        return None
    top = sorted((a for a, v in bal.items() if v > 0), key=lambda a: bal[a], reverse=True)[:MAX_WALLETS]
    return [{"address": a, "percent": str(bal[a] / supply)} for a in top if bal[a] / supply > 0] or None


ANKR_URL = "https://rpc.ankr.com/multichain"


def _ankr_call(method: str, params: dict):
    global _LAST_ES_MSG
    if not ANKR_KEY:
        _LAST_ES_MSG = "Ankr: no key in env"
        return None
    for attempt in range(4):
        try:
            r = _C.post(ANKR_URL, json={"jsonrpc": "2.0", "method": method, "params": params, "id": 1},
                        headers={"x-api-key": ANKR_KEY}, timeout=15)
            if r.status_code == 429:
                if attempt < 3:
                    time.sleep(1.5 * (2 ** attempt) + random.random())
                continue
            if r.status_code != 200:
                _LAST_ES_MSG = f"Ankr: HTTP {r.status_code}"
                return None
            j = r.json()
            err = (j or {}).get("error") if isinstance(j, dict) else None
            if err:
                msg = str(err.get("message") if isinstance(err, dict) else err)
                if ("rate" in msg.lower() or "too many" in msg.lower()) and attempt < 3:
                    time.sleep(1.5 * (2 ** attempt) + random.random())
                    continue
                _LAST_ES_MSG = ("Ankr: " + msg)[:200]
                return None
            return j.get("result")
        except Exception as e:
            _LAST_ES_MSG = f"Ankr: {type(e).__name__}"
            return None
    _LAST_ES_MSG = "Ankr: rate-limited after 4 tries"
    return None


def _holders_from_ankr(chain: str, token: str) -> list[dict] | None:
    """Top holders via Ankr's Advanced API (free tier), for chains Etherscan's free plan blocks."""
    t = token.lower()
    cid = ANKR_IDS[chain]
    # Ankr has shuffled this schema between docs and reality; try each known shape once
    shapes = [{"blockchain": cid, "contractAddress": t, "pageSize": MAX_WALLETS, "desc": True},
              {"blockchainContract": {"blockchain": cid, "contractAddress": t}, "pageSize": MAX_WALLETS, "desc": True},
              {"blockchainContract": [{"blockchain": cid, "contractAddress": t}], "pageSize": MAX_WALLETS, "desc": True}]
    holders = None
    for params in shapes:
        try:
            res = _ankr_call("ankr_getTokenHolders", params)
        except Exception:
            return None
        holders = (res or {}).get("holders") if isinstance(res, dict) else None
        if holders:
            break
    if not holders:
        return None
    supply = _supply_via_rpc(chain, token)
    out = []
    for h in holders:
        try:
            bal = float(h.get("balance"))
            addr = str(h.get("holderAddress") or "").lower()
        except (TypeError, ValueError):
            continue
        if not addr or bal <= 0:
            continue
        pct = bal / supply if supply else 0.0
        out.append({"address": addr, "percent": str(pct)})
    return out or None


def _supply_via_rpc(chain: str, token: str):
    """totalSupply() + decimals() over the chain's public RPCs, so percent needs no paid API."""
    try:
        from .native import EVM
        rpcs = (EVM.get(chain) or ("", ))[0]
    except Exception:
        rpcs = []
    for u in rpcs:
        try:
            r = _C.post(u, json=[{"jsonrpc": "2.0", "id": 1, "method": "eth_call",
                                  "params": [{"to": token.lower(), "data": "0x18160ddd"}, "latest"]},
                                 {"jsonrpc": "2.0", "id": 2, "method": "eth_call",
                                  "params": [{"to": token.lower(), "data": "0x313ce567"}, "latest"]}],
                        timeout=10)
            rr = r.json()
            raw = int((rr[0].get("result") or "0x0"), 16)
            dec = int((rr[1].get("result") or "0x12"), 16)
            return raw / (10 ** dec) if raw else 0.0
        except Exception:
            continue
    return 0.0


def _first_inbound_ankr(chain: str, wallet: str) -> dict:
    w = wallet.lower()
    cid = ANKR_IDS[chain]
    txs = None
    seen = 0
    for params in ({"address": [w], "blockchain": [cid], "descOrder": False, "pageSize": 100},
                   {"address": w, "blockchain": cid, "descOrder": False, "pageSize": 100}):
        try:
            res = _ankr_call("ankr_getTransactionsByAddress", params)
        except Exception:
            continue
        txs = (res or {}).get("transactions") if isinstance(res, dict) else None
        if txs:
            seen = len(txs)
            break
    if not txs:
        return {"wallet": w, "skipped": f"no-history (ankr txs seen: {seen})"}
    for tx in txs:
        if str(tx.get("to") or "").lower() != w:
            continue
        v = None
        try:
            v = float(str(tx.get("value")))
        except (TypeError, ValueError):
            pass
        if v is None:
            try:
                v = float(int(str(tx.get("value")), 16))
            except (TypeError, ValueError):
                continue
        if v > 0:
            ts = None
            try:
                ts = int(tx.get("timestamp")) * 1000
            except (TypeError, ValueError):
                pass
            return {"wallet": w, "funder": str(tx.get("from") or "").lower(), "firstAt": ts}
    return {"wallet": w, "skipped": f"no-inbound (txs: {len(txs)})"}


def evm_trace(chain: str, token: str, holders: list[dict] | None) -> dict | None:
    base = BLOCKSCOUT.get(chain)
    if not ETHERSCAN_KEY and not base:
        return None
    if not holders:
        global _LAST_ES_MSG
        _LAST_ES_MSG = ""
        holders = _token_holders_es(chain, token) if ETHERSCAN_KEY else None
        if not holders:
            holders = _holders_from_transfers(chain, token) if ETHERSCAN_KEY else None
        if not holders:
            holders = _holders_from_ankr(chain, token) if (ANKR_KEY and chain in ANKR_IDS) else None
        if not holders:
            return {"checked": 0, "skipped": f"no holders: {_LAST_ES_MSG or 'none available'}"}
    wallets = [(str(h["address"]).lower(), float(h["percent"])) for h in holders[:MAX_WALLETS] if h.get("address")]

    def trace_one(hw):
        w, _ = hw
        try:
            if base:
                t = _first_inbound_blockscout(base, w)
                if t.get("funder"):
                    return t
            if ETHERSCAN_KEY:
                t = _first_inbound_es(chain, w)
                if t.get("funder"):
                    return t
            if ANKR_KEY and chain in ANKR_IDS:
                t = _first_inbound_ankr(chain, w)
                if t.get("funder"):
                    return t
            return {"wallet": w, "skipped": "no-history"}
        except Exception:
            return {"wallet": w, "skipped": "trace-error"}

    with ThreadPoolExecutor(max_workers=3) as pool:
        traces = list(pool.map(trace_one, wallets))
    pct_by = dict(wallets)
    # exchange hot wallets hold huge native balances; only check funders shared by 2+ wallets
    counts: dict[str, int] = {}
    for t in traces:
        if t.get("funder"):
            counts[t["funder"]] = counts.get(t["funder"], 0) + 1
    candidates = [f for f, n in counts.items() if n > 1 or f in pct_by]
    exchange_like = _evm_exchange_like(chain, candidates) if candidates else set()
    rep = build_report(traces, pct_by, exchange_like, now_ms=time.time() * 1000)
    if not rep.get("checked"):
        skips = [t.get("skipped") for t in traces if t.get("skipped")]
        if skips:
            n_err = sum(1 for s in skips if "error" in s)
            n_nh = sum(1 for s in skips if "no-history" in s)
            rep["skipped"] = (f"traces: {n_err} errored, {n_nh} with no history; e.g. {skips[0]}; last: {_LAST_ES_MSG or 'none'}")[:200]
    return rep


def _evm_exchange_like(chain: str, funders: list[str]) -> set[str]:
    from . import sim as sim_mod
    urls = sim_mod.RPCS.get(chain) or []
    if not urls:
        return set()

    def bal(f):
        try:
            j = _C.post(urls[0], json={"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance",
                                       "params": [f, "latest"]}).json()
            return int(j.get("result", "0"), 16) / 1e18
        except Exception:
            return 0.0

    with ThreadPoolExecutor(max_workers=4) as pool:
        bals = list(pool.map(bal, funders))
    return {f for f, b in zip(funders, bals) if b > EXCHANGE_SOL}


# --------------------------------------------------------------------------- Solana adapter

def _sol_account(addr: str):
    j = None
    from . import solsim
    r = solsim._rpc("getAccountInfo", [addr, {"encoding": "jsonParsed"}])
    return ((r or {}).get("value") or {})


def solana_trace(token: str, holders: list[dict] | None) -> dict | None:
    if not holders:
        return None
    # token accounts -> on-curve owners. A system-program-owned account IS a wallet; program-owned
    # addresses (pools, bonding curves, token accounts) resolve to their owner or drop out.
    pct_by: dict[str, float] = {}
    for h in holders[:MAX_WALLETS]:
        addr = str(h.get("address") or "")
        if not addr:
            continue
        try:
            acc = _sol_account(addr)
            owner = None
            parsed = acc.get("data") or {}
            if isinstance(parsed, dict) and parsed.get("program") == "spl-token" and (parsed.get("parsed") or {}).get("type") == "account":
                owner = (parsed["parsed"].get("info") or {}).get("owner")
            elif acc.get("owner") == SYSTEM:
                owner = addr          # system account = a real wallet
            if not owner:
                continue
            oacc = _sol_account(owner)
            if oacc.get("owner") == SYSTEM:
                pct_by[owner] = pct_by.get(owner, 0.0) + float(h.get("percent") or 0)
        except Exception:
            continue
    wallets = list(pct_by)[:MAX_WALLETS]

    def first_funding(w: str) -> dict:
        from . import solsim
        sigs = solsim._rpc("getSignaturesForAddress", [w, {"limit": OLD_WALLET_TXS}])
        if not sigs:
            return {"wallet": w, "skipped": "no-history"}
        if len(sigs) >= OLD_WALLET_TXS:
            return {"wallet": w, "skipped": "old-wallet"}
        try:
            tx = solsim._rpc("getParsedTransaction", [sigs[-1]["signature"], {"maxSupportedTransactionVersion": 0, "encoding": "jsonParsed"}])
        except Exception:
            tx = None
        if not tx:
            return {"wallet": w, "skipped": "trace-error"}
        first_at = int((sigs[-1].get("blockTime") or 0) * 1000) or None
        funder = _funder_of(tx, w)
        return {"wallet": w, "funder": funder, "firstAt": first_at} if funder else {"wallet": w, "firstAt": first_at, "skipped": "no-history"}

    with ThreadPoolExecutor(max_workers=6) as pool:
        traces = list(pool.map(first_funding, wallets))

    counts: dict[str, int] = {}
    for t in traces:
        if t.get("funder"):
            counts[t["funder"]] = counts.get(t["funder"], 0) + 1
    candidates = [f for f, n in counts.items() if n > 1 or f in pct_by]
    from . import solsim
    bals = solsim._rpc("getMultipleAccounts", [candidates, {"encoding": "base64"}]) if candidates else {}
    exchange_like = {f for f, acc in zip(candidates, (bals or {}).get("value") or []) if acc and int(acc.get("lamports", 0)) / 1e9 > EXCHANGE_SOL}
    return build_report(traces, pct_by, exchange_like, now_ms=time.time() * 1000)


def _funder_of(tx: dict, wallet: str) -> str | None:
    msg = tx.get("transaction") or {}
    # fee payer: first account marked signer in the parsed message
    payer = None
    for k in msg.get("accountKeys") or []:
        if isinstance(k, dict):
            if k.get("signer"):
                payer = str(k.get("pubkey"))
                break
        else:
            break
    ixs = list(msg.get("instructions") or [])
    for inner in ((tx.get("meta") or {}).get("innerInstructions") or []):
        ixs += inner.get("instructions") or []
    for ix in ixs:
        if (ix.get("program") or "") != "system":
            continue
        info = (ix.get("parsed") or {}).get("info") or {}
        typ = (ix.get("parsed") or {}).get("type")
        if typ in ("transfer", "transferWithSeed") and info.get("destination") == wallet:
            return info.get("source")
        if typ == "createAccount" and info.get("newAccount") == wallet:
            return info.get("source")
    return payer if payer and payer != wallet else None


# --------------------------------------------------------------------------- entry point

def ready(chain: str, has_holders: bool) -> bool:
    if chain == "solana":
        return bool(has_holders)
    if chain in CHAINID:
        return bool(ETHERSCAN_KEY or ANKR_KEY or chain in BLOCKSCOUT) and (has_holders or bool(ETHERSCAN_KEY or ANKR_KEY))
    return False


def scan(chain: str, token: str, holders: list[dict] | None) -> dict | None:
    """The bundle scan for one token, or None when the chain has no tracer. Never throws."""
    try:
        if chain == "solana":
            return solana_trace(token, holders)
        if chain in CHAINID:
            return evm_trace(chain, token, holders)
    except Exception:
        return None
    return None
