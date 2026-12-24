"""Data tools. Every call has a timeout, retries with backoff, a cache, and a recorded trace step.
Sources (each one the 'best at' tool from the competitor research):
  GoPlus token security (EVM + Solana)  - static contract scan, 30+ chains
  honeypot.is                           - live buy/sell simulation + what happened to recent holders
  GoPlus address security               - the deployer wallet's history (ChainAware-style behaviour check)
  RugCheck                              - Solana-native risk report + LP lock
  DexScreener                           - market depth, pool age, chain auto-detect
  open.er-api.com                       - USD to the user's currency, so money lines read in it
"""
from __future__ import annotations
import re
from .evmaddr import checksum
import time, random
from urllib.parse import urlparse
import httpx
from . import cache
from .chains import NAMES, GOPLUS, HONEYPOT
from urllib.parse import quote as _q

DEX_CHAIN = {k: k for k in NAMES}  # our chain keys are DexScreener chainIds
HP_CHAINS = HONEYPOT
UA = {"User-Agent": "rugradar/0.2 (+https://github.com/Darkjay123/rugradar)"}


class ToolError(Exception):
    pass


# Least privilege: data tools are GET-only and may only reach these hosts. No keys, no wallets, no writes.
ALLOWED_HOSTS = {"api.github.com", "api.gopluslabs.io", "api.honeypot.is", "api.dexscreener.com", "api.rugcheck.xyz", "open.er-api.com", "lite-api.jup.ag", "api.exa.ai"}


class NotAllowed(ToolError):
    pass


def _check_host(url: str):
    host = urlparse(url).hostname or ""
    if urlparse(url).scheme != "https" or host not in ALLOWED_HOSTS:
        raise NotAllowed(f"blocked: {host} is not on the allowlist")


def _get_json(url: str, params: dict | None = None, tries: int = 3, timeout: float = 8.0, ok404: bool = False) -> dict | None:
    _check_host(url)  # outside the retry loop: a blocked host is never retried
    last = None
    for attempt in range(tries):
        try:
            r = httpx.get(url, params=params, timeout=timeout, headers=UA)
            if ok404 and r.status_code in (400, 404):
                return None
            if r.status_code == 429 or r.status_code >= 500:
                raise ToolError(f"upstream {r.status_code}")
            r.raise_for_status()
            return r.json()
        except (httpx.HTTPError, ToolError, ValueError) as e:
            last = e
            time.sleep((2 ** attempt) * 0.4 + random.random() * 0.2)  # backoff with jitter, not a blind loop
    raise ToolError(f"{url.split('?')[0]} failed after {tries} tries: {last}")


def _cached(name: str, key: str, ttl: int, trace: list, fn):
    hit = cache.get(key)
    if hit is not None:
        trace.append({"tool": name, "cached": True, "ms": 0})
        return hit or None
    t0 = time.time()
    val = fn()
    cache.put(key, val if val is not None else {}, ttl=ttl)
    trace.append({"tool": name, "cached": False, "ms": int((time.time() - t0) * 1000), "found": bool(val)})
    return val


def goplus_security(chain: str, address: str, trace: list) -> dict | None:
    if chain not in GOPLUS:
        from . import native
        if chain not in native.READERS:
            return None  # no reader for this network yet: market data only

        def nfetch():
            try:
                d = native.read(chain, address)
            except native.NativeError as e:
                raise ToolError(str(e))
            if d and d.get("not_a_contract"):
                return None
            if d and chain in native.EVM:
                d["_evm_generic"] = "1"
            return d
        return _cached("native", f"nt:{chain}:{address}", 900, trace, nfetch)
    def fetch():
        if chain == "solana":
            data = _get_json("https://api.gopluslabs.io/api/v1/solana/token_security", {"contract_addresses": address})
        else:
            data = _get_json(f"https://api.gopluslabs.io/api/v1/token_security/{GOPLUS[chain]}", {"contract_addresses": address})
        res = (data or {}).get("result") or {}
        return res.get(address) or res.get(address.lower()) or None
    return _cached("goplus", f"gp:{chain}:{address}", 900, trace, fetch)


def creator_check(chain: str, creator: str | None, trace: list) -> dict | None:
    if not creator or chain == "solana" or chain not in GOPLUS or not GOPLUS[chain].isdigit() or not creator.startswith("0x"):
        return None

    def fetch():
        data = _get_json(f"https://api.gopluslabs.io/api/v1/address_security/{creator}", {"chain_id": GOPLUS[chain]})
        return (data or {}).get("result") or None
    return _cached("creator_wallet", f"cr:{chain}:{creator.lower()}", 3600, trace, fetch)


def dexscreener_pairs(chain: str | None, address: str, trace: list) -> list:
    """chain=None returns pairs on every network (used for auto-detect). DexScreener's all-network lookup caps at 30
    pools, so a token copied onto a fork (PulseChain carries every Ethereum address) can crowd out the real network:
    with a network known we ask that network directly."""
    address = checksum(address)  # DexScreener is case-sensitive: lowercase PEPE returns no pools at all
    def fetch_all():
        data = _get_json(f"https://api.dexscreener.com/latest/dex/tokens/{_q(address, safe='')}")
        return [p for p in ((data or {}).get("pairs") or []) if p.get("chainId") in DEX_CHAIN.values()]

    def fetch_one():
        data = _get_json(f"https://api.dexscreener.com/token-pairs/v1/{DEX_CHAIN[chain]}/{_q(address, safe='')}")
        return [p for p in (data if isinstance(data, list) else []) if p.get("chainId") == DEX_CHAIN[chain]]

    def fetch_search():
        # Sui coin types only surface through DexScreener's search endpoint; token-pairs and the
        # all-networks lookup both come back empty for them
        data = _get_json(f"https://api.dexscreener.com/latest/dex/search?q={_q(address, safe='')}")
        return [p for p in ((data or {}).get("pairs") or []) if p.get("chainId") == DEX_CHAIN[chain]]

    if chain is None:
        pairs = _cached("dexscreener", f"dx:{address}", 120, trace, fetch_all) or []
        seen = {p.get("chainId") for p in pairs}
        if "pulsechain" in seen and "ethereum" not in seen and address.lower().startswith("0x"):
            eth = dexscreener_pairs("ethereum", address, trace)  # the fork's copy shouldn't hide the original
            pairs = pairs + eth
        return pairs
    pairs = _cached("dexscreener", f"dxc:{chain}:{address}", 120, trace, fetch_one) or []
    if not pairs:
        pairs = [p for p in (_cached("dexscreener", f"dx:{address}", 120, trace, fetch_all) or []) if p.get("chainId") == DEX_CHAIN[chain]]
    if not pairs:
        pairs = _cached("dexscreener", f"dxs:{chain}:{address}", 120, trace, fetch_search) or []
    return pairs


def dexscreener_pair_token(chain: str, pair: str, trace: list) -> str | None:
    """A DexScreener link points at a pool; resolve it to the token being traded."""
    def fetch():
        data = _get_json(f"https://api.dexscreener.com/latest/dex/pairs/{DEX_CHAIN[chain]}/{_q(pair, safe='')}")
        ps = (data or {}).get("pairs") or ([data["pair"]] if (data or {}).get("pair") else [])
        return {"token": ps[0]["baseToken"]["address"]} if ps else None
    out = _cached("dexscreener_pair", f"dxp:{chain}:{pair}", 3600, trace, fetch)
    return (out or {}).get("token")


def honeypot_sim(chain: str, address: str, trace: list) -> dict | None:
    if chain not in HP_CHAINS:
        trace.append({"tool": "honeypot_sim", "skipped": "chain"})
        return None

    def fetch():
        data = _get_json("https://api.honeypot.is/v2/IsHoneypot", {"address": address, "chainID": HP_CHAINS[chain]},
                         timeout=12, ok404=True)
        if not data or data.get("simulationSuccess") is None:
            return None
        sim, ha = data.get("simulationResult") or {}, data.get("holderAnalysis") or {}
        return {"ok": bool(data.get("simulationSuccess")),
                "is_honeypot": bool((data.get("honeypotResult") or {}).get("isHoneypot")),
                "buy_tax": sim.get("buyTax"), "sell_tax": sim.get("sellTax"),
                "holders_tested": int(ha.get("holders") or 0), "holders_failed": int(ha.get("failed") or 0),
                "holders_siphoned": int(ha.get("siphoned") or 0)}
    return _cached("honeypot_sim", f"hp:{chain}:{address}", 600, trace, fetch)


def _insiders(data: dict) -> dict | None:
    nets = [n for n in (data.get("insiderNetworks") or []) if isinstance(n, dict)]
    linked = int(data.get("graphInsidersDetected") or 0)
    if not nets and not linked:
        return None
    supply = (data.get("token") or {}).get("supply") or 0
    held = sum(n.get("currentHolding") or 0 for n in nets)
    pct = held / supply if supply else None
    return {"linked_wallets": linked, "groups": len(nets),
            "biggest_group": max((int(n.get("activeAccounts") or n.get("size") or 0) for n in nets), default=0),
            # networks can overlap, so a share over 100% is not a real number: drop it rather than show nonsense
            "held_pct": round(pct, 4) if pct is not None and 0 < pct <= 1 else None}


def rugcheck(address: str, trace: list) -> dict | None:
    def fetch():
        data = _get_json(f"https://api.rugcheck.xyz/v1/tokens/{address}/report", ok404=True)
        if not data:
            return None
        known = data.get("knownAccounts") or {}
        pools = {m.get("pubkey") for m in (data.get("markets") or []) if m.get("pubkey")}
        pools |= {a for a, k in known.items() if (k or {}).get("type") in ("AMM", "LOCKER")}
        real = [h for h in (data.get("topHolders") or []) if h.get("owner") not in pools and h.get("address") not in pools]
        top = max(real, key=lambda h: h.get("pct") or 0, default=None)
        creator = data.get("creator")
        return {"risks": [{"name": r.get("name"), "level": r.get("level"), "description": r.get("description")}
                          for r in (data.get("risks") or [])],
                "score_normalised": data.get("score_normalised"), "lp_locked_pct": data.get("lpLockedPct"),
                "top_wallet_pct": round((top.get("pct") or 0) / 100, 4) if top else None,
                "top_wallet_is_creator": bool(top and creator and top.get("owner") == creator),
                "creator": creator,
                "top10_pct": round(sum(h.get("pct") or 0 for h in sorted(real, key=lambda h: -(h.get("pct") or 0))[:10]) / 100, 4) if real else None,
                "pools": sorted(pools),
                "holders": data.get("totalHolders"),
                # wallets RugCheck's transfer graph ties together (bundled/insider buys spread across many wallets)
                "insiders": _insiders(data),
                # wallets that really hold it (not pools, lockers, known exchange/program accounts, or the creator):
                # the Solana test sale runs from these
                "sell_candidates": [{"owner": h["owner"], "amount": str(h.get("amount") or 0)} for h in real
                                    if h.get("owner") and h.get("owner") not in known and h.get("owner") != creator
                                    and not h.get("insider")][:8]}
    return _cached("rugcheck", f"rc5:{address}", 600, trace, fetch)


# Currencies the money line can speak. Symbol only: the amount itself is the user's own number.
CURRENCIES = {"USD": "$", "EUR": "€", "GBP": "£", "NGN": "₦", "INR": "₹", "KES": "KSh ", "GHS": "GH₵", "ZAR": "R", "EGP": "E£",
              "BRL": "R$", "MXN": "MX$", "ARS": "AR$", "CAD": "CA$", "AUD": "A$", "JPY": "¥", "CNY": "CN¥", "KRW": "₩",
              "IDR": "Rp ", "PHP": "₱", "VND": "₫", "THB": "฿", "MYR": "RM ", "SGD": "S$", "PKR": "Rs ", "BDT": "৳",
              "TRY": "₺", "RUB": "₽", "UAH": "₴", "PLN": "zł ", "AED": "AED ", "SAR": "SAR ", "CHF": "CHF "}


def usd_rate(currency: str, trace: list) -> float | None:
    """Units of `currency` per 1 USD, from the same free table (cached 6 hours)."""
    currency = (currency or "USD").upper()
    if currency == "USD":
        return 1.0

    def fetch():
        data = _get_json("https://open.er-api.com/v6/latest/USD", tries=2)
        rates = (data or {}).get("rates") or {}
        return {"rates": {k: v for k, v in rates.items() if k in CURRENCIES}} if rates else None
    out = _cached("fx", "fx:usd:all", 6 * 3600, trace, fetch)
    return ((out or {}).get("rates") or {}).get(currency)


def ngn_per_usd(trace: list) -> float | None:
    def fetch():
        data = _get_json("https://open.er-api.com/v6/latest/USD", tries=2)
        rate = ((data or {}).get("rates") or {}).get("NGN")
        return {"rate": rate} if rate else None
    out = _cached("fx", "fx:usd:ngn", 6 * 3600, trace, fetch)
    return (out or {}).get("rate")


USDC_SOL = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"


def jupiter_roundtrip(mint: str, usd: float, trace: list) -> dict | None:
    """Live Jupiter quotes: spend `usd` of USDC on the token, then sell exactly what you'd get straight back.
    The ratio is what this pool really returns for this size right now (an estimate, not a trade)."""
    usd = max(1.0, min(float(usd), 1_000_000.0))

    def fetch():
        q = "https://lite-api.jup.ag/swap/v1/quote"
        amt = int(usd * 1_000_000)
        buy = _get_json(q, {"inputMint": USDC_SOL, "outputMint": mint, "amount": amt, "slippageBps": 300}, tries=2, ok404=True)
        out = int((buy or {}).get("outAmount") or 0)
        if not out:
            return None
        sell = _get_json(q, {"inputMint": mint, "outputMint": USDC_SOL, "amount": out, "slippageBps": 300}, tries=2, ok404=True)
        back = int((sell or {}).get("outAmount") or 0)
        if not back:
            return {"in_usd": usd, "back_usd": 0.0, "ratio": 0.0, "sell_route": False}
        return {"in_usd": usd, "back_usd": back / 1_000_000, "ratio": round(back / amt, 4), "sell_route": True,
                "buy_impact": float(buy.get("priceImpactPct") or 0), "sell_impact": float(sell.get("priceImpactPct") or 0)}
    return _cached("jupiter", f"jup:{mint}:{round(usd)}", 120, trace, fetch)


# --- fake GitHub repos in pasted "trading bot" pitches
CHAIN_BORN = [  # (words that name the chain or a venue on it, launch date)
    (r"pump\.?fun", "pump.fun", "2024-01-19"), (r"\bsolana\b|\braydium\b|\bjupiter\b|\bmeteora\b|\bsol\b", "Solana", "2020-03-16"),
    (r"\bsui\b", "Sui", "2023-05-03"), (r"\barbitrum\b", "Arbitrum", "2021-08-31"), (r"\bblast\b", "Blast", "2024-02-29"),
    (r"\bhyperliquid\b|\bhyperevm\b", "Hyperliquid", "2023-06-01"), (r"\bbase\s+chain\b|\bbasechain\b|\bon\s+base\b", "Base", "2023-08-09"),
    (r"robinhood\s*chain", "Robinhood Chain", "2026-01-01"), (r"\bmonad\b", "Monad", "2025-11-24"), (r"\bton\b|\btelegram\s+open\s+network\b", "TON", "2019-11-15")]
GH_REPO = re.compile(r"github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100})", re.I)


def github_repos(text: str) -> list[tuple[str, str]]:
    out = []
    for o, r in GH_REPO.findall(text or ""):
        r = re.sub(r"\.git$", "", r).rstrip(".")
        if o.lower() not in ("orgs", "topics", "search", "features", "sponsors") and (o, r) not in out:
            out.append((o, r))
    return out[:3]


def repo_facts(owner: str, repo: str, trace: list) -> dict | None:
    def fetch():
        d = _get_json(f"https://api.github.com/repos/{owner}/{repo}", timeout=5, ok404=True)
        if not d or not d.get("created_at"):
            return {"missing": True} if d is None else None
        return {"full_name": d.get("full_name"), "created": d["created_at"][:10], "stars": d.get("stargazers_count") or 0,
                "description": (d.get("description") or "")[:300], "homepage": (d.get("homepage") or "")[:200],
                "topics": d.get("topics") or [], "fork": bool(d.get("fork"))}
    return _cached("github", f"gh:{owner.lower()}/{repo.lower()}", 3600, trace, fetch)
