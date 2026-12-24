"""Deterministic risk rules. The verdict never comes from a language model:
models only explain, rules decide. That keeps verdicts testable and un-injectable.

What each block borrows from the competitor research:
  honeypot / taxes / owner powers ...... GoPlus, Token Sniffer, De.Fi
  live test trade + stuck holders ...... Honeypot.is
  deployer history ..................... ChainAware (behaviour, not just code)
  LP lock, pool age, depth ............. DEXTools, De.Fi, DexScreener
  mint / freeze / balance authority .... RugCheck (Solana)
  fake copies of famous tokens ......... GoPlus trust list + our own official-address list
"""
from __future__ import annotations
from .models import Finding, Severity, TokenFacts, Verdict
from .i18n import t, ago_words

DEAD = {"0x000000000000000000000000000000000000dead", "0x0000000000000000000000000000000000000000"}

# Real addresses of the tokens scammers copy most. A token using one of these symbols anywhere else is a fake.
OFFICIAL = {
    "ethereum": {"USDT": "0xdac17f958d2ee523a2206206994597c13d831ec7", "USDC": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                 "WETH": "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", "DAI": "0x6b175474e89094c44da98b954eedeac495271d0f",
                 "WBTC": "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599"},
    "bsc": {"USDT": "0x55d398326f99059ff775485246999027b3197955", "USDC": "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d",
            "WBNB": "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c", "ETH": "0x2170ed0880ac9a755fd29b2688956bd959f933f8",
            "BTCB": "0x7130d2a12b9bcbfae4f2634d864a1ee1ce3ead9c"},
    "base": {"USDC": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "WETH": "0x4200000000000000000000000000000000000006"},
    # USDC addresses below are from Circle's own contract-address page
    "optimism": {"USDC": "0x0b2c639c533813f4aa9d7837caf62653d097ff85", "USDT": "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58",
                 "WETH": "0x4200000000000000000000000000000000000006"},
    "avalanche": {"USDC": "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e", "USDT": "0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7"},
    "linea": {"USDC": "0x176211869ca2b568f2a7d4ee941e073a821ee1ff"},
    "unichain": {"USDC": "0x078d782b760474a361dda0af3839290b0ef57ad6"},
    "worldchain": {"USDC": "0x79a02482a880bce3f13e09da970dc34db4cd24d1"},
    "sonic": {"USDC": "0x29219dd400f2bf60e5a23d13be72b486d4038894"},
    "seiv2": {"USDC": "0xe15fc38f6d8c56af07bbcbe3baf5708a2bf42392"},
    "polygon": {"USDC": "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359", "USDT": "0xc2132d05d31c914a87c6611c10748aeb04b58e8f"},
    "arbitrum": {"USDC": "0xaf88d065e77c8cc2239327c5edb3a432268e5831", "USDT": "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9"},
    "tron": {"USDT": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "USDC": "TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8"},
    "hedera": {"USDC": "0.0.456858"},
    "algorand": {"USDC": "31566704", "USDT": "312769"},
    "xrpl": {"RLUSD": "524C555344000000000000000000000000000000.rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De"},  # Ripple's own USD issuer on the XRP Ledger
    "near": {"USDT": "usdt.tether-token.near", "USDC": "17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1"},
    "sui": {"USDC": "0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC"},
    "kava": {"USDT": "0x919c1c267bc06a7039e03fcc2ef738525769109c"},  # Tether's own supported-protocols page
    "celo": {"USDT": "0x48065fbbe25f71c9282ddf5e1cd6d6a887483d5e", "USDC": "0xceba9300f2b948710d2653dd7b07f33a8b32118c"},
    "polkadot": {"USDT": "1984", "USDC": "1337"},
    "solana": {"USDC": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "USDT": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
               "SOL": "So11111111111111111111111111111111111111112"},
}
CONTRACT_AWARE = {"icp", "starknet", "ton"}
COPIED = {"USDT", "USDC", "WETH", "WBNB", "DAI", "WBTC", "BTCB", "ETH", "BTC", "BNB", "SOL", "RLUSD"}
CREATOR_FLAGS = {"phishing_activities": "phishing", "stealing_attack": "stealing funds", "honeypot_related_address": "honeypot scams",
                 "cybercrime": "cybercrime", "money_laundering": "money laundering", "sanctioned": "sanctions",
                 "fake_token": "fake tokens", "financial_crime": "financial crime", "blackmail_activities": "blackmail"}


def _flag(d: dict, key: str) -> bool:
    return str((d or {}).get(key, "")).strip() == "1"


def _status(d: dict, key: str) -> bool:
    v = (d or {}).get(key)
    return isinstance(v, dict) and str(v.get("status")) == "1"


def _pct(v) -> float | None:
    try:
        return float(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _ago(h: float, lang: str = "en") -> str:
    mins, now, hrs, days, _ = ago_words(lang)
    if h < 1:
        m = max(1, round(h * 60))
        return mins.format(n=m) if m > 1 else now
    if h < 48:
        return hrs.format(n=f"{h:.0f}")
    return days.format(n=f"{h/24:.0f}")


def _money_ngn(usd: float, rate: float | None, sym: str = "$") -> str:
    if rate:
        n = usd * rate
        return f"{sym}{n/1e6:,.1f} million" if n >= 1e6 else f"{sym}{n:,.0f}"
    return f"${usd:,.0f}"


def assess(f: TokenFacts, address: str = "", lang: str = "en") -> tuple[Verdict, int, list[Finding], TokenFacts]:
    s, out = f.security, []
    young = f.pair_age_hours is None or f.pair_age_hours < 24 * 30

    def add(code, sev, pts, key=None, **kw):
        out.append(Finding(code=code, severity=sev, points=pts, plain=t(key or code, lang, **kw)))

    if not f.has_security_data and not f.has_market_data:
        return Verdict.unknown, 0, [Finding(code="NO_DATA", severity=Severity.info, points=0, plain=t("NO_DATA", lang))], f

    # --- Networks where no contract scanner exists: say so, and never let the result read 'Low risk'
    if f.has_market_data and not f.has_security_data and not f.rugcheck and not f.contract_scannable:
        from .chains import NAMES
        add("CONTRACT_NOT_SCANNED", Severity.medium, 25, chain=NAMES.get(f.chain, f.chain))

    # --- Fake copies of famous tokens (checked first: the most common newcomer trap)
    sym = (f.symbol or "").strip().upper().replace("₮", "T")   # Tether writes its symbol USD₮ on several networks
    official = OFFICIAL.get(f.chain, {})
    addr_cmp = address if not address.lower().startswith("0x") else address.lower()
    if sym in COPIED and official.get(sym) != addr_cmp and str(s.get("trust_list")) != "1":
        # Where we hold the real address, any other one is a fake. Where we don't (a network we have no list for),
        # only call it a fake when it also looks like one: young or a small pool. A real bridged stablecoin with
        # millions in its pool for months is not a newcomer trap.
        known = sym in official
        looks_fake = young or (f.liquidity_usd is not None and f.liquidity_usd < 1_000_000) or not f.has_market_data
        if known or looks_fake:
            add("IMPERSONATION", Severity.critical, 90, sym=sym)
    if str(s.get("trust_list")) == "1" or str(s.get("trusted_token")) == "1":
        add("TRUSTED", Severity.info, 0)

    # --- What the web says: recent scam talk naming this token or its deployer (Exa, optional)
    if f.web_alerts and f.web_alerts.get("alerts"):
        add("WEB_ALERT", Severity.medium, 12, n=len(f.web_alerts["alerts"]))

    # --- Can you get out? Two independent sources: static scan + live simulation
    sim = f.sim or {}
    rug = sim.get("rug") if isinstance(sim.get("rug"), dict) else {}
    static_hp = _flag(s, "is_honeypot")
    sim_hp = bool(sim.get("is_honeypot")) or bool(rug.get("is_honeypot"))
    if static_hp or sim_hp:
        add("HONEYPOT", Severity.critical, 100, how=t("HOW_SIM" if sim_hp else "HOW_CODE", lang))
    if sim.get("ok") and static_hp != sim_hp:
        add("SOURCES_DISAGREE", Severity.medium, 10)
    tested, failed = sim.get("holders_tested") or 0, (sim.get("holders_failed") or 0) + (sim.get("holders_siphoned") or 0)
    if tested >= 10 and failed / tested >= 0.1:
        add("HOLDERS_STUCK", Severity.critical, 70, failed=failed, n=tested)
    elif sim.get("some_stuck") and not sim_hp:
        add("SOME_STUCK", Severity.high, 30, failed=failed, n=tested)
    declared_sell = f.sell_tax  # before the probe's measured tax merges in below
    for k, attr in (("sell_tax", "sell_tax"), ("buy_tax", "buy_tax")):
        v = _pct(sim.get(k))
        if v is not None and (getattr(f, attr) is None or v / 100 > getattr(f, attr)):
            f = f.model_copy(update={attr: v / 100})

    if _flag(s, "cannot_sell_all"):
        add("CANNOT_SELL_ALL", Severity.critical, 60)
    if _flag(s, "owner_change_balance"):
        add("OWNER_CHANGES_BALANCES", Severity.critical, 70)
    if _flag(s, "selfdestruct"):
        add("SELFDESTRUCT", Severity.critical, 60)

    sell, buy = f.sell_tax, f.buy_tax
    if sell is not None and sell >= 0.5:
        add("SELL_TAX_EXTREME", Severity.critical, 80, pct=f"{sell:.0%}")
    elif sell is not None and sell >= 0.1:
        add("SELL_TAX_HIGH", Severity.high, 30, pct=f"{sell:.0%}")
    if buy is not None and buy >= 0.1:
        add("BUY_TAX_HIGH", Severity.high, 20, pct=f"{buy:.0%}")

    # --- EVM owner powers
    if f.chain != "solana":
        if str(s.get("is_open_source", "")) == "0":
            add("CLOSED_SOURCE", Severity.high, 35)
        if _flag(s, "hidden_owner"):
            add("HIDDEN_OWNER", Severity.high, 40)
        if _flag(s, "can_take_back_ownership"):
            add("RECLAIM_OWNERSHIP", Severity.high, 35)
        if _flag(s, "is_mintable") and s.get("owner_address") not in (None, "", *DEAD):
            add("MINTABLE", Severity.medium, 15)
        # Pause and blacklist switches belong to the owner. When the owner is the zero/dead address, there's no
        # hidden owner, ownership can't be reclaimed and the code can't be swapped, nobody can flip them (PEPE).
        renounced = (str(s.get("owner_address") or "").lower() in DEAD and not _flag(s, "hidden_owner")
                     and not _flag(s, "can_take_back_ownership") and not _flag(s, "is_proxy"))
        dead_powers = False
        if _flag(s, "transfer_pausable"):
            if renounced:
                dead_powers = True
            else:
                add("PAUSABLE", Severity.medium, 15)
        if _flag(s, "is_blacklisted"):
            if renounced:
                dead_powers = True
            else:
                add("BLACKLIST", Severity.medium, 15)
        if dead_powers:
            add("OWNER_RENOUNCED", Severity.info, 0)
        if _flag(s, "slippage_modifiable"):
            add("TAX_CHANGEABLE", Severity.high, 25)
        if _flag(s, "is_proxy"):
            add("UPGRADEABLE", Severity.info, 5)
        # powers read straight from networks GoPlus doesn't cover (rugradar/native.py)
        from .chains import NAMES as _N
        if _flag(s, "listed_scam"):
            add("LISTED_SCAM", Severity.critical, 90, chain=_N.get(f.chain, f.chain))
        if _flag(s, "paused_now"):
            add("FROZEN_NOW", Severity.critical, 60)
        if _flag(s, "code_replaceable"):
            add("CODE_REPLACEABLE", Severity.high, 25)
        if _flag(s, "transfer_hook"):
            # a hook on a token that has traded normally for a month is far less likely to be a trap
            if young:
                add("TRANSFER_HOOK", Severity.medium, 15)
            else:
                add("TRANSFER_HOOK", Severity.info, 5)
        ton_sold = sim.get("ok") and (sim.get("holders_tested") or 0) >= 2 and not (sim.get("holders_failed") or 0)
        if _flag(s, "custom_wallet_code") and not ton_sold:  # custom code that let real holders send to the pool isn't a trap
            add("TON_CUSTOM_WALLET", Severity.high, 40)
        if _flag(s, "network_offline"):
            add("NETWORK_OFFLINE", Severity.medium, 20, chain=_N.get(f.chain, f.chain))
    if f.chain == "xrpl":
        # XRPL facts, near-universal on live issuers: they inform but don't score. Freezing is one
        # issuer switch (pause + block in one); blackholing is how an issuer gives all of it up.
        if _flag(s, "issuer_blackholed"):
            add("ISSUER_BLACKHOLED", Severity.info, 0)
        elif _flag(s, "issuer_can_freeze"):
            add("ISSUER_CAN_FREEZE", Severity.info, 0)
        if _flag(s, "admin_can_change"):
            add("ADMIN_CAN_CHANGE", Severity.info, 5)
        sold_fine = sim.get("ok") and (sim.get("holders_tested") or 0) >= 2 and not (sim.get("holders_failed") or 0)
        if s.get("_evm_generic") and str(s.get("is_open_source", "")) != "1" and not sold_fine:
            if str(s.get("is_open_source", "")) != "0":  # CLOSED_SOURCE already says it when the explorer confirmed
                add("LIMITED_SCAN", Severity.medium, 15, chain=_N.get(f.chain, f.chain))

    # --- Solana authorities (RugCheck-style)
    else:
        if _status(s, "mintable"):
            add("SOL_MINT_AUTHORITY", Severity.high, 35)
        if _status(s, "freezable"):
            add("SOL_FREEZE", Severity.critical, 60)
        if _status(s, "balance_mutable_authority"):
            add("SOL_BALANCE_MUTABLE", Severity.critical, 70)
        if _status(s, "closable"):
            add("SOL_CLOSABLE", Severity.high, 30)
        if str(s.get("non_transferable")) == "1":
            add("SOL_NON_TRANSFERABLE", Severity.critical, 80)
        if s.get("transfer_hook"):
            add("SOL_TRANSFER_HOOK", Severity.medium, 15)
        fee = _pct(((s.get("transfer_fee") or {}).get("current_fee_rate") or {}).get("fee_rate")) if isinstance(s.get("transfer_fee"), dict) else None
        if fee is not None:
            fee = fee / 10000 if fee > 1 else fee  # basis points -> fraction
            if fee >= 0.1:
                add("SELL_TAX_HIGH", Severity.high, 30, pct=f"{fee:.0%}")
        if _status(s, "metadata_mutable"):
            add("SOL_METADATA_MUTABLE", Severity.info, 5)
        rc = f.rugcheck or {}
        danger = [r["name"] for r in rc.get("risks", []) if r.get("level") == "danger" and r.get("name")]
        tw = _pct(rc.get("top_wallet_pct"))
        if tw is not None and tw >= 0.4:
            add("ONE_WALLET_HOLDS", Severity.critical, 60, pct=f"{tw:.0%}",
                who=t("WHO_CREATOR", lang) if rc.get("top_wallet_is_creator") else t("WHO_WALLET", lang))
        elif tw is not None and tw >= 0.2 and young:
            add("ONE_WALLET_HOLDS_SOME", Severity.high, 25, pct=f"{tw:.0%}")
        if tw is not None and tw >= 0.2:
            danger = [d for d in danger if "single holder" not in d.lower()]
        if danger:
            add("RUGCHECK_DANGER", Severity.high, 25, what=", ".join(danger[:3]).lower())
        ins = rc.get("insiders") or {}
        big, linked, held = int(ins.get("biggest_group") or 0), int(ins.get("linked_wallets") or 0), _pct(ins.get("held_pct"))
        if big >= 20 or linked >= 100 or (held is not None and held >= 0.25 and big >= 4):
            add("INSIDER_NETWORK", Severity.high if young else Severity.medium, 20 if young else 10,
                n=f"{max(big, 2):,}", held=t("INSIDER_HELD", lang, pct=f"{held:.0%}") if held and held >= 0.05 else "")
        elif big >= 8 or linked >= 30:
            add("INSIDER_NETWORK_SOME", Severity.medium if young else Severity.info, 10 if young else 0, n=f"{max(big, 2):,}")

    # --- Launch-window buyers (every covered chain): bundled/sniper buys in the pool's first block, and how much the early crowd still holds
    eb = f.early or {}
    if eb.get("buyers"):
        crowd, fb, fb_pct = _pct(eb.get("held_pct")), int(eb.get("first_block_buyers") or 0), _pct(eb.get("first_block_pct")) or 0
        if crowd is not None and crowd >= 0.25:
            add("EARLY_CROWD", Severity.high if young else Severity.medium, 20 if young else 10, pct=f"{crowd:.0%}")
        elif fb >= 3 and fb_pct >= 0.05:
            still = crowd is not None and crowd >= 0.10
            add("EARLY_BUNDLE", Severity.high if (still and young) else Severity.medium, 20 if (still and young) else 10,
                n=f"{fb:,}", pct=f"{fb_pct:.0%}",
                held=t("EARLY_HELD", lang, pct=f"{crowd:.0%}") if still else (t("EARLY_SOLD", lang) if crowd is not None and crowd < 0.02 else ""))
        elif crowd is not None and crowd >= 0.10:
            add("EARLY_CROWD", Severity.medium if young else Severity.info, 10 if young else 0, pct=f"{crowd:.0%}")

    # --- Who funded the top holders: one actor buying through many wallets (CrawlHive-style funding-graph trace)
    b = f.bundle or {}
    cl = next(iter(b.get("clusters") or []), None)
    fp = _pct((b.get("fresh") or {}).get("pct"))
    if cl and (cl.get("pct", 0) >= 0.10 or cl.get("wallets", 0) >= 5):
        add("BUNDLED", Severity.high if young else Severity.medium, 25, n=f"{cl['wallets']:,}", pct=f"{cl['pct']:.0%}")
    elif cl and (cl.get("pct", 0) >= 0.04 or cl.get("wallets", 0) >= 3):
        add("LINKED_WALLETS", Severity.medium if young else Severity.info, 10 if young else 0, n=f"{cl['wallets']:,}", pct=f"{cl['pct']:.0%}")
    if fp is not None and fp >= 0.15:
        add("FRESH_WALLETS", Severity.medium if young else Severity.info, 10 if young else 0, n=f"{(b.get('fresh') or {}).get('wallets', 0):,}", pct=f"{fp:.0%}")

    # --- Who's behind it: a wallet on ScamSniffer's drainer/scam list owns, created or holds a big share of it
    from .blocklists import scam_address
    behind = [s.get("owner_address"), s.get("creator_address")] + [h.get("address") for h in (s.get("holders") or [])[:10]]
    if any(scam_address(a) for a in behind if isinstance(a, str) and a.startswith("0x")):
        add("SCAM_WALLET_BEHIND", Severity.critical, 80)

    # --- Known bundler wallets: a public bulk-sale list (Solana) plus wallets our own funding graph
    # caught bundle-buying on ANY network (self-grown blocklist)
    norm = lambda a: a.lower() if isinstance(a, str) and a.startswith("0x") else a
    ckeys = {norm(a) for a in [h.get("owner") for h in (f.rugcheck or {}).get("sell_candidates") or []]
             + [h.get("address") or h.get("account") for h in (s.get("holders") or [])] if isinstance(a, str) and a}
    hits: set[str] = set()
    if f.chain == "solana":
        from .blocklists import bundler_wallet
        hits |= {a for a in ckeys if bundler_wallet(a)}
    hits |= ckeys & set(f.bundler_known or [])
    if hits:
        add("BUNDLER_WALLET", Severity.high, 20, n=str(len(hits)))

    # --- Deployer memory: this creator's earlier tokens and how they scored
    dm = f.deployer_history or {}
    prior = dm.get("prior") or []
    bad = [p for p in prior if p.get("verdict") == "HIGH_RISK" or int(p.get("score") or 0) >= 70]
    if bad:
        launches = int(dm.get("launches_seen") or len(prior))
        worst = max(int(p.get("score") or 0) for p in bad)
        if launches >= 2:
            add("REPEAT_DEPLOYER", Severity.high, 15, n=str(launches), worst=str(worst))
        else:
            add("REPEAT_DEPLOYER", Severity.medium, 10, n=str(launches), worst=str(worst))

    # --- Who's behind it (ChainAware-style behaviour check)
    if _flag(s, "honeypot_with_same_creator") or int(_pct((f.creator or {}).get("number_of_malicious_contracts_created")) or 0) > 0:
        add("SCAMMER_DEPLOYER", Severity.critical, 80)
    flagged = [label for k, label in CREATOR_FLAGS.items() if _flag(f.creator or {}, k)]
    if flagged:
        add("CREATOR_FLAGGED", Severity.critical, 70, what=", ".join(flagged[:3]))
    cp = _pct(s.get("creator_percent"))
    if cp is not None and cp >= 0.2 and young:
        add("CREATOR_HOLDS_LOTS", Severity.high, 20, pct=f"{cp:.0%}")

    # --- Market reality
    if f.has_market_data:
        if f.liquidity_usd is not None and f.liquidity_usd < 10_000:
            add("THIN_LIQUIDITY", Severity.high, 30, money=_money_ngn(f.liquidity_usd, f.cur_per_usd, f.cur_symbol) if f.cur_symbol else _money_ngn(f.liquidity_usd, None))
        if f.pair_age_hours is not None and f.pair_age_hours < 72:
            add("BRAND_NEW", Severity.medium, 15, when=_ago(f.pair_age_hours, lang))
    elif f.has_security_data:
        add("NO_MARKET", Severity.high, 25)

    # Rug-pull classic: pool money not locked on a young token
    if young and f.has_market_data:
        lp = s.get("lp_holders") or []
        if lp:
            unlocked = sum(_pct(h.get("percent")) or 0 for h in lp
                           if not h.get("is_locked") and (h.get("address") or "").lower() not in DEAD)
            if unlocked > 0.5:
                add("LP_UNLOCKED", Severity.high, 30)
        elif f.chain == "solana" and (f.rugcheck or {}).get("lp_locked_pct") is not None and f.rugcheck["lp_locked_pct"] < 50:
            add("LP_UNLOCKED", Severity.high, 30)

    # pools and bonding curves hold tokens for trading, not to dump: they never count as whales
    pools = {a.lower() for a in f.pool_addresses}
    holders = [h for h in (s.get("holders") or []) if (h.get("address") or h.get("account") or "").lower() not in pools]
    if _flag(s, "holders_at_launch") and not young:
        holders = []          # launch allocations of a token that's traded for a month say nothing about today
    if f.chain in CONTRACT_AWARE:  # our own readers tell contracts (pools, vaults, DAO treasuries) from people reliably
        holders = [h for h in holders if str(h.get("is_contract")) != "1"]
    top_unlocked = sum(_pct(h.get("percent")) or 0 for h in holders[:10]
                       if not h.get("is_locked") and (h.get("address") or h.get("account") or "").lower() not in DEAD)
    if f.chain == "solana" and (f.rugcheck or {}).get("top10_pct") is not None:
        top_unlocked = f.rugcheck["top10_pct"]  # RugCheck is live and already excludes pools; GoPlus can lag a migration
    if top_unlocked > 0.5 and not _flag(s, "holders_partial") and (f.chain != "solana" or young):
        if any(x2.code in ("TRUSTED", "ISSUER_CONTROLLED") for x2 in out) or addr_cmp in official.values():
            # big trusted tokens sit mostly in exchange and bridge wallets: normal custody, not a dump risk
            add("WHALE_CONCENTRATION", Severity.info, 0, pct=f"{top_unlocked:.0%}")
        else:
            add("WHALE_CONCENTRATION", Severity.high, 25, pct=f"{top_unlocked:.0%}")

    # --- Exit reality: what the biggest holder's sale would do to this pool (constant-product estimate)
    if f.chain == "solana":
        tw = (f.rugcheck or {}).get("top_wallet_pct")
    else:
        tw = max((_pct(h.get("percent")) or 0 for h in holders if not h.get("is_locked") and str(h.get("is_contract")) != "1"
                  and (h.get("address") or "").lower() not in DEAD), default=None)
    if young and tw and tw >= 0.05 and f.pool_tokens and f.supply and f.pool_tokens > 0:
        x, sold = f.pool_tokens, tw * f.supply
        drop = 1 - (x / (x + sold)) ** 2
        if drop >= 0.6:
            held = any(x2.code in ("ONE_WALLET_HOLDS", "ONE_WALLET_HOLDS_SOME", "WHALE_CONCENTRATION") for x2 in out)
            add("WHALE_EXIT", Severity.medium, 5 if held else 15, pct=f"{tw:.0%}", drop=ago_words(lang)[4] if drop > 0.9 else f"{drop:.0%}")

    # --- Your own exit: a live round-trip quote for the amount you typed (Solana)
    ex = f.exit or {}
    if ex and not ex.get("sell_route"):
        add("NO_SELL_ROUTE", Severity.medium, 15)
    elif ex.get("ratio"):
        loss = 1 - ex["ratio"]
        if loss >= 0.15:
            add("THIN_EXIT", Severity.high, 20, a=f"{ex.get('ngn', 0):,}", pct=f"{loss:.0%}")
        elif loss >= 0.05:
            add("THIN_EXIT", Severity.medium, 10, a=f"{ex.get('ngn', 0):,}", pct=f"{loss:.0%}")

    # --- Works on every network: what real traders are doing on the main pool right now
    tx = f.txns_h24 or {}
    buys, sells = int(tx.get("buys") or 0), int(tx.get("sells") or 0)
    if buys >= 25 and sells == 0 and not any(x.code == "HONEYPOT" for x in out):
        add("NO_SELLS", Severity.high, 40, buys=f"{buys:,}")
    if f.price_change_h24 is not None and f.price_change_h24 <= -80:
        add("PRICE_CRASHED", Severity.high, 25, pct=f"{-f.price_change_h24:.0f}%")

    # --- Memory: pool money pulled since we last looked = a rug in progress
    prev = f.previous or {}
    pl, nl = prev.get("liquidity_usd"), f.liquidity_usd
    if pl and pl >= 5_000 and f.has_market_data and (nl or 0) < pl * 0.5:
        add("LIQUIDITY_PULLED", Severity.critical, 60, pct=f"{1 - (nl or 0) / pl:.0%}", when=_ago(prev.get('hours_ago', 0), lang))

    unclear = bool(sim.get("sell_unclear")) or bool(rug.get("sell_unclear"))
    if unclear and not sim_hp and not any(x.code == "HONEYPOT" for x in out):
        add("SELL_TEST_UNCLEAR", Severity.info, 0)
    elif (sim.get("ok") or rug.get("ok")) and not sim_hp and not unclear and (f.sell_tax or 0) < 0.1 \
            and not any(x.code in ("HOLDERS_STUCK", "SOME_STUCK") for x in out):
        add("TEST_SALE_OK", Severity.info, 0)
    # Our own test sale measures the real tax. When it comes out far above what the contract
    # declares (and no tax finding fired), the code is hiding a sell tax from the scanners.
    if rug.get("ok"):
        m_tax = rug.get("sell_tax")
    else:
        m_tax = sim.get("sell_tax") if sim.get("source") == "rugradar" else None
    if m_tax is not None and m_tax >= 5 and (declared_sell or 0) < 0.02 \
            and not any(x.code in ("SELL_TAX_EXTREME", "SELL_TAX_HIGH", "HIDDEN_TAX") for x in out):
        add("HIDDEN_TAX", Severity.medium, 10, pct=f"{m_tax:.0f}%")

    # Big issued tokens (USDT, USDC...) keep freeze/pause/blacklist/mint powers by design: that's the issuer, not a trap.
    # Only for the official address or GoPlus's curated trust list; honeypot, tax and copy checks still count.
    # the official address is the issuer whatever symbol the token reports
    issuer = addr_cmp in official.values() or str(s.get("trust_list")) == "1"
    if issuer:
        powers = {"OWNER_CHANGES_BALANCES", "PAUSABLE", "BLACKLIST", "MINTABLE", "TAX_CHANGEABLE", "UPGRADEABLE",
                  "ISSUER_CAN_FREEZE",
                  "CODE_REPLACEABLE", "ADMIN_CAN_CHANGE", "LIMITED_SCAN",
                  "HIDDEN_OWNER", "RECLAIM_OWNERSHIP", "SOL_MINT_AUTHORITY", "SOL_FREEZE", "SOL_BALANCE_MUTABLE",
                  # GoPlus tags the deployers of big issued tokens (Circle, Tether, bridges) as flagged addresses; on the
                  # official address or the curated trust list that tag is noise, not a scammer behind the token
                  "SCAMMER_DEPLOYER", "CREATOR_FLAGGED", "CREATOR_HOLDS_LOTS"}
        had = [x for x in out if x.code in powers]
        out = [x for x in out if x.code not in powers]
        if had:
            add("ISSUER_CONTROLLED", Severity.info, 0)

    score = min(100, sum(x.points for x in out))
    if any(x.severity == Severity.critical for x in out) or score >= 60:
        v = Verdict.high
    elif score >= 25:
        v = Verdict.caution
    else:
        v = Verdict.low
    out.sort(key=lambda x: -x.points)
    return v, score, out, f
