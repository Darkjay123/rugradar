import pytest
from pydantic import ValidationError
from rugradar.models import CheckRequest, TokenFacts, Verdict
from rugradar.scoring import assess


def test_rejects_bad_address():
    with pytest.raises(ValidationError):
        CheckRequest(chain="bsc", address="0x123")


def test_rejects_unknown_chain():
    with pytest.raises(ValidationError):
        CheckRequest(chain="notachain", address="0x" + "a" * 40)


def test_solana_address_keeps_case():
    r = CheckRequest(chain="solana", address="DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263")
    assert r.address == "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263"


def test_honeypot_is_high_even_with_good_market():
    f = TokenFacts(security={"is_honeypot": "1"}, has_security_data=True, has_market_data=True, liquidity_usd=1e6, pair_age_hours=5000)
    v, _, findings, _ = assess(f, "0x" + "1" * 40)
    assert v == Verdict.high and findings[0].code == "HONEYPOT"


def test_clean_token_is_low():
    f = TokenFacts(security={"is_open_source": "1"}, has_security_data=True, has_market_data=True, liquidity_usd=5e5, pair_age_hours=5000)
    assert assess(f, "0x" + "1" * 40)[0] == Verdict.low


def test_pidgin_never_changes_verdict():
    f = TokenFacts(security={"is_open_source": "0"}, has_security_data=True, has_market_data=True, liquidity_usd=5e3, pair_age_hours=5)
    en, pcm = assess(f, "0x" + "1" * 40, "en"), assess(f, "0x" + "1" * 40, "pcm")
    assert en[0] == pcm[0] and en[1] == pcm[1] and en[2][0].plain != pcm[2][0].plain


def test_thin_exit_and_no_sell_route_from_live_quote():
    from rugradar.models import TokenFacts
    from rugradar.scoring import assess
    base = dict(chain="solana", has_market_data=True, has_security_data=True, liquidity_usd=50_000, pair_age_hours=2000)
    v, s, out, _ = assess(TokenFacts(**base, exit={"ratio": 0.8, "sell_route": True, "ngn": 50000}), "x")
    assert any(f.code == "THIN_EXIT" and f.severity.value == "high" for f in out)
    v, s, out, _ = assess(TokenFacts(**base, exit={"ratio": 0.0, "sell_route": False, "ngn": 50000}), "x")
    assert any(f.code == "NO_SELL_ROUTE" for f in out)
    v, s, out, _ = assess(TokenFacts(**base, exit={"ratio": 0.99, "sell_route": True, "ngn": 50000}), "x")
    assert not any(f.code in ("THIN_EXIT", "NO_SELL_ROUTE") for f in out)


def test_whale_exit_estimate_needs_real_pool_numbers():
    from rugradar.models import TokenFacts
    from rugradar.scoring import assess
    rc = {"top_wallet_pct": 0.3, "risks": []}
    f = TokenFacts(chain="solana", has_market_data=True, has_security_data=True, liquidity_usd=50_000, pair_age_hours=100,
                   rugcheck=rc, pool_tokens=10_000_000, supply=100_000_000)
    v, s, out, _ = assess(f, "x")
    assert any(f2.code == "WHALE_EXIT" for f2 in out)
    v, s, out, _ = assess(f.model_copy(update={"pool_tokens": None}), "x")
    assert not any(f2.code == "WHALE_EXIT" for f2 in out)
    assert not any(f2.code == "WHALE_EXIT" for f2 in assess(f.model_copy(update={"pair_age_hours": 5000}), "x")[2])  # old tokens: exchange wallets, many pools


def test_graduated_pumpfun_token_is_not_new_and_pools_are_not_whales():
    """Alpenglow, 6 Oct 2026: old pump.fun token that just moved to PumpSwap. GoPlus still listed the old
    bonding curve as a 66% holder, so it read as 'top 10 hold 94%' and 'trading started 3 minutes ago'."""
    from rugradar.agent import build_facts
    from rugradar import scoring
    now = 1791309000000
    pairs = [{"pairAddress": "DZwSnciSb5Vat6HgyzCPhLszmAtvC9giS1s1CpM6mAUg", "dexId": "pumpswap", "pairCreatedAt": now - 3 * 60_000,
              "liquidity": {"usd": 11224, "base": 321860120}, "fdv": 20744, "priceUsd": "0.0000207",
              "baseToken": {"name": "Alpenglow", "symbol": "ALPENGLOW"}},
             {"pairAddress": "6SbqxApnTaVS73ZnKRULwWRYcdf7RKf6maaJEiyXjszC", "dexId": "pumpfun", "pairCreatedAt": 1747670197000}]
    sec = {"holder_count": "54", "holders": [{"account": "6SbqxApnTaVS73ZnKRULwWRYcdf7RKf6maaJEiyXjszC", "percent": "0.6653"}] +
           [{"account": f"W{i}", "percent": "0.03"} for i in range(9)]}
    f = build_facts("solana", sec, pairs, now)
    assert f.pair_age_hours > 24 * 365
    _, _, findings, _ = scoring.assess(f, "DNq98kymaw7GxhvLDTtrpUTBzi3L2KvnSedutZMyVhbm", "en")
    codes = [x.code for x in findings]
    assert "BRAND_NEW" not in codes and "WHALE_CONCENTRATION" not in codes, codes
    # RugCheck's pool-excluded top 10 wins when present
    f2 = build_facts("solana", sec, pairs[:1], now, rc={"top10_pct": 0.72, "pools": ["6SbqxApnTaVS73ZnKRULwWRYcdf7RKf6maaJEiyXjszC"]})
    _, _, findings2, _ = scoring.assess(f2, "DNq98kymaw7GxhvLDTtrpUTBzi3L2KvnSedutZMyVhbm", "en")
    assert "WHALE_CONCENTRATION" in [x.code for x in findings2]


def test_rugcheck_read_is_credited_as_a_source():
    from rugradar import tools
    import inspect
    assert '_cached("rugcheck",' in inspect.getsource(tools.rugcheck)


def test_all_64_networks_are_supported():
    from rugradar.chains import NAMES, tier
    assert len(NAMES) == 64
    for c in ("ton", "sui", "tron", "near", "hedera", "xrpl", "cardano", "polkadot", "stepnetwork", "hyperliquid"):
        assert c in NAMES
    assert tier("solana") == "full" and tier("arbitrum") == "contract" and tier("ton") == "contract" and tier("stepnetwork") == "market"


def test_extracts_tokens_on_non_evm_networks():
    from rugradar.parse import extract
    assert extract("EQAmbbXQG6ECkRX2YmJwi8AzubLS9Sp-V6EUUNhNVEdWc2i-")["chain"] == "ton"
    assert extract("0x2::sui::SUI")["fallback"] == "sui"
    assert extract("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")["fallback"] == "tron"
    sk = extract("0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d")
    assert sk["fallback"] == "starknet" and len(sk["address"]) == 66  # never cut down to a fake 40-hex EVM address
    assert extract("0.0.456858")["chain"] == "hedera"
    assert extract("https://dexscreener.com/hyperevm/0x5555555555555555555555555555555555555555")["chain"] == "hyperevm"
    assert extract("DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263")["chain"] == "solana"


def test_market_only_network_never_reads_low_risk():
    from rugradar.agent import build_facts
    from rugradar import scoring
    from rugradar.models import Verdict
    now = 1791309000000
    pairs = [{"pairAddress": "EQpool", "pairCreatedAt": now - 400 * 86_400_000, "liquidity": {"usd": 2_000_000},
              "txns": {"h24": {"buys": 900, "sells": 850}}, "priceChange": {"h24": 1.2}, "baseToken": {"symbol": "XYZ"}}]
    f = build_facts("ton", None, pairs, now)
    v, score, findings, _ = scoring.assess(f, "EQAmbbXQG6ECkRX2YmJwi8AzubLS9Sp-V6EUUNhNVEdWc2i-", "en")
    assert v == Verdict.caution and "CONTRACT_NOT_SCANNED" in [x.code for x in findings]


def test_buys_but_no_sells_flags_on_any_network():
    from rugradar.agent import build_facts
    from rugradar import scoring
    now = 1791309000000
    pairs = [{"pairAddress": "p", "pairCreatedAt": now - 5 * 3_600_000, "liquidity": {"usd": 40_000},
              "txns": {"h24": {"buys": 120, "sells": 0}}, "priceChange": {"h24": -85}, "baseToken": {"symbol": "XYZ"}}]
    f = build_facts("sui", None, pairs, now)
    codes = [x.code for x in scoring.assess(f, "0xabc::xyz::XYZ", "en")[2]]
    assert "NO_SELLS" in codes and "PRICE_CRASHED" in codes


def test_official_stablecoin_issuer_powers_are_not_a_scam_sign():
    from rugradar.agent import build_facts
    from rugradar import scoring
    from rugradar.models import Verdict
    now = 1791309000000
    pairs = [{"pairAddress": "p", "pairCreatedAt": now - 900 * 86_400_000, "liquidity": {"usd": 9_000_000}, "baseToken": {"symbol": "USDT"}}]
    sec = {"token_symbol": "USDT", "owner_change_balance": "1", "transfer_pausable": "1", "is_blacklisted": "1", "is_open_source": "1"}
    f = build_facts("tron", sec, pairs, now)
    v, _, findings, _ = scoring.assess(f, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "en")
    assert v == Verdict.low and "ISSUER_CONTROLLED" in [x.code for x in findings]
    # the same powers on a copy are still flagged
    v2, _, f2, _ = scoring.assess(f, "TXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", "en")
    assert v2 == Verdict.high and "IMPERSONATION" in [x.code for x in f2]


def test_64_hex_key_still_removed_but_token_links_survive():
    from rugradar.redact import redact
    k = "0x" + "ab" * 32
    assert k not in redact(f"my key {k}")[0]
    link = "https://dexscreener.com/starknet/0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d"
    assert link in redact(link)[0]
    assert ("0x" + "ab" * 32 + "::coin::COIN") in redact("0x" + "ab" * 32 + "::coin::COIN")[0]


def test_gemini_key_alias(monkeypatch):
    import importlib, rugradar
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("Gemini_key", "abc123")
    importlib.reload(rugradar)
    import os
    assert os.environ["GEMINI_API_KEY"] == "abc123"


def test_native_powers_are_scored():
    from rugradar.agent import build_facts
    from rugradar import scoring
    pairs = [{"liquidity": {"usd": 50_000}, "pairCreatedAt": 0, "baseToken": {"symbol": "MEME"}}]
    sec = {"_source": "Hedera network", "owner_change_balance": "1", "is_mintable": "1", "owner_address": "0.0.123",
           "is_blacklisted": "1", "paused_now": "1"}
    f = build_facts("hedera", sec, pairs, 10 * 24 * 3600 * 1000)
    v, score, out, _ = scoring.assess(f, "0.0.999")
    codes = {x.code for x in out}
    assert v.value == "HIGH_RISK" and {"OWNER_CHANGES_BALANCES", "FROZEN_NOW", "MINTABLE"} <= codes
    assert "CONTRACT_NOT_SCANNED" not in codes


def test_real_stablecoin_on_new_network_is_not_a_fake():
    from rugradar.agent import build_facts
    from rugradar import scoring
    pairs = [{"liquidity": {"usd": 500_000}, "pairCreatedAt": 0, "baseToken": {"symbol": "USDC"}}]
    f = build_facts("hedera", {"is_mintable": "1", "owner_address": "0.0.1", "is_blacklisted": "1"}, pairs, 400 * 24 * 3600 * 1000)
    v, _, out, _ = scoring.assess(f, "0.0.456858")
    assert "IMPERSONATION" not in {x.code for x in out} and v.value == "LOW_RISK"


def test_orderbook_zero_liquidity_is_not_thin():
    from rugradar.agent import build_facts
    pairs = [{"liquidity": {"usd": 0}, "pairCreatedAt": 0, "baseToken": {"symbol": "PURR"}}]
    assert build_facts("hyperliquid", {"is_mintable": "0"}, pairs, 1).liquidity_usd is None


def test_bare_64_hex_kept_only_when_a_hex64_network_is_picked():
    from rugradar.agent import prepare
    a = "0x2a8227993a4e38537a57caefe5e7e9a51327bf6cd732c1f56648f26f68304ebc"
    assert prepare(a, "aptos")[0] == a
    assert "key" in " ".join(prepare(a)[2]) or prepare(a)[0] != a  # no network picked: still treated as a key


def test_hyperliquid_token_id_parses():
    from rugradar.parse import extract
    assert extract("0xc1fb593aeffbeb02f85e0308e9956a90")["chain"] == "hyperliquid"


def test_phishing_link_flagged_and_real_sites_not():
    from rugradar.blocklists import _load, phishing_domains
    bad = next(iter(_load("phish_domains")))
    assert phishing_domains(f"claim your airdrop at https://{bad}/claim now") == [bad]
    assert phishing_domains("claim at https://bloktract.web.app/x") == ["bloktract.web.app"]  # scam on a shared host
    assert phishing_domains("my site https://johnsportfolio123.web.app") == []  # the host itself stays allowed
    assert phishing_domains("check https://dexscreener.com/solana/abc and uniswap.org") == []
    assert phishing_domains("token.rhealab.near") == []


def test_sell_test_honeypot_feeds_the_verdict():
    from rugradar.agent import build_facts
    from rugradar import scoring
    pairs = [{"liquidity": {"usd": 80_000}, "pairCreatedAt": 0, "baseToken": {"symbol": "MOON"}}]
    sim = {"ok": True, "source": "rugradar", "holders_tested": 4, "holders_failed": 4, "is_honeypot": True}
    f = build_facts("katana", {"_evm_generic": "1", "is_mintable": "0"}, pairs, 1, sim=sim)
    v, _, out, _ = scoring.assess(f, "0x" + "1" * 40)
    assert v.value == "HIGH_RISK" and "HONEYPOT" in {x.code for x in out}
    sim = {"ok": True, "source": "rugradar", "holders_tested": 5, "holders_failed": 0, "sell_tax": 0.0}
    f = build_facts("katana", {"_evm_generic": "1", "is_mintable": "0"}, pairs, 400 * 24 * 3600 * 1000, sim=sim)
    codes = {x.code for x in scoring.assess(f, "0x" + "1" * 40)[2]}
    assert "LIMITED_SCAN" not in codes and "TEST_SALE_OK" in codes


def test_ton_custom_wallet_and_offline_network_findings():
    from rugradar.scoring import assess
    from rugradar.models import TokenFacts
    f = TokenFacts(chain="ton", has_security_data=True, security={"custom_wallet_code": "1"}, pair_age_hours=500)
    codes = [x.code for x in assess(f)[2]]
    assert "TON_CUSTOM_WALLET" in codes
    f = TokenFacts(chain="stepnetwork", has_security_data=True, security={"network_offline": "1"})
    assert "NETWORK_OFFLINE" in [x.code for x in assess(f)[2]]


def test_old_transfer_hook_is_only_info():
    from rugradar.scoring import assess
    from rugradar.models import TokenFacts
    old = TokenFacts(chain="aptos", has_security_data=True, security={"transfer_hook": "1"}, pair_age_hours=24 * 90)
    new = TokenFacts(chain="aptos", has_security_data=True, security={"transfer_hook": "1"}, pair_age_hours=24 * 3)
    sev = lambda f: [x.severity.value for x in assess(f)[2] if x.code == "TRANSFER_HOOK"][0]
    assert sev(old) == "info" and sev(new) == "medium"


def test_kava_tether_is_official():
    from rugradar.scoring import OFFICIAL
    assert OFFICIAL["kava"]["USDT"] == "0x919c1c267bc06a7039e03fcc2ef738525769109c"


def _facts(**kw):
    from rugradar.models import TokenFacts
    base = dict(chain="optimism", symbol="USDC", has_security_data=True, has_market_data=True, liquidity_usd=50_000_000,
                pair_age_hours=24 * 400, security={})
    base.update(kw)
    return TokenFacts(**base)


def test_real_usdc_on_optimism_is_not_a_fake_even_with_a_flagged_deployer():
    from rugradar import scoring
    f = _facts(security={"honeypot_with_same_creator": "1", "is_proxy": "1"})
    v, score, out, _ = scoring.assess(f, "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85")
    codes = {x.code for x in out}
    assert v.value == "LOW_RISK" and "IMPERSONATION" not in codes and "SCAMMER_DEPLOYER" not in codes


def test_fake_usdc_on_optimism_is_still_caught():
    from rugradar import scoring
    v, _, out, _ = scoring.assess(_facts(liquidity_usd=4_000, pair_age_hours=5), "0x" + "1" * 40)
    assert v.value == "HIGH_RISK" and "IMPERSONATION" in {x.code for x in out}


def test_unlisted_network_old_deep_stablecoin_not_called_fake_but_young_copy_is():
    from rugradar import scoring
    old = _facts(chain="mantle", symbol="USDT", liquidity_usd=20_000_000, pair_age_hours=24 * 300)
    assert "IMPERSONATION" not in {x.code for x in scoring.assess(old, "0x" + "2" * 40)[2]}
    young = _facts(chain="mantle", symbol="USDT", liquidity_usd=20_000_000, pair_age_hours=10)
    assert "IMPERSONATION" in {x.code for x in scoring.assess(young, "0x" + "2" * 40)[2]}


def test_selector_scan_reads_real_push4_only():
    from rugradar import native
    assert native._selectors("0x6340c10f1900") == {"40c10f19"}            # PUSH4 mint(address,uint256)
    assert native._selectors("0x6634" + "0c10f19000") == set()              # '63' straddling bytes: not an opcode
    assert native._selectors("0x6563" + "40c10f19") == set()                # '63' inside PUSH6 data


def test_hyperliquid_launch_allocations_ignored_once_token_is_old():
    from rugradar import scoring
    from rugradar.models import TokenFacts
    sec = {"holders": [{"address": "0xabc", "percent": "0.9"}], "holders_at_launch": "1", "is_mintable": "0"}
    old = TokenFacts(chain="hyperliquid", symbol="HX", has_security_data=True, has_market_data=True, liquidity_usd=500_000,
                     pair_age_hours=24 * 200, security=sec)
    assert "WHALE_CONCENTRATION" not in {x.code for x in scoring.assess(old, "0x" + "a" * 32)[2]}
    young = old.model_copy(update={"pair_age_hours": 10})
    assert "WHALE_CONCENTRATION" in {x.code for x in scoring.assess(young, "0x" + "a" * 32)[2]}


def test_official_tether_with_usd_t_symbol_is_the_issuer():
    from rugradar import scoring
    from rugradar.models import TokenFacts
    f = TokenFacts(chain="celo", symbol="USD₮", has_security_data=True, has_market_data=True, liquidity_usd=5_000_000,
                   pair_age_hours=24 * 300, security={"slippage_modifiable": "1", "is_mintable": "1", "owner_address": "0xabc", "is_proxy": "1"})
    v, _, out, _ = scoring.assess(f, "0x48065fbbe25f71c9282ddf5e1cd6d6a887483d5e")
    assert v.value == "LOW_RISK" and "ISSUER_CONTROLLED" in {x.code for x in out}
    v, _, out, _ = scoring.assess(f.model_copy(update={"pair_age_hours": 5, "liquidity_usd": 3_000}), "0x" + "3" * 40)
    assert "IMPERSONATION" in {x.code for x in out}


def test_one_crashing_source_does_not_fail_the_check(monkeypatch):
    from rugradar import agent, solsim, tools
    from rugradar.models import CheckRequest
    def boom(*a, **k):
        raise KeyError("surprise")
    monkeypatch.setattr(tools, "goplus_security", boom)
    monkeypatch.setattr(tools, "dexscreener_pairs", lambda *a, **k: [{"liquidity": {"usd": 50_000}, "pairCreatedAt": 0,
                                                                     "baseToken": {"symbol": "X"}, "pairAddress": "0x" + "9" * 40}])
    monkeypatch.setattr(tools, "honeypot_sim", lambda *a, **k: None)
    monkeypatch.setattr(tools, "ngn_per_usd", lambda *a, **k: 1500.0)
    monkeypatch.setattr(tools, "creator_check", lambda *a, **k: None)
    rep = agent.check(CheckRequest(chain="base", address="0x" + "4" * 40), use_memory=False)
    assert rep.verdict.value in ("CAUTION", "HIGH_RISK", "UNKNOWN", "LOW_RISK")


def _codes(sec):
    f = TokenFacts(security={"is_open_source": "1", **sec}, has_security_data=True, has_market_data=True, liquidity_usd=5e6, pair_age_hours=24 * 900)
    v, _, out, _ = assess(f, "0x" + "2" * 40)
    return v, {x.code for x in out}


def test_renounced_owner_neutralizes_pause_and_blacklist():
    # PEPE: pause + blacklist in code, owner is the zero address, can't be reclaimed, not upgradeable
    v, c = _codes({"transfer_pausable": "1", "is_blacklisted": "1", "owner_address": "0x" + "0" * 40,
                   "hidden_owner": "0", "can_take_back_ownership": "0", "is_proxy": "0"})
    assert v == Verdict.low and "OWNER_RENOUNCED" in c and not c & {"PAUSABLE", "BLACKLIST"}


def test_live_owner_or_escape_hatch_keeps_pause_and_blacklist():
    base = {"transfer_pausable": "1", "is_blacklisted": "1"}
    for extra in ({"owner_address": "0xabc"}, {"owner_address": ""},
                  {"owner_address": "0x" + "0" * 40, "is_proxy": "1"},
                  {"owner_address": "0x" + "0" * 40, "can_take_back_ownership": "1"},
                  {"owner_address": "0x" + "0" * 40, "hidden_owner": "1"}):
        _, c = _codes({**base, **extra})
        assert {"PAUSABLE", "BLACKLIST"} <= c and "OWNER_RENOUNCED" not in c, extra


def test_xrpl_issuer_freeze_is_info_not_high():
    f = TokenFacts(chain="xrpl", security={"issuer_can_freeze": "1"}, has_security_data=True, has_market_data=True, liquidity_usd=1e6, pair_age_hours=5000)
    v, score, findings, _ = assess(f, "4C5553440000000000000000000000000000000000.rIssuer111111111111111111111111111")
    codes = {x.code for x in findings}
    assert "ISSUER_CAN_FREEZE" in codes and "OWNER_CHANGES_BALANCES" not in codes
    assert v == Verdict.low and score < 25


def test_xrpl_blackholed_issuer_is_info():
    f = TokenFacts(chain="xrpl", security={"issuer_blackholed": "1", "is_mintable": "0"}, has_security_data=True, has_market_data=True, liquidity_usd=1e6, pair_age_hours=5000)
    v, score, findings, _ = assess(f, "4C5553440000000000000000000000000000000000.rIssuer111111111111111111111111111")
    assert "ISSUER_BLACKHOLED" in {x.code for x in findings} and "MINTABLE" not in {x.code for x in findings}
    assert v == Verdict.low


def test_whale_skipped_when_holder_data_partial():
    s = {"holders": [{"address": f"rHolder{i:026x}", "percent": "0.1"} for i in range(10)], "holders_partial": "1"}
    f = TokenFacts(chain="xrpl", security=s, has_security_data=True, has_market_data=True, liquidity_usd=1e6, pair_age_hours=5000)
    assert "WHALE_CONCENTRATION" not in {x.code for x in assess(f, "4C5553440000000000000000000000000000000000.rIssuer111111111111111111111111111")[2]}


def test_fake_rlusd_is_impersonation_and_real_is_not():
    fake = TokenFacts(chain="xrpl", symbol="RLUSD", security={}, has_security_data=True, has_market_data=True, liquidity_usd=5e3, pair_age_hours=5)
    v, _, findings, _ = assess(fake, "4C5553440000000000000000000000000000000000.rFakeIssuer11111111111111111111111")
    assert any(x.code == "IMPERSONATION" for x in findings)
    real = fake.model_copy(update={"pair_age_hours": 15000, "liquidity_usd": 5e6})
    v2, _, f2, _ = assess(real, "524C555344000000000000000000000000000000.rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De")
    assert not any(x.code == "IMPERSONATION" for x in f2)


def test_our_probe_catches_a_tax_the_scanner_misses():
    from rugradar import scoring
    sim = {"ok": True, "is_honeypot": False, "source": "rugradar", "sell_tax": 6.5,
           "holders_tested": 4, "holders_failed": 0, "recent_sells": 0, "pool": "0x" + "9" * 40}
    v, score, out, _ = scoring.assess(_facts(sim=sim), "0x" + "3" * 40)
    codes = {x.code for x in out}
    assert "HIDDEN_TAX" in codes and "SELL_TAX_HIGH" not in codes
    assert "TEST_SALE_OK" in codes  # the sale itself went through; it just cost more than declared


def test_test_sale_ok_not_claimed_when_probe_was_unclear():
    from rugradar import scoring
    sim = {"ok": True, "is_honeypot": False, "sell_unclear": True, "recent_sells": 30,
           "holders_tested": 4, "holders_failed": 4, "sell_tax": None, "pool": "0x" + "9" * 40}
    v, score, out, _ = scoring.assess(_facts(sim=sim), "0x" + "3" * 40)
    codes = {x.code for x in out}
    assert "SELL_TEST_UNCLEAR" in codes and "TEST_SALE_OK" not in codes and "HONEYPOT" not in codes


def test_probe_failure_with_live_sells_is_not_a_honeypot():
    from rugradar.sim import _verdict
    assert _verdict(4, 4, 0) == (True, False)      # everyone fails, nobody is selling: honeypot
    assert _verdict(4, 4, 12) == (False, True)     # traders are selling: our probe is wrong, not the token
    assert _verdict(5, 1, 0) == (False, False)     # one miss out of five: nothing to say
    assert _verdict(2, 2, 0) == (True, False)      # both fail with a silent market: still a honeypot
