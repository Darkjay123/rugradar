import os
os.environ["RUGRADAR_STORE"] = "/tmp/rugradar_bundler_mem_test.sqlite"
from rugradar import memory, store
from rugradar import bundles
from rugradar.models import TokenFacts
from rugradar.scoring import assess


def setup_function(fn):
    if os.path.exists(store._DB):
        os.remove(store._DB)


def _traces():
    return [{"wallet": "0x" + "1" * 40, "funder": "0xf" * 40},
            {"wallet": "0x" + "2" * 40, "funder": "0xf" * 40}]


def test_clusters_carry_members():
    pct_by = {"0x" + "1" * 40: 0.3, "0x" + "2" * 40: 0.1}
    rep = bundles.build_report(_traces(), pct_by, exchange_like=set())
    assert rep["clusters"] and sorted(rep["clusters"][0]["members"]) == ["0x" + "1" * 40, "0x" + "2" * 40]


def test_bundler_wallets_threshold():
    strong = {"clusters": [{"pct": 0.2, "wallets": 6, "members": ["0x" + "a" * 40, "0x" + "b" * 40]}]}
    assert bundles.bundler_wallets(strong) == ["0x" + "a" * 40, "0x" + "b" * 40]
    weak = {"clusters": [{"pct": 0.05, "wallets": 3, "members": ["0x" + "a" * 40]}]}
    assert bundles.bundler_wallets(weak) == []
    assert bundles.bundler_wallets({"clusters": []}) == []


def test_remember_and_exclude_own_token():
    memory.remember_bundlers("bsc", ["0x" + "B" * 40], "0x" + "1" * 40)
    memory.remember_bundlers("bsc", ["0x" + "B" * 40], "0x" + "1" * 40)   # same token twice: no dupes
    assert memory.bundler_set("bsc", exclude_token="0x" + "1" * 40) == set()
    assert memory.bundler_set("bsc", exclude_token="0x" + "2" * 40) == {"0x" + "b" * 40}
    assert memory.bundler_set("solana") == set()   # per-chain isolation


def test_solana_wallets_keep_case():
    memory.remember_bundlers("solana", ["BundlerWallet111"], "Mint111")
    assert memory.bundler_set("solana") == {"BundlerWallet111"}
    assert memory.bundler_set("solana", exclude_token="Mint222") == {"BundlerWallet111"}


def _facts(chain, holder, known):
    sec = {"is_open_source": "1"}
    if chain == "solana":
        rc = {"sell_candidates": [{"owner": holder, "amount": "1"}]}
        return TokenFacts(chain=chain, security=sec, has_security_data=True, has_market_data=True,
                          liquidity_usd=5e5, pair_age_hours=5, rugcheck=rc, bundler_known=known)
    return TokenFacts(chain=chain, security=dict(sec, holders=[{"address": holder, "percent": "0.3"}]),
                      has_security_data=True, has_market_data=True, liquidity_usd=5e5, pair_age_hours=5,
                      bundler_known=known)


def test_self_grown_blocklist_fires_on_any_chain():
    f = _facts("bsc", "0x" + "B" * 40, ["0x" + "b" * 40])
    assert [x.code for x in assess(f, "0x" + "1" * 40)[2]].count("BUNDLER_WALLET") == 1
    # checksummed holder matches the lowercase stored wallet
    mixed = "0x" + "".join(c.upper() if i % 2 else c for i, c in enumerate("b" * 40))
    f2 = _facts("base", mixed, ["0x" + "b" * 40])
    assert "BUNDLER_WALLET" in [x.code for x in assess(f2, "0x" + "1" * 40)[2]]


def test_silent_without_known_bundlers():
    f = _facts("bsc", "0x" + "B" * 40, [])
    assert "BUNDLER_WALLET" not in [x.code for x in assess(f, "0x" + "1" * 40)[2]]
