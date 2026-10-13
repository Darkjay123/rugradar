import gzip
import os
from pathlib import Path

os.environ["RUGRADAR_STORE"] = "/tmp/rugradar_bundler_test.sqlite"
from rugradar import blocklists
from rugradar.models import TokenFacts
from rugradar.scoring import assess

DATA = Path(blocklists.D) / "bundler_wallets.txt.gz"


def test_list_shipped_and_loaded():
    with gzip.open(DATA, "rt") as f:
        first = f.readline().strip()
    assert first and blocklists.bundler_wallet(first)


def test_case_matters_and_clean_wallet_passes():
    with gzip.open(DATA, "rt") as f:
        first = f.readline().strip()
    assert not blocklists.bundler_wallet(first.lower())   # base58 is case-sensitive
    assert not blocklists.bundler_wallet("Mint111NotOnTheList")
    assert not blocklists.bundler_wallet(None)


def _facts(solana_holder_owner):
    return TokenFacts(chain="solana", security={"is_open_source": "1"}, has_security_data=True, has_market_data=True,
                      liquidity_usd=5e5, pair_age_hours=5,
                      rugcheck={"sell_candidates": [{"owner": solana_holder_owner, "amount": "1"}]})


def test_rule_fires_when_a_top_holder_is_a_known_bundler(monkeypatch):
    monkeypatch.setattr(blocklists, "bundler_wallet", lambda a: a == "BundlerWallet1")
    _, _, findings, _ = assess(_facts("BundlerWallet1"), "Mint" + "1" * 30)
    hit = [x for x in findings if x.code == "BUNDLER_WALLET"]
    assert hit and hit[0].points == 20 and "1" in hit[0].plain


def test_silent_when_no_bundler_among_holders(monkeypatch):
    monkeypatch.setattr(blocklists, "bundler_wallet", lambda a: a == "BundlerWallet1")
    _, _, findings, _ = assess(_facts("HonestWhale1"), "Mint" + "1" * 30)
    assert "BUNDLER_WALLET" not in [x.code for x in findings]


def test_rule_never_fires_off_solana(monkeypatch):
    monkeypatch.setattr(blocklists, "bundler_wallet", lambda a: a == "0x" + "b" * 40)
    f = TokenFacts(chain="bsc", security={"holders": [{"address": "0x" + "b" * 40, "percent": "0.3"}]},
                   has_security_data=True, has_market_data=True, liquidity_usd=5e5, pair_age_hours=5)
    assert "BUNDLER_WALLET" not in [x.code for x in assess(f, "0x" + "1" * 40)[2]]
