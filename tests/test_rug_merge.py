"""When Honeypot.is answers, our own multi-pool sell test still runs and rides under sim["rug"]:
scoring, the money line and the report receipt all prefer our own measurement."""
import pytest
from rugradar import agent, page
from rugradar.models import CheckRequest, TokenFacts
from rugradar.scoring import assess

ADDR = "0x" + "1" * 40
RUG = {"ok": True, "source": "rugradar", "holders_tested": 4, "holders_failed": 2, "pools_tested": 2,
       "pools": ["0x" + "2" * 40, "0x" + "3" * 40], "sell_tax": 7.0, "recent_sells": 3, "is_honeypot": False, "sell_unclear": False}
HP = {"ok": True, "is_honeypot": False, "buy_tax": 0.0, "sell_tax": 0.0, "holders_tested": 50, "holders_failed": 0, "holders_siphoned": 0}


def _facts(sim):
    return TokenFacts(chain="bsc", name="T", symbol="T", liquidity_usd=100000.0, security={"is_open_source": "1"},
                      has_security_data=True, has_market_data=True, sim=sim)


def test_scoring_uses_rug_measurement():
    _, _, findings, _ = assess(_facts({"ok": True, "is_honeypot": False, "rug": RUG}), ADDR, "en")
    codes = [f.code for f in findings]
    assert "HIDDEN_TAX" in codes  # 7% measured vs 0% declared


def test_scoring_rug_honeypot_counts():
    _, _, findings, _ = assess(_facts({"ok": True, "is_honeypot": False, "rug": {**RUG, "is_honeypot": True}}), ADDR, "en")
    assert any(f.code == "HONEYPOT" for f in findings)


def test_market_and_money_prefer_rug():
    f = _facts({"ok": True, "is_honeypot": False, "sell_tax": 0.0, "rug": RUG})
    m = agent._market(f, {}, {})
    assert m["sell_test_failed"] == 2
    from rugradar.models import Verdict
    line = agent.money_line(Verdict.caution, f, [], 100_000, "en")
    assert line and line.get_back_ngn and line.get_back_ngn < 93_000  # 7% haircut + fees applied


def test_receipt_reads_rug_then_legacy():
    merged = {"ok": True, "is_honeypot": False, "rug": RUG}
    r = agent._sell_receipt(merged)
    assert r and r["wallets_tested"] == 4 and r["pools_tested"] == 2
    assert agent._sell_receipt(HP) is None          # honeypot.is alone is not our receipt
    assert agent._sell_receipt(RUG)["wallets_tested"] == 4  # legacy top-level still works


def test_report_receipt_from_merged_sim():
    rep = agent.check(CheckRequest(chain="bsc", address=ADDR),
                      sec={"is_open_source": "1"},
                      pairs=[{"liquidity": {"usd": 500000}, "pairCreatedAt": 1, "baseToken": {}}],
                      fx=1500.0, offline=True, sim={**HP, "rug": RUG})
    assert rep.sell_test and rep.sell_test["wallets_failed"] == 2
    html = page.render(rep.model_dump(), "https://x.example")
    assert "2 of 4 could not sell" in html
