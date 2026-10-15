"""Receipt blocks: the report carries how the sell test ran and who funded the top holders,
and the share page renders them."""
import pytest
from rugradar import agent, page
from rugradar.models import CheckRequest

ADDR = "0x" + "1" * 40
SEC = {"is_open_source": "1"}
PAIRS = [{"liquidity": {"usd": 500000}, "pairCreatedAt": 1, "baseToken": {}, "pairAddress": "0x" + "2" * 40, "chainId": "bsc"}]
SIM = {"ok": True, "source": "rugradar", "holders_tested": 3, "holders_failed": 1, "pools_tested": 2,
       "pools": ["0x" + "2" * 40, "0x" + "3" * 40], "sell_tax": 9.5, "recent_sells": 4}
BUNDLE = {"checked": 12, "clusters": [{"wallets": 5, "pct": 0.13, "funder": "0x" + "4" * 40}, {"wallets": 1, "pct": 0.02, "funder": "0x" + "5" * 40}],
          "fresh": {"wallets": 4, "pct": 0.2}}


def _rep(**kw):
    return agent.check(CheckRequest(chain="bsc", address=ADDR), sec=SEC, pairs=PAIRS, fx=1500.0, offline=True, **kw)


def test_report_carries_sell_test_receipt():
    r = _rep(sim=SIM)
    st = r.sell_test
    assert st and st["wallets_tested"] == 3 and st["wallets_failed"] == 1 and st["pools_tested"] == 2
    assert st["measured_sell_tax_pct"] == 9.5 and len(st["pools"]) == 2


def test_report_carries_funding_graph_receipt():
    r = _rep(bundle=BUNDLE)
    g = r.funding_graph
    assert g and g["checked"] == 12
    assert g["clusters"][0]["wallets"] == 5 and g["fresh"]["wallets"] == 4
    assert len(g["clusters"]) == 2


def test_report_omits_receipts_when_not_run():
    r = _rep()
    assert r.sell_test is None and r.funding_graph is None


def test_page_renders_receipts():
    r = _rep(sim=SIM, bundle=BUNDLE).model_dump()
    html = page.render(r, "https://x.example")
    assert "How we tested selling" in html and "1 of 3 could not sell" in html and "9.5% to tax" in html
    assert "Who funded the big holders" in html and "5 linked wallets hold 13% of supply" in html
    assert "4 wallets under 3 days old hold 20% of supply" in html


def test_page_renders_clean_sell_test():
    r = _rep(sim={**SIM, "holders_failed": 0, "sell_tax": None}).model_dump()
    html = page.render(r, "https://x.example")
    assert "Every wallet could sell." in html and "tax" not in html.split("How we tested selling")[1].split("</div>")[0]


def test_page_falls_back_to_english_receipts():
    r = _rep(sim=SIM, bundle=BUNDLE).model_dump()
    r["lang"] = "fr"
    html = page.render(r, "https://x.example")
    assert "How we tested selling" in html  # fr has no receipt strings yet: en fills in
