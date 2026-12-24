import pytest
from rugradar import webrep
from rugradar.models import TokenFacts
from rugradar import scoring


def _post_fake(results_by_query):
    def _post(body, key, timeout=8.0):
        return {"results": results_by_query[body["query"]]}
    return _post


def test_no_key_returns_none(monkeypatch):
    monkeypatch.delenv("EXA_API_KEY", raising=False)
    assert webrep.ready() is False
    assert webrep.web_alerts("PEPE", "0xabc", None) is None


def test_symbol_hit_kept_and_irrelevant_dropped(monkeypatch):
    monkeypatch.setenv("EXA_API_KEY", "k")
    hits = {"\"PEPE\" crypto token scam": [
        {"title": "PEPE investors warn of rug pull", "url": "https://a.example/1", "publishedDate": "2026-12-01", "text": "The PEPE token on base has been called a scam after the deployer drained the pool."},
        {"title": "PEPE 2 rallies", "url": "https://b.example/2", "publishedDate": "2026-12-02", "text": "PEPE mooned again today, community celebrates."},
        {"title": "Unrelated scam story", "url": "https://c.example/3", "publishedDate": "2026-12-03", "text": "A big scam hit another project last week, nothing about our symbol here."},
    ]}
    monkeypatch.setattr(webrep, "_post", _post_fake(hits))
    out = webrep.web_alerts("PEPE", "0x" + "a" * 40, None)
    assert len(out["alerts"]) == 1
    assert out["alerts"][0]["url"] == "https://a.example/1"


def test_address_mention_counts_without_symbol(monkeypatch):
    monkeypatch.setenv("EXA_API_KEY", "k")
    addr = "0x" + "b" * 40
    hits = {f'"{addr}"': [
        {"title": "Investigation: token contract linked to theft", "url": "https://d.example/4",
         "publishedDate": "2026-11-20", "text": f"The contract {addr} appears in a fraud investigation."}]}
    monkeypatch.setattr(webrep, "_post", _post_fake(hits))
    out = webrep.web_alerts(None, addr, None)
    assert out["alerts"][0]["url"] == "https://d.example/4"
    assert out["queries"] == 1


def test_creator_query_filters_on_creator(monkeypatch):
    monkeypatch.setenv("EXA_API_KEY", "k")
    creator = "0x" + "c" * 40
    addr = "0x" + "a" * 40
    hits = {f'"{creator}" scam': [
        {"title": "Serial deployer charged again", "url": "https://e.example/5",
         "publishedDate": "2026-12-05", "text": f"Wallet {creator} was charged over a fake token scheme."}]}
    monkeypatch.setattr(webrep, "_post", _post_fake(hits))
    out = webrep.web_alerts("TOKENX", addr, creator)
    assert out["alerts"][0]["url"] == "https://e.example/5"


def test_dedupe_and_cap_at_three(monkeypatch):
    monkeypatch.setenv("EXA_API_KEY", "k")
    addr = "0x" + "d" * 40
    row = lambda i: {"title": f"scam alert {i}", "url": f"https://x.example/{i}", "publishedDate": f"2026-12-0{i}", "text": f"scam {addr}"}
    hits = {f'"{addr}"': [row(i) for i in range(1, 6)], f'"{addr}" crypto token scam': []}
    monkeypatch.setattr(webrep, "_post", _post_fake(hits))
    out = webrep.web_alerts(None, addr, None)
    assert len(out["alerts"]) == 3


def test_one_failed_query_degrades(monkeypatch):
    monkeypatch.setenv("EXA_API_KEY", "k")
    addr = "0x" + "e" * 40
    def _post(body, key, timeout=8.0):
        if body["query"].startswith('"'):
            raise RuntimeError("boom")
        return {"results": []}
    monkeypatch.setattr(webrep, "_post", _post)
    out = webrep.web_alerts("ABC", addr, None)  # symbol query needs an address too -> first query is symbol+address
    assert out == {"alerts": [], "queries": 2}


def test_scoring_wires_web_alert():
    f = TokenFacts(chain="bsc", has_market_data=True, liquidity_usd=50_000, pair_age_hours=24 * 40,
                   web_alerts={"alerts": [{"title": "a", "url": "u", "date": None}], "queries": 1})
    verdict, score, findings, _ = scoring.assess(f, "0x" + "f" * 40, "en")
    codes = [x.code for x in findings]
    assert "WEB_ALERT" in codes
    assert not any(x.plain == "WEB_ALERT" for x in findings)
