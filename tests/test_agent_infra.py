import os, time, importlib
import pytest
from rugradar import store, tools, explain as ex, agent, memory
from rugradar.models import CheckRequest, Finding, Severity, Verdict, TokenFacts
from rugradar.scoring import assess
from rugradar.redact import redact, message_flags, contains_sensitive
from rugradar.agent import resolve, InputError

ADDR = "0x" + "1" * 40
SEC = {"is_open_source": "1"}
PAIRS = [{"liquidity": {"usd": 500000}, "pairCreatedAt": 1, "baseToken": {}}]


@pytest.fixture(autouse=True)
def tmp_store(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "_DB", str(tmp_path / "s.sqlite"))
    monkeypatch.setattr(store, "_URL", None)
    for k in ("GEMINI_API_KEY", "FALLBACK_API_KEY", "RUGRADAR_AB"):
        monkeypatch.delenv(k, raising=False)


def test_allowlist_blocks_unknown_hosts():
    with pytest.raises(tools.NotAllowed):
        tools._get_json("https://evil.example.com/steal")
    with pytest.raises(tools.NotAllowed):
        tools._get_json("http://api.gopluslabs.io/x")  # https only


def test_redaction_keeps_addresses_strips_private_data():
    clean, kinds = redact(f"buy {ADDR} call 08129536338 or x@y.com")
    assert ADDR in clean and "8129536338" not in clean and "x@y.com" not in clean
    assert set(kinds) == {"phone", "email"}


def test_prompt_never_carries_addresses_or_pasted_text():
    f = [Finding(code="THIN_LIQUIDITY", severity=Severity.high, points=30, plain="The pool is small.")]
    prompt, _ = ex.build_prompt("small", Verdict.caution, f)
    assert not contains_sensitive(prompt)
    assert contains_sensitive(prompt + " " + ADDR)


def test_routing_small_vs_reasoning(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    mixed = [Finding(code=c, severity=Severity.medium, points=10, plain="x") for c in ("A", "B", "C")]
    assert ex.route(Verdict.caution, mixed, "en") == "small"
    hard = mixed + [Finding(code="SOURCES_DISAGREE", severity=Severity.medium, points=10, plain="x")]
    assert ex.route(Verdict.high, hard, "en") == "reasoning"
    assert ex.route(Verdict.high, hard, "pcm") == "template"
    assert ex.route(Verdict.low, [], "en") == "template"


def test_ab_split_is_deterministic_and_roughly_sized(monkeypatch):
    monkeypatch.setenv("RUGRADAR_AB", "challenger-model:20")
    arms = [ex.ab_arm(f"t{i}", "small")[1] for i in range(2000)]
    assert arms == [ex.ab_arm(f"t{i}", "small")[1] for i in range(2000)]
    assert 0.15 < arms.count("B") / len(arms) < 0.25
    assert ex.ab_arm("t1", "reasoning")[1] == "A"  # only the small route is experimented on


def _mixed():
    return [Finding(code=c, severity=Severity.medium, points=10, plain=f"Finding {c} is a concern.") for c in ("A", "B", "C")]


def test_fallback_model_when_primary_is_down(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k"); monkeypatch.setenv("FALLBACK_API_KEY", "k")
    monkeypatch.setattr(ex, "_gemini", lambda *a: (_ for _ in ()).throw(RuntimeError("down")))
    monkeypatch.setattr(ex, "_fallback", lambda p, rt: ('{"summary": "Several warning signs here, so go slowly and only risk a little."}', 0.0001, "llama"))
    trace = []
    summary, by, cost = ex.explain(Verdict.caution, _mixed(), trace, "en", "t")
    assert by.startswith("llama") and [s.get("provider") for s in trace] == ["primary", "fallback"]


def test_all_models_down_degrades_to_template(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(ex, "_gemini", lambda *a: (_ for _ in ()).throw(RuntimeError("down")))
    summary, by, _ = ex.explain(Verdict.caution, _mixed(), [], "en", "t")
    assert by == "template(fallback)" and summary


def test_guardrails_reject_unsafe_or_over_budget_output(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(ex, "_gemini", lambda *a: ('{"summary": "This token is guaranteed safe to buy, go all in now."}', 0.0001))
    assert ex.explain(Verdict.caution, _mixed(), [], "en", "t")[1] == "template(fallback)"
    monkeypatch.setattr(ex, "_gemini", lambda *a: ('{"summary": "Several warning signs here, go slowly and carefully."}', 0.5))
    assert ex.explain(Verdict.caution, _mixed(), [], "en", "t")[1] == "template(fallback)"


def test_resume_skips_sources_that_already_answered(monkeypatch):
    calls = {"goplus": 0}
    def gp(*a):
        calls["goplus"] += 1
        return SEC
    monkeypatch.setattr(tools, "goplus_security", gp)
    monkeypatch.setattr(tools, "dexscreener_pairs", lambda *a: PAIRS)
    monkeypatch.setattr(tools, "honeypot_sim", lambda *a: None)
    monkeypatch.setattr(tools, "ngn_per_usd", lambda *a: 1500.0)
    monkeypatch.setattr(tools, "creator_check", lambda *a: None)
    req = CheckRequest(chain="bsc", address=ADDR)
    memory.start_run("crashed1", req.model_dump())
    memory.save_step("crashed1", "goplus", SEC)        # this source answered before the crash
    rep = agent.resume("crashed1")
    assert calls["goplus"] == 0 and rep.verdict == Verdict.low and rep.trace_id == "crashed1"


def test_time_budget_never_returns_low_risk_on_partial_evidence(monkeypatch):
    monkeypatch.setattr(agent, "RUN_BUDGET_S", 1.0)
    monkeypatch.setattr(tools, "goplus_security", lambda *a: SEC)
    monkeypatch.setattr(tools, "dexscreener_pairs", lambda *a: PAIRS)
    monkeypatch.setattr(tools, "honeypot_sim", lambda *a: time.sleep(3) or {"ok": True})
    monkeypatch.setattr(tools, "ngn_per_usd", lambda *a: 1500.0)
    monkeypatch.setattr(tools, "creator_check", lambda *a: None)
    rep = agent.check(CheckRequest(chain="bsc", address=ADDR))
    assert "honeypot_sim" in rep.timed_out and rep.verdict != Verdict.low and rep.latency_ms < 2500


def test_stream_yields_steps_then_one_report(monkeypatch):
    evs = list(agent.run(CheckRequest(chain="bsc", address=ADDR), sec=SEC, pairs=PAIRS, fx=1500.0, offline=True))
    assert evs[-1]["type"] == "report" and sum(e["type"] == "report" for e in evs) == 1


def test_memory_reports_change_and_feeds_rug_rule():
    memory.remember("bsc", ADDR, "LOW_RISK", 0, 100000, 500)
    prev = memory.last("bsc", ADDR)
    assert prev and prev["liquidity_usd"] == 100000
    f = TokenFacts(security=SEC, has_security_data=True, has_market_data=True, liquidity_usd=10000, pair_age_hours=900, previous=prev)
    v, _, findings, _ = assess(f, ADDR)
    assert v == Verdict.high and findings[0].code == "LIQUIDITY_PULLED"


def test_message_flags_never_change_the_token_verdict():
    a = agent.check(CheckRequest(chain="bsc", address=ADDR), sec=SEC, pairs=PAIRS, fx=1500.0, offline=True)
    b = agent.check(CheckRequest(chain="bsc", address=ADDR), sec=SEC, pairs=PAIRS, fx=1500.0, offline=True,
                    flags=message_flags("100x guaranteed, presale ends tonight"))
    assert (a.verdict, a.score) == (b.verdict, b.score) and b.message_flags


def test_store_outage_does_not_break_checks(monkeypatch):
    monkeypatch.setattr(store, "_DB", "/nonexistent/dir/x.sqlite")
    assert memory.last("bsc", ADDR) is None
    memory.remember("bsc", ADDR, "LOW_RISK", 0, 1, 1)  # must not raise


def test_saved_report_drops_private_fields_and_page_escapes():
    from rugradar import memory
    from rugradar.page import render
    rep = {"chain": "solana", "address": "So11111111111111111111111111111111111111112", "name": "<script>alert(1)</script>",
           "symbol": "EVIL", "verdict": "HIGH_RISK", "score": 90, "summary": "Do not buy.", "lang": "en",
           "findings": [{"code": "HONEYPOT", "severity": "critical", "points": 60, "plain": "You can't sell it."}],
           "money": {"amount_ngn": 50000, "get_back_ngn": 0, "note": "nothing"}, "sources": ["GoPlus"],
           "trace_id": "abc123def456", "checked_at": "2026-10-06T17:00:00Z",
           "message_flags": [{"code": "SEND_TO_RECEIVE"}], "removed": ["phone"], "cost_usd": 0.001, "route": "small"}
    memory.save_report("abc123def456", rep)
    got = memory.get_report("abc123def456")
    assert got and "message_flags" not in got and "removed" not in got and "cost_usd" not in got
    html = render(got, "https://x.test")
    assert "<script>alert(1)" not in html and "&lt;script&gt;" in html
    assert 'name="robots" content="noindex"' in html and "og:title" in html and "$50,000" in html


def test_report_routes():
    from fastapi.testclient import TestClient
    from rugradar.api import app
    from rugradar import memory
    memory.save_report("feedbeef0001", {"chain": "bsc", "address": "0x" + "1" * 40, "verdict": "CAUTION", "score": 40,
                                         "summary": "s", "findings": [], "lang": "pcm", "trace_id": "feedbeef0001"})
    c = TestClient(app)
    assert c.get("/r/feedbeef0001").status_code == 200
    assert "Shine your eye" in c.get("/r/feedbeef0001").text
    assert c.get("/api/report/feedbeef0001").json()["score"] == 40
    assert c.get("/r/not-a-valid-id!").status_code == 404
    assert c.get("/api/report/000000000000").status_code == 404


def test_card_png_and_route_order():
    from fastapi.testclient import TestClient
    from rugradar.api import app
    from rugradar import memory
    memory.save_report("cafe00000001", {"chain": "solana", "address": "So11111111111111111111111111111111111111112", "verdict": "HIGH_RISK",
                                         "score": 100, "summary": "s", "lang": "en", "trace_id": "cafe00000001", "name": "X" * 80,
                                         "findings": [{"code": "A", "severity": "critical", "points": 60, "plain": "One wallet holds most of it. " * 6}],
                                         "money": {"amount_ngn": 50000, "get_back_ngn": 1200, "note": ""}, "checked_at": "2026-10-06T17:00:00Z"})
    c = TestClient(app)
    r = c.get("/r/cafe00000001.png")
    assert r.status_code == 200 and r.headers["content-type"] == "image/png" and r.content[:4] == b"\x89PNG"
    assert "og:image" in c.get("/r/cafe00000001").text


def test_telegram_handler(monkeypatch):
    from rugradar import telegram
    sent = []
    monkeypatch.setattr(telegram, "_send", lambda *a, **k: sent.append(a))
    assert "token address" in telegram.handle({"message": {"chat": {"id": 1, "type": "private"}, "message_id": 5, "text": "/start"}})
    out = telegram.handle({"message": {"chat": {"id": 1, "type": "private"}, "message_id": 6, "text": "send 0.1 SOL to receive 1 SOL guaranteed"}})
    assert "red flags" in out
    assert telegram.handle({"message": {"chat": {"id": 2, "type": "group"}, "message_id": 7, "text": "random chat"}}) is None
    assert len(sent) == 2


def test_telegram_webhook_rejects_without_secret():
    from fastapi.testclient import TestClient
    from rugradar.api import app
    assert TestClient(app).post("/api/telegram", json={}).status_code == 403


def test_shared_rate_limit_counts():
    from rugradar import store
    k = "rl:test:1.2.3.4:999"
    assert [store.hit(k, 90) for _ in range(3)][-1] >= 3


def test_money_line_speaks_the_users_currency():
    from rugradar.agent import money_line
    from rugradar.models import TokenFacts, Verdict, CheckRequest
    f = TokenFacts(chain="bsc", has_market_data=True, has_security_data=True, buy_tax=0.0, sell_tax=0.0)
    m = money_line(Verdict.low, f, [], 100, "en", "USD")
    assert m.currency == "USD" and m.symbol == "$" and m.note.startswith("If you put in $100")
    m = money_line(Verdict.low, f, [], 100, "en")              # no currency given: US dollars (global default)
    assert m.symbol == "$" and "$100" in m.note
    assert CheckRequest(chain="bsc", address="0x" + "1" * 40, currency="eur").currency == "EUR"
    assert CheckRequest(chain="bsc", address="0x" + "1" * 40, currency="zzz").currency == "USD"


def test_hand_written_languages_keep_every_placeholder():
    import re
    from rugradar.i18n import T
    from rugradar.i18n_more import MORE, AGO
    ph = lambda s: sorted(re.findall(r"\{\w+\}", s))
    for lang, d in MORE.items():
        assert set(d) == set(T), lang
        for k, v in d.items():
            assert ph(v) == ph(T[k][0]), (lang, k)
        assert lang in AGO


def test_languages_reach_findings_flags_money_and_share_page():
    from rugradar.i18n import t
    from rugradar.models import CheckRequest, Money
    from rugradar.redact import message_flags
    from rugradar.scoring import _ago
    from rugradar.page import render
    assert t("LEAD_HIGH_RISK", "fr").startswith("Risque élevé")
    assert t("LEAD_HIGH_RISK", "de") == t("LEAD_HIGH_RISK", "en")
    assert CheckRequest(chain="base", address="0x" + "1" * 40, lang="SW").lang == "sw"
    assert CheckRequest(chain="base", address="0x" + "1" * 40, lang="xx").lang == "en"
    assert _ago(5, "es") == "hace unas 5 horas"
    # a French user must never get the Pidgin message flags
    msg = "Send your seed phrase to claim the airdrop, 100x guaranteed, only 10 minutes left"
    fr, en = message_flags(msg, "fr"), message_flags(msg, "en")
    assert [f["plain"] for f in fr] == [f["plain"] for f in en]
    m = Money(amount_ngn=100, get_back_ngn=90, note="x", currency="USD", symbol="$")
    assert (m.amount, m.get_back) == (100, 90)
    html = render({"lang": "ar", "verdict": "HIGH_RISK", "score": 90, "address": "0xabc", "chain": "base", "trace_id": "abc12345",
                   "findings": [], "summary": t("LEAD_HIGH_RISK", "ar"), "sources": []}, "https://x")
    assert 'dir="rtl"' in html and "خطر مرتفع" in html


APT_ADDR = "0x0b0b819dcf8d9517ed14195a95adfae6a49bfdb49de33a532ca0aa7ee588e8e0"


def test_redact_keeps_move_addresses_when_network_picked():
    clean, kinds = redact(f"buy NBTC aptos {APT_ADDR} call 08129536338", keep_bare_hex=True)
    assert APT_ADDR in clean and "8129536338" not in clean
    assert set(kinds) == {"phone"}


def test_redact_still_strips_64hex_when_network_not_picked():
    clean, kinds = redact(f"check {APT_ADDR}")
    assert APT_ADDR not in clean and "key" in " ".join(kinds)


def test_resolve_accepts_bare_64hex_when_move_network_picked():
    trace = []
    chain, addr = resolve(f"check {APT_ADDR}", "aptos", trace)
    assert chain == "aptos" and addr == APT_ADDR
    chain, addr = resolve(APT_ADDR[2:], "sui", trace)  # bare hex without 0x also resolves
    assert chain == "sui" and addr == APT_ADDR[2:]


def test_run_text_does_not_cry_private_key_when_network_picked():
    with pytest.raises(InputError, match="token address"):
        list(agent.run_text("hello, nothing here", chain="aptos"))
