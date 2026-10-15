"""Multi-router sell test: a token must be judged on every deep pool, not only the deepest one."""
from rugradar import sim

P1, P2 = "0x" + "1" * 40, "0x" + "2" * 40
W1, W2 = "0x" + "a" * 40, "0x" + "c" * 40


def pair(addr, usd):
    return {"pairAddress": addr, "liquidity": {"usd": usd}, "txns": {"m5": {"sells": 0}, "h1": {"sells": 0}}}


def probe(ok=True, bal=1000, amt=500, recv=500):
    return {"ok": ok, "balance": bal, "amount": amt, "received": recv, "sent": 0, "gas": 0}


def base(monkeypatch, holders, pools):
    monkeypatch.setattr(sim, "RPCS", {"eth": ["u"]})
    monkeypatch.setattr(sim, "recent_buyers", lambda *a, **k: [])
    monkeypatch.setattr(sim, "_is_eoa", lambda *a: True)
    return sim.sell_test("eth", "0x" + "b" * 40, pools, holders, set())


def test_second_deep_pool_is_probed_and_partial_block_is_unclear(monkeypatch):
    monkeypatch.setattr(sim, "_probe", lambda urls, token, p, h: probe(ok=not p.endswith("2")))
    out = base(monkeypatch, [{"address": W1}], [pair(P1, 50000), pair(P2, 20000)])
    assert out and out["pools_tested"] == 2
    assert out["sell_unclear"] is True and out["is_honeypot"] is False
    assert out["wallets"][0]["can_sell"] is True and out["wallets"][0]["pools_ok"] == 1


def test_blocked_on_every_deep_pool_is_a_honeypot(monkeypatch):
    monkeypatch.setattr(sim, "_probe", lambda *a: probe(ok=False))
    out = base(monkeypatch, [{"address": W1}, {"address": W2}], [pair(P1, 50000), pair(P2, 20000)])
    assert out and out["is_honeypot"] is True and out["holders_failed"] == 2


def test_thin_second_pool_is_not_probed(monkeypatch):
    calls = []
    monkeypatch.setattr(sim, "_probe", lambda urls, token, p, h: calls.append(p) or probe())
    out = base(monkeypatch, [{"address": W1}], [pair(P1, 50000), pair(P2, 900)])
    assert out and out["pools_tested"] == 1 and all(c.endswith("1") for c in calls)


def test_wallet_with_no_balance_on_any_pool_is_skipped_not_failed(monkeypatch):
    monkeypatch.setattr(sim, "_probe", lambda *a: probe(bal=0))
    assert base(monkeypatch, [{"address": W1}], [pair(P1, 50000)]) is None


def test_plain_fallback_counts_partial_blocks(monkeypatch):
    monkeypatch.setattr(sim, "_probe", lambda *a: {"error": "unsupported"})
    monkeypatch.setattr(sim, "_plain", lambda urls, token, p, h, n: p.endswith("1"))  # reverts on pool 2 only
    out = base(monkeypatch, [{"address": W1}], [pair(P1, 50000), pair(P2, 20000)])
    assert out and out["sell_unclear"] is True and out["holders_tested"] == 1 and out["holders_failed"] == 0


def test_worst_tax_across_pools_wins(monkeypatch):
    def _probe(urls, token, p, h):
        return probe(ok=True, recv=475 if p.endswith("1") else 450)  # 5% on pool 1, 10% on pool 2
    monkeypatch.setattr(sim, "_probe", _probe)
    out = base(monkeypatch, [{"address": W1}], [pair(P1, 50000), pair(P2, 20000)])
    assert out and out["sell_tax"] == 10.0
