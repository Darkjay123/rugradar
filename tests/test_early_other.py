import time
import pytest
from rugradar import early_other as eo
from rugradar.native import NativeError


def _pairs(created_ms):
    return [{"chainId": "tron", "pairCreatedAt": created_ms, "pairAddress": "Tpool", "dexId": "sunswap"},
            {"chainId": "ton", "pairCreatedAt": created_ms, "pairAddress": "EQPool", "dexId": "dedust"}]


def test_supported_chains():
    for c in ("tron", "ton", "algorand", "near", "aptos", "starknet", "xrpl", "sui", "cardano", "seiv2"):
        assert eo.supported(c), c
    for c in ("solana", "bsc", "polkadot", "hedera", "stacks", "injective"):
        assert not eo.supported(c), c


def test_age_gate_returns_none():
    old = (time.time() - 40 * 86400) * 1000
    assert eo.early_buyers("tron", "Ttok", _pairs(old)) is None
    assert eo.early_buyers("sui", "0xabc", _pairs(old)) is None


def test_host_allowlist_blocks_foreign_hosts():
    with pytest.raises(NativeError):
        eo._g("https://evil.example.com/steal")


def _stream(created, supply, pool, same_block):
    """One provider funds the pool at t0; three buyers take tokens from it right after."""
    t = created * 1000
    rows = [{"ts_ms": t, "frm": "Tprov", "to": pool, "amount": supply, "block": 100},
            {"ts_ms": t + 200, "frm": pool, "to": "Tb1", "amount": 10_000_000, "block": 100},
            {"ts_ms": t + 1500, "frm": pool, "to": "Tb2", "amount": 8_000_000, "block": 101},
            {"ts_ms": t + 2500, "frm": pool, "to": "Tb3", "amount": 6_000_000, "block": 102},
            {"ts_ms": t + 200_000, "frm": "Tb1", "to": pool, "amount": 1_000_000, "block": 105}]
    return rows


def test_analyze_tron_semantics():
    created = int(time.time()) - 3600
    t0 = time.time()
    bal = {"Tb1": 2_000_000, "Tb2": 8_000_000, "Tb3": 0}
    out = eo._analyze(_stream(created, 1_000_000_000, "Tpool", True), 1_000_000_000, created, t0,
                      t0 + 8, same_block=True, pool_hint="Tpool", bal_fn=lambda w: bal.get(w))
    assert out["buyers"] == 3
    assert out["first_block_buyers"] == 1      # only Tb1 bought in the pool's first block
    assert abs(out["bought_pct"] - 0.024) < 1e-6
    assert abs(out["first_block_pct"] - 0.01) < 1e-6
    assert abs(out["held_pct"] - 0.01) < 1e-6
    assert out["still_holding"] == 2 and out["checked"] == 3
    assert out["launch_block"] == 100


def test_analyze_ton_semantics_same_second():
    created = int(time.time()) - 3600
    t0 = time.time()
    rows = _stream(created, 1_000_000_000, "EQpool", False)
    for r in rows:  # TON rows carry no block numbers, timestamps only
        r["block"] = None
    out = eo._analyze(rows, 1_000_000_000, created, t0, t0 + 8, same_block=False, pool_hint="EQpool", bal_fn=lambda w: None)
    assert out["buyers"] == 3
    assert out["first_block_buyers"] == 1      # Tb1: same second as first liquidity
    assert "held_pct" not in out


def test_analyze_pool_detected_from_sender_counts():
    created = int(time.time()) - 3600
    t0 = time.time()
    pool = "Tpool"
    rows = _stream(created, 1_000_000_000, pool, True)[:4]   # two buys out of the pool in-window
    out = eo._analyze(rows, 1_000_000_000, created, t0, t0 + 8, same_block=True, pool_hint="")
    assert out["buyers"] == 3


def test_analyze_no_liquidity_note():
    created = int(time.time()) - 3600
    t0 = time.time()
    out = eo._analyze([{"ts_ms": (created + 30) * 1000, "frm": "Ta", "to": "Tb", "amount": 5}], 0,
                      created, t0, t0 + 8, same_block=True)
    assert out["buyers"] == 0 and "note" in out


def test_tron_rows_parse():
    j = {"data": [{"block_timestamp": 1791874260000, "from": "TA", "to": "TB", "value": "123000000", "blockNumber": 64201,
                   "token_info": {"symbol": "X", "address": "Ttok", "decimals": 6}}]}
    rows = eo._tron_rows(j)
    assert rows == [{"ts_ms": 1791874260000, "frm": "TA", "to": "TB", "amount": 123000000, "block": 64201}]


def test_ton_stream_parse(monkeypatch):
    pages = [{"jetton_transfers": [
        {"transaction_now": 1791900000, "source": "0:AA", "destination": "0:BB", "amount": "1000"},
        {"transaction_now": 1791900005, "source": "0:BB", "destination": "0:CC", "amount": "500"},
        {"transaction_now": 1791900010, "source": "0:CC", "destination": "0:BB", "amount": "700"}]},
        {"jetton_transfers": []}]
    calls = []
    def fake_g(url, params=None, timeout=12.0):
        calls.append((url, params))
        return pages[len(calls) - 1]
    monkeypatch.setattr(eo, "_g", fake_g)
    out = eo._ton_stream("0:MASTER", 1791900000 - 5, time.time() + 5)
    assert out == [{"ts_ms": 1791900000000, "frm": "0:AA", "to": "0:BB", "amount": 1000},
                   {"ts_ms": 1791900005000, "frm": "0:BB", "to": "0:CC", "amount": 500},
                   {"ts_ms": 1791900010000, "frm": "0:CC", "to": "0:BB", "amount": 700}]
    assert "jetton_address=0%3AMASTER" in calls[0][0] or calls[0][1]["jetton_address"] == "0:MASTER"


# --- round 4: XRPL, Sui, Cardano ------------------------------------------------------

def test_xrpl_token_parse_and_rows():
    cur, iss = eo._xrpl_tok("524C555344000000000000000000000000000000.rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De")
    assert iss == "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De"
    assert cur == "524C555344000000000000000000000000000000"
    assert eo._xrpl_ascii(cur) == "RLUSD"
    rows = eo._xrpl_tx_rows([
        {"tx": {"TransactionType": "Payment", "Account": "rAmm", "Destination": "rBuyer",
                "DeliverMax": {"currency": cur, "issuer": iss, "value": "12.5"},
                "date": 845204500, "ledger_index": 107626900}, "validated": True},
        {"tx": {"TransactionType": "Payment", "Account": "rAmm", "Destination": "rBuyer",
                "Amount": "100000000", "date": 845204500}, "validated": True},          # XRP, ignored
        {"tx": {"TransactionType": "OfferCreate", "Account": "rAmm", "date": 845204500}, "validated": True},
    ], cur, iss)
    assert len(rows) == 1
    r = rows[0]
    assert r["frm"] == "rAmm" and r["to"] == "rBuyer" and r["amount"] == 12
    assert r["ts_ms"] == (845204500 + eo._RIPPLE_EPOCH) * 1000
    assert r["block"] == 107626900


def test_int_handles_floats():
    assert eo._int(1194089445506327.0) == 1194089445506327
    assert eo._int(float("-999999900000000000")) == -999999900000000000
    assert eo._int("12") == 12 and eo._int(None) == 0


def test_sui_tx_rows_pool_anchored():
    pkg = "0x" + "cf577ff4cf86d7bfdcb1b57700334b5df5a8af11da42b6f269b9eeeed75c8e1b"
    pool = "0x" + "b60bf700288a5a1652b7ff1bf7a98e6d5833f26e7ea66adb04f139a237f4299e"
    tok = lambda amt: {"coinType": {"repr": pkg + "::vapor::VAPOR"}, "owner": {"address": "0xowner"},
                       "amount": amt}
    nodes = [
        # seed: someone deposits 1B tokens into the pool (pool side invisible: object-owned)
        {"digest": "A", "effects": {"timestamp": "2026-10-12T13:56:50.183Z",
                                    "balanceChanges": {"nodes": [tok(-1000000000000)]}}},
        # swap: buyer receives tokens (pool side invisible)
        {"digest": "B", "effects": {"timestamp": "2026-10-12T13:57:01.361Z",
                                    "balanceChanges": {"nodes": [tok(500000000000),
                                                                 {"coinType": {"repr": "0x2::sui::SUI"},
                                                                  "owner": {"address": "0xbuyer"},
                                                                  "amount": "-100"}]}}},
        # unrelated tx: only SUI moved
        {"digest": "C", "effects": {"timestamp": "2026-10-12T13:57:30.000Z",
                                    "balanceChanges": {"nodes": [{"coinType": {"repr": "0x2::sui::SUI"},
                                                                  "owner": {"address": "0xbuyer"},
                                                                  "amount": "-100"}]}}},
    ]
    rows = eo._sui_tx_rows(nodes, pkg, pool)
    assert len(rows) == 2
    assert rows[0]["frm"] == "0xowner" and rows[0]["to"] == pool           # seed -> into
    assert rows[1]["frm"] == pool and rows[1]["to"] == "0xowner"           # buy (from pool)


def test_cardano_split_and_utxo_rows():
    pol, name = eo._cardano_split("af09d30686b76e9b360d330c4f0d64abbc088de229ee7e05b6bdf4340014df10504157532d32")
    assert pol == "af09d30686b76e9b360d330c4f0d64abbc088de229ee7e05b6bdf434"
    assert name == "0014df10504157532d32"
    pol2, name2 = eo._cardano_split("aabb." + "cc")
    assert (pol2, name2) == ("aabb", "cc")
    bh, bt = {"h1": 14062526}, {"h1": 1791887926}
    utxos = [{"tx_hash": "h1", "inputs": [{"address": "pool"}],
              "outputs": [{"address": "buyer", "asset_list": [{"policy_id": pol, "asset_name": name, "quantity": "77"}]},
                          {"address": "other", "asset_list": [{"policy_id": "zz", "asset_name": name, "quantity": "1"}]}]}]
    rows = eo._cardano_utxo_rows(utxos, pol, name, bh, bt)
    assert len(rows) == 1 and rows[0]["to"] == "buyer" and rows[0]["amount"] == 77
    assert rows[0]["block"] == 14062526 and rows[0]["ts_ms"] == 1791887926000
