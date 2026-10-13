"""Pure-logic tests for the bundle clusterer (port of the module's cluster.test.ts)."""
import pytest
from rugradar.bundles import build_report, cluster_holders, linkable_funders, score_factors

PCT = {"a": 0.06, "b": 0.05, "c": 0.04, "d": 0.30}


def trace(w, funder=None, first_at=None, skipped=None):
    return {"wallet": w, "funder": funder, "firstAt": first_at, "skipped": skipped}


class TestClusterHolders:
    def test_links_wallets_funded_by_the_same_address(self):
        traces = [trace("a", "X"), trace("b", "X"), trace("c", "Y"), trace("d")]
        clusters = cluster_holders(traces, PCT)
        assert clusters == [{"wallets": 2, "pct": 0.11, "funder": "X", "members": ["a", "b"]}]

    def test_treats_a_funder_that_is_itself_a_holder_as_a_link(self):
        traces = [trace("a", "d"), trace("b", "d")]
        clusters = cluster_holders(traces, PCT)
        assert clusters[0]["wallets"] == 2

    def test_never_flags_an_exchange_hot_wallet_as_a_link(self):
        traces = [trace("a", "binance-hot"), trace("b", "binance-hot")]
        assert cluster_holders(traces, PCT, {"binance-hot"}) == []

    def test_ignores_a_funder_that_only_funded_one_wallet_and_holds_nothing(self):
        traces = [trace("a", "X"), trace("b", "Y"), trace("c", "Z"), trace("d")]
        assert cluster_holders(traces, PCT) == []

    def test_linkable_funders_rules(self):
        traces = [trace("a", "X"), trace("b", "X"), trace("c", "Y"), trace("d", "d2")]
        assert linkable_funders(traces, PCT) == {"X"}  # X funded 2; d2 funded 1 and holds nothing, so it is not linkable


class TestScoreFactors:
    def test_flags_a_bundled_token(self):
        r = build_report([trace("a", "X"), trace("b", "X"), trace("c", "X"), trace("d")], PCT)
        f = score_factors(r)
        assert f[0]["label"] == "Bundled"
        assert f[0]["impact"] == 25
        assert r["checked"] == 4

    def test_stays_quiet_on_a_clean_holder_set(self):
        r = build_report([trace("a", "X"), trace("b"), trace("c"), trace("d")], PCT)
        assert score_factors(r) == []

    def test_linked_wallets_middle_band(self):
        small = {"a": 0.03, "b": 0.03, "c": 0.03, "d": 0.30}
        traces = [trace("a", "X"), trace("b", "X"), trace("c", "X"), trace("d")]  # 3 linked, 9% supply
        f = score_factors(build_report(traces, small))
        assert [x["label"] for x in f] == ["Linked wallets"]
        assert f[0]["impact"] == 10

    def test_fresh_wallets(self):
        now = 1_000_000_000_000
        traces = [trace("a"), trace("b"), trace("c"), trace("d", first_at=now - 86_400_000)]  # d: 30% fresh
        f = score_factors(build_report(traces, PCT, None, now_ms=now), now_ms=now)
        assert [x for x in f if x["label"] == "Fresh wallets" and x["impact"] == 10]

    def test_old_wallets_are_not_fresh(self):
        now = 1_000_000_000_000
        traces = [trace("a", first_at=now - 10 * 86_400_000), trace("b"), trace("c"), trace("d")]
        assert score_factors(build_report(traces, PCT), now_ms=now) == []

    def test_skipped_wallets_are_not_counted(self):
        r = build_report([trace("a", skipped="old-wallet"), trace("b", "X"), trace("c", "X"), trace("d")], PCT)
        assert r["checked"] == 3


class TestAnkrHolders:
    def _run(self, holders, supply):
        import rugradar.bundles as b
        b.ANKR_KEY = "k"
        monkey = pytest.MonkeyPatch()
        monkey.setattr(b, "_ankr_call", lambda m, p: {"holders": holders})
        monkey.setattr(b, "_supply_via_rpc", lambda c, t: supply)
        try:
            return b._holders_from_ankr("bsc", "0x" + "a" * 40)
        finally:
            monkey.undo()

    def test_parses_holders(self):
        hs = self._run([{"holderAddress": "0x" + "b" * 40, "balance": "500.0"},
                        {"holderAddress": "0x" + "c" * 40, "balance": "300.0"}], supply=1000.0)
        assert hs and hs[0]["address"] == "0x" + "b" * 40 and float(hs[0]["percent"]) == 0.5

    def test_zero_supply_gives_zero_percent_but_keeps_wallets(self):
        hs = self._run([{"holderAddress": "0x" + "b" * 40, "balance": "12.0"}], supply=0.0)
        assert hs and float(hs[0]["percent"]) == 0.0

    def test_bad_rows_skipped(self):
        hs = self._run([{"holderAddress": "0x" + "b" * 40, "balance": "x"},
                        {"balance": "5"}], supply=10.0)
        assert hs == [] or hs is None
