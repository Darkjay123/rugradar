from rugradar.models import TokenFacts
from rugradar import scoring, early, chains


def _f(eb, age=5.0):
    return TokenFacts(chain="robinhood", has_market_data=True, liquidity_usd=80_000, pair_age_hours=age, early=eb,
                      has_security_data=True, security={"is_open_source": "1"})


def codes(eb, age=5.0):
    return {x.code: x for x in scoring.assess(_f(eb, age))[2]}


def test_crowd_still_holding_is_high_risk():
    c = codes({"buyers": 58, "first_block_buyers": 0, "held_pct": 0.31, "first_block_pct": 0})
    assert c["EARLY_CROWD"].severity.value == "high"


def test_bundle_that_already_sold_is_a_warning_not_high():
    c = codes({"buyers": 64, "first_block_buyers": 4, "first_block_pct": 0.079, "held_pct": 0.0037})
    assert "EARLY_BUNDLE" in c and c["EARLY_BUNDLE"].severity.value == "medium"
    assert "already sold" in c["EARLY_BUNDLE"].plain


def test_bundle_still_holding_young_is_high():
    c = codes({"buyers": 30, "first_block_buyers": 5, "first_block_pct": 0.2, "held_pct": 0.15})
    assert c["EARLY_BUNDLE"].severity.value == "high"


def test_quiet_launch_adds_nothing():
    c = codes({"buyers": 49, "first_block_buyers": 2, "first_block_pct": 0.0014, "held_pct": 0.002})
    assert not {"EARLY_CROWD", "EARLY_BUNDLE"} & set(c)


def test_every_evm_network_with_a_node_is_covered():
    evm = [k for k, f in chains.FAMILY.items() if f == "evm"]
    covered = [k for k in evm if early.supported(k)]
    assert len(covered) >= 44 and "robinhood" in covered and "bsc" in covered


def test_old_tokens_skipped_without_node_calls():
    pairs = [{"chainId": "ethereum", "pairCreatedAt": 1_600_000_000_000, "pairAddress": "0x" + "1" * 40}]
    assert early.early_buyers("ethereum", "0x" + "2" * 40, pairs) is None
