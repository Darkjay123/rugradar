import os
os.environ["RUGRADAR_STORE"] = "/tmp/rugradar_dep_test.sqlite"
from rugradar import memory, store
from rugradar.models import TokenFacts
from rugradar.scoring import assess


def setup_function(fn):
    if os.path.exists(store._DB):
        os.remove(store._DB)


def test_remember_and_summary_roundtrip():
    memory.remember_deployer("bsc", "0xABC", "0x" + "1" * 40, "HIGH_RISK", 85)
    memory.remember_deployer("bsc", "0xabc", "0x" + "2" * 40, "LOW_RISK", 12)
    s = memory.deployer_summary("bsc", "0xABC", "0x" + "3" * 40)
    assert s["launches_seen"] == 2


def test_current_token_excluded_and_rechecks_dedupe():
    memory.remember_deployer("bsc", "0xabc", "0x" + "1" * 40, "HIGH_RISK", 85)
    assert memory.deployer_summary("bsc", "0xabc", "0x" + "1" * 40) is None
    memory.remember_deployer("bsc", "0xabc", "0x" + "2" * 40, "LOW_RISK", 12)
    memory.remember_deployer("bsc", "0xabc", "0x" + "2" * 40, "CAUTION", 40)
    assert memory.deployer_summary("bsc", "0xabc", "0x" + "3" * 40)["launches_seen"] == 2


def test_no_creator_and_unknown_verdict():
    assert memory.deployer_summary("bsc", None, "0x1") is None
    memory.remember_deployer("bsc", "0x" + "a" * 40, "0x" + "b" * 40, "UNKNOWN", 0)
    assert memory.deployer_summary("bsc", "0x" + "a" * 40, "0x" + "c" * 40) is None


def test_solana_addresses_stay_case_sensitive():
    memory.remember_deployer("solana", "Creator111", "Mint111", "HIGH_RISK", 90)
    assert memory.deployer_summary("solana", "creator111", "Mint222") is None
    assert memory.deployer_summary("solana", "Creator111", "Mint222")["launches_seen"] == 1


def test_rule_fires_two_prior_bad():
    f = TokenFacts(security={"is_open_source": "1"}, has_security_data=True, has_market_data=True,
                   liquidity_usd=5e5, pair_age_hours=5000,
                   deployer_history={"launches_seen": 2,
                                     "prior": [{"token": "0x" + "9" * 40, "verdict": "HIGH_RISK", "score": 88},
                                               {"token": "0x" + "8" * 40, "verdict": "LOW_RISK", "score": 10}]})
    _, _, findings, _ = assess(f, "0x" + "1" * 40)
    hit = [x for x in findings if x.code == "REPEAT_DEPLOYER"]
    assert hit and hit[0].points == 15 and hit[0].severity.value == "high"


def test_rule_fires_one_prior_bad():
    f = TokenFacts(security={"is_open_source": "1"}, has_security_data=True, has_market_data=True,
                   liquidity_usd=5e5, pair_age_hours=5000,
                   deployer_history={"launches_seen": 1,
                                     "prior": [{"token": "0x" + "9" * 40, "verdict": "CAUTION", "score": 75}]})
    _, _, findings, _ = assess(f, "0x" + "1" * 40)
    hit = [x for x in findings if x.code == "REPEAT_DEPLOYER"]
    assert hit and hit[0].points == 10 and hit[0].severity.value == "medium"


def test_silent_when_prior_clean_or_absent():
    clean = TokenFacts(security={"is_open_source": "1"}, has_security_data=True, has_market_data=True,
                       liquidity_usd=5e5, pair_age_hours=5000,
                       deployer_history={"launches_seen": 3,
                                         "prior": [{"token": "0x" + "9" * 40, "verdict": "LOW_RISK", "score": 15}]})
    assert "REPEAT_DEPLOYER" not in [x.code for x in assess(clean, "0x" + "1" * 40)[2]]
    none = TokenFacts(security={"is_open_source": "1"}, has_security_data=True, has_market_data=True,
                      liquidity_usd=5e5, pair_age_hours=5000)
    assert "REPEAT_DEPLOYER" not in [x.code for x in assess(none, "0x" + "1" * 40)[2]]


def test_pidgin_sentence():
    f = TokenFacts(security={"is_open_source": "1"}, has_security_data=True, has_market_data=True,
                   liquidity_usd=5e5, pair_age_hours=5000,
                   deployer_history={"launches_seen": 2,
                                     "prior": [{"token": "0x" + "9" * 40, "verdict": "HIGH_RISK", "score": 88}]})
    _, _, findings, _ = assess(f, "0x" + "1" * 40, "pcm")
    hit = next(x for x in findings if x.code == "REPEAT_DEPLOYER")
    assert "2" in hit.plain and "88" in hit.plain and "don" in hit.plain.lower()
