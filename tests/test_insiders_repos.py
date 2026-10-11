from rugradar import tools, redact
from rugradar.scoring import assess
from rugradar.models import TokenFacts


def test_insiders_parse():
    d = {"graphInsidersDetected": 232, "token": {"supply": 1000},
         "insiderNetworks": [{"activeAccounts": 55, "currentHolding": 200}, {"activeAccounts": 5, "currentHolding": 100}]}
    i = tools._insiders(d)
    assert i["biggest_group"] == 55 and i["linked_wallets"] == 232 and i["held_pct"] == 0.3
    assert tools._insiders({"graphInsidersDetected": 0}) is None
    assert tools._insiders({"graphInsidersDetected": 5, "token": {"supply": 10}, "insiderNetworks": [{"activeAccounts": 4, "currentHolding": 50}]})["held_pct"] is None


def test_github_repo_parse():
    assert tools.github_repos("bot: https://github.com/abc/sol-sniper.git and github.com/abc/sol-sniper") == [("abc", "sol-sniper")]


def test_repo_flags(monkeypatch):
    monkeypatch.setattr(tools, "repo_facts", lambda o, r, t: {"created": "2018-05-01", "stars": 900, "description": "Fast pump.fun sniper, DM t.me/x for setup", "homepage": "", "topics": []})
    codes = [f["code"] for f in redact.repo_flags("https://github.com/x/pump-sniper")]
    assert "REPO_OLDER_THAN_CHAIN" in codes and "REPO_TELEGRAM_FUNNEL" in codes
    monkeypatch.setattr(tools, "repo_facts", lambda o, r, t: {"missing": True})
    assert redact.repo_flags("github.com/x/y", "pcm")[0]["code"] == "REPO_GONE"
