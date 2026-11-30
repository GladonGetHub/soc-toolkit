"""Tests for part 2: checking your own indicators and logs against the merged feeds."""

from pathlib import Path

from soc_toolkit.feeds import FeedIndex, FeedResult, explain, match_indicators, match_log, merge, parse_ip_list, \
    parse_threatfox, parse_url_list, parse_urlhaus
from soc_toolkit.ioc import parse_iocs
from soc_toolkit.logs import parse_log
from test_feeds import BLOCKLIST_DE, FEODO, OPENPHISH, THREATFOX, URLHAUS

SAMPLES = Path(__file__).parent.parent / "samples" / "logs"


def index():
    return FeedIndex(merge([
        FeedResult("feodo", parse_ip_list(FEODO, "feodo", "Botnet C2")),
        FeedResult("blocklist_de_ssh", parse_ip_list(BLOCKLIST_DE, "blocklist_de_ssh", "SSH attacker")),
        FeedResult("openphish", parse_url_list(OPENPHISH, "openphish", "Phishing")),
        FeedResult("urlhaus", parse_urlhaus(URLHAUS)),
        FeedResult("threatfox", parse_threatfox(THREATFOX)),
    ]))


def results(text):
    return {m.value: m for m in match_indicators(parse_iocs(text), index())}


def test_pasted_indicators_exact_and_defanged():
    r = results("185[.]220[.]101[.]55\n8.8.8.8\nBAD-C2.example\n" + "A" * 64)
    assert r["185.220.101.55"].result == "Listed"
    assert {f for h in r["185.220.101.55"].hits for f in h.feeds} == {"blocklist_de_ssh", "threatfox"}
    assert r["8.8.8.8"].result == "Not listed"
    assert r["BAD-C2.example"].result == "Listed"          # matching ignores capital letters
    assert r["A" * 64].result == "Listed"


def test_ip_and_url_host_matching():
    r = results("198.51.100.7\nhttps://login-paypa1.example/other-page\n10.0.0.5")
    assert r["198.51.100.7"].result == "Listed"            # hosts a URLhaus malware URL
    assert "malware URL is hosted there" in explain(r["198.51.100.7"])
    assert r["https://login-paypa1.example/other-page"].result == "Same host"
    assert r["10.0.0.5"].result == "Internal"


def test_listed_come_first_and_explanations():
    ms = match_indicators(parse_iocs("8.8.8.8\n162.243.103.246"), index())
    assert [m.result for m in ms] == ["Listed", "Not listed"]
    assert explain(ms[0]) == "Listed by Blocklist.de SSH, Feodo Tracker for Botnet C2 and SSH attacker."
    assert "doesn't prove it's safe" in explain(ms[1])


def test_login_log_addresses_are_checked():
    report = parse_log((SAMPLES / "linux_auth_attack.log").read_bytes(), year=2026)
    ms = {m.value: m for m in match_log(report, index())}
    attacker = ms["185.220.101.55"]
    assert attacker.result == "Listed" and attacker.note == "58 failed and 1 successful logins on 1 account"
    assert ms["10.0.0.22"].result == "Internal"
    assert match_log(report, index())[0].value == "185.220.101.55"     # listed and busiest first
