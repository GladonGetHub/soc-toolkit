"""
Tests for collecting and merging threat feeds. Each feed's answer is a short
saved copy in the same format the real feed uses, so no internet is needed.
"""

from soc_toolkit import feeds
from soc_toolkit.feeds import FeedResult, merge, parse_ip_list, parse_threatfox, parse_url_list, parse_urlhaus, summary

FEODO = """################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (IPs only)     #
################################################################
#
# DstIP
162.243.103.246
178.62.3.223
# END 2 entries
"""
BLOCKLIST_DE = "185.220.101.55\n45.129.56.200\nnot-an-ip\n162.243.103.246\n"
OPENPHISH = "https://login-paypa1.example/verify\nhttps://secure-bank.example/signin\n\n"
URLHAUS = {"query_status": "ok", "urls": [
    {"url": "http://198.51.100.7/bins/mozi.m", "url_status": "online", "threat": "malware_download",
     "date_added": "2026-11-30 09:12:44 UTC", "tags": ["elf", "Mozi"]},
    {"url": "https://login-paypa1.example/verify", "threat": "malware_download",
     "date_added": "2026-11-30 08:00:00 UTC", "tags": None}]}
THREATFOX = {"query_status": "ok", "data": [
    {"ioc": "185.220.101.55:443", "ioc_type": "ip:port", "threat_type": "botnet_cc",
     "malware_printable": "Cobalt Strike", "first_seen": "2026-11-29 22:10:00 UTC"},
    {"ioc": "bad-c2.example", "ioc_type": "domain", "threat_type": "botnet_cc",
     "malware_printable": "Unknown malware", "first_seen": "2026-11-30 01:00:00 UTC"},
    {"ioc": "a" * 64, "ioc_type": "sha256_hash", "threat_type": "payload",
     "malware_printable": "AgentTesla", "first_seen": "2026-11-30 02:00:00 UTC"}]}


def test_ip_list_skips_comments_and_junk():
    ips = parse_ip_list(FEODO, "feodo", "Botnet C2")
    assert [i.value for i in ips] == ["162.243.103.246", "178.62.3.223"]
    assert [i.value for i in parse_ip_list(BLOCKLIST_DE, "blocklist_de_ssh", "SSH attacker")] == [
        "185.220.101.55", "45.129.56.200", "162.243.103.246"]


def test_url_list():
    assert len(parse_url_list(OPENPHISH, "openphish", "Phishing")) == 2


def test_urlhaus_and_threatfox_answers():
    u = parse_urlhaus(URLHAUS)
    assert u[0].threats == ["Malware download"] and u[0].tags == ["elf", "Mozi"] and u[0].malware == []
    assert u[0].first_seen.hour == 9
    t = parse_threatfox(THREATFOX)
    assert (t[0].value, t[0].type, t[0].malware) == ("185.220.101.55", "ip", ["Cobalt Strike"])
    assert t[1].malware == []                       # "Unknown malware" isn't a family name
    assert t[2].type == "sha256"
    assert parse_threatfox({"query_status": "no_result"}) == []


def test_merge_combines_feeds_and_removes_duplicates():
    results = [
        FeedResult("feodo", parse_ip_list(FEODO, "feodo", "Botnet C2")),
        FeedResult("blocklist_de_ssh", parse_ip_list(BLOCKLIST_DE, "blocklist_de_ssh", "SSH attacker")),
        FeedResult("openphish", parse_url_list(OPENPHISH, "openphish", "Phishing")),
        FeedResult("urlhaus", parse_urlhaus(URLHAUS)),
        FeedResult("threatfox", parse_threatfox(THREATFOX)),
    ]
    merged = merge(results)
    by_value = {i.value: i for i in merged}
    assert by_value["162.243.103.246"].feeds == ["feodo", "blocklist_de_ssh"]
    assert by_value["185.220.101.55"].threats == ["SSH attacker", "Botnet C2"]
    assert by_value["https://login-paypa1.example/verify"].feeds == ["openphish", "urlhaus"]
    assert merged[0].feeds and len(merged[0].feeds) == 2           # multi-feed entries come first
    s = summary(merged)
    assert s["multi_feed"] == 3 and s["by_type"]["ip"] == 4 and s["total"] == len(merged)


def test_key_needed_without_downloading():
    r = feeds.fetch_feed("urlhaus", abusech_key="")
    assert "abuse.ch key" in r.error and r.entries == []


class FakeResponse:
    def __init__(self, status, text="", payload=None):
        self.status_code, self.text, self._payload = status, text, payload

    def json(self):
        if self._payload is None:
            raise ValueError("not json")
        return self._payload


def test_fetch_reads_each_format_and_reports_errors(monkeypatch):
    monkeypatch.setattr(feeds, "_get", lambda url, **k: (FakeResponse(200, FEODO), ""))
    assert len(feeds.fetch_feed("feodo").entries) == 2
    monkeypatch.setattr(feeds, "_post", lambda url, **k: (FakeResponse(200, payload=THREATFOX), ""))
    assert len(feeds.fetch_feed("threatfox", "key").entries) == 3
    monkeypatch.setattr(feeds, "_post", lambda url, **k: (FakeResponse(401), ""))
    assert "check the abuse.ch key" in feeds.fetch_feed("threatfox", "bad").error
    monkeypatch.setattr(feeds, "_get", lambda url, **k: (None, "timed out"))
    assert "Couldn't connect" in feeds.fetch_feed("openphish").error
