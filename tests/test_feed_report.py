"""Tests for part 4: the feed summary and report."""

from datetime import datetime, timedelta

from soc_toolkit.feed_report import build_feed_report, freshness, most_agreed, threat_counts, top_malware
from soc_toolkit.feeds import FeedResult, Indicator

NOW = datetime(2026, 11, 30, 16, 0)
ITEMS = [
    Indicator("103.153.68.126", "ip", ["blocklist_de_ssh", "threatfox", "urlhaus"],
              ["SSH attacker", "Botnet C2"], ["Mirai"], NOW - timedelta(hours=3), ["honeypot", "cowrie"]),
    Indicator("http://198.51.100.7/bins/x", "url", ["urlhaus"], ["Malware download"],
              [], NOW - timedelta(days=3), ["elf", "mirai", "32-bit"]),
    Indicator("https://github.example/x.zip", "url", ["urlhaus"], ["Malware download"],
              [], NOW - timedelta(days=3), ["github", "VSCode"]),
    Indicator("bad.example", "domain", ["threatfox", "urlhaus"], ["Botnet C2"], ["Lumma Stealer"],
              NOW - timedelta(days=20)),
    Indicator("45.129.56.200", "ip", ["blocklist_de_ssh"], ["SSH attacker"]),
]


def test_threat_counts():
    assert threat_counts(ITEMS) == [("SSH attacker", 2), ("Botnet C2", 2), ("Malware download", 2)]


def test_top_malware_counts_real_families_not_hosting_tags():
    # "mirai" (a URLhaus tag) matches ThreatFox's "Mirai"; "github" and "VSCode" aren't families
    assert top_malware(ITEMS) == [("Mirai", 2), ("Lumma Stealer", 1)]


def test_most_agreed_only_multi_feed_strongest_first():
    assert [i.value for i in most_agreed(ITEMS)] == ["103.153.68.126", "bad.example"]


def test_freshness_buckets():
    assert freshness(ITEMS, NOW) == {"Last 24 hours": 1, "1 to 7 days": 2, "Older than 7 days": 1,
                                     "No date given": 1}


def test_report_is_defanged_and_complete():
    results = [FeedResult("blocklist_de_ssh", ITEMS[:1] + ITEMS[3:]), FeedResult("feodo", error="Timed out")]
    text = build_feed_report(results, ITEMS)
    assert "103[.]153[.]68[.]126" in text and "103.153.68.126" not in text
    assert "ERROR: Timed out" in text and "Mirai: 2" in text and "Unique indicators: 5" in text
    assert "github" not in text.split("MOST-LISTED MALWARE FAMILIES")[1].split("STRONGEST")[0]
